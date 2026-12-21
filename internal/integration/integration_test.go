// Package integration содержит сквозные тесты клиент↔сервер с реальным
// mTLS-соединением и TUN-эмуляцией (mockTUN вместо /dev/net/tun).
package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vpn/internal/auth"
	"vpn/internal/client"
	"vpn/internal/config"
	"vpn/internal/router"
	"vpn/internal/server"
	vtls "vpn/internal/tls"
	"vpn/internal/tunnel"
	"vpn/pkg/crypto"
)

// ---------------------------------------------------------------------------
// mockTUN — in-memory эмуляция TUN-интерфейса с разделением направлений.
//
// Как и у реального TUN, у mockTUN два независимых направления:
//   - Read  — «ядро → приложение»: пакеты, которые ядро решило отправить
//     через туннель (в тесте кладутся через inject);
//   - Write — «приложение → ядро»: пакеты, записанные приложением
//     (в тесте забираются через drain).
//
// Без этого разделения пакет клиента, записанный сервером в TUN,
// ошибочно возвращался бы в readTUN сервера (route drop).
// ---------------------------------------------------------------------------

type mockTUN struct {
	name    string
	mtu     int
	ingress chan []byte // «ядро» → приложение (Read)
	egress  chan []byte // приложение → «ядро» (Write)
	closed  chan struct{}
	once    sync.Once
}

func newMockTUN(name string, mtu int) *mockTUN {
	return &mockTUN{
		name:    name,
		mtu:     mtu,
		ingress: make(chan []byte, 16),
		egress:  make(chan []byte, 16),
		closed:  make(chan struct{}),
	}
}

func (m *mockTUN) Read(p []byte) (int, error) {
	select {
	case <-m.closed:
		return 0, tunnel.ErrTUNClosed
	case data := <-m.ingress:
		return copy(p, data), nil
	}
}

func (m *mockTUN) Write(p []byte) (int, error) {
	select {
	case <-m.closed:
		return 0, tunnel.ErrTUNClosed
	case m.egress <- append([]byte(nil), p...):
		return len(p), nil
	}
}

func (m *mockTUN) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func (m *mockTUN) Name() string { return m.name }
func (m *mockTUN) MTU() int     { return m.mtu }

// inject имитирует пакет, пришедший от «ядра» (его прочитает Read).
func (m *mockTUN) inject(pkt []byte) {
	select {
	case m.ingress <- append([]byte(nil), pkt...):
	case <-m.closed:
	}
}

// drain забирает пакет, записанный приложением (через Write), с таймаутом.
func drainWithTimeout(t *testing.T, tun *mockTUN, d time.Duration) []byte {
	t.Helper()
	select {
	case <-tun.closed:
		t.Fatal("mockTUN closed while draining")
		return nil
	case data := <-tun.egress:
		return data
	case <-time.After(d):
		t.Fatalf("timed out waiting for packet written by application")
		return nil
	}
}

// ipv4Packet собирает минимальный корректный IPv4-пакет.
func ipv4Packet(src, dst string, proto byte, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45 // версия 4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64 // TTL
	pkt[9] = proto
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	copy(pkt[20:], payload)
	return pkt
}

// ---------------------------------------------------------------------------
// Утилиты: сертификаты и сборка окружения.
// ---------------------------------------------------------------------------

// writeCert writes a PEM certificate/key file.
func writePEMFile(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// testPKI генерирует CA, серверный и клиентский сертификаты во временном каталоге.
func testPKI(t *testing.T) (dir string, caFile, srvCert, srvKey, cliCert, cliKey string) {
	t.Helper()
	dir = t.TempDir()

	caCert, caKey, err := crypto.GenerateCA("VPN Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile = filepath.Join(dir, "ca.crt")
	writePEMFile(t, caFile, "CERTIFICATE", caCert.Raw)

	srv, err := crypto.GenerateServerCert(caCert, caKey, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	srvCert = filepath.Join(dir, "server.crt")
	srvKey = filepath.Join(dir, "server.key")
	writePEMFile(t, srvCert, "CERTIFICATE", srv.Certificate[0])
	keyDER, err := x509.MarshalPKCS8PrivateKey(srv.PrivateKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	writePEMFile(t, srvKey, "PRIVATE KEY", keyDER)

	cli, err := crypto.GenerateClientCert(caCert, caKey, "alice")
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	cliCert = filepath.Join(dir, "alice.crt")
	cliKey = filepath.Join(dir, "alice.key")
	writePEMFile(t, cliCert, "CERTIFICATE", cli.Certificate[0])
	keyDER, err = x509.MarshalPKCS8PrivateKey(cli.PrivateKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	writePEMFile(t, cliKey, "PRIVATE KEY", keyDER)

	return dir, caFile, srvCert, srvKey, cliCert, cliKey
}

// discardingLogger — логгер, который ничего не пишет.
func discardingLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// startTestServer поднимает VPN-сервер на 127.0.0.1:0 с mock TUN.
// transport — режим прослушивания сервера ("tcp", "quic", "dual").
func startTestServer(t *testing.T, caFile, srvCert, srvKey string, maxClients int, transportMode string) (*server.Server, *router.Router, *mockTUN, string) {
	t.Helper()
	return startTestServerOpts(t, caFile, srvCert, srvKey, maxClients, transportMode, nil, nil, nil)
}

// startTestServerOpts — расширенный вариант startTestServer: при заданной
// subnet6 сервер выдаёт клиентам IPv6-адреса и маршрутизирует IPv6-пакеты;
// alpn задаёт список протоколов ALPN серверного TLS-конфига.
func startTestServerOpts(t *testing.T, caFile, srvCert, srvKey string, maxClients int,
	transportMode string, subnet6 *net.IPNet, gateway6 net.IP, alpn []string) (*server.Server, *router.Router, *mockTUN, string) {
	t.Helper()

	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	gateway := net.ParseIP("10.0.0.1")

	authenticator, err := auth.NewCertAuthenticatorWithIPv6(caFile, filepath.Join(filepath.Dir(caFile), "crl.json"),
		subnet, gateway, subnet6, gateway6)
	if err != nil {
		t.Fatalf("init auth: %v", err)
	}

	tlsConfig, _, err := vtls.NewServerConfigALPN(srvCert, srvKey, caFile, "", alpn, vtls.KeyExchangeHybrid)
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}

	route := router.NewRouter(subnet)
	if subnet6 != nil {
		route.AddSubnet(subnet6)
	}
	srvTUN := newMockTUN("vpn0", 1400)

	cfg := &config.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Transport:  transportMode,
		MaxClients: maxClients,
		MTU:        1400,
	}

	srv, err := server.New(cfg, tlsConfig, srvTUN, authenticator, route, discardingLogger())
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	return srv, route, srvTUN, srv.Addr().String()
}

// ---------------------------------------------------------------------------
// Тесты.
// ---------------------------------------------------------------------------

// TestClientServerPacketFlow проверяет полный цикл: клиент → сервер (TUN)
// и сервер (TUN) → клиент через реальное mTLS-соединение для всех
// комбинаций транспортов: tcp↔tcp, quic↔quic и dual↔auto.
func TestClientServerPacketFlow(t *testing.T) {
	cases := []struct {
		name string
		srv  string
		cli  string
	}{
		{"tcp/tcp", "tcp", "tcp"},
		{"quic/quic", "quic", "quic"},
		{"dual/auto", "dual", "auto"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runPacketFlow(t, tc.srv, tc.cli)
		})
	}
}

// TestAutoClientFallsBackToTCP проверяет ключевой сценарий режима "auto":
// сервер слушает только TCP, клиент с transport: auto сначала пробует QUIC,
// не может установить соединение и автоматически переключается на TCP.
func TestAutoClientFallsBackToTCP(t *testing.T) {
	runPacketFlow(t, "tcp", "auto")
}

// runPacketFlow поднимает сервер с заданным транспортом и клиента с заданным
// режимом, затем прогоняет пакетный обмен в обе стороны.
func runPacketFlow(t *testing.T, srvTransport, cliTransport string) {
	t.Helper()

	_, caFile, srvCert, srvKey, cliCert, cliKey := testPKI(t)
	_, route, srvTUN, addr := startTestServer(t, caFile, srvCert, srvKey, 10, srvTransport)

	clientTLS, err := vtls.NewClientTLSConfig(cliCert, cliKey, caFile, "127.0.0.1")
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	cliTUN := newMockTUN("tun0", 1400)
	c, err := client.New(clientTLS, client.Options{
		ServerAddr:  addr,
		LocalAddr:   "10.0.0.2/24",
		RemoteAddr:  "10.0.0.1",
		MTU:         1400,
		Transport:   cliTransport,
		DialTimeout: 3 * time.Second,
		TUNFactory:  func() (tunnel.Tunnel, error) { return cliTUN, nil },
	}, discardingLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx) }()

	// Ждём, пока сервер зарегистрирует клиента (IP 10.0.0.2 из пула).
	waitForClient(t, route, 1)

	// --- Клиент → Сервер: локальное приложение клиента отправляет пакет
	// (в интернет). Он должен появиться в «ядре» сервера (srvTUN.egress).
	payload := []byte("ping-payload-client-to-server")
	pktToServer := ipv4Packet("10.0.0.2", "8.8.8.8", 1, payload)
	cliTUN.inject(pktToServer)
	got := drainWithTimeout(t, srvTUN, 5*time.Second)
	if !bytes.Equal(got, pktToServer) {
		t.Fatalf("server TUN got %d bytes, want %d (payload mismatch)", len(got), len(pktToServer))
	}

	// --- Сервер → Клиент: «ядро» сервера получило ответ из интернета для
	// клиента 10.0.0.2 и передаёт его через TUN; роутер доставляет его
	// клиенту, receiveLoop пишет в TUN клиента.
	payload = []byte("reply-from-internet")
	pktToClient := ipv4Packet("8.8.8.8", "10.0.0.2", 1, payload)
	srvTUN.inject(pktToClient)
	got = drainWithTimeout(t, cliTUN, 5*time.Second)
	if !bytes.Equal(got, pktToClient) {
		t.Fatalf("client TUN got %d bytes, want %d (payload mismatch)", len(got), len(pktToClient))
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("client run: %v", err)
	}
}

// TestClientFailsOverToSecondServer проверяет перебор адресов: первый
// недоступен, клиент подключается ко второму из списка и обменивается
// пакетами; статус показывает фактически используемый адрес.
func TestClientFailsOverToSecondServer(t *testing.T) {
	_, caFile, srvCert, srvKey, cliCert, cliKey := testPKI(t)
	_, route, srvTUN, addr := startTestServer(t, caFile, srvCert, srvKey, 10, "tcp")

	clientTLS, err := vtls.NewClientTLSConfig(cliCert, cliKey, caFile, "127.0.0.1")
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	cliTUN := newMockTUN("tun0", 1400)
	c, err := client.New(clientTLS, client.Options{
		ServerAddrs: []string{"127.0.0.1:1", addr},
		LocalAddr:   "10.0.0.2/24",
		RemoteAddr:  "10.0.0.1",
		MTU:         1400,
		Transport:   "tcp",
		DialTimeout: 2 * time.Second,
		TUNFactory:  func() (tunnel.Tunnel, error) { return cliTUN, nil },
	}, discardingLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx) }()

	waitForClient(t, route, 1)

	if got := c.Status().Server; got != addr {
		t.Fatalf("status server = %q, want the reachable address %q", got, addr)
	}

	// Обмен пакетами в обе стороны — соединение действительно работает.
	payload := []byte("failover-ping")
	pktToServer := ipv4Packet("10.0.0.2", "8.8.8.8", 1, payload)
	cliTUN.inject(pktToServer)
	got := drainWithTimeout(t, srvTUN, 5*time.Second)
	if !bytes.Equal(got, pktToServer) {
		t.Fatalf("server TUN got %d bytes, want %d", len(got), len(pktToServer))
	}

	pktToClient := ipv4Packet("8.8.8.8", "10.0.0.2", 1, []byte("failover-reply"))
	srvTUN.inject(pktToClient)
	got = drainWithTimeout(t, cliTUN, 5*time.Second)
	if !bytes.Equal(got, pktToClient) {
		t.Fatalf("client TUN got %d bytes, want %d", len(got), len(pktToClient))
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("client run: %v", err)
	}
}

// TestClientAllServersUnreachable: если недоступны все адреса, клиент не
// завершается, а повторяет попытки; ошибка перечисляет оба адреса.
func TestClientAllServersUnreachable(t *testing.T) {
	_, caFile, _, _, cliCert, cliKey := testPKI(t)

	clientTLS, err := vtls.NewClientTLSConfig(cliCert, cliKey, caFile, "127.0.0.1")
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	cliTUN := newMockTUN("tun0", 1400)
	c, err := client.New(clientTLS, client.Options{
		ServerAddrs:       []string{"127.0.0.1:1", "127.0.0.1:2"},
		LocalAddr:         "10.0.0.2/24",
		RemoteAddr:        "10.0.0.1",
		MTU:               1400,
		Transport:         "tcp",
		DialTimeout:       time.Second,
		ReconnectInterval: 100 * time.Millisecond,
		TUNFactory:        func() (tunnel.Tunnel, error) { return cliTUN, nil },
	}, discardingLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-runDone; err != nil {
			t.Errorf("client run: %v", err)
		}
	}()

	// Ждём ошибку, в которой перечислены оба адреса.
	deadline := time.Now().Add(10 * time.Second)
	for {
		lastErr := c.Status().LastError
		if strings.Contains(lastErr, "127.0.0.1:1") && strings.Contains(lastErr, "127.0.0.1:2") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("last error does not mention both addresses: %q", lastErr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestMTLSRejectsUnknownCertificate проверяет, что сервер отклоняет клиента
// с сертификатом, не подписанным его CA.
func TestMTLSRejectsUnknownCertificate(t *testing.T) {
	dir, caFile, srvCert, srvKey, _, _ := testPKI(t)
	_, route, _, addr := startTestServer(t, caFile, srvCert, srvKey, 10, "tcp")

	// "Чужой" CA и клиентский сертификат от него.
	foreignCA, foreignKey, err := crypto.GenerateCA("Foreign CA")
	if err != nil {
		t.Fatalf("generate foreign CA: %v", err)
	}
	fcli, err := crypto.GenerateClientCert(foreignCA, foreignKey, "mallory")
	if err != nil {
		t.Fatalf("generate foreign client cert: %v", err)
	}
	fCert := filepath.Join(dir, "mallory.crt")
	fKey := filepath.Join(dir, "mallory.key")
	writePEMFile(t, fCert, "CERTIFICATE", fcli.Certificate[0])
	keyDER, err := x509.MarshalPKCS8PrivateKey(fcli.PrivateKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	writePEMFile(t, fKey, "PRIVATE KEY", keyDER)

	foreignTLS, err := vtls.NewClientTLSConfig(fCert, fKey, caFile, "127.0.0.1")
	if err != nil {
		t.Fatalf("foreign TLS config: %v", err)
	}
	t.Logf("foreign client certs: %d, DER chain: %d",
		len(foreignTLS.Certificates),
		func() int {
			if len(foreignTLS.Certificates) == 0 {
				return -1
			}
			return len(foreignTLS.Certificates[0].Certificate)
		}())

	// TLS-handshake должен завершиться ошибкой: сервер требует сертификат от своего CA.
	// Нюанс Go: клиент, чей сертификат не подписан CA из списка сервера, отправляет
	// пустой Certificate, поэтому tls.Dial может вернуться без ошибки — alert
	// (certificate required) приходит клиенту при первом обмене. Сервер же
	// отклоняет handshake в любом случае.
	conn, err := tls.Dial("tcp", addr, foreignTLS)
	if err != nil {
		t.Logf("handshake rejected at dial as expected: %v", err)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, wErr := conn.Write([]byte("x"))
		buf := make([]byte, 1)
		_, rErr := conn.Read(buf)
		_ = conn.Close()
		if wErr == nil && rErr == nil {
			t.Fatal("expected connection to be rejected by server")
		}
		t.Logf("handshake rejected at first exchange as expected: write=%v read=%v", wErr, rErr)
	}

	// Убеждаемся, что сервер не зарегистрировал ни одного клиента.
	time.Sleep(500 * time.Millisecond)
	if n := route.ClientCount(); n != 0 {
		t.Fatalf("server registered %d clients, want 0", n)
	}
}

// waitForClient поллингом ждёт, пока в роутере не появится нужное число клиентов.
func waitForClient(t *testing.T, route *router.Router, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if route.ClientCount() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d client(s), have %d", want, route.ClientCount())
}

// noopNetworkOps — подмена сетевых операций клиента: интеграционные тесты
// не должны менять адреса и маршруты реальной машины.
func noopNetworkOps() *client.NetworkOps {
	noop := func(string, string) error { return nil }
	noopRoutes := func(string, *tunnel.InterfaceConfig) error { return nil }
	return &client.NetworkOps{
		SetAddr:       noop,
		SetAddr6:      noop,
		ReapplyRoutes: noopRoutes,
		RemoveRoutes:  noopRoutes,
	}
}

// ipv6Packet собирает минимальный IPv6-пакет с заданными src/dst.
func ipv6Packet(src, dst string, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 17 // next header: UDP
	pkt[7] = 64 // hop limit
	copy(pkt[8:24], net.ParseIP(src).To16())
	copy(pkt[24:40], net.ParseIP(dst).To16())
	copy(pkt[40:], payload)
	return pkt
}

// TestClientServerIPv6PacketFlow проверяет dual-stack туннель: сервер
// выдаёт IPv6-адрес, IPv6-пакеты ходят в обе стороны, IPv4 продолжает
// работать в том же соединении.
func TestClientServerIPv6PacketFlow(t *testing.T) {
	_, caFile, srvCert, srvKey, cliCert, cliKey := testPKI(t)

	_, subnet6, _ := net.ParseCIDR("fd00:88::/64")
	_, route, srvTUN, addr := startTestServerOpts(t, caFile, srvCert, srvKey, 10, "dual",
		subnet6, net.ParseIP("fd00:88::1"), nil)

	clientTLS, err := vtls.NewClientTLSConfig(cliCert, cliKey, caFile, "127.0.0.1")
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	cliTUN := newMockTUN("tun0", 1400)
	c, err := client.New(clientTLS, client.Options{
		ServerAddr:  addr,
		LocalAddr:   "10.0.0.2/24",
		RemoteAddr:  "10.0.0.1",
		MTU:         1400,
		Transport:   "auto",
		DialTimeout: 3 * time.Second,
		TUNFactory:  func() (tunnel.Tunnel, error) { return cliTUN, nil },
		NetworkOps:  noopNetworkOps(),
	}, discardingLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx) }()

	waitForClient(t, route, 1)

	// Клиент получает IPv6-адрес асинхронно (MsgAssignIP). Отправляем
	// пакет, пока он не дойдёт: до применения адреса клиент его отбрасывает.
	payload := []byte("v6-payload-client-to-server")
	pktToServer := ipv6Packet("fd00:88::2", "2001:db8::1", payload)
	var got []byte
	deadline := time.Now().Add(5 * time.Second)
	for got == nil {
		cliTUN.inject(pktToServer)
		select {
		case got = <-srvTUN.egress:
		case <-time.After(100 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for IPv6 packet on server TUN")
			}
		}
	}
	if !bytes.Equal(got, pktToServer) {
		t.Fatalf("server TUN got %d bytes, want %d", len(got), len(pktToServer))
	}

	// Сервер → клиент: пакет из интернета к выданному IPv6-адресу.
	payload = []byte("v6-reply-from-internet")
	pktToClient := ipv6Packet("2001:db8::1", "fd00:88::2", payload)
	srvTUN.inject(pktToClient)
	got = drainWithTimeout(t, cliTUN, 5*time.Second)
	if !bytes.Equal(got, pktToClient) {
		t.Fatalf("client TUN got %d bytes, want %d", len(got), len(pktToClient))
	}

	// IPv4 в том же соединении по-прежнему работает.
	pkt4 := ipv4Packet("10.0.0.2", "8.8.8.8", 1, []byte("v4-payload"))
	cliTUN.inject(pkt4)
	got = drainWithTimeout(t, srvTUN, 5*time.Second)
	if !bytes.Equal(got, pkt4) {
		t.Fatalf("server TUN got %d bytes for IPv4, want %d", len(got), len(pkt4))
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("client run: %v", err)
	}
}

// TestClientFingerprintChrome проверяет сквозной поток с отпечатком
// ClientHello Chrome: в auto сначала пробуется QUIC, отпечаток применяется
// к TCP-fallback; mTLS и обмен пакетами работают.
func TestClientFingerprintChrome(t *testing.T) {
	_, caFile, srvCert, srvKey, cliCert, cliKey := testPKI(t)
	_, route, srvTUN, addr := startTestServerOpts(t, caFile, srvCert, srvKey, 10, "dual",
		nil, nil, []string{"h2"})

	clientTLS, store, err := vtls.NewClientConfigALPN(cliCert, cliKey, caFile, "127.0.0.1", []string{"h2"})
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	cliTUN := newMockTUN("tun0", 1400)
	c, err := client.New(clientTLS, client.Options{
		ServerAddr:  addr,
		LocalAddr:   "10.0.0.2/24",
		RemoteAddr:  "10.0.0.1",
		MTU:         1400,
		Transport:   "auto",
		DialTimeout: 3 * time.Second,
		ALPN:        []string{"h2"},
		Fingerprint: "chrome",
		TUNFactory:  func() (tunnel.Tunnel, error) { return cliTUN, nil },
		NetworkOps:  noopNetworkOps(),
		CertStore:   store,
	}, discardingLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx) }()

	waitForClient(t, route, 1)

	pktToServer := ipv4Packet("10.0.0.2", "8.8.8.8", 1, []byte("fingerprint-uplink"))
	cliTUN.inject(pktToServer)
	got := drainWithTimeout(t, srvTUN, 5*time.Second)
	if !bytes.Equal(got, pktToServer) {
		t.Fatal("server TUN packet mismatch")
	}

	pktToClient := ipv4Packet("8.8.8.8", "10.0.0.2", 1, []byte("fingerprint-downlink"))
	srvTUN.inject(pktToClient)
	got = drainWithTimeout(t, cliTUN, 5*time.Second)
	if !bytes.Equal(got, pktToClient) {
		t.Fatal("client TUN packet mismatch")
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("client run: %v", err)
	}
}

// TestClientServerPublicTrust проверяет клиента с server_ca, указывающим на
// PEM-файл корней (профиль публичного сертификата без внешнего домена):
// проверка сервера идёт встроенной верификацией, mTLS продолжает работать.
func TestClientServerPublicTrust(t *testing.T) {
	_, caFile, srvCert, srvKey, cliCert, cliKey := testPKI(t)
	_, route, srvTUN, addr := startTestServer(t, caFile, srvCert, srvKey, 10, "tcp")

	clientTLS, store, err := vtls.NewClientConfigWithOptions(cliCert, cliKey, caFile, "127.0.0.1",
		[]string{"h2"}, vtls.ClientVerifyOptions{ServerCA: caFile})
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	cliTUN := newMockTUN("tun0", 1400)
	c, err := client.New(clientTLS, client.Options{
		ServerAddr:  addr,
		LocalAddr:   "10.0.0.2/24",
		RemoteAddr:  "10.0.0.1",
		MTU:         1400,
		Transport:   "tcp",
		DialTimeout: 3 * time.Second,
		ALPN:        []string{"h2"},
		ServerCA:    caFile,
		TUNFactory:  func() (tunnel.Tunnel, error) { return cliTUN, nil },
		NetworkOps:  noopNetworkOps(),
		CertStore:   store,
	}, discardingLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx) }()

	waitForClient(t, route, 1)

	pkt := ipv4Packet("10.0.0.2", "8.8.8.8", 1, []byte("public-trust"))
	cliTUN.inject(pkt)
	got := drainWithTimeout(t, srvTUN, 5*time.Second)
	if !bytes.Equal(got, pkt) {
		t.Fatal("server TUN packet mismatch")
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("client run: %v", err)
	}
}

// TestClientFingerprintUsesQUIC: в режиме auto uTLS-отпечаток не отключает
// QUIC — клиент подключается по QUIC к серверу, который слушает только UDP
// (TCP-fallback тут невозможен).
func TestClientFingerprintUsesQUIC(t *testing.T) {
	_, caFile, srvCert, srvKey, cliCert, cliKey := testPKI(t)
	_, route, srvTUN, addr := startTestServerOpts(t, caFile, srvCert, srvKey, 10, "quic",
		nil, nil, []string{"h2"})

	clientTLS, store, err := vtls.NewClientConfigALPN(cliCert, cliKey, caFile, "127.0.0.1", []string{"h2"})
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	cliTUN := newMockTUN("tun0", 1400)
	c, err := client.New(clientTLS, client.Options{
		ServerAddr:  addr,
		LocalAddr:   "10.0.0.2/24",
		RemoteAddr:  "10.0.0.1",
		MTU:         1400,
		Transport:   "auto",
		DialTimeout: 3 * time.Second,
		ALPN:        []string{"h2"},
		Fingerprint: "chrome",
		TUNFactory:  func() (tunnel.Tunnel, error) { return cliTUN, nil },
		NetworkOps:  noopNetworkOps(),
		CertStore:   store,
	}, discardingLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx) }()

	waitForClient(t, route, 1)

	pkt := ipv4Packet("10.0.0.2", "8.8.8.8", 1, []byte("quic-with-fingerprint"))
	cliTUN.inject(pkt)
	got := drainWithTimeout(t, srvTUN, 5*time.Second)
	if !bytes.Equal(got, pkt) {
		t.Fatal("server TUN packet mismatch")
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("client run: %v", err)
	}
}

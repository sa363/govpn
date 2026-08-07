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

	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	gateway := net.ParseIP("10.0.0.1")

	authenticator, err := auth.NewCertAuthenticator(caFile, filepath.Join(filepath.Dir(caFile), "crl.json"), subnet, gateway)
	if err != nil {
		t.Fatalf("init auth: %v", err)
	}

	tlsConfig, err := vtls.NewServerTLSConfig(srvCert, srvKey, caFile)
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}

	route := router.NewRouter(subnet)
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

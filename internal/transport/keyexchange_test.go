package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	vtls "vpn/internal/tls"
	"vpn/pkg/crypto"
)

// dialTestTimeout — общий таймаут handshake и эха в тестах обмена ключами.
const dialTestTimeout = 5 * time.Second

// kexModes — ожидаемая согласованная группа по режиму tls.key_exchange.
var kexModes = []struct {
	name  string
	kex   vtls.KeyExchange
	group tls.CurveID
}{
	{"hybrid", vtls.KeyExchangeHybrid, tls.X25519MLKEM768},
	{"classical", vtls.KeyExchangeClassical, tls.X25519},
}

// kexFixture — CA, серверный и клиентский сертификаты; серверный выписан
// на 127.0.0.1.
type kexFixture struct {
	ca          *x509.Certificate
	srvCert     tls.Certificate
	srvCertFile string
	srvKeyFile  string
	cliCertFile string
	cliKeyFile  string
	caFile      string
}

func newKexFixture(t *testing.T) kexFixture {
	t.Helper()
	dir := t.TempDir()

	ca, caKey, err := crypto.GenerateCA("Key Exchange Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	writePEMFileTest(t, caFile, "CERTIFICATE", ca.Raw)

	srv, err := crypto.GenerateServerCert(ca, caKey, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	srvCertFile := filepath.Join(dir, "server.crt")
	srvKeyFile := filepath.Join(dir, "server.key")
	writePEMFileTest(t, srvCertFile, "CERTIFICATE", srv.Certificate[0])
	writeKeyFileTest(t, srvKeyFile, srv.PrivateKey)

	cli, err := crypto.GenerateClientCert(ca, caKey, "alice")
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	cliCertFile := filepath.Join(dir, "alice.crt")
	cliKeyFile := filepath.Join(dir, "alice.key")
	writePEMFileTest(t, cliCertFile, "CERTIFICATE", cli.Certificate[0])
	writeKeyFileTest(t, cliKeyFile, cli.PrivateKey)

	return kexFixture{
		ca:          ca,
		srvCert:     *srv,
		srvCertFile: srvCertFile,
		srvKeyFile:  srvKeyFile,
		cliCertFile: cliCertFile,
		cliKeyFile:  cliKeyFile,
		caFile:      caFile,
	}
}

// writeKeyFileTest сохраняет приватный ключ в PEM (PKCS#8).
func writeKeyFileTest(t *testing.T, path string, key any) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	writePEMFileTest(t, path, "PRIVATE KEY", der)
}

// serverConfig возвращает mTLS-конфиг сервера с заданным режимом обмена
// ключами (с проверкой клиентских сертификатов и ALPN h2).
func (f kexFixture) serverConfig(t *testing.T, kex vtls.KeyExchange) *tls.Config {
	t.Helper()
	cfg, _, err := vtls.NewServerConfigALPN(f.srvCertFile, f.srvKeyFile, f.caFile, "", []string{"h2"}, kex)
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}
	return cfg
}

// clientConfig возвращает TLS-конфиг клиента с заданным режимом обмена
// ключами; сервер проверяется по CA из хранилища (pinned).
func (f kexFixture) clientConfig(t *testing.T, kex vtls.KeyExchange) *tls.Config {
	t.Helper()
	cfg, _, err := vtls.NewClientConfigWithOptions(f.cliCertFile, f.cliKeyFile, f.caFile, "127.0.0.1",
		[]string{"h2"}, vtls.ClientVerifyOptions{KeyExchange: kex})
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}
	return cfg
}

// stateRecorder собирает TLS-состояния серверных соединений.
type stateRecorder struct {
	mu     sync.Mutex
	states []tls.ConnectionState
}

func (r *stateRecorder) add(s tls.ConnectionState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = append(r.states, s)
}

func (r *stateRecorder) all() []tls.ConnectionState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]tls.ConnectionState(nil), r.states...)
}

// listen открывает слушатель транспорта tr ("tcp" или "quic") на addr.
func listen(tr, addr string, srvCfg *tls.Config) (Listener, error) {
	if tr == "quic" {
		return ListenQUIC(addr, srvCfg)
	}
	return ListenTCP(addr, srvCfg)
}

// serveEcho принимает соединения на ln и отправляет обратно один байт;
// TLS-состояние каждого соединения попадает в rec.
func serveEcho(t *testing.T, ln Listener, rec *stateRecorder) {
	t.Helper()
	go func() {
		for {
			acc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer acc.Conn.Close()
				state := acc.TLS
				if state == nil {
					// TCP: handshake отложен до первого обмена.
					tc, ok := acc.Conn.(*tls.Conn)
					if !ok {
						return
					}
					if err := tc.Handshake(); err != nil {
						return
					}
					st := tc.ConnectionState()
					state = &st
				}
				rec.add(*state)
				_ = acc.Conn.SetDeadline(time.Now().Add(dialTestTimeout))
				buf := make([]byte, 1)
				if _, err := io.ReadFull(acc.Conn, buf); err != nil {
					return
				}
				if _, err := acc.Conn.Write(buf); err != nil {
					return
				}
				// Ждём, пока клиент закроет соединение после эха.
				_, _ = acc.Conn.Read(buf)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
}

// dialEcho подключается к addr (транспорт tr: "tcp" или "quic"; fingerprint
// задаёт отпечаток uTLS для TCP), обменивается одним байтом и возвращает
// согласованную группу по мнению клиента.
func dialEcho(tr, addr string, cliCfg *tls.Config, fingerprint string) (tls.CurveID, error) {
	var conn net.Conn
	var err error
	switch {
	case tr == "quic":
		conn, err = DialQUIC(context.Background(), addr, cliCfg, dialTestTimeout)
	case fingerprint != "":
		conn, err = DialTCPFingerprint(addr, cliCfg, dialTestTimeout, fingerprint)
	default:
		conn, err = DialTCP(addr, cliCfg, dialTestTimeout)
	}
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dialTestTimeout))
	if _, err := conn.Write([]byte("x")); err != nil {
		return 0, err
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return 0, err
	}
	group, ok := NegotiatedGroup(conn)
	if !ok {
		return 0, errors.New("negotiated group is unavailable")
	}
	return group, nil
}

// runKeyExchange поднимает сервер и клиента с заданными режимами обмена
// ключами и проверяет группу, которую видят обе стороны.
func runKeyExchange(t *testing.T, f kexFixture, tr string, serverKEX, clientKEX vtls.KeyExchange, fingerprint string, want tls.CurveID) {
	t.Helper()
	rec := &stateRecorder{}
	ln, err := listen(tr, "127.0.0.1:0", f.serverConfig(t, serverKEX))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serveEcho(t, ln, rec)

	group, err := dialEcho(tr, ln.Addr().String(), f.clientConfig(t, clientKEX), fingerprint)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if group != want {
		t.Fatalf("client negotiated %v, want %v", group, want)
	}
	states := rec.all()
	if len(states) != 1 {
		t.Fatalf("server saw %d connections, want 1", len(states))
	}
	if got := states[0].CurveID; got != want {
		t.Fatalf("server negotiated %v, want %v", got, want)
	}
	if states[0].HelloRetryRequest {
		t.Fatal("server sent HelloRetryRequest: the client's key share did not match")
	}
}

// TestNegotiatedKeyExchange: режим tls.key_exchange на TCP и QUIC даёт
// одну и ту же согласованную группу с обеих сторон. Если режимы сторон не
// совпадают, обмен сходит на классический X25519 — в какую сторону бы ни
// было несовпадение.
func TestNegotiatedKeyExchange(t *testing.T) {
	f := newKexFixture(t)
	for _, mode := range kexModes {
		for _, tr := range []string{"tcp", "quic"} {
			t.Run(mode.name+"/"+tr, func(t *testing.T) {
				runKeyExchange(t, f, tr, mode.kex, mode.kex, "", mode.group)
			})
		}
	}
	mixed := []struct {
		name                 string
		serverKEX, clientKEX vtls.KeyExchange
	}{
		{"classical-client/hybrid-server", vtls.KeyExchangeHybrid, vtls.KeyExchangeClassical},
		{"hybrid-client/classical-server", vtls.KeyExchangeClassical, vtls.KeyExchangeHybrid},
	}
	for _, tt := range mixed {
		for _, tr := range []string{"tcp", "quic"} {
			t.Run(tt.name+"/"+tr, func(t *testing.T) {
				runKeyExchange(t, f, tr, tt.serverKEX, tt.clientKEX, "", tls.X25519)
			})
		}
	}
}

// TestDialTCPFingerprintKeyExchange: отпечаток браузера следует режиму
// обмена ключами. В hybrid chrome шлёт долю ML-KEM; в classical
// постквантовых групп нет в самом ClientHello. Firefox и Safari остаются на
// классике в обоих режимах: в uTLS 1.8.2 их пресеты старые, без ML-KEM.
func TestDialTCPFingerprintKeyExchange(t *testing.T) {
	f := newKexFixture(t)
	tests := []struct {
		fingerprint string
		kex         vtls.KeyExchange
		want        tls.CurveID
	}{
		{"chrome", vtls.KeyExchangeHybrid, tls.X25519MLKEM768},
		{"chrome", vtls.KeyExchangeClassical, tls.X25519},
		{"firefox", vtls.KeyExchangeHybrid, tls.X25519},
		{"firefox", vtls.KeyExchangeClassical, tls.X25519},
		{"safari", vtls.KeyExchangeHybrid, tls.X25519},
		{"safari", vtls.KeyExchangeClassical, tls.X25519},
	}
	for _, tt := range tests {
		t.Run(tt.fingerprint+"/"+string(tt.kex), func(t *testing.T) {
			srvCfg := f.serverConfig(t, vtls.KeyExchangeHybrid)

			// Группы из присланного ClientHello: через канал, а не через
			// общую переменную, — обёртка работает в горутине handshake.
			offered := make(chan []tls.CurveID, 1)
			base := srvCfg.GetConfigForClient
			srvCfg.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				offered <- append([]tls.CurveID(nil), chi.SupportedCurves...)
				return base(chi)
			}

			rec := &stateRecorder{}
			ln, err := ListenTCP("127.0.0.1:0", srvCfg)
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			serveEcho(t, ln, rec)

			group, err := dialEcho("tcp", ln.Addr().String(), f.clientConfig(t, tt.kex), tt.fingerprint)
			if err != nil {
				t.Fatalf("client: %v", err)
			}
			if group != tt.want {
				t.Fatalf("client negotiated %v, want %v", group, tt.want)
			}
			states := rec.all()
			if len(states) != 1 || states[0].CurveID != tt.want {
				t.Fatalf("server states = %+v, want one connection with %v", states, tt.want)
			}
			if states[0].HelloRetryRequest {
				t.Fatal("server sent HelloRetryRequest: the client's key share did not match")
			}

			hasMLKEM := false
			for _, c := range <-offered {
				if c == tls.X25519MLKEM768 {
					hasMLKEM = true
				}
			}
			if tt.kex == vtls.KeyExchangeClassical && hasMLKEM {
				t.Fatal("ClientHello offers X25519MLKEM768 in classical mode")
			}
		})
	}
}

// TestDialTCPFingerprintRandomStable: отпечаток random устанавливает
// соединение стабильно. В пресете uTLS ClientHello без TLS 1.3 и группа
// ML-KEM без key share выпадали независимо, и примерно три рукопожатия из
// четырёх срывались.
func TestDialTCPFingerprintRandomStable(t *testing.T) {
	const attempts = 200
	f := newKexFixture(t)
	for _, mode := range kexModes {
		t.Run(mode.name, func(t *testing.T) {
			rec := &stateRecorder{}
			ln, err := ListenTCP("127.0.0.1:0", f.serverConfig(t, mode.kex))
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			serveEcho(t, ln, rec)
			cliCfg := f.clientConfig(t, mode.kex)

			for i := 1; i <= attempts; i++ {
				group, err := dialEcho("tcp", ln.Addr().String(), cliCfg, "random")
				if err != nil {
					t.Fatalf("attempt %d: %v", i, err)
				}
				if group != mode.group {
					t.Fatalf("attempt %d: client negotiated %v, want %v", i, group, mode.group)
				}
			}

			states := rec.all()
			if len(states) != attempts {
				t.Fatalf("server saw %d connections, want %d", len(states), attempts)
			}
			for i, s := range states {
				if s.CurveID != mode.group {
					t.Fatalf("connection %d: server negotiated %v, want %v", i+1, s.CurveID, mode.group)
				}
				if s.HelloRetryRequest {
					t.Fatalf("connection %d: server sent HelloRetryRequest", i+1)
				}
			}
		})
	}
}

// TestDialTCPFingerprintRejectsTLS12: uTLS подменяет минимум версии
// значением пресета (у Chrome это TLS 1.2), поэтому tls.min_version
// проверяется после handshake — соединение с сервером только на TLS 1.2
// закрывается с понятной ошибкой.
func TestDialTCPFingerprintRejectsTLS12(t *testing.T) {
	f := newKexFixture(t)
	pool := x509.NewCertPool()
	pool.AddCert(f.ca)
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{f.srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tc := conn.(*tls.Conn)
		// Клиент закрывает соединение сразу после handshake.
		_ = tc.Handshake()
		_, _ = tc.Read(make([]byte, 1))
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	_, err = DialTCPFingerprint(ln.Addr().String(), f.clientConfig(t, vtls.KeyExchangeHybrid), dialTestTimeout, "chrome")
	if err == nil {
		t.Fatal("expected error for a TLS 1.2-only server")
	}
	if !strings.Contains(err.Error(), "TLS 1.2") || !strings.Contains(err.Error(), "TLS 1.3") {
		t.Fatalf("error = %v, want negotiated TLS 1.2 with minimum TLS 1.3", err)
	}
}

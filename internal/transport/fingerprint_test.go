package transport

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	vtls "vpn/internal/tls"
	"vpn/pkg/crypto"
)

// writePEMFileTest сохраняет DER в PEM-файл.
func writePEMFileTest(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestClientHelloID: известные отпечатки распознаются, неизвестные и
// пустой — ошибка.
func TestClientHelloID(t *testing.T) {
	for _, name := range []string{"chrome", "firefox", "safari", "random", " Chrome "} {
		if _, err := ClientHelloID(name); err != nil {
			t.Errorf("ClientHelloID(%q): unexpected error: %v", name, err)
		}
	}
	for _, name := range []string{"", "netscape", "go"} {
		if _, err := ClientHelloID(name); err == nil {
			t.Errorf("ClientHelloID(%q): expected error", name)
		}
	}
}

// TestDialTCPFingerprintMTLS проверяет сквозной handshake с ClientHello
// Chrome: mTLS (клиентский сертификат из GetClientCertificate), ALPN h2,
// гибридный обмен ключами (долю X25519MLKEM768 из пресета) и обмен данными
// через полученное соединение.
func TestDialTCPFingerprintMTLS(t *testing.T) {
	dir := t.TempDir()

	ca, caKey, err := crypto.GenerateCA("uTLS Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	writePEMFileTest(t, caFile, "CERTIFICATE", ca.Raw)

	srv, err := crypto.GenerateServerCert(ca, caKey, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	srvCert := filepath.Join(dir, "server.crt")
	srvKey := filepath.Join(dir, "server.key")
	writePEMFileTest(t, srvCert, "CERTIFICATE", srv.Certificate[0])
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srv.PrivateKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	writePEMFileTest(t, srvKey, "PRIVATE KEY", srvKeyDER)

	cli, err := crypto.GenerateClientCert(ca, caKey, "alice")
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	cliCert := filepath.Join(dir, "alice.crt")
	cliKey := filepath.Join(dir, "alice.key")
	writePEMFileTest(t, cliCert, "CERTIFICATE", cli.Certificate[0])
	cliKeyDER, err := x509.MarshalPKCS8PrivateKey(cli.PrivateKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	writePEMFileTest(t, cliKey, "PRIVATE KEY", cliKeyDER)

	srvCfg, _, err := vtls.NewServerConfigALPN(srvCert, srvKey, caFile, "", []string{"h2"}, vtls.KeyExchangeHybrid)
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	alpn := make(chan string, 1)
	kex := make(chan tls.CurveID, 1)
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		tc, ok := conn.(*tls.Conn)
		if !ok {
			done <- err
			return
		}
		if err := tc.Handshake(); err != nil {
			done <- err
			return
		}
		state := tc.ConnectionState()
		alpn <- state.NegotiatedProtocol
		kex <- state.CurveID

		buf := make([]byte, 5)
		if _, err := io.ReadFull(tc, buf); err != nil {
			done <- err
			return
		}
		if _, err := tc.Write(buf); err != nil {
			done <- err
			return
		}
		done <- nil
	}()

	cliCfg, _, err := vtls.NewClientConfigALPN(cliCert, cliKey, caFile, "127.0.0.1", []string{"h2"})
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	conn, err := DialTCPFingerprint(ln.Addr().String(), cliCfg, 5*time.Second, "chrome")
	if err != nil {
		t.Fatalf("DialTCPFingerprint: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("echo = %q, want hello", got)
	}
	if proto := <-alpn; proto != "h2" {
		t.Fatalf("negotiated ALPN = %q, want h2", proto)
	}
	if got := <-kex; got != tls.X25519MLKEM768 {
		t.Fatalf("negotiated key exchange = %v, want X25519MLKEM768", got)
	}
	if err := <-done; err != nil {
		t.Fatalf("server side: %v", err)
	}
}

// TestDialTCPFingerprintUnknown: неизвестный отпечаток — ошибка до dial.
func TestDialTCPFingerprintUnknown(t *testing.T) {
	if _, err := DialTCPFingerprint("127.0.0.1:1", &tls.Config{}, time.Second, "netscape"); err == nil {
		t.Fatal("expected error for unknown fingerprint")
	}
	if _, err := DialTCPFingerprint("127.0.0.1:1", nil, time.Second, "chrome"); err == nil {
		t.Fatal("expected error for nil config")
	}
}

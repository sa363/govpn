// Тест ротации сертификатов: сервер рассылает подключённому клиенту
// новые сертификаты (CA + клиентский leaf) по управляющим кадрам,
// клиент применяет их, переподключается и продолжает работу.
package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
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

// writeECKey пишет приватный ключ в PEM (формат "EC PRIVATE KEY").
func writeECKey(t *testing.T, path string, key *ecdsa.PrivateKey) {
	t.Helper()
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	writePEMFile(t, path, "EC PRIVATE KEY", keyDER)
}

// boolPtr возвращает указатель на bool (для *bool полей конфигурации).
func boolPtr(b bool) *bool { return &b }

// TestCertRotation проверяет полный цикл ротации с доставкой по кадрам:
//  1. Клиент подключается с сертификатом от CA v1.
//  2. Сервер получает новые CA v2 + server.crt (перезаписанные на диске)
//     и рассылает клиенту новые сертификаты (CA v2 + клиентский leaf).
//  3. Клиент применяет обновление, переподключается с новым сертификатом.
//  4. Пакетный обмен продолжает работать (новая пара CA ↔ сертификат).
func TestCertRotation(t *testing.T) {
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	caKeyFile := filepath.Join(dir, "ca.key")
	srvCertFile := filepath.Join(dir, "server.crt")
	srvKeyFile := filepath.Join(dir, "server.key")
	cliCertFile := filepath.Join(dir, "alice.crt")
	cliKeyFile := filepath.Join(dir, "alice.key")
	crlFile := filepath.Join(dir, "crl.json")

	// --- PKI v1: CA + server + alice. ---
	caV1, caKeyV1, err := crypto.GenerateCA("VPN Test CA v1")
	if err != nil {
		t.Fatalf("generate CA v1: %v", err)
	}
	writePEMFile(t, caFile, "CERTIFICATE", caV1.Raw)
	writeECKey(t, caKeyFile, caKeyV1)

	srv1, err := crypto.GenerateServerCert(caV1, caKeyV1, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	writePEMFile(t, srvCertFile, "CERTIFICATE", srv1.Certificate[0])
	writeECKey(t, srvKeyFile, srv1.PrivateKey.(*ecdsa.PrivateKey))

	cli1, err := crypto.GenerateClientCert(caV1, caKeyV1, "alice")
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	writePEMFile(t, cliCertFile, "CERTIFICATE", cli1.Certificate[0])
	writeECKey(t, cliKeyFile, cli1.PrivateKey.(*ecdsa.PrivateKey))

	// --- Сервер с поддержкой ротации. ---
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	gateway := net.ParseIP("10.0.0.1")
	authenticator, err := auth.NewCertAuthenticator(caFile, crlFile, subnet, gateway)
	if err != nil {
		t.Fatalf("init auth: %v", err)
	}

	srvTLS, srvStore, err := vtls.NewServerConfig(srvCertFile, srvKeyFile, caFile, crlFile)
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}

	route := router.NewRouter(subnet)
	srvTUN := newMockTUN("vpn0", 1400)

	srv, err := server.New(&config.ServerConfig{
		ListenAddr:   "127.0.0.1:0",
		Transport:    "tcp",
		MaxClients:   10,
		MTU:          1400,
		CAFile:       caFile,
		CAKeyFile:    caKeyFile,
		CertPush:     boolPtr(true),
		LeafValidity: 2 * time.Hour,
	}, srvTLS, srvTUN, authenticator, route, discardingLogger())
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	srv.SetCertStore(srvStore)
	if err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	addr := srv.Addr().String()

	// --- Клиент с хранилищем (получает обновления). ---
	cliTLS, cliStore, err := vtls.NewClientConfig(cliCertFile, cliKeyFile, caFile, "127.0.0.1")
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	cliTUN := newMockTUN("tun0", 1400)
	c, err := client.New(cliTLS, client.Options{
		ServerAddr:        addr,
		LocalAddr:         "10.0.0.2/24",
		RemoteAddr:        "10.0.0.1",
		MTU:               1400,
		Transport:         "tcp",
		DialTimeout:       3 * time.Second,
		ReconnectInterval: 100 * time.Millisecond,
		CertStore:         cliStore,
		TUNFactory:        func() (tunnel.Tunnel, error) { return cliTUN, nil },
	}, discardingLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx) }()
	t.Cleanup(func() { cancel() })

	waitForClient(t, route, 1)

	// Пакетный обмен до ротации.
	payload := []byte("pre-rotation")
	pkt := ipv4Packet("10.0.0.2", "8.8.8.8", 1, payload)
	cliTUN.inject(pkt)
	if got := drainWithTimeout(t, srvTUN, 5*time.Second); !bytes.Equal(got, pkt) {
		t.Fatalf("pre-rotation: server TUN got %d bytes, want %d", len(got), len(pkt))
	}

	// --- Ротация: новые CA v2 + server.crt на диске. ---
	caV2, caKeyV2, err := crypto.GenerateCA("VPN Test CA v2")
	if err != nil {
		t.Fatalf("generate CA v2: %v", err)
	}
	writePEMFile(t, caFile, "CERTIFICATE", caV2.Raw)
	writeECKey(t, caKeyFile, caKeyV2)

	srv2, err := crypto.GenerateServerCert(caV2, caKeyV2, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate server cert v2: %v", err)
	}
	writePEMFile(t, srvCertFile, "CERTIFICATE", srv2.Certificate[0])
	writeECKey(t, srvKeyFile, srv2.PrivateKey.(*ecdsa.PrivateKey))

	// Сервер рассылает новые сертификаты.
	if err := srv.PushCerts(); err != nil {
		t.Fatalf("push certs: %v", err)
	}

	// Клиент применяет обновление: его ca.crt должен стать CA v2.
	waitForCAUpdate(t, cliCertFile, caFile, caV2)

	// После переподключения сервер снова регистрирует клиента.
	waitForReconnect(t, route, 1, 10*time.Second)

	// Пакетный обмен после ротации (новая пара CA ↔ сертификат).
	payload = []byte("post-rotation")
	pkt = ipv4Packet("10.0.0.2", "8.8.8.8", 1, payload)
	cliTUN.inject(pkt)
	if got := drainWithTimeout(t, srvTUN, 5*time.Second); !bytes.Equal(got, pkt) {
		t.Fatalf("post-rotation: server TUN got %d bytes, want %d", len(got), len(pkt))
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("client run: %v", err)
	}
}

// waitForCAUpdate ждёт, пока клиент применит новый CA: его ca.crt на диске
// должен совпасть с новым CA, а клиентский сертификат — быть подписан им.
func waitForCAUpdate(t *testing.T, cliCertFile, caFile string, newCA *x509.Certificate) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		caPEM, err := os.ReadFile(caFile)
		if err == nil {
			block, _ := pem.Decode(caPEM)
			if block != nil {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil && cert.Equal(newCA) {
					leafPEM, err := os.ReadFile(cliCertFile)
					if err == nil {
						lb, _ := pem.Decode(leafPEM)
						if lb != nil {
							if leaf, err := x509.ParseCertificate(lb.Bytes); err == nil {
								if leaf.CheckSignatureFrom(newCA) == nil {
									return
								}
							}
						}
					}
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for client to apply new CA (cert update)")
}

// waitForReconnect ждёт реального переподключения клиента после ротации.
// Сервер шлёт MsgReconnect через reconnectDelay (2s) после рассылки:
// клиент закрывает старое соединение (count → 0) и подключается заново
// (count → 1). Ждём, пока увидим полный цикл, и проверяем, что клиент
// снова стабильно зарегистрирован.
func waitForReconnect(t *testing.T, route *router.Router, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	sawDrop := false
	for time.Now().Before(deadline) {
		n := route.ClientCount()
		if n == 0 && !sawDrop {
			sawDrop = true // старое соединение закрыто — переподключение пошло
		}
		if sawDrop && n == want {
			stable := true
			for i := 0; i < 5; i++ {
				time.Sleep(50 * time.Millisecond)
				if route.ClientCount() != want {
					stable = false
					break
				}
			}
			if stable {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for client re-registration, count=%d sawDrop=%v", route.ClientCount(), sawDrop)
}

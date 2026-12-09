// Тест самопродления клиентского сертификата по сроку действия: сервер
// сам выдаёт новый лист клиенту, который подключился с близким к истечению
// сертификатом, без внешнего cron и без изменения файлов на диске.
package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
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

// leafSerial читает сертификат с диска и возвращает его серийный номер.
func leafSerial(t *testing.T, path string) *big.Int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return cert.SerialNumber
}

// leafNotAfter читает сертификат с диска и возвращает его NotAfter.
func leafNotAfter(t *testing.T, path string) time.Time {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return cert.NotAfter
}

// waitForLeafChange ждёт, пока клиентский сертификат на диске будет
// заменён (применён новый комплект).
func waitForLeafChange(t *testing.T, path string, before *big.Int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if serial := leafSerial(t, path); serial.Cmp(before) != 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for client certificate renewal")
}

// TestAutoRenewClientCertBeforeExpiry проверяет полный путь продления:
// клиент подключается с коротким сертификатом, сервер видит близкий срок,
// выдаёт новый лист (MsgCertUpdate), клиент применяет и переподключается,
// после чего пакетный обмен продолжает работать.
func TestAutoRenewClientCertBeforeExpiry(t *testing.T) {
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	caKeyFile := filepath.Join(dir, "ca.key")
	srvCertFile := filepath.Join(dir, "server.crt")
	srvKeyFile := filepath.Join(dir, "server.key")
	cliCertFile := filepath.Join(dir, "alice.crt")
	cliKeyFile := filepath.Join(dir, "alice.key")
	crlFile := filepath.Join(dir, "crl.json")

	caCert, caKey, err := crypto.GenerateCA("VPN Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	writePEMFile(t, caFile, "CERTIFICATE", caCert.Raw)
	writeECKey(t, caKeyFile, caKey)

	srv, err := crypto.GenerateServerCert(caCert, caKey, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	writePEMFile(t, srvCertFile, "CERTIFICATE", srv.Certificate[0])
	writeECKey(t, srvKeyFile, srv.PrivateKey.(*ecdsa.PrivateKey))

	// Клиентский лист короткий: сервер должен продлить его сразу при
	// подключении (порог — треть ClientLeafValidity).
	cli, err := crypto.GenerateClientCertValidity(caCert, caKey, "alice", 10*time.Second)
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	writePEMFile(t, cliCertFile, "CERTIFICATE", cli.Certificate[0])
	writeECKey(t, cliKeyFile, cli.PrivateKey.(*ecdsa.PrivateKey))
	before := leafSerial(t, cliCertFile)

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

	srvServer, err := server.New(&config.ServerConfig{
		ListenAddr:         "127.0.0.1:0",
		Transport:          "tcp",
		MaxClients:         10,
		MTU:                1400,
		CAFile:             caFile,
		CAKeyFile:          caKeyFile,
		CertPush:           boolPtr(true),
		LeafValidity:       time.Hour,
		ClientLeafValidity: 60 * time.Second,
		CertWatchInterval:  100 * time.Millisecond,
	}, srvTLS, srvTUN, authenticator, route, discardingLogger())
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	srvServer.SetCertStore(srvStore)
	if err := srvServer.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srvServer.Close() })
	addr := srvServer.Addr().String()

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
		ReconnectInterval: 300 * time.Millisecond,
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

	// Сервер сразу продлил короткий лист; клиент применяет его и
	// переподключается уже с новым сертификатом.
	waitForLeafChange(t, cliCertFile, before, 10*time.Second)
	waitForReconnect(t, route, 1, 10*time.Second)

	// Новый лист должен получить срок ClientLeafValidity (60с), а не
	// прежние 10с: именно это даёт клиенту запас на долгий офлайн.
	renewed := leafNotAfter(t, cliCertFile)
	if remaining := time.Until(renewed); remaining < 40*time.Second {
		t.Fatalf("renewed client cert remaining = %v, want about 60s", remaining)
	}

	// Пакетный обмен после продления продолжает работать.
	payload := []byte("post-renew")
	pkt := ipv4Packet("10.0.0.2", "8.8.8.8", 1, payload)
	cliTUN.inject(pkt)
	if got := drainWithTimeout(t, srvTUN, 5*time.Second); !bytes.Equal(got, pkt) {
		t.Fatalf("post-renew: server TUN got %d bytes, want %d", len(got), len(pkt))
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("client run: %v", err)
	}
}

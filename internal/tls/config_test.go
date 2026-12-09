package tls

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"path/filepath"
	"reflect"
	"testing"

	"vpn/pkg/crypto"
)

// hostnameFixture создаёт CA и серверный сертификат для host, строит
// хранилище и возвращает его вместе с DER серверного сертификата
// (rawCerts для VerifyPeerCertificate).
func hostnameFixture(t *testing.T, host string) (*CertStore, []byte) {
	t.Helper()
	dir := t.TempDir()

	ca, caKey, err := crypto.GenerateCA("Hostname Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	writePEM(t, caFile, "CERTIFICATE", ca.Raw)

	srv, err := crypto.GenerateServerCert(ca, caKey, host)
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	srvCert := filepath.Join(dir, "server.crt")
	srvKey := filepath.Join(dir, "server.key")
	writePEM(t, srvCert, "CERTIFICATE", srv.Certificate[0])
	writeECKeyPEM(t, srvKey, srv.PrivateKey.(*ecdsa.PrivateKey))

	store, err := NewCertStore(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	return store, srv.Certificate[0]
}

// parseLeafCert разбирает первый сертификат из tls.Certificate.
func parseLeafCert(t *testing.T, c *tls.Certificate) *x509.Certificate {
	t.Helper()
	if len(c.Certificate) == 0 {
		t.Fatal("certificate has no DER data")
	}
	cert, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// TestClientVerifyPeerCertificateHostname проверяет hostname-проверку
// серверного сертификата: совпадение SAN принимается, несовпадение
// отклоняется, пустой serverName не проверяется.
func TestClientVerifyPeerCertificateHostname(t *testing.T) {
	const serverHost = "127.0.0.1"
	store, rawCert := hostnameFixture(t, serverHost)

	tests := []struct {
		name       string
		serverName string
		wantErr    bool
	}{
		{
			name:       "matching SAN accepted",
			serverName: "127.0.0.1",
			wantErr:    false,
		},
		{
			name:       "mismatched SAN rejected",
			serverName: "vpn.example.com",
			wantErr:    true,
		},
		{
			name:       "empty server name skips hostname check",
			serverName: "",
			wantErr:    false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := ClientTLSConfig(store, tt.serverName)
			err := cfg.VerifyPeerCertificate([][]byte{rawCert}, nil)
			if (err != nil) != tt.wantErr {
				t.Fatalf("VerifyPeerCertificate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestGenerateServerCertSAN проверяет, что серверный сертификат получает
// корректные SAN: IPAddresses для IP-адреса и DNSNames для hostname.
func TestGenerateServerCertSAN(t *testing.T) {
	ca, caKey, err := crypto.GenerateCA("SAN Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}

	t.Run("ip host uses IPAddresses SAN", func(t *testing.T) {
		srv, err := crypto.GenerateServerCert(ca, caKey, "203.0.113.5")
		if err != nil {
			t.Fatalf("generate server cert: %v", err)
		}
		cert := parseLeafCert(t, srv)
		ip := net.ParseIP("203.0.113.5")
		if len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(ip) {
			t.Fatalf("expected IPAddresses SAN [203.0.113.5], got %v", cert.IPAddresses)
		}
		if len(cert.DNSNames) != 0 {
			t.Fatalf("expected no DNSNames for IP host, got %v", cert.DNSNames)
		}
	})

	t.Run("dns host uses DNSNames SAN", func(t *testing.T) {
		srv, err := crypto.GenerateServerCert(ca, caKey, "vpn.example.com")
		if err != nil {
			t.Fatalf("generate server cert: %v", err)
		}
		cert := parseLeafCert(t, srv)
		if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "vpn.example.com" {
			t.Fatalf("expected DNSNames SAN [vpn.example.com], got %v", cert.DNSNames)
		}
		if len(cert.IPAddresses) != 0 {
			t.Fatalf("expected no IPAddresses for DNS host, got %v", cert.IPAddresses)
		}
	})
}

// TestBaseConfigALPN: ALPN попадает в NextProtos; nil — без ALPN.
func TestBaseConfigALPN(t *testing.T) {
	cfg := baseConfig(VersionRange{}, []string{"h2"})
	if !reflect.DeepEqual(cfg.NextProtos, []string{"h2"}) {
		t.Fatalf("NextProtos = %v, want [h2]", cfg.NextProtos)
	}
	if cfg := baseConfig(VersionRange{}, nil); len(cfg.NextProtos) != 0 {
		t.Fatalf("NextProtos = %v, want empty", cfg.NextProtos)
	}
}

// TestClientTLSConfigALPN: клиентский конфиг несёт ALPN.
func TestClientTLSConfigALPN(t *testing.T) {
	store, _ := hostnameFixture(t, "vpn.example.com")
	cfg := ClientTLSConfigALPN(store, "vpn.example.com", []string{"h2", "http/1.1"})
	if !reflect.DeepEqual(cfg.NextProtos, []string{"h2", "http/1.1"}) {
		t.Fatalf("NextProtos = %v, want [h2 http/1.1]", cfg.NextProtos)
	}
}

// TestServerConfigALPN: ALPN есть и в базовом конфиге, и в конфиге,
// пересобираемом на каждый handshake (GetConfigForClient), вместе с mTLS.
func TestServerConfigALPN(t *testing.T) {
	dir := t.TempDir()

	ca, caKey, err := crypto.GenerateCA("ALPN Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	writePEM(t, caFile, "CERTIFICATE", ca.Raw)

	srv, err := crypto.GenerateServerCert(ca, caKey, "vpn.example.com")
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	srvCert := filepath.Join(dir, "server.crt")
	srvKey := filepath.Join(dir, "server.key")
	writePEM(t, srvCert, "CERTIFICATE", srv.Certificate[0])
	writeECKeyPEM(t, srvKey, srv.PrivateKey.(*ecdsa.PrivateKey))

	cfg, _, err := NewServerConfigALPN(srvCert, srvKey, caFile, "", []string{"h2"})
	if err != nil {
		t.Fatalf("NewServerConfigALPN: %v", err)
	}
	if !reflect.DeepEqual(cfg.NextProtos, []string{"h2"}) {
		t.Fatalf("NextProtos = %v, want [h2]", cfg.NextProtos)
	}

	sub, err := cfg.GetConfigForClient(nil)
	if err != nil {
		t.Fatalf("GetConfigForClient: %v", err)
	}
	if !reflect.DeepEqual(sub.NextProtos, []string{"h2"}) {
		t.Fatalf("sub NextProtos = %v, want [h2]", sub.NextProtos)
	}
	if sub.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("ClientAuth = %v, want RequireAndVerifyClientCert", sub.ClientAuth)
	}
}
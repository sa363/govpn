package auth

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"

	"vpn/internal/tls"
	"vpn/pkg/crypto"
)

// testPKIAuth создаёт CA и клиентский сертификат, записывает их в файлы
// и возвращает пути + серийный номер клиентского сертификата.
func testPKIAuth(t *testing.T) (dir, caFile, crlFile string, clientCert *x509.Certificate) {
	t.Helper()
	dir = t.TempDir()

	ca, caKey, err := crypto.GenerateCA("Auth Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}

	cli, err := crypto.GenerateClientCert(ca, caKey, "alice")
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	clientCert, err = x509.ParseCertificate(cli.Certificate[0])
	if err != nil {
		t.Fatalf("parse client cert: %v", err)
	}

	// Пустой CRL на диске (как после первого запуска сервера).
	crlFile = filepath.Join(dir, "crl.json")
	if err := tls.SaveCRL(tls.NewCRL(), crlFile); err != nil {
		t.Fatalf("save empty CRL: %v", err)
	}

	return dir, caFile, crlFile, clientCert
}

// newTestAuthenticator создаёт аутентификатор для подсети 10.0.0.0/24.
func newTestAuthenticator(t *testing.T, caFile, crlFile string) *CertAuthenticator {
	t.Helper()
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	gateway := net.ParseIP("10.0.0.1")
	a, err := NewCertAuthenticator(caFile, crlFile, subnet, gateway)
	if err != nil {
		t.Fatalf("new authenticator: %v", err)
	}
	return a
}

// TestAuthenticateRevocationAppliedLive проверяет, что отзыв сертификата
// (запись в crl.json через scripts/revoke-путь: tls.Revoke + tls.SaveCRL)
// применяется вживую — без вызова ReloadCA и без перезапуска.
func TestAuthenticateRevocationAppliedLive(t *testing.T) {
	_, caFile, crlFile, clientCert := testPKIAuth(t)
	a := newTestAuthenticator(t, caFile, crlFile)

	// До отзыва — аутентификация успешна.
	if _, err := a.Authenticate(clientCert); err != nil {
		t.Fatalf("authenticate before revocation: %v", err)
	}

	// Отзываем серийный номер и пишем CRL на диск (как scripts/revoke).
	crl, err := tls.LoadCRL(crlFile)
	if err != nil {
		t.Fatalf("load CRL: %v", err)
	}
	tls.Revoke(crl, clientCert.SerialNumber)
	if err := tls.SaveCRL(crl, crlFile); err != nil {
		t.Fatalf("save CRL with revocation: %v", err)
	}

	// Без ReloadCA отзыв должен подхватиться по изменению mtime файла.
	if _, err := a.Authenticate(clientCert); err == nil {
		t.Fatal("expected authentication to fail after revocation, got success")
	}
}

// TestAuthenticateNoCRLFile uses отсутствующий файл CRL: аутентификация
// продолжает работать (пустой список), а появление файла подхватывается.
func TestAuthenticateNoCRLFile(t *testing.T) {
	dir, caFile, _, clientCert := testPKIAuth(t)
	missing := filepath.Join(dir, "missing.json")
	a := newTestAuthenticator(t, caFile, missing)

	if _, err := a.Authenticate(clientCert); err != nil {
		t.Fatalf("authenticate without CRL file: %v", err)
	}
}

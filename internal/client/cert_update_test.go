package client

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"

	"vpn/internal/protocol"
	vtls "vpn/internal/tls"
	"vpn/pkg/crypto"
	"vpn/pkg/logger"
)

// certUpdateFixture создаёт CA, клиентский сертификат с ключом и файлы
// хранилища в temp-каталоге. Возвращает клиента с настроенным CertStore
// и PEM-представления (CA, cert, key) для сборки CertUpdateBody.
func certUpdateFixture(t *testing.T) (c *Client, caPEM, certPEM, keyPEM []byte) {
	t.Helper()

	ca, caKey, err := crypto.GenerateCA("Cert Update Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	cli, err := crypto.GenerateClientCert(ca, caKey, "alice")
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	priv, ok := cli.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("unexpected client key type %T", cli.PrivateKey)
	}

	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cli.Certificate[0]})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.crt")
	keyFile := filepath.Join(dir, "client.key")
	caFile := filepath.Join(dir, "ca.crt")

	// CertStore требует существующие файлы (загружает их при создании).
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write ca file: %v", err)
	}
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert file: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	store, err := vtls.NewCertStore(certFile, keyFile, caFile, "")
	if err != nil {
		t.Fatalf("new cert store: %v", err)
	}

	c = &Client{
		opts: Options{CertStore: store},
		log:  logger.New("info", "text", io.Discard),
	}
	return c, caPEM, certPEM, keyPEM
}

// TestApplyCertUpdateValid проверяет применение согласованного bundle.
func TestApplyCertUpdateValid(t *testing.T) {
	c, caPEM, certPEM, keyPEM := certUpdateFixture(t)
	update := &protocol.CertUpdateBody{Iter: 1, CA: caPEM, Cert: certPEM, Key: keyPEM}
	if err := c.applyCertUpdate(update); err != nil {
		t.Fatalf("applyCertUpdate(valid): %v", err)
	}
}

// TestApplyCertUpdateKeyMismatch проверяет отклонение ключа, не
// соответствующего сертификату.
func TestApplyCertUpdateKeyMismatch(t *testing.T) {
	c, caPEM, certPEM, _ := certUpdateFixture(t)

	// Ключ от другого клиентского сертификата.
	update := &protocol.CertUpdateBody{Iter: 1, CA: caPEM, Cert: certPEM, Key: foreignKeyPEM(t)}
	if err := c.applyCertUpdate(update); err == nil {
		t.Fatal("applyCertUpdate(key mismatch): want error, got nil")
	}
}

// TestApplyCertUpdateRejectsNonCA проверяет отклонение CA-не-CA
// (листовой сертификат в роли корневого).
func TestApplyCertUpdateRejectsNonCA(t *testing.T) {
	c, _, certPEM, keyPEM := certUpdateFixture(t)

	// CA-позиция занята листовым сертификатом.
	update := &protocol.CertUpdateBody{Iter: 1, CA: certPEM, Cert: certPEM, Key: keyPEM}
	if err := c.applyCertUpdate(update); err == nil {
		t.Fatal("applyCertUpdate(non-CA): want error, got nil")
	}
}

// TestApplyCertUpdateRejectsGarbageKey проверяет отклонение мусорного ключа.
func TestApplyCertUpdateRejectsGarbageKey(t *testing.T) {
	c, caPEM, certPEM, _ := certUpdateFixture(t)
	update := &protocol.CertUpdateBody{Iter: 1, CA: caPEM, Cert: certPEM, Key: []byte("not a key")}
	if err := c.applyCertUpdate(update); err == nil {
		t.Fatal("applyCertUpdate(garbage key): want error, got nil")
	}
}

// foreignKeyPEM генерирует клиентский сертификат с ключом от отдельного CA
// и возвращает PEM ключа, заведомо не соответствующий certPEM из fixture.
func foreignKeyPEM(t *testing.T) []byte {
	t.Helper()
	ca, caKey, err := crypto.GenerateCA("Foreign CA")
	if err != nil {
		t.Fatalf("generate foreign CA: %v", err)
	}
	other, err := crypto.GenerateClientCert(ca, caKey, "bob")
	if err != nil {
		t.Fatalf("generate foreign cert: %v", err)
	}
	priv, ok := other.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("unexpected key type %T", other.PrivateKey)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

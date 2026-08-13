package tls

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"vpn/pkg/crypto"
)

// writePEM пишет PEM-блок в файл.
func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// writeECKeyPEM пишет EC-ключ в формате "EC PRIVATE KEY".
func writeECKeyPEM(t *testing.T, path string, key *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	writePEM(t, path, "EC PRIVATE KEY", der)
}

// testPKIStore создаёт временный PKI-набор и возвращает пути файлов.
func testPKIStore(t *testing.T) (dir, caFile, caKeyFile, srvCert, srvKey string) {
	t.Helper()
	dir = t.TempDir()

	ca, caKey, err := crypto.GenerateCA("Store Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile = filepath.Join(dir, "ca.crt")
	caKeyFile = filepath.Join(dir, "ca.key")
	writePEM(t, caFile, "CERTIFICATE", ca.Raw)
	writeECKeyPEM(t, caKeyFile, caKey)

	srv, err := crypto.GenerateServerCert(ca, caKey, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	srvCert = filepath.Join(dir, "server.crt")
	srvKey = filepath.Join(dir, "server.key")
	writePEM(t, srvCert, "CERTIFICATE", srv.Certificate[0])
	writeECKeyPEM(t, srvKey, srv.PrivateKey.(*ecdsa.PrivateKey))

	return dir, caFile, caKeyFile, srvCert, srvKey
}

// TestCertStoreRefreshIfChanged проверяет, что RefreshIfChanged перечитывает
// файлы после их изменения.
func TestCertStoreRefreshIfChanged(t *testing.T) {
	_, caFile, caKeyFile, srvCert, srvKey := testPKIStore(t)

	store, err := NewCertStore(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	ca1 := store.CA()
	if ca1 == nil {
		t.Fatal("CA is nil")
	}

	// Нет изменений — reload не нужен.
	changed, err := store.RefreshIfChanged()
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if changed {
		t.Fatal("expected no change on first refresh")
	}

	// Ротация: новый CA.
	ca2, caKey2, err := crypto.GenerateCA("Store Test CA v2")
	if err != nil {
		t.Fatalf("generate CA v2: %v", err)
	}
	writePEM(t, caFile, "CERTIFICATE", ca2.Raw)
	writeECKeyPEM(t, caKeyFile, caKey2)

	changed, err = store.RefreshIfChanged()
	if err != nil {
		t.Fatalf("refresh after change: %v", err)
	}
	if !changed {
		t.Fatal("expected change detected")
	}
	if !store.CA().Equal(ca2) {
		t.Fatal("store did not reload the new CA")
	}
}

// TestCertPoolCached проверяет, что пул доверенных корней кэшируется:
// ClientCAs/RootCAs возвращают один и тот же экземпляр (без пересборки
// x509.NewCertPool на каждый handshake), а после Reload пул перестраивается.
func TestCertPoolCached(t *testing.T) {
	_, caFile, caKeyFile, srvCert, srvKey := testPKIStore(t)

	store, err := NewCertStore(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	p1 := store.ClientCAs()
	p2 := store.RootCAs()
	if p1 != p2 {
		t.Fatal("ClientCAs and RootCAs returned different pools (cache miss)")
	}
	if p3 := store.ClientCAs(); p3 != p1 {
		t.Fatal("ClientCAs returned a new pool on every call (cache miss)")
	}

	// Перечитывание без изменений не должно пересоздавать пул.
	if _, err := store.RefreshIfChanged(); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if p := store.ClientCAs(); p != p1 {
		t.Fatal("pool rebuilt on no-op refresh")
	}

	// Ротация CA перестраивает пул.
	ca2, caKey2, err := crypto.GenerateCA("Store Test CA v2")
	if err != nil {
		t.Fatalf("generate CA v2: %v", err)
	}
	writePEM(t, caFile, "CERTIFICATE", ca2.Raw)
	writeECKeyPEM(t, caKeyFile, caKey2)
	if _, err := store.RefreshIfChanged(); err != nil {
		t.Fatalf("refresh after rotation: %v", err)
	}
	if p := store.ClientCAs(); p == p1 {
		t.Fatal("pool was not rebuilt after CA rotation")
	}
	if !store.CA().Equal(ca2) {
		t.Fatal("CA not reloaded")
	}
}

// запись новых сертификатов и подхватывание их хранилищем.
func TestCertStoreApplyBundle(t *testing.T) {
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	cliCert := filepath.Join(dir, "alice.crt")
	cliKey := filepath.Join(dir, "alice.key")

	// Начальный PKI: CA v1 + alice.
	ca1, caKey1, err := crypto.GenerateCA("Store Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	writePEM(t, caFile, "CERTIFICATE", ca1.Raw)

	alice1, err := crypto.GenerateClientCert(ca1, caKey1, "alice")
	if err != nil {
		t.Fatalf("generate alice v1: %v", err)
	}
	writePEM(t, cliCert, "CERTIFICATE", alice1.Certificate[0])
	writeECKeyPEM(t, cliKey, alice1.PrivateKey.(*ecdsa.PrivateKey))

	store, err := NewCertStore(cliCert, cliKey, caFile, "")
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	if _, err := store.GetClientCertificate(nil); err != nil {
		t.Fatalf("initial client cert load: %v", err)
	}
	if !store.CA().Equal(ca1) {
		t.Fatal("store should start with CA v1")
	}

	// Новый CA v2 + новый клиентский сертификат.
	ca2, caKey2, err := crypto.GenerateCA("Store Test CA v2")
	if err != nil {
		t.Fatalf("generate CA v2: %v", err)
	}
	leaf, err := crypto.GenerateClientCert(ca2, caKey2, "alice")
	if err != nil {
		t.Fatalf("generate leaf: %v", err)
	}
	certPEM, keyPEM, err := crypto.CertToPEM(leaf)
	if err != nil {
		t.Fatalf("cert to pem: %v", err)
	}
	ca2PEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca2.Raw})

	// Применяем обновление (CA v2 + новый лист).
	if err := store.ApplyBundle(ca2PEM, certPEM, keyPEM); err != nil {
		t.Fatalf("apply bundle: %v", err)
	}

	// Store должен выдать новый лист и новый CA.
	gotLeaf, err := store.GetClientCertificate(nil)
	if err != nil {
		t.Fatalf("get client cert: %v", err)
	}
	if len(gotLeaf.Certificate) == 0 {
		t.Fatal("client cert has no DER data")
	}
	leafCert, err := x509.ParseCertificate(gotLeaf.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if !store.CA().Equal(ca2) {
		t.Fatal("store CA was not updated")
	}
	if leafCert.CheckSignatureFrom(ca2) != nil {
		t.Fatal("new leaf is not signed by new CA")
	}

	// Файлы на диске обновлены; ключ — с правами 0600 (Unix-only:
	// Windows не поддерживает chmod — всегда 0666).
	if runtime.GOOS == "windows" {
		t.Skip("file mode checks are Unix-only")
	}
	st, err := os.Stat(cliKey)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file permissions = %v, want 0600", perm)
	}
	if _, err := tls.LoadX509KeyPair(cliCert, cliKey); err != nil {
		t.Fatalf("reload keypair from disk: %v", err)
	}
}

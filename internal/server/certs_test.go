// Тесты ротации сертификатов сервера: ReloadCerts/Rotate работают
// независимо от cert_push (ротация серверного сертификата/CA без
// рассылки клиентских листовых), а watchCerts запускается и без
// включённого cert_push/ca_key_file.
package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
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
	"vpn/internal/config"
	"vpn/internal/protocol"
	"vpn/internal/router"
	vtls "vpn/internal/tls"
	"vpn/internal/tunnel"
	"vpn/pkg/crypto"
)

// mockTUN — минимальная реализация tunnel.Tunnel для юнит-тестов.
// Read блокируется до Close (имитация устройства без трафика).
type mockTUN struct {
	closed chan struct{}
	once   sync.Once
}

func newMockTUN() *mockTUN { return &mockTUN{closed: make(chan struct{})} }

func (m *mockTUN) Read(p []byte) (int, error) {
	<-m.closed
	return 0, tunnel.ErrTUNClosed
}

func (m *mockTUN) Write(p []byte) (int, error) { return 0, tunnel.ErrTUNClosed }

func (m *mockTUN) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func (m *mockTUN) Name() string { return "vpn0" }
func (m *mockTUN) MTU() int     { return 1400 }

// writePEMFile записывает PEM-блок в файл.
func writePEMFile(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// writeECKey записывает EC-приватный ключ в PEM ("EC PRIVATE KEY").
func writeECKey(t *testing.T, path string, key *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	writePEMFile(t, path, "EC PRIVATE KEY", der)
}

// writeServerCert генерирует серверный сертификат для 127.0.0.1 и
// записывает его в файлы.
func writeServerCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, certFile, keyFile string) {
	t.Helper()
	srv, err := crypto.GenerateServerCert(caCert, caKey, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	writePEMFile(t, certFile, "CERTIFICATE", srv.Certificate[0])
	writeECKey(t, keyFile, srv.PrivateKey.(*ecdsa.PrivateKey))
}

// genServerPKI генерирует CA и серверный сертификат в заданном каталоге
// и возвращает пути к файлам, а также CA (сертификат и ключ) для
// перевыпуска серверного сертификата в тестах.
func genServerPKI(t *testing.T, dir, caName string) (caFile string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, srvCertFile, srvKeyFile string) {
	t.Helper()
	caCert, caKey, err := crypto.GenerateCA(caName)
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile = filepath.Join(dir, "ca.crt")
	writePEMFile(t, caFile, "CERTIFICATE", caCert.Raw)

	srvCertFile = filepath.Join(dir, "server.crt")
	srvKeyFile = filepath.Join(dir, "server.key")
	writeServerCert(t, caCert, caKey, srvCertFile, srvKeyFile)
	return caFile, caCert, caKey, srvCertFile, srvKeyFile
}

// rotateServerCert перезаписывает server.crt/server.key и дожидается,
// пока mtime файла изменится: RefreshIfChanged опирается на mtime, а
// быстрая последовательная запись может сохранить прежнюю метку.
func rotateServerCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, certFile, keyFile string) {
	t.Helper()
	st, err := os.Stat(certFile)
	if err != nil {
		t.Fatalf("stat %s: %v", certFile, err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		writeServerCert(t, caCert, caKey, certFile, keyFile)
		newSt, err := os.Stat(certFile)
		if err == nil && !newSt.ModTime().Equal(st.ModTime()) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("server.crt mtime did not change after rewrite")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// storeLeafDER возвращает DER листового сертификата из хранилища.
func storeLeafDER(t *testing.T, store *vtls.CertStore) []byte {
	t.Helper()
	cert, err := store.GetCertificate(nil)
	if err != nil {
		t.Fatalf("get certificate: %v", err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("store has no certificate DER")
	}
	return cert.Certificate[0]
}

// newTestServer собирает VPN-сервер с hot-reload хранилищем, mock TUN
// и реальным аутентификатором (CA + CRL). Возвращает сервер и
// аутентификатор (для проверки ReloadCA).
func newTestServer(t *testing.T, cfg *config.ServerConfig, tlsCfg *tls.Config, store *vtls.CertStore) (*Server, *auth.CertAuthenticator) {
	t.Helper()
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.Transport == "" {
		cfg.Transport = "tcp"
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1400
	}
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	authenticator, err := auth.NewCertAuthenticator(cfg.CAFile, filepath.Join(filepath.Dir(cfg.CAFile), "crl.json"), subnet, net.ParseIP("10.0.0.1"))
	if err != nil {
		t.Fatalf("init auth: %v", err)
	}
	srv, err := New(cfg, tlsCfg, newMockTUN(), authenticator, router.NewRouter(subnet), discardingLogger())
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	if store != nil {
		srv.SetCertStore(store)
	}
	return srv, authenticator
}

// discardingLogger — логгер без вывода.
func discardingLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestRotateServerCertWithoutCertPush проверяет ротацию серверного
// сертификата через Rotate при выключенном cert_push: смена
// server.crt/server.key на диске подхватывается без перезапуска.
func TestRotateServerCertWithoutCertPush(t *testing.T) {
	dir := t.TempDir()
	caFile, caCert, caKey, srvCert, srvKey := genServerPKI(t, dir, "VPN Test CA v1")

	srvTLS, store, err := vtls.NewServerConfig(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}

	// Сервер БЕЗ cert_push и ca_key_file — ротация серверного
	// сертификата должна работать и в этом случае.
	srv, _ := newTestServer(t, &config.ServerConfig{CAFile: caFile}, srvTLS, store)

	before := storeLeafDER(t, store)

	// Перевыпускаем server.crt/server.key от того же CA.
	rotateServerCert(t, caCert, caKey, srvCert, srvKey)

	if err := srv.Rotate(); err != nil {
		t.Fatalf("Rotate without cert_push: %v", err)
	}

	after := storeLeafDER(t, store)
	if bytes.Equal(before, after) {
		t.Fatal("server certificate was not rotated")
	}
	// Новый сертификат подписан тем же CA и валиден для 127.0.0.1.
	cert, err := x509.ParseCertificate(after)
	if err != nil {
		t.Fatalf("parse rotated cert: %v", err)
	}
	if err := crypto.VerifyCertificate(cert, caCert); err != nil {
		t.Fatalf("rotated cert not signed by CA: %v", err)
	}
	if err := cert.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatalf("rotated cert hostname mismatch: %v", err)
	}
}

// TestRotateWithoutCertPushReloadsCA проверяет, что Rotate без cert_push
// перечитывает CA в аутентификаторе (ReloadCA): после смены ca.crt на
// диске сервер начинает принимать клиентские сертификаты нового CA.
func TestRotateWithoutCertPushReloadsCA(t *testing.T) {
	dir := t.TempDir()
	caFile, _, _, srvCert, srvKey := genServerPKI(t, dir, "VPN Test CA v1")

	srvTLS, store, err := vtls.NewServerConfig(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}

	srv, authenticator := newTestServer(t, &config.ServerConfig{CAFile: caFile}, srvTLS, store)

	// Клиентский сертификат от нового CA (v2).
	caV2, caKeyV2, err := crypto.GenerateCA("VPN Test CA v2")
	if err != nil {
		t.Fatalf("generate CA v2: %v", err)
	}
	cli2, err := crypto.GenerateClientCert(caV2, caKeyV2, "bob")
	if err != nil {
		t.Fatalf("generate client cert v2: %v", err)
	}
	cli2Leaf, err := x509.ParseCertificate(cli2.Certificate[0])
	if err != nil {
		t.Fatalf("parse client cert v2: %v", err)
	}

	// До ротации сертификат нового CA не принимается.
	if _, err := authenticator.Authenticate(cli2Leaf); err == nil {
		t.Fatal("cert from new CA accepted before rotation")
	}

	// Ротация CA на диске: ca.crt → v2, server.crt перевыпускаем от v2.
	writePEMFile(t, caFile, "CERTIFICATE", caV2.Raw)
	rotateServerCert(t, caV2, caKeyV2, srvCert, srvKey)

	if err := srv.Rotate(); err != nil {
		t.Fatalf("Rotate without cert_push: %v", err)
	}

	// Аутентификатор перечитал новый CA.
	if !authenticator.CA().Equal(caV2) {
		t.Fatal("authenticator CA was not reloaded")
	}
	// Клиентский сертификат нового CA теперь принимается.
	user, err := authenticator.Authenticate(cli2Leaf)
	if err != nil {
		t.Fatalf("cert from new CA rejected after rotation: %v", err)
	}
	authenticator.Release(user)
}

// TestPushCertsRequiresCertPush проверяет, что PushCerts (рассылка
// клиентских листовых) требует cert_push и ca_key_file, а Rotate —
// нет.
func TestPushCertsRequiresCertPush(t *testing.T) {
	dir := t.TempDir()
	caFile, _, _, srvCert, srvKey := genServerPKI(t, dir, "VPN Test CA")

	srvTLS, store, err := vtls.NewServerConfig(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}

	srv, _ := newTestServer(t, &config.ServerConfig{CAFile: caFile}, srvTLS, store)

	if err := srv.PushCerts(); err == nil {
		t.Fatal("PushCerts without cert_push should fail")
	}
	// Rotate работает и без cert_push.
	if err := srv.Rotate(); err != nil {
		t.Fatalf("Rotate without cert_push: %v", err)
	}
}

// TestRotateWithoutStore проверяет ошибки при отсутствии хранилища.
func TestRotateWithoutStore(t *testing.T) {
	dir := t.TempDir()
	caFile, _, _, srvCert, srvKey := genServerPKI(t, dir, "VPN Test CA")

	srvTLS, _, err := vtls.NewServerConfig(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}

	// Сервер без SetCertStore.
	srv, _ := newTestServer(t, &config.ServerConfig{CAFile: caFile}, srvTLS, nil)

	if err := srv.ReloadCerts(); err == nil {
		t.Fatal("ReloadCerts without store should fail")
	}
	if err := srv.Rotate(); err == nil {
		t.Fatal("Rotate without store should fail")
	}
}

// TestWatchCertsWithoutCertPush проверяет, что автоматическая ротация
// (watchCerts) запускается даже без cert_push/ca_key_file и подхватывает
// смену server.crt на диске.
func TestWatchCertsWithoutCertPush(t *testing.T) {
	dir := t.TempDir()
	caFile, caCert, caKey, srvCert, srvKey := genServerPKI(t, dir, "VPN Test CA")

	srvTLS, store, err := vtls.NewServerConfig(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}

	// НЕТ CertPush и CAKeyFile — watcher должен работать и так.
	srv, _ := newTestServer(t, &config.ServerConfig{
		CAFile:            caFile,
		CertWatchInterval: 20 * time.Millisecond,
	}, srvTLS, store)

	if err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	before := storeLeafDER(t, store)
	rotateServerCert(t, caCert, caKey, srvCert, srvKey)

	// Ждём, пока watcher перечитает серверный сертификат.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		after := storeLeafDER(t, store)
		if !bytes.Equal(before, after) {
			return // ротация произошла автоматически
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("watchCerts did not rotate server certificate without cert_push")
}

// TestHandleControlCertAck проверяет, что MsgCertAck фиксирует порядковый
// номер обновления в clientConn (используется для надёжного
// переподключения после cert_push).
func TestHandleControlCertAck(t *testing.T) {
	dir := t.TempDir()
	caFile, _, _, srvCert, srvKey := genServerPKI(t, dir, "VPN Test CA")

	srvTLS, store, err := vtls.NewServerConfig(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}
	srv, _ := newTestServer(t, &config.ServerConfig{CAFile: caFile}, srvTLS, store)

	// Имитируем две рассылки: iter = 1, затем 2.
	srv.push.iter.Store(1)
	cc := &clientConn{id: "alice"}
	if err := srv.handleControl(cc, protocol.MsgCertAck, nil); err != nil {
		t.Fatalf("handleControl(MsgCertAck): %v", err)
	}
	if cc.ackedIter != 1 {
		t.Fatalf("ackedIter = %d, want 1", cc.ackedIter)
	}

	// Новая рассылка: iter = 2.
	srv.push.iter.Store(2)
	if err := srv.handleControl(cc, protocol.MsgCertAck, nil); err != nil {
		t.Fatalf("handleControl(MsgCertAck) #2: %v", err)
	}
	if cc.ackedIter != 2 {
		t.Fatalf("ackedIter = %d, want 2", cc.ackedIter)
	}
}

// TestAutoRenewServerCertBeforeExpiry проверяет самопродление серверного
// сертификата по сроку действия: даже если файлы не менялись, лист с
// коротким сроком перевыпускается от текущего CA при старте/тике watcher.
// Без этого после 24 часов сервер предъявлял бы истёкший сертификат.
func TestAutoRenewServerCertBeforeExpiry(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey, err := crypto.GenerateCA("VPN Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	writePEMFile(t, caFile, "CERTIFICATE", caCert.Raw)
	caKeyFile := filepath.Join(dir, "ca.key")
	writeECKey(t, caKeyFile, caKey)

	srvCertFile := filepath.Join(dir, "server.crt")
	srvKeyFile := filepath.Join(dir, "server.key")
	short, err := crypto.GenerateServerCertValidity(caCert, caKey, "127.0.0.1", 2*time.Second)
	if err != nil {
		t.Fatalf("generate short server cert: %v", err)
	}
	writePEMFile(t, srvCertFile, "CERTIFICATE", short.Certificate[0])
	writeECKey(t, srvKeyFile, short.PrivateKey.(*ecdsa.PrivateKey))

	srvTLS, store, err := vtls.NewServerConfig(srvCertFile, srvKeyFile, caFile, "")
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}
	before := storeLeafDER(t, store)

	srv, _ := newTestServer(t, &config.ServerConfig{
		CAFile:            caFile,
		CAKeyFile:         caKeyFile,
		CertWatchInterval: 20 * time.Millisecond,
		LeafValidity:      time.Hour,
	}, srvTLS, store)

	if err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	after := storeLeafDER(t, store)
	if bytes.Equal(before, after) {
		t.Fatal("server certificate was not auto-renewed before expiry")
	}
	cert, err := x509.ParseCertificate(after)
	if err != nil {
		t.Fatalf("parse renewed cert: %v", err)
	}
	if err := crypto.VerifyCertificate(cert, caCert); err != nil {
		t.Fatalf("renewed cert not signed by CA: %v", err)
	}
	if err := cert.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatalf("renewed cert lost SAN/hostname: %v", err)
	}
	if remaining := time.Until(cert.NotAfter); remaining < 50*time.Minute {
		t.Fatalf("renewed cert remaining = %v, want about 1h", remaining)
	}

	// Новый сертификат записан и на диск: после рестарта сервер не
	// вернётся к истёкшему листу.
	onDisk, err := os.ReadFile(srvCertFile)
	if err != nil {
		t.Fatalf("read renewed cert file: %v", err)
	}
	block, _ := pem.Decode(onDisk)
	if block == nil {
		t.Fatal("renewed cert file has no PEM block")
	}
	diskCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse renewed cert file: %v", err)
	}
	if !diskCert.Equal(cert) {
		t.Fatal("certificate on disk differs from store")
	}
}

// TestServerClientLeafValidity проверяет выбор срока клиентских листов:
// явный client_leaf_validity, а без него — 30-дневный дефолт, независимо
// от leaf_validity (иначе клиент после долгого офлайна не пройдёт handshake).
func TestServerClientLeafValidity(t *testing.T) {
	for _, tt := range []struct {
		name string
		cfg  config.ServerConfig
		want time.Duration
	}{
		{name: "default", cfg: config.ServerConfig{}, want: crypto.DefaultClientLeafValidity},
		{name: "independent from leaf_validity", cfg: config.ServerConfig{LeafValidity: 2 * time.Hour}, want: crypto.DefaultClientLeafValidity},
		{name: "explicit client", cfg: config.ServerConfig{ClientLeafValidity: 720 * time.Hour}, want: 720 * time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{cfg: &tt.cfg}
			if got := s.clientLeafValidity(); got != tt.want {
				t.Fatalf("clientLeafValidity() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestExpiringClients проверяет выбор клиентов для продления: под порог
// попадают только сертификаты с близким сроком истечения, а клиенты без
// известного срока (certNotAfter == zero) не продлеваются.
func TestExpiringClients(t *testing.T) {
	dir := t.TempDir()
	caFile, _, _, srvCert, srvKey := genServerPKI(t, dir, "VPN Test CA")
	srvTLS, store, err := vtls.NewServerConfig(srvCert, srvKey, caFile, "")
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}
	srv, _ := newTestServer(t, &config.ServerConfig{CAFile: caFile}, srvTLS, store)
	srv.renewBefore = time.Minute

	srv.clients["soon"] = &clientConn{id: "soon", certNotAfter: time.Now().Add(30 * time.Second)}
	srv.clients["later"] = &clientConn{id: "later", certNotAfter: time.Now().Add(time.Hour)}
	srv.clients["unknown"] = &clientConn{id: "unknown"}

	got := srv.expiringClients()
	if len(got) != 1 || got[0].id != "soon" {
		t.Fatalf("expiringClients() = %v, want [soon]", clientIDs(got))
	}
}

// clientIDs возвращает id клиентов (для диагностики в тестах).
func clientIDs(ccs []*clientConn) []string {
	ids := make([]string, len(ccs))
	for i, cc := range ccs {
		ids[i] = cc.id
	}
	return ids
}

// TestParseCAKeyPKCS8 проверяет, что loadCAKey принимает ключ CA в
// формате PKCS#8 (а не только SEC1), как пишет certutil.WriteKey.
func TestParseCAKeyPKCS8(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey, err := crypto.GenerateCA("VPN Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}

	caFile := filepath.Join(dir, "ca.crt")
	writePEMFile(t, caFile, "CERTIFICATE", caCert.Raw)

	// Ключ в PKCS#8.
	keyFile := filepath.Join(dir, "ca.key")
	der, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		t.Fatalf("marshal PKCS#8 key: %v", err)
	}
	writePEMFile(t, keyFile, "PRIVATE KEY", der)

	gotCert, gotKey, err := loadCAKey(caFile, keyFile)
	if err != nil {
		t.Fatalf("loadCAKey(PKCS#8): %v", err)
	}
	if !gotCert.Equal(caCert) {
		t.Fatal("loaded CA cert mismatch")
	}
	if !gotKey.Equal(caKey) {
		t.Fatal("loaded CA key mismatch")
	}
}

// TestCertAutoRenewDisabled: с cert_auto_renew: false серверный лист не
// перевыпускается — его обновляет внешний ACME-клиент (certbot).
func TestCertAutoRenewDisabled(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey, err := crypto.GenerateCA("VPN Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	writePEMFile(t, caFile, "CERTIFICATE", caCert.Raw)
	caKeyFile := filepath.Join(dir, "ca.key")
	writeECKey(t, caKeyFile, caKey)

	srvCertFile := filepath.Join(dir, "server.crt")
	srvKeyFile := filepath.Join(dir, "server.key")
	short, err := crypto.GenerateServerCertValidity(caCert, caKey, "127.0.0.1", 2*time.Second)
	if err != nil {
		t.Fatalf("generate short server cert: %v", err)
	}
	writePEMFile(t, srvCertFile, "CERTIFICATE", short.Certificate[0])
	writeECKey(t, srvKeyFile, short.PrivateKey.(*ecdsa.PrivateKey))

	srvTLS, store, err := vtls.NewServerConfig(srvCertFile, srvKeyFile, caFile, "")
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}
	before := storeLeafDER(t, store)

	disabled := false
	srv, _ := newTestServer(t, &config.ServerConfig{
		CAFile:            caFile,
		CAKeyFile:         caKeyFile,
		CertWatchInterval: 20 * time.Millisecond,
		LeafValidity:      time.Hour,
		CertAutoRenew:     &disabled,
	}, srvTLS, store)

	if err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Несколько тиков watcher: лист остаётся прежним.
	time.Sleep(100 * time.Millisecond)
	if after := storeLeafDER(t, store); !bytes.Equal(before, after) {
		t.Fatal("server certificate was renewed despite cert_auto_renew=false")
	}
}
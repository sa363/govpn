package tls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"vpn/pkg/crypto"
)

// CertStore хранит сертификаты и ключи в памяти и умеет перечитывать их
// с диска (hot-reload) без перезапуска процесса. Используется как
// сервером (свой сертификат + CA + CRL), так и клиентом (свой
// сертификат + CA), а также является точкой применения полученного
// по управляющему кадру обновления (ApplyBundle).
//
// TLS-конфигурация обращается к CertStore динамически (GetCertificate /
// GetClientCertificate / ClientCAs), поэтому новый сертификат начинает
// применяться уже к следующему handshake.
type CertStore struct {
	certFile string // листовой сертификат (server.crt / client.crt)
	keyFile  string // ключ листового сертификата
	caFile   string // корневой CA (trust anchor)
	crlFile  string // CRL (только сервер; может быть пустым)

	mu       sync.RWMutex
	leaf     *tls.Certificate
	leafCert *x509.Certificate // разобранный листовой сертификат (для проверки срока)
	ca       *x509.Certificate
	caPEM    []byte
	// pool — кэшированный пул доверенных корней, построенный из caPEM.
	// Пересоздаётся только в reloadLocked (при Reload/RefreshIfChanged),
	// поэтому на каждый TLS handshake не пересобирается x509.NewCertPool.
	pool   *x509.CertPool
	crl    *CRL
	mtimes map[string]time.Time
}

// NewCertStore создаёт хранилище и выполняет первичную загрузку.
// crlFile может быть пустым (клиент) — тогда CRL не отслеживается.
func NewCertStore(certFile, keyFile, caFile, crlFile string) (*CertStore, error) {
	s := &CertStore{
		certFile: certFile,
		keyFile:  keyFile,
		caFile:   caFile,
		crlFile:  crlFile,
		mtimes:   make(map[string]time.Time),
	}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload принудительно перечитывает все файлы с диска.
func (s *CertStore) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reloadLocked()
}

// RefreshIfChanged перечитывает файлы только если их mtime изменился.
// Возвращает true, если что-то изменилось.
func (s *CertStore) RefreshIfChanged() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	for _, path := range []string{s.certFile, s.keyFile, s.caFile, s.crlFile} {
		if path == "" {
			continue
		}
		st, err := os.Stat(path)
		if err != nil {
			// Файл может временно отсутствовать при атомарной замене —
			// пропускаем, состояние останется прежним.
			continue
		}
		if s.mtimes[path] != st.ModTime() {
			changed = true
			break
		}
	}
	if !changed {
		return false, nil
	}
	return true, s.reloadLocked()
}

// reloadLocked загружает всё с диска. Вызывается под s.mu.
func (s *CertStore) reloadLocked() error {
	// Листовой сертификат и ключ.
	var leaf *tls.Certificate
	var leafCert *x509.Certificate
	if s.certFile != "" && s.keyFile != "" {
		cert, err := crypto.LoadCertificate(s.certFile, s.keyFile)
		if err != nil {
			return fmt.Errorf("tls: load certificate: %w", err)
		}
		leaf = cert
		if len(cert.Certificate) > 0 {
			// Ошибка разбора здесь не фатальна: TLS работает и без
			// разобранной копии, а продление сертификата просто не
			// сработает до следующего успешного reload.
			leafCert, _ = x509.ParseCertificate(cert.Certificate[0])
		}
	}

	// Корневой CA.
	var ca *x509.Certificate
	var caPEM []byte
	if s.caFile != "" {
		pemData, err := os.ReadFile(s.caFile)
		if err != nil {
			return fmt.Errorf("tls: read CA file: %w", err)
		}
		block, _ := pem.Decode(pemData)
		if block == nil {
			return errors.New("tls: no PEM block in CA file")
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("tls: parse CA certificate: %w", err)
		}
		ca = parsed
		caPEM = pemData
	}

	// CRL (опционально).
	var crl *CRL
	if s.crlFile != "" {
		if _, err := os.Stat(s.crlFile); err == nil {
			loaded, err := LoadCRL(s.crlFile)
			if err != nil {
				return fmt.Errorf("tls: load CRL: %w", err)
			}
			crl = loaded
		} else {
			crl = NewCRL()
		}
	}

	s.leaf = leaf
	s.leafCert = leafCert
	s.ca = ca
	s.caPEM = caPEM
	s.pool = buildCertPool(caPEM)
	s.crl = crl
	for _, path := range []string{s.certFile, s.keyFile, s.caFile, s.crlFile} {
		if path == "" {
			continue
		}
		if st, err := os.Stat(path); err == nil {
			s.mtimes[path] = st.ModTime()
		}
	}
	return nil
}

// GetCertificate возвращает текущий листовой сертификат (для сервера).
func (s *CertStore) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.leaf == nil {
		return nil, errors.New("tls: no certificate loaded")
	}
	return s.leaf, nil
}

// GetClientCertificate возвращает текущий листовой сертификат (для клиента).
func (s *CertStore) GetClientCertificate(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.leaf == nil {
		return nil, errors.New("tls: no client certificate loaded")
	}
	return s.leaf, nil
}

// LeafCertificate возвращает разобранный листовой сертификат (серверный
// или клиентский) либо nil, если сертификат не загружен/не разобран.
// Используется сервером для проверки срока действия перед самопродлением.
func (s *CertStore) LeafCertificate() *x509.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.leafCert
}

// ClientCAs возвращает пул доверенных корней (для проверки клиентских
// сертификатов на сервере). Пустой — если CA не загружен.
func (s *CertStore) ClientCAs() *x509.CertPool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pool
}

// RootCAs возвращает пул доверенных корней (для проверки серверного
// сертификата клиентом). Пустой — если CA не загружен.
func (s *CertStore) RootCAs() *x509.CertPool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pool
}

// buildCertPool строит пул доверенных корней из PEM-данных CA.
// Чистая функция; вызывается только в reloadLocked. Возвращаемый пул
// неизменяем после постройки и безопасен для одновременного чтения.
func buildCertPool(caPEM []byte) *x509.CertPool {
	pool := x509.NewCertPool()
	if len(caPEM) > 0 {
		pool.AppendCertsFromPEM(caPEM)
	}
	return pool
}

// CA возвращает текущий корневой сертификат (или nil).
func (s *CertStore) CA() *x509.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ca
}

// CAPEM возвращает PEM-представление текущего корневого CA.
func (s *CertStore) CAPEM() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]byte(nil), s.caPEM...)
}

// CAFile возвращает путь к файлу корневого CA.
func (s *CertStore) CAFile() string {
	return s.caFile
}

// CRL возвращает текущий список отзыва (или nil, если CRL не отслеживается).
func (s *CertStore) CRL() *CRL {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.crl
}

// ApplyBundle применяет обновление сертификатов, полученное по
// управляющему кадру: атомарно записывает новые PEM-файлы на диск
// (temp + rename, с fsync) и перечитывает хранилище. Если cert/key
// пусты — обновляется только корневой CA.
func (s *CertStore) ApplyBundle(caPEM, certPEM, keyPEM []byte) error {
	if len(caPEM) > 0 {
		if err := atomicWrite(s.caFile, caPEM, 0644); err != nil {
			return fmt.Errorf("tls: write CA: %w", err)
		}
	}
	if len(certPEM) > 0 {
		if err := atomicWrite(s.certFile, certPEM, 0644); err != nil {
			return fmt.Errorf("tls: write certificate: %w", err)
		}
	}
	if len(keyPEM) > 0 {
		if err := atomicWrite(s.keyFile, keyPEM, 0600); err != nil {
			return fmt.Errorf("tls: write key: %w", err)
		}
	}
	return s.Reload()
}

// ApplyLeaf атомарно записывает новый листовой сертификат и ключ и
// перечитывает хранилище. Используется сервером для самопродления
// собственного сертификата: корневой CA при этом не меняется.
func (s *CertStore) ApplyLeaf(certPEM, keyPEM []byte) error {
	return s.ApplyBundle(nil, certPEM, keyPEM)
}

// atomicWrite записывает данные в файл атомарно: сначала во временный
// файл в том же каталоге, затем fsync и rename.
func atomicWrite(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".certupdate-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // не сработает после успешного rename

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

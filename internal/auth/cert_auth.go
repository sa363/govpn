package auth

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"sync"
	"time"

	"vpn/internal/tls"
	"vpn/pkg/crypto"
)

// CertAuthenticator проверяет клиентские сертификаты по корневому CA
// и списку отозванных сертификатов (CRL), а также выделяет клиентам
// IP-адреса из пула VPN-подсети.
type CertAuthenticator struct {
	caFile  string
	ca      *x509.Certificate
	crlPath string
	crl     *tls.CRL
	pool    *IPPool
	mu      sync.Mutex
	// crlModTime — время модификации файла CRL при последнем чтении.
	// Позволяет перечитывать CRL «вживую» (по изменению mtime), не дожидаясь
	// полной ротации сертификатов.
	crlModTime time.Time
}

// NewCertAuthenticator создаёт аутентификатор на основе корневого CA.
// caFile указывает на PEM-файл корневого сертификата, crlPath — на файл CRL.
// Если файла CRL ещё нет, создаётся пустой список.
func NewCertAuthenticator(caFile, crlPath string, subnet *net.IPNet, gateway net.IP) (*CertAuthenticator, error) {
	if subnet == nil {
		return nil, errors.New("auth: subnet is nil")
	}

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("auth: read CA file: %w", err)
	}

	ca, err := parseCertificate(caPEM)
	if err != nil {
		return nil, fmt.Errorf("auth: parse CA certificate: %w", err)
	}

	crl, crlModTime, err := loadOrCreateCRL(crlPath)
	if err != nil {
		return nil, err
	}

	return &CertAuthenticator{
		caFile:     caFile,
		ca:         ca,
		crlPath:    crlPath,
		crl:        crl,
		crlModTime: crlModTime,
		pool:       NewIPPool(subnet, gateway),
	}, nil
}

// Authenticate проверяет сертификат клиента и выделяет ему IP-адрес.
func (a *CertAuthenticator) Authenticate(cert *x509.Certificate) (*User, error) {
	if cert == nil {
		return nil, errors.New("auth: certificate is nil")
	}

	// Проверяем, что сертификат подписан корневым CA.
	if err := crypto.VerifyCertificate(cert, a.ca); err != nil {
		return nil, fmt.Errorf("auth: certificate not signed by CA: %w", err)
	}

	// Проверяем срок действия.
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, fmt.Errorf("auth: certificate expired (valid %s - %s)", cert.NotBefore, cert.NotAfter)
	}

	// Проверяем, что сертификат не отозван. CRL перечитывается с диска,
	// если файл изменился — отзыв (scripts/revoke) применяется вживую,
	// без ожидания ротации сертификатов.
	a.mu.Lock()
	if err := a.refreshCRL(); err != nil {
		a.mu.Unlock()
		return nil, fmt.Errorf("auth: refresh CRL: %w", err)
	}
	revoked := tls.IsRevoked(a.crl, cert.SerialNumber)
	a.mu.Unlock()
	if revoked {
		return nil, fmt.Errorf("auth: certificate %s is revoked", cert.SerialNumber)
	}

	// Выделяем IP-адрес из пула.
	ip, err := a.pool.Acquire()
	if err != nil {
		return nil, err
	}

	return &User{
		ID:           cert.Subject.CommonName,
		SerialNumber: cert.SerialNumber,
		IP:           ip,
		Subnet:       a.pool.subnet,
		ConnectedAt:  now,
	}, nil
}

// Revoke добавляет серийный номер в CRL и сохраняет список на диск.
func (a *CertAuthenticator) Revoke(certSerial []byte) error {
	serial := new(big.Int).SetBytes(certSerial)

	a.mu.Lock()
	defer a.mu.Unlock()

	tls.Revoke(a.crl, serial)
	return tls.SaveCRL(a.crl, a.crlPath)
}

// Release освобождает IP-адрес, назначенный пользователю.
// Используется сервером при отключении клиента.
func (a *CertAuthenticator) Release(user *User) {
	if user != nil {
		a.pool.Release(user.IP)
	}
}

// CA returns the root CA certificate.
func (a *CertAuthenticator) CA() *x509.Certificate {
	return a.ca
}

// ReloadCA перечитывает корневой CA и CRL с диска. Вызывается после
// ротации сертификатов, чтобы сервер начал принимать сертификаты,
// выпущенные новым CA, и использовать актуальный список отзыва.
func (a *CertAuthenticator) ReloadCA() error {
	caPEM, err := os.ReadFile(a.caFile)
	if err != nil {
		return fmt.Errorf("auth: reload CA: %w", err)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	ca, err := parseCertificate(caPEM)
	if err != nil {
		return fmt.Errorf("auth: reload CA: %w", err)
	}

	crl, crlModTime, err := loadOrCreateCRL(a.crlPath)
	if err != nil {
		return fmt.Errorf("auth: reload CRL: %w", err)
	}

	a.ca = ca
	a.crl = crl
	a.crlModTime = crlModTime
	return nil
}

// parseCertificate разбирает первый сертификат из PEM-данных.
func parseCertificate(pemData []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	return x509.ParseCertificate(block.Bytes)
}

// loadOrCreateCRL загружает CRL из файла или создаёт новый пустой список.
// Возвращает также время модификации файла (нулевое, если файла нет).
func loadOrCreateCRL(path string) (*tls.CRL, time.Time, error) {
	fi, err := os.Stat(path)
	if err == nil {
		crl, err := tls.LoadCRL(path)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("auth: load CRL: %w", err)
		}
		return crl, fi.ModTime(), nil
	}
	if !os.IsNotExist(err) {
		return nil, time.Time{}, fmt.Errorf("auth: stat CRL: %w", err)
	}
	return tls.NewCRL(), time.Time{}, nil
}

// refreshCRL перечитывает CRL с диска, если файл изменился (по mtime).
// Вызывается из Authenticate, чтобы отзыв применялся «вживую», без
// ожидания ротации сертификатов. Требует удержания a.mu.
func (a *CertAuthenticator) refreshCRL() error {
	fi, err := os.Stat(a.crlPath)
	if err != nil {
		if os.IsNotExist(err) {
			// Файл отсутствует (ещё не создан или удалён) — остаёмся
			// на последнем прочитанном списке.
			return nil
		}
		return fmt.Errorf("auth: stat CRL: %w", err)
	}
	if fi.ModTime().Equal(a.crlModTime) {
		return nil
	}

	crl, modTime, err := loadOrCreateCRL(a.crlPath)
	if err != nil {
		return err
	}
	a.crl = crl
	a.crlModTime = modTime
	return nil
}

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"time"
)

// Сроки действия сертификатов по умолчанию.
const (
	// DefaultCAValidity — срок корневого CA (1 год). Долгий срок нужен,
	// чтобы при ротации листовых сертификатов клиентам не приходилось
	// обновлять trust anchor: новые server/client сертификаты подписываются
	// тем же CA.
	DefaultCAValidity = 365 * 24 * time.Hour
	// DefaultLeafValidity — срок серверных листовых сертификатов
	// (24 часа). Короткий срок ограничивает ущерб при компрометации
	// ключа; сервер продлевает свой сертификат автоматически.
	DefaultLeafValidity = 24 * time.Hour
	// DefaultClientLeafValidity — срок клиентских листовых сертификатов
	// (30 дней). Клиент может подолгу не подключаться (отпуск, выключенный
	// ноутбук), и сертификат не должен истекать за это время; отзыв
	// компрометированного ключа выполняется через CRL.
	DefaultClientLeafValidity = 30 * 24 * time.Hour
)

// GenerateCA generates a root CA certificate and private key.
// The certificate is self-signed and valid for DefaultCAValidity (1 year).
func GenerateCA(commonName string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	return GenerateCAValidity(commonName, DefaultCAValidity)
}

// GenerateCAValidity генерирует корневой CA с заданным сроком действия.
func GenerateCAValidity(commonName string, validity time.Duration) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, err
	}

	return cert, priv, nil
}

// GenerateServerCert generates a server certificate signed by the given CA.
// The certificate is valid for DefaultLeafValidity (24 hours) and includes
// the host as a DNS name.
func GenerateServerCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, host string) (*tls.Certificate, error) {
	return GenerateServerCertValidity(caCert, caKey, host, DefaultLeafValidity)
}

// GenerateServerCertValidity генерирует серверный сертификат с заданным сроком.
func GenerateServerCertValidity(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, host string, validity time.Duration) (*tls.Certificate, error) {
	return GenerateServerCertSANs(caCert, caKey, host, nil, nil, validity)
}

// GenerateServerCertSANs генерирует серверный сертификат с явным набором
// SAN (DNS-имена и IP-адреса). Если оба набора пусты, SAN выводится из
// commonName (IP → IPAddresses, иначе DNSNames) — это нужно при
// самопродлении, когда сертификат перевыпускается с прежними SAN.
func GenerateServerCertSANs(caCert *x509.Certificate, caKey *ecdsa.PrivateKey,
	commonName string, dnsNames []string, ipAddresses []net.IP, validity time.Duration) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}

	// SAN: для DNS-имени — DNSNames, для IP-адреса — IPAddresses
	// (x509.VerifyHostname проверяет IP только по IPAddresses SAN).
	if len(dnsNames) == 0 && len(ipAddresses) == 0 && commonName != "" {
		if ip := net.ParseIP(commonName); ip != nil {
			ipAddresses = []net.IP{ip}
		} else {
			dnsNames = []string{commonName}
		}
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(validity),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		DNSNames:    dnsNames,
		IPAddresses: ipAddresses,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}

	return &cert, nil
}

// GenerateClientCert generates a client certificate signed by the given CA.
// The certificate is valid for DefaultClientLeafValidity (30 days) and uses
// the clientID as the common name.
func GenerateClientCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, clientID string) (*tls.Certificate, error) {
	return GenerateClientCertValidity(caCert, caKey, clientID, DefaultClientLeafValidity)
}

// GenerateClientCertValidity генерирует клиентский сертификат с заданным сроком.
func GenerateClientCertValidity(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, clientID string, validity time.Duration) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: clientID,
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(validity),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
		},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}

	return &cert, nil
}

// LoadCertificate loads a certificate and private key from PEM files.
func LoadCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	certPEM, err := readFile(certFile)
	if err != nil {
		return nil, err
	}

	keyPEM, err := readFile(keyFile)
	if err != nil {
		return nil, err
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}

	return &cert, nil
}

// VerifyCertificate verifies that the given certificate was signed by the CA.
func VerifyCertificate(cert *x509.Certificate, caCert *x509.Certificate) error {
	return cert.CheckSignatureFrom(caCert)
}

// CertToPEM раскладывает tls.Certificate (например, результат
// GenerateClientCert) на PEM-представления сертификата и закрытого ключа.
// Позволяет упаковать их в управляющий кадр для доставки клиенту.
func CertToPEM(c *tls.Certificate) (certPEM, keyPEM []byte, err error) {
	if len(c.Certificate) == 0 {
		return nil, nil, errors.New("crypto: certificate has no DER data")
	}
	certPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: c.Certificate[0],
	})

	ecKey, ok := c.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("crypto: unsupported private key type")
	}
	keyBytes, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})
	return certPEM, keyPEM, nil
}

// readFile reads a file and returns its contents.
func readFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

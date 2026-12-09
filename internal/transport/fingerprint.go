package transport

import (
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// ClientHelloID сопоставляет имя отпечатка из конфига (tls.fingerprint)
// с пресетом uTLS. Пустая строка не поддерживается — вызывающий код
// должен использовать обычный crypto/tls.
func ClientHelloID(fingerprint string) (utls.ClientHelloID, error) {
	switch strings.ToLower(strings.TrimSpace(fingerprint)) {
	case "chrome":
		return utls.HelloChrome_Auto, nil
	case "firefox":
		return utls.HelloFirefox_Auto, nil
	case "safari":
		return utls.HelloSafari_Auto, nil
	case "random":
		return utls.HelloRandomizedALPN, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("unknown tls fingerprint %q (supported: chrome, firefox, safari, random)", fingerprint)
	}
}

// DialTCPFingerprint устанавливает TLS-over-TCP соединение с ClientHello
// выбранного браузера (uTLS) вместо стандартного ClientHello Go. Это
// убирает узнаваемый отпечаток JA3/JA4, но не скрывает содержимое:
// защита по-прежнему mTLS, а сертификаты видны активной пробе.
//
// Серверный сертификат проверяется тем же VerifyPeerCertificate из
// tlsConfig, что и при обычном dial (включая hostname/SAN и срок).
// Для сертификата клиента используется GetClientCertificate; его
// реализация должна игнорировать аргумент вызова.
func DialTCPFingerprint(addr string, tlsConfig *tls.Config, timeout time.Duration, fingerprint string) (net.Conn, error) {
	if tlsConfig == nil {
		return nil, errors.New("transport: TLS config is nil")
	}
	preset, err := ClientHelloID(fingerprint)
	if err != nil {
		return nil, err
	}

	d := net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if timeout > 0 {
		_ = raw.SetDeadline(time.Now().Add(timeout))
	}

	uconn := utls.UClient(raw, utlsConfig(tlsConfig), preset)
	if err := uconn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	// Снимаем таймаут handshake: дальше живёт обычный протокол с
	// собственными таймаутами (keep-alive).
	_ = raw.SetDeadline(time.Time{})
	return uconn, nil
}

// utlsConfig переносит параметры crypto/tls-конфига в utls.Config.
// Клиентский сертификат приводится к crypto.Signer (utls.Certificate
// принимает только его).
func utlsConfig(src *tls.Config) *utls.Config {
	cfg := &utls.Config{
		ServerName:             src.ServerName,
		InsecureSkipVerify:     src.InsecureSkipVerify,
		VerifyPeerCertificate:  src.VerifyPeerCertificate,
		MinVersion:             src.MinVersion,
		MaxVersion:             src.MaxVersion,
		NextProtos:             append([]string(nil), src.NextProtos...),
		SessionTicketsDisabled: true,
	}

	if getCert := src.GetClientCertificate; getCert != nil {
		cfg.GetClientCertificate = func(*utls.CertificateRequestInfo) (*utls.Certificate, error) {
			// crypto/tls-колбэк в этом проекте (CertStore) не использует
			// аргумент — достаточно передать nil.
			cert, err := getCert(nil)
			if err != nil {
				return nil, err
			}
			return convertCertificate(cert)
		}
		return cfg
	}

	for i := range src.Certificates {
		cert, err := convertCertificate(&src.Certificates[i])
		if err == nil {
			cfg.Certificates = append(cfg.Certificates, *cert)
		}
	}
	return cfg
}

// convertCertificate превращает tls.Certificate в utls.Certificate.
func convertCertificate(cert *tls.Certificate) (*utls.Certificate, error) {
	if cert == nil {
		return nil, errors.New("transport: no client certificate")
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("transport: unsupported private key type %T", cert.PrivateKey)
	}
	return &utls.Certificate{
		Certificate: cert.Certificate,
		PrivateKey:  signer,
	}, nil
}

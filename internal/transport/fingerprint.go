package transport

import (
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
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
//
// Обмен ключами следует tlsConfig.CurvePreferences (tls.key_exchange).
// В hybrid пресет используется как есть: chrome шлёт долю X25519MLKEM768,
// а firefox и safari — нет, потому что свежих пресетов этих браузеров
// в uTLS нет. В classical постквантовые группы из пресета убираются.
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

	uconn, err := fingerprintConn(raw, tlsConfig, preset)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := uconn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	// uTLS заменяет MinVersion конфига минимумом пресета (у Chrome это
	// TLS 1.2), поэтому tls.min_version проверяем сами — после handshake,
	// до первого байта данных.
	minVersion := tlsConfig.MinVersion
	if minVersion == 0 {
		minVersion = tls.VersionTLS12 // минимум клиента crypto/tls по умолчанию
	}
	if version := uconn.ConnectionState().Version; version < minVersion {
		_ = raw.Close()
		return nil, fmt.Errorf("transport: fingerprint %q negotiated %s, but the minimum is %s",
			fingerprint, tls.VersionName(version), tls.VersionName(minVersion))
	}
	// Снимаем таймаут handshake: дальше живёт обычный протокол с
	// собственными таймутами (keep-alive).
	_ = raw.SetDeadline(time.Time{})
	return uconn, nil
}

// fingerprintConn оборачивает соединение в uTLS с ClientHello пресета
// preset и параметрами tlsConfig. Handshake выполняет вызывающий код.
func fingerprintConn(raw net.Conn, tlsConfig *tls.Config, preset utls.ClientHelloID) (*utls.UConn, error) {
	cfg := utlsConfig(tlsConfig)
	hybrid := hybridKeyExchange(tlsConfig)

	if preset == utls.HelloRandomizedALPN {
		// Веса пресета делают ClientHello согласованным — см. randomPreset.
		return utls.UClient(raw, cfg, randomPreset(hybrid)), nil
	}
	if hybrid {
		return utls.UClient(raw, cfg, preset), nil
	}

	// classical: пресет собираем сами и убираем из него постквантовые
	// группы — иначе ClientHello всё равно нёс бы долю ML-KEM на 1,2 КБ.
	spec, err := utls.UTLSIdToSpec(preset)
	if err != nil {
		return nil, err
	}
	stripPostQuantum(&spec)
	uconn := utls.UClient(raw, cfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return uconn, nil
}

// hybridKeyExchange сообщает, использует ли конфиг гибридный
// постквантовый обмен (X25519MLKEM768). Конфиги проекта всегда задают
// CurvePreferences явно (vtls.baseConfig); пустой список — набор Go по
// умолчанию, в нём гибридная группа тоже есть.
func hybridKeyExchange(cfg *tls.Config) bool {
	return len(cfg.CurvePreferences) == 0 ||
		slices.Contains(cfg.CurvePreferences, tls.X25519MLKEM768)
}

// randomPreset возвращает пресет random с весами, при которых ClientHello
// остаётся рабочим. В uTLS 1.8.2 два решения принимаются независимо друг
// от друга и от остальной случайности:
//
//   - с вероятностью 0.6 ClientHello вообще без TLS 1.3 — сервер,
//     принимающий только TLS 1.3, такое отклоняет;
//   - группа X25519MLKEM768 попадает в supported_curves с вероятностью
//     0.71, а её key_share отправляется с вероятностью 0.5 отдельно.
//     Заявленная без доли группа заставляет сервер послать
//     HelloRetryRequest на ML-KEM, а uTLS на такой запрос ответить не умеет.
//
// Здесь TLS 1.3 обязателен, а постквантовая группа заявляется только
// вместе со своей долей (hybrid) либо не заявляется вовсе (classical).
// Остальные веса остаются случайными.
func randomPreset(hybrid bool) utls.ClientHelloID {
	id := utls.HelloRandomizedALPN
	weights := utls.DefaultWeights
	weights.TLSVersMax_Set_VersionTLS13 = 1
	var pq float64
	if hybrid {
		pq = 1
	}
	weights.CurveIDs_Append_X25519 = pq
	weights.KeyShare_Append_RandomGroups = pq
	id.Weights = &weights
	return id
}

// stripPostQuantum убирает из спецификации ClientHello постквантовые
// группы — из supported_curves и из key_share. Остальное (набор и порядок
// расширений, шифры, подписи) не трогает, чтобы отпечаток оставался
// узнаваемо браузерным.
func stripPostQuantum(spec *utls.ClientHelloSpec) {
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.SupportedCurvesExtension:
			e.Curves = slices.DeleteFunc(e.Curves, isPostQuantumGroup)
		case *utls.KeyShareExtension:
			e.KeyShares = slices.DeleteFunc(e.KeyShares, func(ks utls.KeyShare) bool {
				return isPostQuantumGroup(ks.Group)
			})
		}
	}
}

// isPostQuantumGroup сообщает, содержит ли группа ML-KEM: X25519MLKEM768
// (RFC 10024) или черновой X25519Kyber768Draft00 из старых пресетов Chrome.
func isPostQuantumGroup(group utls.CurveID) bool {
	return group == utls.X25519MLKEM768 || group == utls.X25519Kyber768Draft00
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

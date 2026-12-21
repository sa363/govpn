package tls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"vpn/pkg/crypto"
)

// timeNow изолирует вызов времени (подменяется в тестах при необходимости).
func timeNow() time.Time { return time.Now() }

// VersionRange — диапазон версий TLS из конфигурации (секция tls).
// Нулевое поле означает «не задано»: применяется значение по умолчанию (TLS 1.3).
type VersionRange struct {
	Min uint16
	Max uint16
}

// ParseTLSVersion разбирает имя версии TLS: "1.0"–"1.3" (допустима
// приставка "TLS", например "TLS1.2"). Пустая строка возвращает 0
// (значение не задано). Неизвестные версии (включая SSL 3.0 и будущие)
// отклоняются — лучше явная ошибка конфигурации, чем молчаливое ослабление.
func ParseTLSVersion(s string) (uint16, error) {
	switch {
	case s == "":
		return 0, nil
	case s == "1.0" || s == "TLS1.0":
		return tls.VersionTLS10, nil
	case s == "1.1" || s == "TLS1.1":
		return tls.VersionTLS11, nil
	case s == "1.2" || s == "TLS1.2":
		return tls.VersionTLS12, nil
	case s == "1.3" || s == "TLS1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("unsupported TLS version %q (supported: 1.0–1.3)", s)
	}
}

// ParseVersionRange разбирает min/max версии TLS из конфигурации.
// Пустые строки допустимы (используется значение по умолчанию TLS 1.3).
// Валидация: диапазон [min, max] с учётом дефолтов не должен быть пустым,
// а версии — принадлежать 1.0–1.3.
func ParseVersionRange(minStr, maxStr string) (VersionRange, error) {
	minV, err := ParseTLSVersion(minStr)
	if err != nil {
		return VersionRange{}, fmt.Errorf("tls min_version: %w", err)
	}
	maxV, err := ParseTLSVersion(maxStr)
	if err != nil {
		return VersionRange{}, fmt.Errorf("tls max_version: %w", err)
	}

	// Применяем дефолты для проверки валидности диапазона.
	minEff, maxEff := minV, maxV
	if minEff == 0 {
		minEff = tls.VersionTLS13
	}
	if maxEff == 0 {
		maxEff = tls.VersionTLS13
	}
	if minEff > maxEff {
		return VersionRange{}, fmt.Errorf("tls version range is empty: min %q > max %q",
			orDefault(minStr, "1.3"), orDefault(maxStr, "1.3"))
	}

	return VersionRange{Min: minV, Max: maxV}, nil
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// KeyExchange — набор механизмов обмена ключами (tls.key_exchange).
type KeyExchange string

const (
	// KeyExchangeHybrid — гибридный постквантовый обмен X25519MLKEM768
	// (RFC 10024: ECDHE и ML-KEM в одной группе, так что общий секрет нужно
	// сломать дважды) плюс классические группы для собеседников без ML-KEM.
	// Значение по умолчанию.
	KeyExchangeHybrid KeyExchange = "hybrid"
	// KeyExchangeClassical — только классические группы, без ML-KEM. Для
	// путей, где промежуточное оборудование не переваривает ClientHello с
	// долей ML-KEM (она тяжелит ClientHello на 1,2 КБ).
	KeyExchangeClassical KeyExchange = "classical"
)

// ParseKeyExchange разбирает значение tls.key_exchange: "" — hybrid,
// "hybrid", "classical" (без учёта регистра и пробелов по краям).
// Неизвестное значение — ошибка конфигурации: лучше явная ошибка, чем
// молчаливое ослабление. Явный hybrid при диапазоне версий с max ниже
// TLS 1.3 — тоже ошибка: гибридные группы существуют только в TLS 1.3.
func ParseKeyExchange(s string, vr VersionRange) (KeyExchange, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return KeyExchangeHybrid, nil
	case string(KeyExchangeHybrid):
		if maxV := vr.Max; maxV != 0 && maxV < tls.VersionTLS13 {
			return "", fmt.Errorf("tls key_exchange %q requires TLS 1.3 (tls max_version is lower)", s)
		}
		return KeyExchangeHybrid, nil
	case string(KeyExchangeClassical):
		return KeyExchangeClassical, nil
	default:
		return "", fmt.Errorf("unsupported tls key_exchange %q (supported: hybrid, classical)", s)
	}
}

// curvePreferences возвращает явный набор групп обмена ключами для режима
// kex (пусто — hybrid). Набор задают явно, а не оставляют стандартному Go,
// чтобы он не зависел от версии toolchain и переменных GODEBUG окружения.
//
// Важно только множество: порядок crypto/tls игнорирует и расставляет группы
// по своему внутреннему предпочтению. Поэтому в списке нет P-384 и P-521 —
// иначе в classical первым оказался бы P-384, а не X25519. Из гибридных групп
// берём только X25519MLKEM768: в RFC 10024 у неё пометка Recommended,
// у SecP256r1MLKEM768 и SecP384r1MLKEM1024 — нет.
func curvePreferences(kex KeyExchange) []tls.CurveID {
	if kex == KeyExchangeClassical {
		return []tls.CurveID{tls.X25519, tls.CurveP256}
	}
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
}

// baseConfig возвращает общую часть TLS-конфигурации.
// По умолчанию — строго TLS 1.3; версии из vr применяются, если заданы.
// alpn — список протоколов для NegotiatedProtocol (nil/пусто — без ALPN).
// kex — набор механизмов обмена ключами (пусто — hybrid).
func baseConfig(vr VersionRange, alpn []string, kex KeyExchange) *tls.Config {
	minV := vr.Min
	if minV == 0 {
		minV = tls.VersionTLS13
	}
	maxV := vr.Max
	if maxV == 0 {
		maxV = tls.VersionTLS13
	}

	cfg := &tls.Config{
		MinVersion:       minV,
		MaxVersion:       maxV,
		CurvePreferences: curvePreferences(kex),
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_AES_128_GCM_SHA256,
		},
	}
	if len(alpn) > 0 {
		// Копия: конфиг может пересобираться, а список приходит из конфига.
		cfg.NextProtos = append([]string(nil), alpn...)
	}
	return cfg
}

// NewServerTLSConfig creates a server TLS configuration with mTLS enabled.
// It requires clients to present valid certificates signed by the given CA.
// Статическая версия: сертификаты читаются один раз при создании.
// Для поддержки ротации сертификатов используйте NewServerConfig.
func NewServerTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	config, _, err := NewServerConfig(certFile, keyFile, caFile, "")
	if err != nil {
		return nil, err
	}
	return config, nil
}

// NewClientTLSConfig creates a client TLS configuration.
// It verifies the server certificate against the CA, its validity period
// and (если serverName не пуст) его hostname/SNI по SAN сертификата.
// Статическая версия: сертификаты читаются один раз при создании.
// Для поддержки ротации сертификатов используйте NewClientConfig.
func NewClientTLSConfig(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	config, _, err := NewClientConfig(certFile, keyFile, caFile, serverName)
	if err != nil {
		return nil, err
	}
	return config, nil
}

// NewServerConfig создаёт серверный TLS-конфиг с поддержкой ротации
// сертификатов: сертификат, CA и CRL перечитываются с диска при каждом
// handshake (через CertStore). Возвращает конфиг и хранилище.
// Опционально задаётся диапазон версий TLS (по умолчанию — TLS 1.3).
// ALPN не настраивается; используйте NewServerConfigALPN.
func NewServerConfig(certFile, keyFile, caFile, crlFile string, vr ...VersionRange) (*tls.Config, *CertStore, error) {
	return NewServerConfigALPN(certFile, keyFile, caFile, crlFile, nil, KeyExchangeHybrid, vr...)
}

// NewServerConfigALPN — то же, что NewServerConfig, но с ALPN: список
// alpn попадает и в базовый конфиг, и в конфиг, пересобираемый на каждый
// handshake (GetConfigForClient). Пустой список — без ALPN.
// kex — набор механизмов обмена ключами (KeyExchangeHybrid или
// KeyExchangeClassical); он задаётся в обоих конфигах, иначе пересборка
// на handshake молча вернула бы набор Go по умолчанию.
func NewServerConfigALPN(certFile, keyFile, caFile, crlFile string, alpn []string, kex KeyExchange, vr ...VersionRange) (*tls.Config, *CertStore, error) {
	store, err := NewCertStore(certFile, keyFile, caFile, crlFile)
	if err != nil {
		return nil, nil, err
	}

	rangeV := VersionRange{}
	if len(vr) > 0 {
		rangeV = vr[0]
	}

	config := baseConfig(rangeV, alpn, kex)
	// GetConfigForClient пересобирает конфиг на каждый handshake:
	// ClientCAs (пул доверенных корней для клиентских сертификатов)
	// формируется из актуального состояния хранилища, поэтому после
	// ротации CA сервер принимает сертификаты нового CA без перезапуска.
	config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := baseConfig(rangeV, alpn, kex)
		cfg.GetCertificate = store.GetCertificate
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = store.ClientCAs()
		return cfg, nil
	}

	return config, store, nil
}

// NewClientConfig создаёт клиентский TLS-конфиг с поддержкой ротации
// сертификатов: сертификат и CA перечитываются с диска при каждом
// handshake (через CertStore), а также могут быть обновлены через
// store.ApplyBundle. serverName используется для hostname-проверки
// серверного сертификата (SAN). Возвращает конфиг и хранилище.
// Опционально задаётся диапазон версий TLS (по умолчанию — TLS 1.3).
func NewClientConfig(certFile, keyFile, caFile, serverName string, vr ...VersionRange) (*tls.Config, *CertStore, error) {
	return NewClientConfigALPN(certFile, keyFile, caFile, serverName, nil, vr...)
}

// NewClientConfigALPN — то же, что NewClientConfig, но с ALPN.
func NewClientConfigALPN(certFile, keyFile, caFile, serverName string, alpn []string, vr ...VersionRange) (*tls.Config, *CertStore, error) {
	store, err := NewCertStore(certFile, keyFile, caFile, "")
	if err != nil {
		return nil, nil, err
	}
	return ClientTLSConfigALPN(store, serverName, alpn, vr...), store, nil
}

// NewClientConfigWithOptions — клиентский конфиг с явным способом проверки
// серверного сертификата (pinned/system/файл корней).
func NewClientConfigWithOptions(certFile, keyFile, caFile, serverName string,
	alpn []string, verify ClientVerifyOptions, vr ...VersionRange) (*tls.Config, *CertStore, error) {
	store, err := NewCertStore(certFile, keyFile, caFile, "")
	if err != nil {
		return nil, nil, err
	}
	cfg, err := ClientTLSConfigWithOptions(store, serverName, alpn, verify, vr...)
	if err != nil {
		return nil, nil, err
	}
	return cfg, store, nil
}

// ClientTLSConfig собирает клиентский TLS-конфиг поверх уже созданного
// хранилища. Позволяет пересобрать конфиг после ApplyBundle (например,
// при каждом dial клиента) без повторного чтения файлов.
// serverName — ожидаемое имя сервера для hostname-проверки (SAN).
// Опционально задаётся диапазон версий TLS (по умолчанию — TLS 1.3).
// ALPN не настраивается; используйте ClientTLSConfigALPN.
func ClientTLSConfig(store *CertStore, serverName string, vr ...VersionRange) *tls.Config {
	return ClientTLSConfigALPN(store, serverName, nil, vr...)
}

// ClientVerifyOptions — параметры клиентского TLS: как клиент проверяет
// серверный сертификат и какие механизмы обмена ключами использует.
type ClientVerifyOptions struct {
	// ServerCA: "" — pinned (CA из ca_file, приватный CA проекта);
	// "system" — системные корневые сертификаты; иначе путь к PEM-файлу
	// с корнями (например, ISRG Root X1 для Let's Encrypt).
	ServerCA string
	// KeyExchange: KeyExchangeHybrid (пусто — то же) или
	// KeyExchangeClassical. Значение из конфига проходит ParseKeyExchange.
	KeyExchange KeyExchange
}

// ClientTLSConfigWithOptions собирает клиентский TLS-конфиг с выбранным
// способом проверки серверного сертификата. Клиентский сертификат
// (mTLS) отправляется во всех режимах.
func ClientTLSConfigWithOptions(store *CertStore, serverName string, alpn []string,
	verify ClientVerifyOptions, vr ...VersionRange) (*tls.Config, error) {
	rangeV := VersionRange{}
	if len(vr) > 0 {
		rangeV = vr[0]
	}

	config := baseConfig(rangeV, alpn, verify.KeyExchange)
	config.GetClientCertificate = store.GetClientCertificate
	// Отключаем session resumption: проверка сертификата выполняется на
	// полном handshake (см. комментарий в ClientTLSConfigALPN).
	config.SessionTicketsDisabled = true

	switch mode := strings.TrimSpace(verify.ServerCA); {
	case mode == "":
		applyPinnedVerify(config, store, serverName)
	case strings.EqualFold(mode, "system"):
		// Проверка силами crypto/tls: RootCAs nil → системные корни,
		// ServerName включает проверку hostname/SAN.
		config.ServerName = serverName
	default:
		pool, err := loadCertPool(mode)
		if err != nil {
			return nil, err
		}
		config.RootCAs = pool
		config.ServerName = serverName
	}
	return config, nil
}

// applyPinnedVerify включает pinned-проверку: серверный сертификат должен
// быть подписан CA из хранилища (ca_file), срок действия и hostname
// проверяются вручную (InsecureSkipVerify отключает встроенную проверку).
func applyPinnedVerify(config *tls.Config, store *CertStore, serverName string) {
	config.InsecureSkipVerify = true // проверку выполняем сами — см. VerifyPeerCertificate
	config.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("tls: no server certificate presented")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		ca := store.CA()
		if ca == nil {
			return errors.New("tls: no CA loaded")
		}
		if err := crypto.VerifyCertificate(cert, ca); err != nil {
			return err
		}
		// Проверяем срок действия серверного сертификата.
		now := timeNow()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return errors.New("tls: server certificate expired")
		}
		// Проверяем identity: сертификат должен быть выпущен для
		// ожидаемого сервера (DNSNames либо IPAddresses в SAN).
		if serverName != "" {
			if err := cert.VerifyHostname(serverName); err != nil {
				return fmt.Errorf("tls: server certificate hostname mismatch: %w", err)
			}
		}
		return nil
	}
}

// loadCertPool читает PEM-файл с корневыми сертификатами.
func loadCertPool(path string) (*x509.CertPool, error) {
	pemData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tls: read server_ca %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("tls: no certificates in server_ca %q", path)
	}
	return pool, nil
}

// ClientTLSConfigALPN — то же, что ClientTLSConfig, но с ALPN.
// Проверка серверного сертификата — pinned по ca_file (см.
// ClientTLSConfigWithOptions для публичного сертификата).
func ClientTLSConfigALPN(store *CertStore, serverName string, alpn []string, vr ...VersionRange) *tls.Config {
	rangeV := VersionRange{}
	if len(vr) > 0 {
		rangeV = vr[0]
	}

	config := baseConfig(rangeV, alpn, KeyExchangeHybrid)
	config.GetClientCertificate = store.GetClientCertificate
	// Отключаем session resumption: VerifyPeerCertificate выполняется только
	// при полном handshake, а возобновлённая сессия обходила бы нашу
	// проверку сертификата (G123). Конфиг и так пересобирается на каждый
	// dial, но явное отключение исключает обход даже в пределах одного
	// экземпляра конфига.
	config.SessionTicketsDisabled = true
	applyPinnedVerify(config, store, serverName)
	return config
}

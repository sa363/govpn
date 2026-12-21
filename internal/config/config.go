package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"vpn/pkg/crypto"
)

// Config holds the top-level VPN configuration.
type Config struct {
	Server  *ServerConfig  `yaml:"server,omitempty"`
	Client  *ClientConfig  `yaml:"client,omitempty"`
	TLS     *TLSConfig     `yaml:"tls,omitempty"`
	Tunnel  *TunnelConfig  `yaml:"tunnel,omitempty"`
	Network *NetworkConfig `yaml:"network,omitempty"`
	Logging *LoggingConfig `yaml:"logging,omitempty"`
}

// ServerConfig holds server-specific settings.
type ServerConfig struct {
	ListenAddr string `yaml:"listen_addr"`
	// Transport — режим прослушивания: "tcp", "quic" или "dual"
	// (TCP+UDP на одном порту). Пустое значение означает "dual".
	Transport     string `yaml:"transport,omitempty"`
	CertFile      string `yaml:"cert_file"`
	KeyFile       string `yaml:"key_file"`
	CAFile        string `yaml:"ca_file"`
	ClientCertDir string `yaml:"client_cert_dir,omitempty"`
	MaxClients    int    `yaml:"max_clients,omitempty"`
	DefaultSubnet string `yaml:"default_subnet,omitempty"`
	MTU           int    `yaml:"mtu,omitempty"`
	// CAKeyFile — ключ корневого CA. Требуется для автоматической
	// ротации клиентских сертификатов (cert_push): сервер выпускает
	// новые листовые сертификаты от этого CA и рассылает их клиентам.
	// Если не задан, по умолчанию выводится из ca_file (ca.crt → ca.key).
	CAKeyFile string `yaml:"ca_key_file,omitempty"`
	// CertPush — включить доставку обновлённых сертификатов
	// подключённым клиентам (по управляющим кадрам). Требует ca_key_file.
	// По умолчанию включён, если задан ca_key_file. nil — не задано
	// (применяется значение по умолчанию).
	CertPush *bool `yaml:"cert_push,omitempty"`
	// CertWatchInterval — период проверки изменений файлов сертификатов
	// (server.crt/ca.crt) и сроков их действия. При обнаружении изменений
	// сервер автоматически перевыпускает сертификаты. 0 — авто-ротация
	// отключена (можно запустить вручную по SIGUSR1). По умолчанию — 10 минут.
	CertWatchInterval time.Duration `yaml:"cert_watch_interval,omitempty"`
	// LeafValidity — срок действия серверного листового сертификата,
	// выпускаемого при самопродлении. Пустое значение — 24 часа.
	LeafValidity time.Duration `yaml:"leaf_validity,omitempty"`
	// ClientLeafValidity — срок действия клиентских листовых сертификатов,
	// выпускаемых при продлении (cert_push). Клиент может не подключаться
	// дольше серверного листа (он офлайн), поэтому по умолчанию 30 дней.
	// Не зависит от leaf_validity: тот задаёт срок только серверного листа.
	ClientLeafValidity time.Duration `yaml:"client_leaf_validity,omitempty"`
	// CertAutoRenew — самопродление серверного листа от ca_key_file.
	// false — серверный сертификат обновляет внешний ACME-клиент
	// (публичный сертификат): сервер только перечитывает файлы при
	// изменении. Клиентские листы (cert_push) продолжают продлеваться.
	// nil — значение по умолчанию (true).
	CertAutoRenew *bool `yaml:"cert_auto_renew,omitempty"`
}

// ClientConfig holds client-specific settings.
type ClientConfig struct {
	ServerAddr string `yaml:"server_addr"`
	// ServerAddrs — дополнительные адреса сервера (host:port) в порядке
	// перебора: клиент пробует server_addr, затем элементы списка и
	// подключается к первому доступному. Пусто — только server_addr.
	// Старый бинарь этот ключ игнорирует (конфиг читается без KnownFields).
	ServerAddrs []string `yaml:"server_addrs,omitempty"`
	// Transport — режим соединения: "tcp", "quic" или "auto"
	// (QUIC с автоматическим переключением на TCP). Пустое значение
	// означает "auto".
	Transport  string `yaml:"transport,omitempty"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	CAFile     string `yaml:"ca_file"`
	LocalAddr  string `yaml:"local_addr,omitempty"`
	RemoteAddr string `yaml:"remote_addr,omitempty"`
	MTU        int    `yaml:"mtu,omitempty"`
	// IPFamily — семейство адресов для подключения к серверу:
	// "auto" (по умолчанию), "ipv4" или "ipv6". Нужно, когда один из
	// путей сломан или перехвачен: клиент не будет молча уходить на него,
	// а покажет понятную ошибку.
	IPFamily string `yaml:"ip_family,omitempty"`
}

// TLSConfig holds TLS/mTLS settings.
type TLSConfig struct {
	MinVersion   string   `yaml:"min_version,omitempty"`
	MaxVersion   string   `yaml:"max_version,omitempty"`
	CipherSuites []string `yaml:"cipher_suites,omitempty"`
	CertFile     string   `yaml:"cert_file,omitempty"`
	KeyFile      string   `yaml:"key_file,omitempty"`
	CAFile       string   `yaml:"ca_file,omitempty"`
	ClientAuth   string   `yaml:"client_auth,omitempty"`
	// ALPN — протоколы прикладного уровня (TLS и QUIC). По умолчанию
	// ["h2"]: снаружи handshake выглядит как обычный HTTP/2-клиент.
	// Явный пустой список (`alpn: []`) отключает ALPN.
	ALPN []string `yaml:"alpn,omitempty"`
	// Fingerprint — отпечаток ClientHello (uTLS) для TCP-транспорта:
	// "chrome", "firefox", "safari" или "random". Пусто — стандартный
	// ClientHello Go. Используется только клиентом; с transport: quic
	// несовместим (QUIC Initial всё равно расшифровывается DPI).
	Fingerprint string `yaml:"fingerprint,omitempty"`
	// ServerCA — как клиент проверяет серверный сертификат:
	//   ""        — pinned: CA из ca_file (приватный CA, как раньше);
	//   "system"  — системные корневые сертификаты (публичный сертификат,
	//               например Let's Encrypt);
	//   "/path"   — PEM-файл с корнями для проверки сервера.
	// Клиентский сертификат (mTLS) отправляется во всех режимах.
	ServerCA string `yaml:"server_ca,omitempty"`
	// ServerName — явное имя для проверки серверного сертификата
	// (hostname/SAN). Пусто — берётся hostname того адреса, с которым
	// устанавливается соединение: резервные адреса могут быть под разными
	// именами. Задаётся, когда сертификат выписан на другое имя (например,
	// подключаемся по IP).
	ServerName string `yaml:"server_name,omitempty"`
	// KeyExchange — механизмы обмена ключами: "hybrid" (по умолчанию) —
	// X25519MLKEM768, гибрид ECDHE с ML-KEM по RFC 10024; "classical" —
	// только классические группы, если на пути middlebox не переваривает
	// ClientHello с долей ML-KEM. Действует и для сервера, и для клиента.
	KeyExchange string `yaml:"key_exchange,omitempty"`
}

// DefaultALPN — протоколы ALPN по умолчанию. Снаружи handshake выглядит
// как обычный HTTP/2: DPI не видит «TLS без ALPN» — типичный признак
// самодельного VPN. Отключается явным `tls.alpn: []`.
var DefaultALPN = []string{"h2"}

// ALPNProtos возвращает список ALPN с учётом значения по умолчанию:
// секция tls отсутствует или ключ alpn не задан → DefaultALPN;
// явный пустой список → без ALPN.
func (c *Config) ALPNProtos() []string {
	if c == nil || c.TLS == nil || c.TLS.ALPN == nil {
		return DefaultALPN
	}
	return c.TLS.ALPN
}

// ClientFingerprint возвращает выбранный отпечаток ClientHello (uTLS).
func (c *Config) ClientFingerprint() string {
	if c == nil || c.TLS == nil {
		return ""
	}
	return c.TLS.Fingerprint
}

// ClientServerName возвращает явное имя для проверки серверного
// сертификата (tls.server_name); пусто — имя берётся из адреса, с которым
// устанавливается соединение.
func (c *Config) ClientServerName() string {
	if c == nil || c.TLS == nil {
		return ""
	}
	return strings.TrimSpace(c.TLS.ServerName)
}

// ServerAddresses возвращает адреса сервера в порядке перебора:
// server_addr первым, затем server_addrs. Пустые строки пропускаются,
// дубликаты (без учёта регистра) отбрасываются с сохранением порядка —
// клиент не должен дважды ждать один и тот же недоступный адрес.
func (c *Config) ServerAddresses() []string {
	if c == nil || c.Client == nil {
		return nil
	}

	addrs := make([]string, 0, 1+len(c.Client.ServerAddrs))
	seen := make(map[string]bool, 1+len(c.Client.ServerAddrs))
	for _, addr := range append([]string{c.Client.ServerAddr}, c.Client.ServerAddrs...) {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		key := strings.ToLower(addr)
		if seen[key] {
			continue
		}
		seen[key] = true
		addrs = append(addrs, addr)
	}
	if len(addrs) == 0 {
		return nil
	}
	return addrs
}

// TunnelConfig holds TUN/TAP interface settings.
type TunnelConfig struct {
	Mode       string `yaml:"mode,omitempty"`
	MTU        int    `yaml:"mtu,omitempty"`
	UpScript   string `yaml:"up_script,omitempty"`
	DownScript string `yaml:"down_script,omitempty"`
}

// NetworkConfig holds network routing and NAT settings.
type NetworkConfig struct {
	Subnet       string   `yaml:"subnet,omitempty"`
	Gateway      string   `yaml:"gateway,omitempty"`
	Subnet6      string   `yaml:"subnet6,omitempty"`
	Gateway6     string   `yaml:"gateway6,omitempty"`
	DNSServers   []string `yaml:"dns_servers,omitempty"`
	NAT          bool     `yaml:"nat,omitempty"`
	NATInterface string   `yaml:"nat_interface,omitempty"`
	// FirewallDeny — сети (CIDR), доступ к которым запрещён VPN-клиентам
	// (например, защита внутренних подсетей). Правила FORWARD DROP
	// ставятся до разрешающих. Сети IPv4 применяются к IPv4-подсети,
	// IPv6 — к IPv6-подсети (если задана).
	FirewallDeny []string `yaml:"firewall_deny,omitempty"`
	Routes       []Route  `yaml:"routes,omitempty"`
	// BlockIPv6 — маршрут ::/0 через туннель. Если сервер выдаёт клиенту
	// IPv6-адрес (network.subnet6), маршрут направляет IPv6-трафик в туннель
	// (NAT66 на сервере). Если IPv6 в туннеле нет, маршрут работает как
	// защита от утечки: v6-пакеты уходят в туннель и гасятся на сервере.
	// По умолчанию (nil) включается при полном туннеле (default-маршрут).
	// Явные true/false переопределяют поведение при любых маршрутах.
	BlockIPv6 *bool  `yaml:"block_ipv6,omitempty"`
	PostUp    string `yaml:"post_up,omitempty"`
	PostDown  string `yaml:"post_down,omitempty"`
}

// Route представляет статический маршрут в конфигурации.
type Route struct {
	// Destination — сеть назначения в CIDR (например "10.20.0.0/16").
	Destination string `yaml:"destination"`
	// Gateway — адрес шлюза; пустое значение означает прямой маршрут.
	Gateway string `yaml:"gateway,omitempty"`
}

// UnmarshalYAML поддерживает два формата маршрута:
//
//	# краткая форма — прямой маршрут через туннель
//	routes:
//	  - "10.20.0.0/16"
//
//	# полная форма — с опциональным шлюзом
//	routes:
//	  - destination: "10.20.0.0/16"
//	    gateway: "10.0.0.1"
func (r *Route) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		// Краткая форма: строка — сеть назначения.
		if node.Tag != "!!str" {
			return fmt.Errorf("route must be a string (\"10.0.0.0/8\") or a mapping {destination, gateway}, got %s", node.ShortTag())
		}
		r.Destination = node.Value
		return nil
	case yaml.MappingNode:
		// Полная форма: destination + опциональный gateway.
		// Отдельный тип без UnmarshalYAML избегает рекурсии.
		type plain Route
		var raw plain
		if err := node.Decode(&raw); err != nil {
			return fmt.Errorf("route: %w", err)
		}
		*r = Route(raw)
		return nil
	default:
		return fmt.Errorf("route must be a string (\"10.0.0.0/8\") or a mapping {destination, gateway}, got %s", node.ShortTag())
	}
}

// LoggingConfig holds logging settings.
type LoggingConfig struct {
	Level  string `yaml:"level,omitempty"`
	Format string `yaml:"format,omitempty"`
	Output string `yaml:"output,omitempty"`
}

// defaultCertWatchInterval — период автоматической проверки файлов
// сертификатов по умолчанию. Много меньше срока листовых сертификатов
// (24ч), поэтому ротация успевает произойти до истечения срока.
const defaultCertWatchInterval = 10 * time.Minute

// CertPushEnabled возвращает, включена ли рассылка обновлённых
// сертификатов клиентам. По умолчанию включена, если задан ca_key_file.
func (sc *ServerConfig) CertPushEnabled() bool {
	if sc.CertPush != nil {
		return *sc.CertPush
	}
	return sc.CAKeyFile != ""
}

// CertAutoRenewEnabled возвращает, включено ли самопродление серверного
// листа. По умолчанию включено; false — серверный сертификат обновляет
// внешний ACME-клиент (cert_push клиентских листов не затрагивается).
func (sc *ServerConfig) CertAutoRenewEnabled() bool {
	if sc.CertAutoRenew != nil {
		return *sc.CertAutoRenew
	}
	return true
}

// ServerCA возвращает способ проверки серверного сертификата клиентом
// ("" — pinned по ca_file, "system" — системные корни, иначе путь к PEM).
func (c *Config) ServerCA() string {
	if c == nil || c.TLS == nil {
		return ""
	}
	return c.TLS.ServerCA
}

// TLSKeyExchange возвращает значение tls.key_exchange ("" — не задано:
// гибридный обмен). Сервер и клиент разбирают его через
// vtls.ParseKeyExchange.
func (c *Config) TLSKeyExchange() string {
	if c == nil || c.TLS == nil {
		return ""
	}
	return c.TLS.KeyExchange
}

// defaultCAKeyPath выводит путь к ключу CA из пути к сертификату CA:
// "certs/ca.crt" → "certs/ca.key".
func defaultCAKeyPath(caFile string) string {
	ext := filepath.Ext(caFile)
	if ext == "" {
		return caFile + ".key"
	}
	return caFile[:len(caFile)-len(ext)] + ".key"
}

// applyDefaults заполняет значения по умолчанию для автоматической
// ротации сертификатов, чтобы листовые сертификаты (24ч) обновлялись
// до истечения срока без ручной настройки.
func (sc *ServerConfig) applyDefaults() {
	if sc.CertWatchInterval <= 0 {
		sc.CertWatchInterval = defaultCertWatchInterval
	}
	if sc.CAKeyFile == "" && sc.CAFile != "" {
		sc.CAKeyFile = defaultCAKeyPath(sc.CAFile)
	}
	if sc.ClientLeafValidity <= 0 {
		sc.ClientLeafValidity = crypto.DefaultClientLeafValidity
	}
}

// Load reads a YAML configuration file and returns a Config.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	if cfg.Server == nil && cfg.Client == nil {
		return nil, errors.New("config must define either server or client section")
	}

	if cfg.Server != nil {
		cfg.Server.applyDefaults()
	}

	return &cfg, nil
}

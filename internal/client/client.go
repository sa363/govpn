package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vpn/internal/config"
	"vpn/internal/protocol"
	vtls "vpn/internal/tls"
	"vpn/internal/transport"
	"vpn/internal/tunnel"
)

// keepAliveInterval — период отправки keep-alive кадров.
const keepAliveInterval = 10 * time.Second

// keepAliveTimeout — таймаут, после которого соединение считается мёртвым.
const keepAliveTimeout = 30 * time.Second

// packetPool — пул буферов IP-пакетов, передаваемых из TUN в sendLoop.
// Буфер возвращается в пул после отправки кадра (или отбрасывания),
// что устраняет аллокацию копии на каждый исходящий пакет.
// Пул хранит дескрипторы []byte (не указатели на стековые переменные),
// чтобы переиспользуемые массивы были эксклюзивны у одного владельца.
var packetPool = sync.Pool{
	New: func() any {
		return make([]byte, 0, 65535) // максимальный IP-пакет (wire limit)
	},
}

// Options содержит параметры VPN-клиента.
type Options struct {
	// ServerAddr — адрес сервера вида "host:port".
	ServerAddr string
	// MTU — максимальный размер кадра.
	MTU int
	// LocalAddr — локальный адрес с маской, например "10.0.0.2/24".
	LocalAddr string
	// RemoteAddr — адрес шлюза (адрес TUN-интерфейса сервера).
	RemoteAddr string
	// Routes — маршруты через туннель; если пусто,
	// добавляется маршрут по умолчанию через RemoteAddr.
	Routes []tunnel.Route
	// DNS — DNS-серверы для клиента (применяются через post_up хук).
	DNS []string
	// ReconnectInterval — пауза между попытками переподключения.
	ReconnectInterval time.Duration
	// Transport — режим соединения: "tcp", "quic" или "auto"
	// (QUIC-first с автоматическим переключением на TCP при ошибке
	// установления соединения). Пустое значение означает "auto".
	Transport string
	// DialTimeout — таймаут установления соединения (QUIC-dial и TCP-dial).
	// Для режима auto ограничивает ожидание QUIC перед fallback на TCP.
	DialTimeout time.Duration
	// PostUp — команда, выполняемая после настройки TUN-интерфейса.
	PostUp string
	// BlockIPv6 — маршрут ::/0 через туннель. По умолчанию включается при
	// полном туннеле (default-маршрут); явный network.block_ipv6 в конфиге
	// переопределяет поведение. Если сервер выдал IPv6-адрес и туннель
	// полный, маршрут добавляется независимо от флага: IPv6-трафик должен
	// идти через VPN (NAT66 на сервере), а не мимо него.
	BlockIPv6 bool
	// FullTunnel — маршруты содержат 0.0.0.0/0 (весь IPv4-трафик через VPN).
	// Используется, чтобы направить IPv6 в туннель, когда сервер выдал
	// IPv6-адрес.
	FullTunnel bool
	// ALPN — протоколы прикладного уровня (tls.alpn). Пусто — без ALPN.
	ALPN []string
	// Fingerprint — отпечаток ClientHello uTLS для TCP-транспорта
	// ("chrome", "firefox", "safari", "random"). Пусто — обычный Go.
	// В режиме auto QUIC пробуется первым, а отпечаток применяется к
	// TCP-fallback (QUIC Initial всё равно виден DPI).
	Fingerprint string
	// ServerCA — способ проверки серверного сертификата: "" — pinned по
	// ca_file, "system" — системные корни, иначе путь к PEM.
	ServerCA string
	// IPFamily — "auto" (по умолчанию), "ipv4" или "ipv6": какое семейство
	// адресов использовать для подключения к серверу.
	IPFamily string
	// TUNFactory — опциональная фабрика TUN-устройства. Если задана,
	// используется вместо создания реального TUN-интерфейса
	// (полезно для тестов и эмуляции).
	TUNFactory func() (tunnel.Tunnel, error)
	// CertStore — опциональное хранилище сертификатов с поддержкой
	// hot-reload. Если задано, клиент:
	//   - пересобирает TLS-конфиг при каждом dial (применяет обновления);
	//   - принимает обновления сертификатов по управляющим кадрам
	//     (cert_push с сервера) и атомарно применяет их.
	// Без него клиент работает со статическим tlsConfig.
	CertStore *vtls.CertStore
	// NetworkOps — опциональная подмена операций с адресами и маршрутами
	// интерфейса. Нужна тестам (интеграционные тесты не должны трогать
	// реальные netsh/netlink) и нестандартным платформам. nil — используются
	// штатные реализации из пакета tunnel.
	NetworkOps *NetworkOps
}

// NetworkOps — набор операций с сетевой конфигурацией интерфейса,
// которые клиент выполняет при получении адресов и при паузе.
type NetworkOps struct {
	// SetAddr назначает IPv4-адрес ("ip/mask") интерфейсу.
	SetAddr func(name, addr string) error
	// SetAddr6 назначает IPv6-адрес ("ip/prefix") интерфейсу.
	SetAddr6 func(name, addr string) error
	// ReapplyRoutes восстанавливает маршруты интерфейса после смены адреса.
	ReapplyRoutes func(name string, cfg *tunnel.InterfaceConfig) error
	// RemoveRoutes снимает маршруты интерфейса (пауза).
	RemoveRoutes func(name string, cfg *tunnel.InterfaceConfig) error
}

// Client устанавливает VPN-соединение и передаёт IP-пакеты
// между TUN-интерфейсом и сервером.
type Client struct {
	tlsConfig *tls.Config
	opts      Options
	log       *slog.Logger

	tunnel tunnel.Tunnel
	mu     sync.Mutex
	conn   *protocol.ProtocolConn

	// certIter — порядковый номер последнего применённого обновления
	// сертификатов. Защищает от повторного применения устаревшего кадра;
	// хранится на клиенте, а не глобально, чтобы независимые клиенты
	// в одном процессе (тесты) не блокировали друг другу обновления.
	certIter atomic.Uint64

	// packets — канал пакетов из TUN. Заполняется одной долгоживущей
	// горутиной на весь Run (см. tunnelReader) и дрейнится sendLoop
	// текущего соединения. Отдельный канал (а не прямая передача
	// TUN→соединение) нужен, чтобы горутина чтения TUN не «прилипала»
	// к закрытому соединению: иначе после переподключения она перехватывала
	// первый пакет из TUN и выбрасывала его (pc.Done() уже закрыт).
	packets       chan []byte
	tunnelReadErr chan error

	// Управление из tray (через IPC): пауза разрывает текущее соединение
	// и останавливает переподключение до команды возобновления.
	paused   bool
	resumeCh chan struct{} // закрывается при возобновлении; не nil только во время паузы

	// Снимок состояния для status-запроса tray.
	connectedAt   time.Time
	lastTransport string
	lastErr       error

	// assignedIP — адрес, назначенный сервером (MsgAssignIP). Пока пуст,
	// эффективным адресом считается local_addr из конфига; после получения
	// — выданный сервером. ifaceAddr — адрес, фактически установленный на
	// TUN-интерфейсе (изначально конфиг-адрес; после применения выданного
	// — выданный). setIfaceAddr переустанавливает адрес интерфейса;
	// зависимость инжектируется для тестируемости.
	//
	// assignedIP6/ifaceAddr6 — то же для IPv6: адрес выдаётся сервером,
	// когда в туннеле включён IPv6 (network.subnet6).
	assignedIP    string
	ifaceAddr     string
	assignedIP6   string
	ifaceAddr6    string
	setIfaceAddr  func(name, addr string) error
	setIfaceAddr6 func(name, addr string) error

	// serverHost — IPv4-адрес VPN-сервера (endpoint), вычисленный в setupTUN
	// и используемый при восстановлении маршрутов интерфейса.
	serverHost string

	// reapplyRoutes восстанавливает маршруты интерфейса после смены адреса
	// (applyAssignedIP): на Windows netsh set address пересоздаёт
	// конфигурацию IPv4 интерфейса и сносит его статические маршруты
	// (включая default-маршрут через туннель), поэтому их нужно применить
	// заново. На Linux — no-op. Зависимость инжектируется для тестируемости.
	reapplyRoutes func(name string, cfg *tunnel.InterfaceConfig) error

	// removeRoutes снимает маршруты интерфейса при паузе (tray
	// «disconnect»): default через туннель, блокировку IPv6 и host-маршрут
	// к серверу. Иначе после разрыва соединения трафик продолжал бы уходить
	// в закрытый туннель и сеть была бы заблокирована. Зависимость
	// инжектируется для тестируемости.
	removeRoutes func(name string, cfg *tunnel.InterfaceConfig) error

	// routesDown — маршруты интерфейса сняты из-за паузы и должны быть
	// восстановлены перед следующим установлением соединения.
	routesDown bool
}

// StatusSnapshot — состояние клиента для управляющего процесса (tray).
type StatusSnapshot struct {
	// Connected — установлено ли VPN-соединение.
	Connected bool
	// Paused — клиент приостановлен (соединение разорвано по команде tray).
	Paused bool
	// Transport — транспорт последнего соединения ("tcp"/"quic").
	Transport string
	// Server — адрес сервера.
	Server string
	// Since — время установления текущего соединения.
	Since time.Time
	// LastError — текст последней ошибки соединения (пусто, если нет).
	LastError string
}

// New создаёт VPN-клиент. Все зависимости передаются явно.
func New(tlsConfig *tls.Config, opts Options, log *slog.Logger) (*Client, error) {
	if tlsConfig == nil {
		return nil, errors.New("client: TLS config is nil")
	}
	if opts.ServerAddr == "" {
		return nil, errors.New("client: server address is required")
	}
	if opts.LocalAddr == "" {
		return nil, errors.New("client: local address is required")
	}
	if opts.RemoteAddr == "" {
		return nil, errors.New("client: remote address is required")
	}
	if !validTransport(opts.Transport) {
		return nil, fmt.Errorf("client: unknown transport %q (want tcp, quic or auto)", opts.Transport)
	}
	if opts.Fingerprint != "" {
		if opts.Transport == "quic" {
			return nil, errors.New("client: tls.fingerprint is not supported with transport: quic")
		}
		if _, err := transport.ClientHelloID(opts.Fingerprint); err != nil {
			return nil, err
		}
	}
	if opts.IPFamily != "" && !validIPFamily(opts.IPFamily) {
		return nil, fmt.Errorf("client: unknown ip_family %q (want auto, ipv4 or ipv6)", opts.IPFamily)
	}
	if log == nil {
		log = slog.Default()
	}

	c := &Client{
		tlsConfig:     tlsConfig,
		opts:          opts,
		log:           log,
		setIfaceAddr:  tunnel.SetInterfaceAddress,
		setIfaceAddr6: tunnel.SetInterfaceAddress6,
		reapplyRoutes: tunnel.ReapplyRoutes,
		removeRoutes:  tunnel.RemoveRoutes,
	}
	if ops := opts.NetworkOps; ops != nil {
		if ops.SetAddr != nil {
			c.setIfaceAddr = ops.SetAddr
		}
		if ops.SetAddr6 != nil {
			c.setIfaceAddr6 = ops.SetAddr6
		}
		if ops.ReapplyRoutes != nil {
			c.reapplyRoutes = ops.ReapplyRoutes
		}
		if ops.RemoveRoutes != nil {
			c.removeRoutes = ops.RemoveRoutes
		}
	}
	return c, nil
}

// OptionsFromConfig строит параметры клиента из конфигурации.
func OptionsFromConfig(cfg *config.Config) (Options, error) {
	var opts Options

	if cfg.Client == nil {
		return opts, errors.New("config must define a client section")
	}

	opts.ServerAddr = cfg.Client.ServerAddr
	if opts.ServerAddr == "" {
		return opts, errors.New("server_addr is required")
	}

	opts.MTU = cfg.Client.MTU
	if opts.MTU <= 0 {
		opts.MTU = 1400
	}

	if cfg.Client.LocalAddr == "" {
		return opts, errors.New("local_addr is required")
	}
	if cfg.Network == nil || cfg.Network.Subnet == "" {
		return opts, errors.New("network.subnet is required")
	}

	subnet, err := parseSubnet(cfg.Network.Subnet)
	if err != nil {
		return opts, err
	}
	ones, _ := subnet.Mask.Size()
	opts.LocalAddr = fmt.Sprintf("%s/%d", cfg.Client.LocalAddr, ones)

	opts.RemoteAddr = cfg.Client.RemoteAddr
	if opts.RemoteAddr == "" {
		opts.RemoteAddr = cfg.Network.Gateway
	}
	if opts.RemoteAddr == "" {
		return opts, errors.New("remote_addr (or network.gateway) is required")
	}

	// По умолчанию — полный туннель: весь трафик через шлюз.
	// Различие nil и пустого списка: отсутствие ключа `routes` в конфигурации
	// даёт полный туннель; явный `routes: []` означает "никаких маршрутов"
	// (полезно, когда маршрутизацией занимается внешний инструмент).
	if cfg.Network.Routes == nil {
		opts.Routes = []tunnel.Route{
			{Destination: "0.0.0.0/0", Gateway: opts.RemoteAddr},
		}
	} else {
		opts.Routes = make([]tunnel.Route, 0, len(cfg.Network.Routes))
		for _, r := range cfg.Network.Routes {
			opts.Routes = append(opts.Routes, tunnel.Route{
				Destination: r.Destination,
				Gateway:     r.Gateway,
			})
		}
	}

	opts.DNS = cfg.Network.DNSServers
	opts.PostUp = cfg.Network.PostUp

	// Защита от утечки IPv6: по умолчанию активна при полном туннеле
	// (если сервер не выдаёт IPv6, v6-трафик иначе уходил бы мимо VPN);
	// явный block_ipv6 переопределяет поведение при любых маршрутах.
	opts.FullTunnel = hasDefaultRoute(opts.Routes)
	opts.BlockIPv6 = opts.FullTunnel
	if cfg.Network.BlockIPv6 != nil {
		opts.BlockIPv6 = *cfg.Network.BlockIPv6
	}

	opts.ReconnectInterval = 5 * time.Second

	opts.Transport = cfg.Client.Transport
	if opts.Transport == "" {
		opts.Transport = "auto"
	}
	opts.DialTimeout = 10 * time.Second

	opts.IPFamily = strings.ToLower(strings.TrimSpace(cfg.Client.IPFamily))
	if opts.IPFamily == "" {
		opts.IPFamily = "auto"
	}
	if !validIPFamily(opts.IPFamily) {
		return opts, fmt.Errorf("client: unknown ip_family %q (want auto, ipv4 or ipv6)", cfg.Client.IPFamily)
	}

	// Маскировка TLS: ALPN (по умолчанию h2) и отпечаток ClientHello.
	opts.ALPN = cfg.ALPNProtos()
	opts.ServerCA = strings.TrimSpace(cfg.ServerCA())
	opts.Fingerprint = strings.ToLower(strings.TrimSpace(cfg.ClientFingerprint()))
	if opts.Fingerprint != "" {
		if opts.Transport == "quic" {
			return opts, errors.New("tls.fingerprint несовместим с transport: quic (QUIC Initial расшифровывается DPI)")
		}
		if _, err := transport.ClientHelloID(opts.Fingerprint); err != nil {
			return opts, err
		}
	}

	return opts, nil
}

// validTransport проверяет допустимый режим транспорта клиента.
func validTransport(t string) bool {
	switch t {
	case "tcp", "quic", "auto":
		return true
	}
	return false
}

// validIPFamily проверяет допустимое значение client.ip_family.
func validIPFamily(f string) bool {
	switch f {
	case "auto", "ipv4", "ipv6":
		return true
	}
	return false
}

// dialAddrForFamily возвращает адрес для подключения с учётом ip_family:
// "auto" — без изменений (DNS + Happy Eyeballs), иначе хост разрешается и
// берётся адрес нужного семейства. TLS ServerName при этом остаётся
// исходным (домен из server_addr), поэтому проверка сертификата не ломается.
func dialAddrForFamily(addr, family string) (string, error) {
	if family == "" || family == "auto" {
		return addr, nil
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("client: parse server address %q: %w", addr, err)
	}
	wantV6 := family == "ipv6"

	if ip := net.ParseIP(host); ip != nil {
		if (ip.To4() == nil) != wantV6 {
			return "", fmt.Errorf("client: server address %s does not match ip_family %s", addr, family)
		}
		return addr, nil
	}

	ips, err := net.LookupIP(host)
	if err != nil {
		return "", fmt.Errorf("client: resolve %s: %w", host, err)
	}
	for _, ip := range ips {
		if (ip.To4() == nil) == wantV6 {
			return net.JoinHostPort(ip.String(), port), nil
		}
	}
	return "", fmt.Errorf("client: no %s addresses for %s", family, host)
}

// Run запускает клиент и блокируется до остановки контекста.
// При потере соединения автоматически переподключается.
func (c *Client) Run(ctx context.Context) error {
	tun, err := c.setupTUN()
	if err != nil {
		return err
	}
	c.tunnel = tun
	defer c.tunnel.Close()

	// Интерфейс настроен на конфиг-адрес; при получении MsgAssignIP
	// адрес будет переустановлен на выданный сервером.
	c.mu.Lock()
	c.ifaceAddr = c.opts.LocalAddr
	c.mu.Unlock()

	// Долгоживущий читатель TUN: пакеты кладутся в канал, из которого
	// sendLoop текущего соединения берёт их. Живёт весь Run и завершается
	// только при закрытии TUN (не зависит от соединений).
	c.packets = make(chan []byte, 64)
	c.tunnelReadErr = make(chan error, 1)
	go c.tunnelReader()

	if c.opts.PostUp != "" {
		if err := c.runHook(c.opts.PostUp); err != nil {
			c.log.Warn("post_up hook failed", "error", err)
		}
		c.log.Info("post_up hook executed")
	}
	if len(c.opts.DNS) > 0 {
		c.log.Info("DNS servers (apply via post_up hook)", "servers", c.opts.DNS)
	}

	// Закрываем текущее соединение при отмене контекста,
	// чтобы блокирующие циклы чтения завершились.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			c.mu.Lock()
			if c.conn != nil {
				_ = c.conn.Close()
			}
			c.mu.Unlock()
		case <-stop:
		}
	}()

	retry := c.opts.ReconnectInterval
	if retry <= 0 {
		retry = 5 * time.Second
	}

	for {
		// При паузе (команда tray «disconnect») не подключаемся и не
		// переподключаемся: ждём возобновления. Проверка в начале каждой
		// итерации закрывает «окно» между соединениями — иначе пауза,
		// запрошенная во время retry-таймера, не остановила бы уже
		// запланированное переподключение (фантомное подключение при паузе).
		if c.waitPaused(ctx) {
			return nil
		}

		// Маршруты могли быть сняты при паузе — восстанавливаем их перед
		// установлением соединения, иначе трафик в туннель не пойдёт.
		c.restoreRoutesIfNeeded()

		err := c.runOnce(ctx)
		if err == nil {
			return nil
		}
		c.log.Warn("connection lost", "error", err)

		c.mu.Lock()
		c.lastErr = err
		paused, resume := c.paused, c.resumeCh
		c.mu.Unlock()

		// При паузе (команда tray «disconnect») не переподключаемся:
		// ждём возобновления, а не retry-таймер.
		if paused {
			if resume == nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-resume:
				continue
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(retry):
		}
	}
}

// waitPaused ожидает окончания паузы (tray «connect»), если клиент
// приостановлен. Возвращает true, если контекст отменён (или клиент
// остановлен командой tray «disconnect» навсегда — resumeCh равен nil).
func (c *Client) waitPaused(ctx context.Context) bool {
	c.mu.Lock()
	paused, resume := c.paused, c.resumeCh
	c.mu.Unlock()

	if !paused {
		return false
	}
	if resume == nil {
		return true
	}
	select {
	case <-ctx.Done():
		return true
	case <-resume:
		return false
	}
}

// restoreRoutesIfNeeded восстанавливает маршруты туннеля после паузы,
// если они были сняты (SetPaused(true)). Вызывается перед каждым
// установлением соединения; идемпотентна на уровне флага.
func (c *Client) restoreRoutesIfNeeded() {
	c.mu.Lock()
	if !c.routesDown {
		c.mu.Unlock()
		return
	}
	tun := c.tunnel
	cfg := c.interfaceConfig(c.ifaceAddr, c.ifaceAddr6)
	c.mu.Unlock()

	if tun == nil {
		return
	}
	if err := c.reapplyRoutes(tun.Name(), cfg); err != nil {
		c.log.Warn("restore routes after pause failed", "error", err)
		// Не сбрасываем routesDown: следующая итерация попробует снова.
		return
	}
	c.mu.Lock()
	c.routesDown = false
	c.mu.Unlock()
}

// Status возвращает снимок текущего состояния клиента для tray.
func (c *Client) Status() StatusSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()

	s := StatusSnapshot{
		Connected: c.conn != nil,
		Paused:    c.paused,
		Transport: c.lastTransport,
		Server:    c.opts.ServerAddr,
		Since:     c.connectedAt,
	}
	if c.lastErr != nil {
		s.LastError = c.lastErr.Error()
	}
	return s
}

// SetPaused приостанавливает (paused=true) или возобновляет (false)
// VPN-соединение по команде tray. При паузе текущее соединение
// разрывается, маршруты туннеля снимаются (трафик идёт напрямую, а не в
// закрытый туннель), и клиент перестаёт переподключаться; при
// возобновлении маршруты восстанавливаются (restoreRoutesIfNeeded) и
// соединение немедленно устанавливается заново.
func (c *Client) SetPaused(paused bool) {
	c.mu.Lock()
	if c.paused == paused {
		c.mu.Unlock()
		return
	}
	c.paused = paused

	if paused {
		// Разрываем текущее соединение: runOnce завершится с ошибкой,
		// а цикл Run увидит paused и остановится ждать resumeCh.
		if c.conn != nil {
			_ = c.conn.Close()
		}
		c.resumeCh = make(chan struct{})
		// Маршруты снимаются вне мьютекса (netsh/ip могут занимать
		// десятки миллисекунд — Status-запросы tray не должны ждать);
		// флаг выставляем под мьютексом для видимости в Run.
		c.routesDown = c.tunnel != nil
		tun := c.tunnel
		cfg := c.interfaceConfig(c.ifaceAddr, c.ifaceAddr6)
		c.mu.Unlock()

		if tun != nil {
			if err := c.removeRoutes(tun.Name(), cfg); err != nil {
				c.log.Warn("remove routes on pause failed", "error", err)
			}
		}
		return
	}

	// Возобновление.
	if c.resumeCh != nil {
		close(c.resumeCh)
		c.resumeCh = nil
	}
	c.mu.Unlock()
}

// Close закрывает текущее VPN-соединение.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// runOnce устанавливает соединение и передаёт пакеты до разрыва.
// Возвращает nil при нормальном завершении, иначе — ошибку соединения.
func (c *Client) runOnce(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return nil
	default:
	}

	rawConn, transportName, err := c.dial(ctx)
	if err != nil {
		return err
	}

	// Новое соединение — новая нумерация отправлений сервера (она
	// начинается заново после его перезапуска): сбрасываем прежний iter,
	// иначе первый cert_update после рестарта сервера был бы отброшен
	// как устаревший.
	c.certIter.Store(0)

	pc := protocol.NewProtocolConn(rawConn, protocol.ProtocolOptions{
		EnableCompression: true,
		KeepAliveInterval: keepAliveInterval,
		KeepAliveTimeout:  keepAliveTimeout,
		OnControl:         c.onControl,
	})

	// Регистрируем закрытие сразу: при ошибке hello-кадра иначе утекает fd.
	defer func() {
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
		_ = pc.Close()
	}()

	// Hello-кадр: для QUIC открывает поток на стороне сервера
	// (AcceptStream завершается только после первого STREAM-фрейма).
	if err := pc.SendKeepAlive(); err != nil {
		return fmt.Errorf("send hello: %w", err)
	}

	c.mu.Lock()
	c.conn = pc
	c.connectedAt = time.Now()
	c.lastTransport = transportName
	c.lastErr = nil
	c.mu.Unlock()

	c.log.Info("connected", "server", c.opts.ServerAddr, "transport", transportName)

	stopKeepAlive, err := pc.StartKeepAliveLoop()
	if err == nil {
		defer stopKeepAlive()
	}

	// sendLoop завершится после закрытия pc.
	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		if err := c.sendLoop(pc); err != nil {
			c.log.Warn("send loop stopped", "error", err)
		}
	}()

	// Блокирующий цикл: сервер → TUN.
	recvErr := c.receiveLoop(pc)

	// Разрываем соединение, чтобы sendLoop тоже завершился.
	_ = pc.Close()
	<-sendDone

	return recvErr
}

// dial устанавливает транспортное соединение согласно opts.Transport:
//   - "tcp"  — TLS-over-TCP;
//   - "quic" — QUIC поверх UDP;
//   - "auto" — QUIC-first; при ошибке установления соединения
//     автоматически переключается на TCP.
//
// Возвращает соединение и имя использованного транспорта.
func (c *Client) dial(ctx context.Context) (net.Conn, string, error) {
	timeout := c.opts.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	// При наличии хранилища пересобираем конфиг на каждый dial:
	// после обновления сертификатов (ApplyBundle) новое соединение
	// сразу использует свежие сертификаты и CA.
	tlsConfig := c.tlsConfig
	if c.opts.CertStore != nil {
		cfg, err := vtls.ClientTLSConfigWithOptions(c.opts.CertStore, serverHost(c.opts.ServerAddr),
			c.opts.ALPN, vtls.ClientVerifyOptions{ServerCA: c.opts.ServerCA})
		if err != nil {
			return nil, "", err
		}
		tlsConfig = cfg
	}

	// tls.fingerprint (uTLS) применяется только к TCP-диалу: QUIC Initial
	// всё равно расшифровывается DPI. В auto QUIC пробуется первым,
	// отпечаток используется при fallback на TCP.
	useFingerprint := c.opts.Fingerprint != ""

	// ip_family: явно выбранное семейство адресов. Нужно, когда один из
	// путей сломан/перехвачен (например, IPv4 до сервера не проходит):
	// клиент не будет молча уходить на него с непонятной ошибкой.
	dialAddr := c.opts.ServerAddr
	if c.opts.IPFamily != "" && c.opts.IPFamily != "auto" {
		var derr error
		dialAddr, derr = dialAddrForFamily(c.opts.ServerAddr, c.opts.IPFamily)
		if derr != nil {
			return nil, "", derr
		}
	}

	dialTCP := func() (net.Conn, error) {
		if useFingerprint {
			return transport.DialTCPFingerprint(dialAddr, tlsConfig, timeout, c.opts.Fingerprint)
		}
		return transport.DialTCP(dialAddr, tlsConfig, timeout)
	}

	switch c.opts.Transport {
	case "quic":
		conn, err := transport.DialQUIC(ctx, dialAddr, tlsConfig, timeout)
		if err != nil {
			return nil, "", fmt.Errorf("quic dial %s: %w", c.opts.ServerAddr, err)
		}
		return conn, "quic", nil

	case "tcp":
		conn, err := dialTCP()
		if err != nil {
			return nil, "", fmt.Errorf("tcp dial %s: %w", c.opts.ServerAddr, err)
		}
		return conn, "tcp", nil

	default: // "auto": QUIC-first, TCP-fallback.
		// tls.fingerprint (uTLS) относится только к TCP: QUIC Initial всё
		// равно расшифровывается DPI, поэтому отпечаток там бесполезен, но
		// и отказываться от QUIC в auto не нужно — fallback пойдёт с
		// браузерным ClientHello.
		conn, err := transport.DialQUIC(ctx, dialAddr, tlsConfig, timeout)
		if err == nil {
			return conn, "quic", nil
		}
		if useFingerprint {
			c.log.Info("QUIC dial failed, falling back to TCP with uTLS fingerprint",
				"fingerprint", c.opts.Fingerprint, "error", err)
		} else {
			c.log.Warn("QUIC dial failed, falling back to TCP", "error", err)
		}
		conn, err = dialTCP()
		if err != nil {
			return nil, "", fmt.Errorf("dial %s: %w", c.opts.ServerAddr, err)
		}
		return conn, "tcp", nil
	}
}

// effectiveLocalIP возвращает адрес клиента внутри VPN-подсети: адрес,
// назначенный сервером (MsgAssignIP), если он получен, иначе local_addr
// из конфига. Используется анти-спуфинг проверками sendLoop/receiveLoop:
// сервер проверяет source исходящих пакетов и адресует входящие именно
// на назначенный адрес, поэтому сверка с конфиг-адресом ломала бы трафик
// при выдаче другого адреса из пула.
func (c *Client) effectiveLocalIP() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.assignedIP != "" {
		return c.assignedIP
	}
	return localIP(c.opts.LocalAddr)
}

// expectedAddrFor возвращает адрес клиента, соответствующий версии пакета:
// для IPv6 — выданный сервером IPv6-адрес (пусто, если IPv6 в туннеле нет),
// для IPv4 — выданный или конфиг-адрес. Используется анти-спуфингом:
// сервер выдаёт клиенту оба адреса и ожидает source из их числа.
func (c *Client) expectedAddrFor(pkt []byte) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if pktVersion(pkt) == 6 {
		return c.assignedIP6
	}
	if c.assignedIP != "" {
		return c.assignedIP
	}
	return localIP(c.opts.LocalAddr)
}

// tunnelReader читает IP-пакеты из TUN и кладёт их в c.packets.
// Запускается один раз на Run и живёт всё время работы клиента:
// не зависит от соединений, поэтому переподключение не приводит
// к «зависанию» горутины чтения на закрытом соединении.
func (c *Client) tunnelReader() {
	buf := make([]byte, c.opts.MTU)
	for {
		n, err := c.tunnel.Read(buf)
		if err != nil {
			c.tunnelReadErr <- err
			return
		}
		// Копия из переиспользуемого buf в буфер из пула (устраняет
		// аллокацию на каждый пакет; буфер возвращается в пул в sendLoop).
		pkt := packetPool.Get().([]byte)[:0]
		pkt = append(pkt, buf[:n]...)
		select {
		case c.packets <- pkt:
		case <-c.tunnelReadErr:
			packetPool.Put(pkt)
			return
		}
	}
}

// sendLoop берёт IP-пакеты из общего канала c.packets и отправляет
// их на сервер через текущее соединение. Завершается при закрытии pc.
func (c *Client) sendLoop(pc *protocol.ProtocolConn) error {
	for {
		select {
		case pkt := <-c.packets:
			if c.log.Enabled(context.Background(), slog.LevelDebug) {
				c.log.Debug("tun->server", "len", len(pkt), "ver", pktVersion(pkt), "src", ipSrc(pkt), "dst", ipDst(pkt))
			}
			// Анти-спуфинг: исходящий пакет должен исходить от локального
			// адреса клиента (IPv4 или выданного IPv6), иначе он
			// отбрасывается. Служебные source (link-local, ::, multicast) —
			// это NDP/RS/DAD, сгенерированные ядром на самом TUN; они не
			// принадлежат клиенту и в туннель не идут.
			src := ipSrc(pkt)
			if ignorablePacketSource(src) {
				if c.log.Enabled(context.Background(), slog.LevelDebug) {
					c.log.Debug("dropping interface-local packet", "src", src, "ver", pktVersion(pkt))
				}
				packetPool.Put(pkt)
				continue
			}
			expected := c.expectedAddrFor(pkt)
			if expected == "" || !srcMatches(pkt, expected) {
				c.log.Warn("dropping packet with spoofed source",
					"src", src, "expected", expected)
				packetPool.Put(pkt)
				continue
			}
			if err := pc.WriteIPPacket(pkt); err != nil {
				packetPool.Put(pkt)
				return err
			}
			packetPool.Put(pkt)
		case err := <-c.tunnelReadErr:
			return err
		case <-pc.Done():
			return nil
		}
	}
}

// receiveLoop читает IP-пакеты с сервера и записывает их в TUN.
func (c *Client) receiveLoop(pc *protocol.ProtocolConn) error {
	for {
		packet, err := pc.ReadIPPacket()
		if err != nil {
			return err
		}
		if c.log.Enabled(context.Background(), slog.LevelDebug) {
			c.log.Debug("server->tun", "len", len(packet), "ver", pktVersion(packet), "src", ipSrc(packet), "dst", ipDst(packet))
		}
		// Анти-спуфинг: входящий пакет должен быть адресован локальному
		// адресу клиента (IPv4 или выданному IPv6), иначе он отбрасывается.
		expected := c.expectedAddrFor(packet)
		if expected == "" || !dstMatches(packet, expected) {
			c.log.Warn("dropping packet addressed to another host",
				"dst", ipDst(packet), "expected", expected)
			continue
		}
		if _, err := c.tunnel.Write(packet); err != nil {
			return fmt.Errorf("tun write: %w", err)
		}
	}
}

// pktVersion возвращает версию IP-пакета (4, 6 или 0 для нераспознанного).
func pktVersion(pkt []byte) int {
	if len(pkt) < 1 {
		return 0
	}
	return int(pkt[0] >> 4)
}

// ipSrc извлекает адрес источника из IP-пакета.
func ipSrc(pkt []byte) string {
	switch pktVersion(pkt) {
	case 4:
		if len(pkt) < 20 {
			return ""
		}
		return net.IP(pkt[12:16]).String()
	case 6:
		if len(pkt) < 40 {
			return ""
		}
		return net.IP(pkt[8:24]).String()
	}
	return ""
}

// ipDst извлекает адрес назначения из IP-пакета.
func ipDst(pkt []byte) string {
	switch pktVersion(pkt) {
	case 4:
		if len(pkt) < 20 {
			return ""
		}
		return net.IP(pkt[16:20]).String()
	case 6:
		if len(pkt) < 40 {
			return ""
		}
		return net.IP(pkt[24:40]).String()
	}
	return ""
}

// srcMatches возвращает true, если адрес источника IP-пакета совпадает
// с ожидаемым адресом. Пакеты с пустым или нераспознанным источником
// не пропускаются — их происхождение неизвестно.
func srcMatches(pkt []byte, expected string) bool {
	src := ipSrc(pkt)
	return src != "" && src == expected
}

// ignorablePacketSource сообщает, что source пакета — служебный адрес
// (link-local, unspecified или multicast). Такие пакеты ядро генерирует
// само на TUN-интерфейсе (NDP, router solicitation, DAD); к трафику
// клиента они не относятся и в туннель не отправляются.
func ignorablePacketSource(src string) bool {
	ip := net.ParseIP(src)
	if ip == nil {
		return false
	}
	return ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()
}

// dstMatches возвращает true, если адрес назначения IP-пакета совпадает
// с ожидаемым адресом. Пакеты с пустым или нераспознанным адресатом
// не пропускаются.
func dstMatches(pkt []byte, expected string) bool {
	dst := ipDst(pkt)
	return dst != "" && dst == expected
}

// localIP возвращает IP-адрес без сетевого префикса:
// из "10.0.0.2/24" → "10.0.0.2", из "fd00::2" → "fd00::2".
func localIP(addr string) string {
	host, _, ok := strings.Cut(addr, "/")
	if ok {
		return host
	}
	return addr
}

// serverHost извлекает hostname/IP из адреса сервера "host:port".
// Используется для hostname-проверки серверного сертификата (SAN).
func serverHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return host
	}
	return addr
}

// setupTUN создаёт TUN-интерфейс и настраивает адрес, MTU и маршруты.
func (c *Client) setupTUN() (tunnel.Tunnel, error) {
	if c.opts.TUNFactory != nil {
		return c.opts.TUNFactory()
	}

	tun, err := tunnel.NewTUN(c.opts.MTU)
	if err != nil {
		return nil, fmt.Errorf("create TUN: %w", err)
	}

	// Адрес VPN-сервера исключается из туннеля хост-маршрутом через
	// физический шлюз. Без этого default-маршрут через туннель «съедает»
	// трафик к самому серверу и соединение падает (route loop).
	serverHost, err := resolveServerHost(c.opts.ServerAddr)
	if err != nil {
		c.log.Warn("cannot exclude server addr from tunnel; connection may break",
			"server", c.opts.ServerAddr, "error", err)
	}
	// Сохраняем для восстановления маршрутов после смены адреса
	// (ReapplyRoutes при MsgAssignIP).
	c.serverHost = serverHost

	if err := tunnel.ConfigureInterface(tun.Name(), c.interfaceConfig(c.opts.LocalAddr, "")); err != nil {
		_ = tun.Close()
		return nil, fmt.Errorf("configure TUN: %w", err)
	}

	c.log.Info("TUN interface configured",
		"device", tun.Name(),
		"address", c.opts.LocalAddr,
		"mtu", c.opts.MTU,
		"routes", len(c.opts.Routes))

	return tun, nil
}

// runHook — платформозависимая реализация в hook_unix.go / hook_windows.go.

// interfaceConfig собирает конфигурацию интерфейса для начальной настройки
// и повторного применения маршрутов после смены адреса (ReapplyRoutes при
// MsgAssignIP). Адреса — выданные сервером (пустые, если ещё не выданы);
// маршруты, блокировка IPv6 и host-маршрут к серверу — из конфигурации
// клиента. Если сервер выдал IPv6-адрес и туннель полный, маршрут ::/0
// через туннель включается независимо от block_ipv6: IPv6-трафик должен
// идти через VPN, а не мимо него.
func (c *Client) interfaceConfig(addr, addr6 string) *tunnel.InterfaceConfig {
	cfg := &tunnel.InterfaceConfig{
		Address:    addr,
		Address6:   addr6,
		MTU:        c.opts.MTU,
		Routes:     c.opts.Routes,
		ServerHost: c.serverHost,
		BlockIPv6:  c.opts.BlockIPv6,
	}
	if addr6 != "" && c.opts.FullTunnel {
		cfg.BlockIPv6 = true
	}
	return cfg
}

// resolveServerHost возвращает IP-адрес VPN-сервера для исключения из
// туннеля. Принимает "host:port" или голый адрес; hostname разрешается
// через DNS (предпочтение IPv4, иначе IPv6). Поддерживаются оба семейства:
// при IPv6-транспорте и маршруте ::/0 в туннель хост-маршрут /128
// обязателен, иначе соединение с сервером уйдёт в туннель (route loop).
func resolveServerHost(addr string) (string, error) {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", fmt.Errorf("resolve server host %q: %w", host, err)
	}
	var v6 string
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
		if v6 == "" {
			if v := ip.To16(); v != nil {
				v6 = v.String()
			}
		}
	}
	if v6 != "" {
		return v6, nil
	}
	return "", fmt.Errorf("resolve server host %q: no IP addresses", host)
}

// hasDefaultRoute возвращает true, если маршруты содержат маршрут
// по умолчанию (полный туннель).
func hasDefaultRoute(routes []tunnel.Route) bool {
	for _, r := range routes {
		if r.Destination == "0.0.0.0/0" {
			return true
		}
	}
	return false
}

// parseSubnet разбирает CIDR-подсеть.
func parseSubnet(s string) (*net.IPNet, error) {
	_, subnet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("parse subnet %q: %w", s, err)
	}
	return subnet, nil
}

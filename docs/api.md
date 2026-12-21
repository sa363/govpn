# API документация

Обзор публичного API пакетов проекта. Полные сигнатуры и описания —
в исходном коде и через `go doc ./internal/<pkg>`.

## Содержание

- [Пакет `internal/tunnel`](#пакет-internaltunnel)
- [Пакет `internal/protocol`](#пакет-internalprotocol)
- [Пакет `internal/router`](#пакет-internalrouter)
- [Пакет `internal/auth`](#пакет-internalauth)
- [Пакет `internal/tls`](#пакет-internaltls)
- [Пакет `internal/server`](#пакет-internalserver)
- [Пакет `internal/client`](#пакет-internalclient)
- [Пакет `internal/ipc`](#пакет-internalipc)
- [Пакет `internal/winsvc`](#пакет-internalwinsvc)
- [Пакет `internal/config`](#пакет-internalconfig)
- [Пакет `pkg/logger`](#пакет-pkglogger)

## Пакет `internal/tunnel`

Работа с TUN-устройством, настройка интерфейса, NAT и firewall.

### Интерфейс `Tunnel`

```go
type Tunnel interface {
    Read(p []byte) (int, error)  // пакеты «ядро → приложение»
    Write(p []byte) (int, error) // пакеты «приложение → ядро»
    Close() error
    Name() string
    MTU() int
}
```

Реализация `TUN` открывает `/dev/net/tun` (флаги `IFF_TUN|IFF_NO_PI`).
Интерфейс позволяет подменять устройство в тестах (см. `mockTUN` в
`internal/integration`).

### Устройство

```go
func NewTUN(name string, mtu int) (*TUN, error)
func ConfigureInterface(name string, config *InterfaceConfig) error
func SetInterfaceAddress(name, addr string) error // замена IPv4-адреса интерфейса
func ReapplyRoutes(name string, config *InterfaceConfig) error // восстановление маршрутов после смены адреса
func RemoveRoutes(name string, config *InterfaceConfig) error  // снятие маршрутов при паузе
func DefaultInterface() (string, error) // интерфейс маршрута по умолчанию

func (t *TUN) IsClosed() bool
```

`InterfaceConfig` — параметры настройки адреса/MTU интерфейса.

`SetInterfaceAddress` применяется после получения адреса от сервера
(`MsgAssignIP`), когда он отличается от конфиг-адреса. `ReapplyRoutes`
обязательно вызывается после неё на Windows: `netsh set address
source=static` пересоздаёт конфигурацию IPv4 интерфейса и сносит его
статические маршруты (включая default через туннель); на Linux смена
адреса через netlink маршруты не затрагивает, `ReapplyRoutes` — no-op.

`RemoveRoutes` снимает маршруты туннельной конфигурации (туннельные
маршруты, блокировку IPv6, host-маршруты ко всем серверам) при паузе по
команде tray «disconnect»: после разрыва соединения маршруты через туннель
иначе блокировали бы сеть. Идемпотентна — отсутствующие маршруты не
считаются ошибкой. При возобновлении маршруты восстанавливаются
`ReapplyRoutes`.

`InterfaceConfig.ServerHosts []string` — IP-адреса всех серверов клиента
(резервные адреса тоже): на каждый создаётся host-маршрут `/32`/`/128`
через физический интерфейс. Исключать только основной адрес нельзя — при
переключении на резервный его трафик уйдёт в туннель (route loop).

### NAT

```go
func EnableNAT(subnetCIDR, iface string) error  // ip_forward + MASQUERADE + FORWARD ACCEPT
func DisableNAT(subnetCIDR, iface string) error // удаление правил
```

`iface` пустой → автоопределение через `DefaultInterface`. Идемпотентно.

### Firewall

```go
func ConfigureFirewall(subnetCIDR string, denied []string) error
func DisableFirewall(subnetCIDR string, denied []string) error
func NormalizeCIDRs(cidrs []string) ([]string, error) // валидация, нормализация, дедупликация
```

`ConfigureFirewall` включает `ip_forward`, вставляет `FORWARD DROP` для
каждой сети из `denied` (в начало цепочки, до разрешающих правил) и
добавляет `FORWARD ACCEPT` для всей VPN-подсети.

### Ошибки

```go
var ErrTUNClosed, ErrTUNInvalidMTU, ErrTUNInvalidName, ErrTUNNoSuchDevice error
type ErrTUNCreateFailed, ErrTUNConfigureFailed, ErrTUNReadFailed,
     ErrTUNWriteFailed, ErrTUNCloseFailed struct{ ... }
```

## Пакет `internal/protocol`

Frame-протокол поверх TCP/TLS.

### Константы и функции

```go
const FrameHeaderSize = 8
const CompressionThreshold = 64
const FlagCompressed = 0x01
const FlagKeepAlive   = 0x04
const FlagControl     = 0x08 // управляющий кадр (не IP-пакет)

func ShouldCompress(data []byte) bool
func Compress(data []byte) ([]byte, error)          // LZ4 (аллоцирует буфер)
func Decompress(data []byte) ([]byte, error)        // размер определяется по потоку
func CompressInto(data, dst []byte) ([]byte, error) // LZ4 в предоставленный буфер (без аллокации)
func DecompressInto(data, dst []byte) ([]byte, error)
```

### Управляющие сообщения

```go
const (
    MsgCertUpdate byte = 0x01 // новые сертификаты от сервера
    MsgCertAck    byte = 0x02 // подтверждение клиента
    MsgReconnect  byte = 0x03 // команда переподключиться
    MsgAssignIP   byte = 0x04 // назначенный клиенту IP (пул сервера)
)

type CertUpdateBody struct {
    Iter uint64 // порядковый номер обновления (защита от устаревших кадров)
    CA   []byte // PEM нового CA
    Cert []byte // PEM нового листового сертификата клиента
    Key  []byte // PEM ключа клиента (mode 0600)
}

type AssignIPBody struct {
    IP   string // назначенный адрес, например "10.0.0.2"
    Mask int    // длина префикса подсети, например 24
}

func NewControlFrame(msgType byte, body []byte) *Frame
func ControlType(f *Frame) (msgType byte, body []byte, ok bool)
func MarshalCertUpdate(b *CertUpdateBody) ([]byte, error)
func UnmarshalCertUpdate(data []byte) (*CertUpdateBody, error)
func MarshalAssignIP(b *AssignIPBody) ([]byte, error) // валидирует IP и 0≤mask≤32
func UnmarshalAssignIP(data []byte) (*AssignIPBody, error)
```

### Соединение

```go
type ProtocolOptions struct {
    KeepAliveInterval time.Duration
    KeepAliveTimeout  time.Duration
    EnableCompression bool
    OnControl         func(msgType byte, body []byte) error // nil — control-кадры пропускаются
}

func NewProtocolConn(conn net.Conn, opts ProtocolOptions) *ProtocolConn

func (p *ProtocolConn) ReadIPPacket() ([]byte, error)
func (p *ProtocolConn) WriteIPPacket(packet []byte) error
func (p *ProtocolConn) SetReadDeadline(t time.Time) error
func (p *ProtocolConn) SetWriteDeadline(t time.Time) error
func (p *ProtocolConn) SetDeadline(t time.Time) error
func (p *ProtocolConn) Close() error
func (p *ProtocolConn) Done() <-chan struct{} // закрывается в Close
func (p *ProtocolConn) IsClosed() bool
func (p *ProtocolConn) KeepAlive() *KeepAlive
func (p *ProtocolConn) SendKeepAlive() error // немедленная отправка hello/keep-alive кадра (обязательна для QUIC)
```

`ReadIPPacket` пропускает keep-alive кадры и диспетчеризует управляющие
кадры (`FlagControl`) в `OnControl`, никогда не возвращая их как
IP-пакеты.

Потокобезопасен: раздельные `readMu`/`writeMu`.

### Фреймы

```go
type Header struct{ ... }      // 8 байт: длина, флаги, id
type Frame struct{ Header; Payload []byte }
type KeepAlive struct{ ... }
```

Конфиденциальность и целостность обеспечивает транспорт (TLS 1.3 / QUIC);
кадры протокола поверх него не шифруются дополнительно.

## Пакет `internal/router`

Маршрутизация между клиентами VPN.

```go
var ErrNoRoute = errors.New("router: no client for destination")

type PacketWriter interface{ WriteIPPacket(packet []byte) error }
type Client struct {
    ID          string      // CN сертификата
    IP          net.IP
    Subnet      *net.IPNet
    Writer      PacketWriter
    ConnectedAt time.Time
}

func NewRouter(subnet *net.IPNet) *Router
func (r *Router) Register(c *Client) error // ошибка при занятом IP
func (r *Router) Unregister(ip net.IP)
func (r *Router) Lookup(ip net.IP) (*Client, bool)
func (r *Router) Route(packet []byte) error // ErrNoRoute если адресат не найден
func (r *Router) ClientCount() int
```

## Пакет `internal/auth`

Аутентификация и назначение адресов.

```go
var ErrPoolExhausted = errors.New("auth: no free addresses in pool")

type User struct {
    ID          string    // CN сертификата
    IP          net.IP
    Subnet      *net.IPNet
    ConnectedAt time.Time
}

type Authenticator interface {
    Authenticate(cert *x509.Certificate) (*User, error)
}

func NewCertAuthenticator(caFile, crlFile string, subnet *net.IPNet,
    gateway net.IP) (*CertAuthenticator, error)

type IPPool struct{ ... }
func NewIPPool(subnet *net.IPNet, gateway net.IP) *IPPool
func (p *IPPool) Acquire() (net.IP, error) // networkIP+1, минус gateway/broadcast
func (p *IPPool) Release(ip net.IP)
```

## Пакет `internal/tls`

TLS-конфигурации, CRL и хранилище сертификатов с hot-reload.

```go
// Статические конфиги (без ротации).
func NewServerTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error)
func NewClientTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error)

// Динамические конфиги с поддержкой ротации.
// Диапазон версий TLS (min/max) задаётся опционально; по умолчанию — строго TLS 1.3.
func NewServerConfig(certFile, keyFile, caFile, crlFile string, vr ...VersionRange) (*tls.Config, *CertStore, error)
func NewClientConfig(certFile, keyFile, caFile, serverName string, vr ...VersionRange) (*tls.Config, *CertStore, error)
func ClientTLSConfig(store *CertStore, serverName string, vr ...VersionRange) *tls.Config

type VersionRange struct{ Min, Max uint16 }          // 0 — значение по умолчанию (TLS 1.3)
func ParseTLSVersion(s string) (uint16, error)       // "1.0"–"1.3" (или "TLS1.x"); "" → 0
func ParseVersionRange(minStr, maxStr string) (VersionRange, error) // валидация непустого диапазона

// Обмен ключами (tls.key_exchange).
type KeyExchange string
const (
    KeyExchangeHybrid    KeyExchange = "hybrid"    // X25519MLKEM768 (RFC 10024) + классика; по умолчанию
    KeyExchangeClassical KeyExchange = "classical" // только классические группы, без ML-KEM
)
func ParseKeyExchange(s string, vr VersionRange) (KeyExchange, error) // "" → hybrid; неизвестное — ошибка

// Конфиги с ALPN и режимом обмена ключами.
func NewServerConfigALPN(certFile, keyFile, caFile, crlFile string, alpn []string, kex KeyExchange, vr ...VersionRange) (*tls.Config, *CertStore, error)
type ClientVerifyOptions struct {
    ServerCA    string      // "" pinned | "system" | путь к PEM
    KeyExchange KeyExchange // "" → KeyExchangeHybrid
}
func NewClientConfigWithOptions(certFile, keyFile, caFile, serverName string, alpn []string, verify ClientVerifyOptions, vr ...VersionRange) (*tls.Config, *CertStore, error)
func ClientTLSConfigWithOptions(store *CertStore, serverName string, alpn []string, verify ClientVerifyOptions, vr ...VersionRange) (*tls.Config, error)

type CertStore struct{ ... }
func NewCertStore(certFile, keyFile, caFile, crlFile string) (*CertStore, error)
func (s *CertStore) Reload() error                          // перечитать всё с диска
func (s *CertStore) RefreshIfChanged() (bool, error)        // перечитать, если mtime изменился
func (s *CertStore) ApplyBundle(caPEM, certPEM, keyPEM []byte) error // атомарная запись (temp+fsync+rename), ключ 0600
func (s *CertStore) ApplyLeaf(certPEM, keyPEM []byte) error         // перевыпуск своего листа (CA не меняется)
func (s *CertStore) LeafCertificate() *x509.Certificate            // разобранный лист (NotAfter для самопродления)
func (s *CertStore) GetCertificate(...) (*tls.Certificate, error)    // текущий leaf+key
func (s *CertStore) GetClientCertificate(...) (*tls.Certificate, error)
func (s *CertStore) CA() *x509.Certificate
func (s *CertStore) CAPEM() []byte
func (s *CertStore) CRL() *CRL

type CRL struct{ ... }
type RevokedCertificate struct{ ... }
func SaveCRL(crl *CRL, path string) error
func IsRevoked(crl *CRL, serial *big.Int) bool
func Revoke(crl *CRL, serial *big.Int)
```

`NewServerConfig` использует `GetConfigForClient` (конфиг пересобирается на
каждый handshake), а `ClientTLSConfig` — `VerifyPeerCertificate` по
текущему CA хранилища: после смены `ca.crt` обе стороны доверяют новому CA
без перезапуска.

Набор групп обмена ключами (`CurvePreferences`) каждый конфиг задаёт явно:
`hybrid` — `X25519MLKEM768, X25519, P-256`, `classical` — `X25519, P-256`.
Порядок списка `crypto/tls` игнорирует. Сборщики без параметра `kex`
(`NewServerConfig`, `ClientTLSConfig`, статические) используют `hybrid`.

## Пакет `internal/server`

VPN-сервер.

```go
type Server struct{ ... }

func New(cfg *config.ServerConfig, tlsConfig *tls.Config, tun tunnel.Tunnel,
    auth auth.Authenticator, router *router.Router, log *slog.Logger) (*Server, error)
func (s *Server) Start() error
func (s *Server) Close() error
func (s *Server) Addr() net.Addr // адрес listener (полезен при ListenAddr ":0")

// Ротация сертификатов.
func (s *Server) SetCertStore(store *vtls.CertStore) // до Start()
func (s *Server) ReloadCerts() error // перечитать server.crt/ca.crt/CRL (store + auth), без рассылки
func (s *Server) Rotate() error      // ReloadCerts + (при cert_push) рассылка листов клиентам
func (s *Server) PushCerts() error // перечитать CA, выпустить листы и разослать MsgCertUpdate + MsgReconnect
```

- `ReloadCerts` — ротация **серверного** сертификата/CA: работает без
  `cert_push` и `ca_key_file` (достаточно `SetCertStore`).
- `Rotate` — единая точка входа ротации: всегда `ReloadCerts`, и если
  `cfg.CertPush` + `cfg.CAKeyFile` — дополнительно рассылает клиентам
  листовые (`PushCerts` без требования к конфигу).
- `PushCerts` требует `cfg.CAKeyFile != ""` и `cfg.CertPush`.
- Автоматическая ротация — через `watchCerts` (запускается в `Start`,
  если `cfg.CertWatchInterval > 0` и установлен store; работает без
  `cert_push`): смена файлов по mtime плюс **самопродление по сроку** —
  серверный лист и листы подключённых клиентов перевыпускаются, когда до
  истечения остаётся треть соответствующего срока (`leaf_validity` /
  `client_leaf_validity`). Новому клиенту с почти
  истёкшим листом сервер выдаёт новый сразу при подключении. Ручная
  ротация — `ReloadCerts()`/`Rotate()` или `SIGUSR1` (в `cmd/server`).

## Пакет `internal/client`

VPN-клиент.

```go
type Options struct {
    ServerAddr        string          // первичный "host:port"; используется, если ServerAddrs пуст
    ServerAddrs       []string        // все адреса в порядке перебора; пусто → [ServerAddr]
    MTU               int
    LocalAddr         string          // "10.0.0.2/24" (запрос: сервер выдаёт адрес)
    RemoteAddr        string          // адрес шлюза (TUN сервера)
    Transport         string          // "tcp" | "quic" | "auto" (по умолчанию "auto")
    DialTimeout       time.Duration   // таймаут установления QUIC перед fallback (по умолчанию 10s)
    Routes            []tunnel.Route  // пусто → маршрут по умолчанию через RemoteAddr
    DNS               []string        // DNS-серверы (через post_up)
    ReconnectInterval time.Duration
    PostUp            string
    BlockIPv6         bool            // false → IPv6-трафик идёт мимо VPN
    ALPN              []string        // tls.alpn
    Fingerprint       string          // uTLS ClientHello (только TCP)
    ServerCA          string          // "" pinned | "system" | путь к PEM
    KeyExchange       string          // tls.key_exchange: "" | "hybrid" | "classical"
    ServerName        string          // tls.server_name; пусто → hostname адреса
    IPFamily          string          // "auto" | "ipv4" | "ipv6"
    StartPaused       bool            // старт в ожидании: Run не подключается и не создаёт TUN
    TUNFactory        func() (tunnel.Tunnel, error) // опционально, для тестов
    NetworkOps        *NetworkOps     // опционально: подмена SetAddr/ReapplyRoutes/RemoveRoutes
    CertStore         *vtls.CertStore // опционально: hot-reload + приём cert_push
}

func OptionsFromConfig(cfg *config.Config) (Options, error)
func New(tlsConfig *tls.Config, opts Options, log *slog.Logger) (*Client, error)
func (c *Client) Run(ctx context.Context) error
func (c *Client) Status() StatusSnapshot // снимок состояния для tray
func (c *Client) SetPaused(paused bool)  // пауза/возобновление соединения

type StatusSnapshot struct {
    Connected bool      // установлено ли VPN-соединение
    Paused    bool      // соединение приостановлено командой tray
    Transport string    // транспорт последнего соединения
    Server    string    // адрес сервера
    Since     time.Time // время установления соединения
    LastError string    // текст последней ошибки
}
```

`Options.StartPaused` — старт в режиме ожидания: `Run` не устанавливает
соединение и не создаёт TUN, пока не вызван `SetPaused(false)`. Ошибка
создания TUN в этом режиме не завершает `Run`: клиент возвращается в
ожидание, ошибка попадает в `Status().LastError`, следующая команда
connect повторяет попытку. В консольном режиме (без `StartPaused`) ошибка
TUN, как и раньше, завершает `Run` с ошибкой.

TUN создаётся лениво — при первом подключении (`ensureTUN`), а не при
старте процесса: в ожидании не должно быть ни адаптера, ни маршрутов
(настройка интерфейса сразу добавляет и default-маршрут через туннель).
Читатель TUN и хук `post_up` стартуют вместе с адаптером.

`Options.ServerAddrs` — перебор адресов: при каждом подключении клиент
пробует их по порядку (внутри адреса — транспорт: для `auto` QUIC, затем
TCP) и останавливается на первом доступном; если недоступны все, ошибка
перечисляет каждый адрес. Имя для проверки сертификата — `ServerName`, а если
пусто — hostname текущего адреса: TLS-конфиг пересобирается на каждый адрес
при наличии `CertStore` (в `cmd/client` он есть всегда). `Status().Server`
показывает фактически используемый адрес, а до первого подключения —
первичный. Все адреса исключаются из туннеля (см. `ServerHosts`).

При наличии `CertStore` TLS-конфиг пересобирается на каждый `dial`, а
`onControl` принимает `MsgCertUpdate` (валидация + атомарное применение
через `ApplyBundle` + `MsgCertAck`) и `MsgReconnect` (переподключение
с новыми сертификатами).

`MsgAssignIP` (всегда, независимо от `CertStore`) сообщает адрес,
назначенный клиенту пулом сервера. Клиент применяет его как фактический
адрес TUN-интерфейса (`tunnel.SetInterfaceAddress`, если отличается от
`LocalAddr`), затем восстанавливает маршруты интерфейса
(`tunnel.ReapplyRoutes`: на Windows netsh set address сносит статические
маршруты, включая default через туннель; на Linux — no-op) и использует
выданный адрес в анти-спуфинг проверках `sendLoop`/`receiveLoop`:
`local_addr` из конфига — лишь запрос, реальный адрес определяет сервер.

`Status()`/`SetPaused()` — интерфейс управления из tray через IPC
(`-ipc` у `cmd/client`): пауза разрывает соединение, снимает маршруты
туннеля (`tunnel.RemoveRoutes` — трафик не уходит в закрытый туннель)
и останавливает переподключение; возобновление восстанавливает маршруты
(`tunnel.ReapplyRoutes`) и переустанавливает соединение немедленно.
Цикл `Run` проверяет состояние паузы в начале каждой итерации — пауза,
запрошенная во время retry-таймера, не приводит к «фантомному»
подключению.

### Отложенная инициализация: `Lazy`

```go
func NewLazy(ctx context.Context, init func(context.Context) (*Client, error), log *slog.Logger) *Lazy
func (l *Lazy) Connect() error            // при первом вызове: init + SetPaused(false)
func (l *Lazy) Disconnect()               // SetPaused(true); до init — no-op
func (l *Lazy) Status() StatusSnapshot    // до init: paused + LastError ошибки init
```

Служба Windows создаёт клиента так: установщик кладёт только образцы
конфига и сертификатов, поэтому клиент (чтение конфига, TLS) создаётся при
первой команде connect. Ошибка инициализации возвращается команде и
сохраняется в `Status().LastError`; следующая команда повторяет попытку.
После успешной инициализации конфиг считается прочитанным (замена — после
перезапуска процесса). `init` обязан создавать клиента с
`Options.StartPaused: true`: `Run` стартует из `Connect`, и ошибка TUN не
должна его завершать.

## Пакет `internal/ipc`

JSON-lines протокол управления демоном из tray: named pipe (Windows)
или unix socket (Linux). Трафик только локальный, доступ ограничен
текущим пользователем (SDDL / права 0700).

```go
type Request  struct { ID int64; Cmd string }        // команда
type Status   struct { Connected, Paused bool; Transport, Server, Since, LastError string }
type Response struct { ID int64; Ok bool; Error string; Status *Status }

const ( CmdStatus = "status"; CmdConnect = "connect"; CmdDisconnect = "disconnect"; CmdShutdown = "shutdown" )

func DefaultSocketPath() (string, error) // \\.\pipe\vpn-client / ~/.vpn/vpn-client.sock
func Listen(path string) (net.Listener, error) // ACL текущего пользователя
func ListenService(path string) (net.Listener, error) // Windows: ACL службы (ServiceSDDL)
func Dial(ctx context.Context, path string) (net.Conn, error)

// Windows: полный доступ SYSTEM и администраторам, чтение и запись —
// интерактивным пользователям (S-1-5-4). Нужен службе: под LocalSystem
// ACL текущего пользователя ограничивал бы канал SYSTEM и администраторами,
// а командует ей vpn-tray обычного пользователя.
const ServiceSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"

func NewServer(ln net.Listener, h Handler, log *slog.Logger) *Server
func (s *Server) Start()          // accept-loop в фоне
func (s *Server) Close()          // закрывает listener и активные соединения

func NewClient(conn net.Conn) *Client
func (c *Client) Do(ctx context.Context, cmd string) (Response, error) // команда по ID
func (c *Client) Close() error
```

Максимальный кадр — 64 КБ, таймаут одного запроса — 10 с. Команда
`shutdown` в режиме службы отклоняется обработчиком `cmd/client`
(службу останавливает только SCM). Подробнее: `docs/tray.md`.

## Пакет `internal/winsvc`

Windows-only: запуск клиента как службы и её состояние для tray.

```go
const Name = "govpn-client" // имя службы (его же использует MSI-установщик)

var ErrNotUnderSCM error

func Run(run func(ctx context.Context, ready func()) error, log *slog.Logger) error
func Installed() (bool, error)
func State() (svc.State, error)
```

`Run` блокируется до остановки службы: `svc.Handler` переводит её
StartPending → Running после `ready()` (IPC слушается) и по Stop/Shutdown
отменяет ctx, дожидается `run` и отчитывается SCM. Ошибка `run` до `ready`
— код `exitInitFailed`, после — `exitRunFailed` (SCM применит настройки
восстановления). Вне SCM возвращается `ErrNotUnderSCM` — запуск
`vpn-client service` из консоли без побочных эффектов.

`Installed`/`State` открывают SCM напрямую с минимальными правами
(`SC_MANAGER_CONNECT` + `SERVICE_QUERY_STATUS`), а не через
`svc/mgr` (тот запрашивает полный доступ, который есть только у
администратора): состояние службы должен видеть обычный tray.

## Пакет `internal/transport`

Абстракция транспорта: TCP (TLS 1.3) и QUIC (UDP) поверх mTLS.

```go
type Accepted struct {
    Conn net.Conn            // поток: tls.Conn (TCP) или *StreamConn (QUIC)
    TLS  *tls.ConnectionState // состояние mTLS (для QUIC — из handshake)
}

type Listener interface {
    Accept() (Accepted, error)
    Addr() net.Addr
    Close() error
}

func ListenTCP(addr string, tlsConfig *tls.Config) (Listener, error)
func ListenQUIC(addr string, tlsConfig *tls.Config) (Listener, error)
func DialTCP(addr string, tlsConfig *tls.Config, timeout time.Duration) (net.Conn, error)
func DialQUIC(ctx context.Context, addr string, tlsConfig *tls.Config, timeout time.Duration) (net.Conn, error)
func DialTCPFingerprint(addr string, tlsConfig *tls.Config, timeout time.Duration, fingerprint string) (net.Conn, error) // ClientHello браузера (uTLS): chrome | firefox | safari | random
func NegotiatedGroup(conn net.Conn) (tls.CurveID, bool) // согласованный обмен ключами — для лога
```

Для QUIC сервер видит поток только после первого STREAM-фрейма: вызывающий
код обязан сразу после `DialQUIC` отправить кадр (например,
`ProtocolConn.SendKeepAlive`), иначе `AcceptStream` на сервере заблокирован.

`DialTCPFingerprint` берёт обмен ключами из `tlsConfig.CurvePreferences`: в
`hybrid` пресет используется как есть (chrome шлёт долю X25519MLKEM768, у
firefox и safari пресеты старые — без неё), в `classical` постквантовые
группы убираются из пресета. Для `random` веса пресета подобраны так, чтобы
ClientHello всегда содержал TLS 1.3 и не заявлял ML-KEM без key share. После
handshake проверяется `tlsConfig.MinVersion`: uTLS подменяет его минимумом
пресета.

## Пакет `internal/config`

Типы конфигурации и разбор YAML.

```go
type Config struct{ ... } // корень: tls, server/client, tun, network, logging
type ServerConfig struct{
    ListenAddr string; Transport string; MaxClients int; MTU int
    CAKeyFile string          // ca_key_file: ключ CA для выпуска листовых при ротации
    CertPush bool             // cert_push: рассылка новых сертификатов клиентам
    CertWatchInterval time.Duration // cert_watch_interval: авто-продление (0 — выкл, вручную через SIGUSR1)
    LeafValidity time.Duration      // leaf_validity: срок серверного листа при продлении (0 — 24ч)
    ClientLeafValidity time.Duration // client_leaf_validity: срок клиентского листа (0 — 30 дней)
    ...
}
type ClientConfig struct {
    ServerAddr  string   // первичный адрес
    ServerAddrs []string // резервные адреса в порядке перебора (server_addrs)
    Transport   string
    DialTimeout time.Duration
    MTU         int
    ...
}
func (c *Config) ServerAddresses() []string // server_addr + server_addrs: trim, пропуск пустых, дедуп
func (c *Config) ClientServerName() string  // tls.server_name ("" — имя из адреса)
func (c *Config) TLSKeyExchange() string    // tls.key_exchange ("" — hybrid)
type NetworkConfig struct {
    Subnet, Gateway string
    DNSServers      []string
    NAT             bool
    NATInterface    string
    FirewallDeny    []string
    Routes          []Route
    PostUp, PostDown string
}
type Route struct{ Dest, Gateway string }
type TLSConfig, TunnelConfig, LoggingConfig struct{ ... }

func Load(path string) (*Config, error) // разбор YAML-файла
```

Семантика `network.routes`: `nil` (ключ отсутствует) → маршрут по умолчанию
через VPN; явный `routes: []` → без маршрутов.

## Пакет `pkg/logger`

Логгер на `log/slog` и файл лога с ротацией по размеру (для службы
Windows: при «подключён, но сервер недоступен» клиент пишет предупреждение
каждые несколько секунд, без ротации файл рос бы неограниченно).

```go
func New(levelStr, formatStr string, output io.Writer) *slog.Logger
func MustNew(levelStr, formatStr string, output io.Writer) *slog.Logger

func NewRotatingFile(path string, maxBytes int64) (*RotatingFile, error)
func (r *RotatingFile) Write(p []byte) (int, error) // io.Writer
func (r *RotatingFile) Close() error
```

`NewRotatingFile` при превышении порога переименовывает текущий файл в
`<path>.1` (предыдущий архив заменяется) и продолжает запись в новый;
неположительный `maxBytes` отключает ротацию. Каталог файла создаётся
автоматически. Служба использует `%ProgramData%\govpn\log\vpn-client.log`,
порог — 10 МБ.

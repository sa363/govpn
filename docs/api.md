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
- [Пакет `internal/config`](#пакет-internalconfig)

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
маршруты, блокировку IPv6, host-маршрут к серверу) при паузе по команде
tray «disconnect»: после разрыва соединения маршруты через туннель иначе
блокировали бы сеть. Идемпотентна — отсутствующие маршруты не считаются
ошибкой. При возобновлении маршруты восстанавливаются `ReapplyRoutes`.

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
    ServerAddr        string          // "host:port"
    TUNDevice         string          // имя TUN-интерфейса
    MTU               int
    LocalAddr         string          // "10.0.0.2/24"
    RemoteAddr        string          // адрес шлюза (TUN сервера)
    Transport         string          // "tcp" | "quic" | "auto" (по умолчанию "auto")
    DialTimeout       time.Duration   // таймаут установления QUIC перед fallback (по умолчанию 10s)
    Routes            []tunnel.Route  // пусто → маршрут по умолчанию через RemoteAddr
    DNS               []string        // DNS-серверы (через post_up)
    ReconnectInterval time.Duration
    PostUp            string
    TUNFactory        func() (tunnel.Tunnel, error) // опционально, для тестов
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
func Listen(path string) (net.Listener, error) // создаёт канал (платформозависимо)
func Dial(ctx context.Context, path string) (net.Conn, error)

func NewServer(ln net.Listener, h Handler, log *slog.Logger) *Server
func (s *Server) Start()          // accept-loop в фоне
func (s *Server) Close()          // закрывает listener и активные соединения

func NewClient(conn net.Conn) *Client
func (c *Client) Do(ctx context.Context, cmd string) (Response, error) // команда по ID
func (c *Client) Close() error
```

Максимальный кадр — 64 КБ, таймаут одного запроса — 10 с. Подробнее:
`docs/tray.md`.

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
```

Для QUIC сервер видит поток только после первого STREAM-фрейма: вызывающий
код обязан сразу после `DialQUIC` отправить кадр (например,
`ProtocolConn.SendKeepAlive`), иначе `AcceptStream` на сервере заблокирован.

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
type ClientConfig struct{ ServerAddr string; Transport string; DialTimeout time.Duration; MTU int; ... }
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

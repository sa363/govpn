package tunnel

// Tunnel defines the interface for TUN/TAP device operations.
// Реализации платформозависимы: Linux — /dev/net/tun (tun.go),
// Windows — Wintun (tun_windows.go).
type Tunnel interface {
	// Read reads a packet from the tunnel interface into p.
	// Returns the number of bytes read and any error encountered.
	Read(p []byte) (n int, err error)
	// Write writes a packet p to the tunnel interface.
	// Returns the number of bytes written and any error encountered.
	Write(p []byte) (n int, err error)
	// Close closes the tunnel interface and releases resources.
	Close() error
	// Name returns the name of the tunnel interface.
	Name() string
	// MTU returns the MTU of the tunnel interface.
	MTU() int
}

// Route defines a network route.
type Route struct {
	// Destination is the destination network (e.g., "10.0.0.0/8").
	Destination string
	// Gateway is the next-hop gateway address (e.g., "192.168.1.1").
	// Empty string means direct route.
	Gateway string
	// Interface is the name of the outgoing interface.
	Interface string
}

// InterfaceConfig holds the configuration for a TUN interface.
type InterfaceConfig struct {
	// Address is the IPv4 address with CIDR notation (e.g., "10.0.0.1/24").
	Address string
	// MTU is the maximum transmission unit.
	MTU int
	// Routes are the network routes to add to the interface.
	Routes []Route
	// ServerHost — IP-адрес VPN-сервера (endpoint). Если задан, перед
	// добавлением маршрутов создаётся хост-маршрут /32 через физический
	// шлюз, чтобы трафик к серверу не уходил в туннель: иначе
	// default-маршрут «съедает» соединение с сервером (route loop).
	ServerHost string
	// BlockIPv6 — защита от утечки IPv6: маршрут ::/0 через туннельный
	// интерфейс (приоритет 5), чтобы исходящий v6 не уходил мимо VPN.
	// Туннель IPv4-only — v6-пакеты гасятся на сервере (маршрутизатор не
	// находит v6-клиента в v4-подсети). Маршрут удаляется вместе с
	// интерфейсом (Linux) или адаптером (Windows) при закрытии.
	BlockIPv6 bool
}

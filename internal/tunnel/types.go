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
	// Address6 is the IPv6 address with CIDR notation (e.g., "fd00:88::1/64").
	// Пустое значение — IPv6-адрес интерфейсу не назначается.
	Address6 string
	// MTU is the maximum transmission unit.
	MTU int
	// Routes are the network routes to add to the interface.
	Routes []Route
	// ServerHosts — IP-адреса VPN-серверов (endpoints, IPv4 или IPv6). Для
	// каждого из них перед добавлением маршрутов создаётся хост-маршрут
	// (/32 для IPv4, /128 для IPv6) через физический шлюз: иначе
	// default-маршрут «съедает» соединение с сервером (route loop).
	// Список, а не один адрес: у клиента может быть несколько серверов, и
	// при переключении на резервный его трафик тоже должен идти мимо
	// туннеля.
	ServerHosts []string
	// BlockIPv6 — маршрут ::/0 через туннельный интерфейс. Если сервер
	// выдал клиенту IPv6-адрес, маршрут направляет IPv6-трафик в туннель
	// (и далее через NAT66 сервера). Если IPv6 в туннеле нет — маршрут
	// работает как защита от утечки: v6-пакеты гасятся на сервере.
	// Маршрут удаляется вместе с интерфейсом (Linux) или адаптером
	// (Windows) при закрытии.
	BlockIPv6 bool
}

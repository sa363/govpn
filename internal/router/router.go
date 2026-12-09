package router

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// ErrNoRoute возвращается, когда пакет не адресован ни одному VPN-клиенту.
var ErrNoRoute = errors.New("router: no client for destination")

// PacketWriter записывает IP-пакет подключённому клиенту.
type PacketWriter interface {
	WriteIPPacket(packet []byte) error
}

// Client представляет подключённого VPN-клиента.
type Client struct {
	// ID это идентификатор клиента (CN сертификата).
	ID string
	// IP это IPv4-адрес клиента внутри VPN-подсети.
	IP net.IP
	// IP6 это IPv6-адрес клиента (nil, если IPv6 в туннеле не используется).
	IP6 net.IP
	// Subnet это VPN-подсеть клиента.
	Subnet *net.IPNet
	// Writer отправляет IP-пакеты клиенту.
	Writer PacketWriter
	// ConnectedAt это время установления соединения.
	ConnectedAt time.Time
}

// Router маршрутизирует IP-пакеты между VPN-клиентами.
type Router struct {
	subnets []*net.IPNet
	mu      sync.RWMutex
	clients map[[16]byte]*Client
}

// NewRouter создаёт маршрутизатор для заданной VPN-подсети.
// Дополнительные подсети (например IPv6) добавляются через AddSubnet.
func NewRouter(subnet *net.IPNet) *Router {
	r := &Router{
		clients: make(map[[16]byte]*Client),
	}
	r.AddSubnet(subnet)
	return r
}

// AddSubnet добавляет подсеть, адреса которой считаются принадлежащими
// VPN. Нужна для IPv6: пакеты в IPv6-подсеть должны доставляться клиентам,
// а не отбрасываться. Повторное добавление той же подсети игнорируется.
func (r *Router) AddSubnet(subnet *net.IPNet) {
	if subnet == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.subnets {
		if s.String() == subnet.String() {
			return
		}
	}
	r.subnets = append(r.subnets, subnet)
}

// ipKey преобразует IP-адрес в фиксированный 16-байтовый ключ карты
// (без аллокаций на каждый пакет, в отличие от ip.String()).
// IPv4 занимает первые 4 байта (остальные — нули), IPv6 — все 16;
// IPv4-mapped IPv6 (::ffff:a.b.c.d) нормализуется к обычному IPv4-ключу.
func ipKey(ip net.IP) ([16]byte, bool) {
	if v4 := ip.To4(); v4 != nil {
		var k [16]byte
		copy(k[:], v4)
		return k, true
	}
	if v6 := ip.To16(); v6 != nil {
		var k [16]byte
		copy(k[:], v6)
		return k, true
	}
	return [16]byte{}, false
}

// Register добавляет клиента в таблицу маршрутизации (по IPv4- и,
// если он назначен, IPv6-адресу). Возвращает ошибку, если адрес клиента
// уже занят.
func (r *Router) Register(c *Client) error {
	if c == nil {
		return errors.New("router: client is nil")
	}
	if c.IP == nil {
		return errors.New("router: client has no IP address")
	}
	if c.Writer == nil {
		return errors.New("router: client has no writer")
	}

	keys := make([][16]byte, 0, 2)
	key, ok := ipKey(c.IP)
	if !ok {
		return fmt.Errorf("router: client has invalid IP address %v", c.IP)
	}
	keys = append(keys, key)
	if c.IP6 != nil {
		key6, ok := ipKey(c.IP6)
		if !ok {
			return fmt.Errorf("router: client has invalid IPv6 address %v", c.IP6)
		}
		keys = append(keys, key6)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for _, k := range keys {
		if _, exists := r.clients[k]; exists {
			return fmt.Errorf("router: address %s already in use", c.IP.String())
		}
	}
	for _, k := range keys {
		r.clients[k] = c
	}
	return nil
}

// Unregister удаляет клиента из таблицы маршрутизации.
func (r *Router) Unregister(ip net.IP) {
	key, ok := ipKey(ip)
	if !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.clients, key)
}

// Lookup возвращает клиента по его IP-адресу.
func (r *Router) Lookup(ip net.IP) (*Client, bool) {
	key, ok := ipKey(ip)
	if !ok {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.clients[key]
	return c, ok
}

// Route доставляет пакет клиенту, чей адрес указан в заголовке назначения.
// Пакеты вне VPN-подсетей или адресованные неизвестному клиенту
// возвращают ErrNoRoute и отбрасываются.
func (r *Router) Route(packet []byte) error {
	dst := packetDst(packet)
	if dst == nil {
		return ErrNoRoute
	}
	key, ok := ipKey(dst)
	if !ok {
		return ErrNoRoute
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	if !r.containsLocked(dst) {
		return ErrNoRoute
	}
	c, ok := r.clients[key]
	if !ok {
		return ErrNoRoute
	}

	if err := c.Writer.WriteIPPacket(packet); err != nil {
		return fmt.Errorf("router: deliver to %s: %w", dst, err)
	}
	return nil
}

// containsLocked сообщает, входит ли адрес в одну из VPN-подсетей.
// Требует удержания r.mu (чтение или запись).
func (r *Router) containsLocked(ip net.IP) bool {
	for _, s := range r.subnets {
		if s.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientCount возвращает количество подключённых клиентов (уникальных:
// клиент с IPv4- и IPv6-адресом занимает две записи таблицы, но считается
// один раз).
func (r *Router) ClientCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	seen := make(map[*Client]struct{}, len(r.clients))
	for _, c := range r.clients {
		seen[c] = struct{}{}
	}
	return len(seen)
}

// packetDst извлекает адрес назначения из заголовка IP-пакета.
// Поддерживаются IPv4 (20 байт заголовка) и IPv6 (40 байт).
// Возвращает nil для нераспознанных пакетов.
func packetDst(packet []byte) net.IP {
	if len(packet) < 1 {
		return nil
	}

	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return nil
		}
		return net.IP(packet[16:20])
	case 6:
		if len(packet) < 40 {
			return nil
		}
		return net.IP(packet[24:40])
	}
	return nil
}

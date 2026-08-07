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
	// IP это адрес клиента внутри VPN-подсети.
	IP net.IP
	// Subnet это VPN-подсеть клиента.
	Subnet *net.IPNet
	// Writer отправляет IP-пакеты клиенту.
	Writer PacketWriter
	// ConnectedAt это время установления соединения.
	ConnectedAt time.Time
}

// Router маршрутизирует IP-пакеты между VPN-клиентами.
type Router struct {
	subnet  *net.IPNet
	mu      sync.RWMutex
	clients map[[16]byte]*Client
}

// NewRouter создаёт маршрутизатор для заданной VPN-подсети.
func NewRouter(subnet *net.IPNet) *Router {
	return &Router{
		subnet:  subnet,
		clients: make(map[[16]byte]*Client),
	}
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

// Register добавляет клиента в таблицу маршрутизации.
// Возвращает ошибку, если адрес клиента уже занят.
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

	key, ok := ipKey(c.IP)
	if !ok {
		return fmt.Errorf("router: client has invalid IP address %v", c.IP)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.clients[key]; exists {
		return fmt.Errorf("router: address %s already in use", c.IP.String())
	}

	r.clients[key] = c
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
// Пакеты вне VPN-подсети или адресованные неизвестному клиенту
// возвращают ErrNoRoute и отбрасываются.
func (r *Router) Route(packet []byte) error {
	dst := packetDst(packet)
	if dst == nil || !r.subnet.Contains(dst) {
		return ErrNoRoute
	}

	c, ok := r.Lookup(dst)
	if !ok {
		return ErrNoRoute
	}

	if err := c.Writer.WriteIPPacket(packet); err != nil {
		return fmt.Errorf("router: deliver to %s: %w", dst, err)
	}
	return nil
}

// ClientCount возвращает количество подключённых клиентов.
func (r *Router) ClientCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.clients)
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

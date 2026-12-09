package auth

import (
	"errors"
	"net"
	"sync"
)

// ErrPoolExhausted возвращается, когда в подсети закончились свободные адреса.
var ErrPoolExhausted = errors.New("auth: no free addresses in pool")

// IPPool выделяет уникальные IP-адреса клиентам внутри VPN-подсети.
// Адреса шлюза и (для IPv4) широковещательный адрес никогда не выдаются.
// Пул пригоден и для IPv4, и для IPv6-подсетей.
type IPPool struct {
	subnet  *net.IPNet
	gateway net.IP
	mu      sync.Mutex
	used    map[string]bool
}

// NewIPPool создаёт пул адресов для заданной подсети.
func NewIPPool(subnet *net.IPNet, gateway net.IP) *IPPool {
	return &IPPool{
		subnet:  subnet,
		gateway: gateway,
		used:    make(map[string]bool),
	}
}

// Acquire выдаёт следующий свободный адрес в подсети.
// Возвращает ErrPoolExhausted, если свободных адресов не осталось.
func (p *IPPool) Acquire() (net.IP, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	broadcast := broadcastIP(p.subnet)
	for ip := nextIP(networkIP(p.subnet)); p.subnet.Contains(ip); ip = nextIP(ip) {
		// Широковещательного адреса в IPv6 нет: broadcastIP возвращает
		// лишь адрес с единичными битами хоста.
		if ip.Equal(p.gateway) || (len(ip) == net.IPv4len && ip.Equal(broadcast)) {
			continue
		}
		key := ip.String()
		if !p.used[key] {
			p.used[key] = true
			return ip, nil
		}
	}
	return nil, ErrPoolExhausted
}

// Release возвращает адрес в пул.
func (p *IPPool) Release(ip net.IP) {
	if ip == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.used, ip.String())
}

// networkIP возвращает адрес сети (первый адрес подсети).
func networkIP(subnet *net.IPNet) net.IP {
	return subnet.IP.Mask(subnet.Mask)
}

// broadcastIP возвращает широковещательный адрес подсети (для IPv4).
func broadcastIP(subnet *net.IPNet) net.IP {
	base := networkIP(subnet)
	broadcast := make(net.IP, len(base))
	copy(broadcast, base)
	for i := 0; i < len(base); i++ {
		broadcast[i] = base[i] | ^subnet.Mask[i]
	}
	return broadcast
}

// nextIP возвращает адрес, следующий за ip.
func nextIP(ip net.IP) net.IP {
	next := make(net.IP, len(ip))
	copy(next, ip)
	for i := len(next) - 1; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			break
		}
	}
	return next
}

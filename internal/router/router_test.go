package router

import (
	"errors"
	"net"
	"testing"
)

// fakeWriter реализует PacketWriter для тестов.
type fakeWriter struct {
	packets [][]byte
	err     error
}

func (f *fakeWriter) WriteIPPacket(packet []byte) error {
	if f.err != nil {
		return f.err
	}
	f.packets = append(f.packets, append([]byte(nil), packet...))
	return nil
}

// ipv4Packet собирает минимальный IPv4-пакет с заданными src/dst.
func ipv4Packet(src, dst net.IP) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45 // version 4, IHL 5
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	return pkt
}

func TestRouterRegisterAndRoute(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	r := NewRouter(subnet)

	writer := &fakeWriter{}
	client := &Client{
		ID:     "client1",
		IP:     net.ParseIP("10.0.0.2"),
		Subnet: subnet,
		Writer: writer,
	}

	if err := r.Register(client); err != nil {
		t.Fatalf("Register: unexpected error: %v", err)
	}
	if r.ClientCount() != 1 {
		t.Fatalf("expected 1 client, got %d", r.ClientCount())
	}

	// Пакет от шлюза (10.0.0.1) к клиенту (10.0.0.2) должен быть доставлен.
	pkt := ipv4Packet(net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"))
	if err := r.Route(pkt); err != nil {
		t.Fatalf("Route: unexpected error: %v", err)
	}

	if len(writer.packets) != 1 {
		t.Fatalf("expected 1 delivered packet, got %d", len(writer.packets))
	}
	if string(writer.packets[0]) != string(pkt) {
		t.Fatalf("delivered packet differs from original")
	}
}

func TestRouterNoRouteForUnknownDestination(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	r := NewRouter(subnet)

	// Пакет адресован в подсеть, но клиент не подключён.
	pkt := ipv4Packet(net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.9"))
	if err := r.Route(pkt); !errors.Is(err, ErrNoRoute) {
		t.Fatalf("expected ErrNoRoute, got %v", err)
	}
}

func TestRouterNoRouteOutsideSubnet(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	r := NewRouter(subnet)

	// Пакет вне VPN-подсети (интернет-трафик) не маршрутизируется.
	pkt := ipv4Packet(net.ParseIP("10.0.0.2"), net.ParseIP("8.8.8.8"))
	if err := r.Route(pkt); !errors.Is(err, ErrNoRoute) {
		t.Fatalf("expected ErrNoRoute, got %v", err)
	}
}

func TestRouterRegisterDuplicate(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	r := NewRouter(subnet)

	client := &Client{
		ID:     "client1",
		IP:     net.ParseIP("10.0.0.2"),
		Subnet: subnet,
		Writer: &fakeWriter{},
	}

	if err := r.Register(client); err != nil {
		t.Fatalf("first Register: unexpected error: %v", err)
	}

	other := &Client{
		ID:     "client2",
		IP:     net.ParseIP("10.0.0.2"),
		Subnet: subnet,
		Writer: &fakeWriter{},
	}
	if err := r.Register(other); err == nil {
		t.Fatalf("expected error on duplicate address, got nil")
	}
}

func TestRouterUnregisterStopsRouting(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	r := NewRouter(subnet)

	writer := &fakeWriter{}
	client := &Client{
		ID:     "client1",
		IP:     net.ParseIP("10.0.0.2"),
		Subnet: subnet,
		Writer: writer,
	}
	if err := r.Register(client); err != nil {
		t.Fatalf("Register: unexpected error: %v", err)
	}

	r.Unregister(client.IP)
	if r.ClientCount() != 0 {
		t.Fatalf("expected 0 clients after Unregister, got %d", r.ClientCount())
	}

	pkt := ipv4Packet(net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"))
	if err := r.Route(pkt); !errors.Is(err, ErrNoRoute) {
		t.Fatalf("expected ErrNoRoute after Unregister, got %v", err)
	}
}

func TestRouterLookup(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	r := NewRouter(subnet)

	client := &Client{
		ID:     "client1",
		IP:     net.ParseIP("10.0.0.2"),
		Subnet: subnet,
		Writer: &fakeWriter{},
	}
	_ = r.Register(client)

	got, ok := r.Lookup(net.ParseIP("10.0.0.2"))
	if !ok {
		t.Fatalf("Lookup: client not found")
	}
	if got.ID != "client1" {
		t.Fatalf("Lookup: expected client1, got %s", got.ID)
	}

	if _, ok := r.Lookup(net.ParseIP("10.0.0.3")); ok {
		t.Fatalf("Lookup: unexpected hit for unknown address")
	}
}

// ipv6Packet собирает минимальный IPv6-пакет с заданными src/dst.
func ipv6Packet(src, dst net.IP) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x60 // version 6
	copy(pkt[8:24], src.To16())
	copy(pkt[24:40], dst.To16())
	return pkt
}

// TestRouterLookupIPv6 проверяет маршрутизацию IPv6-клиентов через
// 16-байтовый ключ карты.
func TestRouterLookupIPv6(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("fdd0::/64")
	r := NewRouter(subnet)

	client := &Client{
		ID:     "client6",
		IP:     net.ParseIP("fdd0::2"),
		Subnet: subnet,
		Writer: &fakeWriter{},
	}
	if err := r.Register(client); err != nil {
		t.Fatalf("Register: %v", err)
	}

	pkt := ipv6Packet(net.ParseIP("fdd0::1"), net.ParseIP("fdd0::2"))
	if err := r.Route(pkt); err != nil {
		t.Fatalf("Route IPv6: %v", err)
	}

	if _, ok := r.Lookup(net.ParseIP("fdd0::3")); ok {
		t.Fatal("Lookup: unexpected hit for unknown IPv6")
	}
}

// TestRouterIPv4MappedKey проверяет нормализацию IPv4-mapped IPv6
// (::ffff:10.0.0.2) к ключу обычного IPv4-адреса.
func TestRouterIPv4MappedKey(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	r := NewRouter(subnet)

	client := &Client{
		ID:     "client1",
		IP:     net.ParseIP("10.0.0.2"),
		Subnet: subnet,
		Writer: &fakeWriter{},
	}
	if err := r.Register(client); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if _, ok := r.Lookup(net.ParseIP("::ffff:10.0.0.2")); !ok {
		t.Fatal("Lookup via IPv4-mapped address missed")
	}
}

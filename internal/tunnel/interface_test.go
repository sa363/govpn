//go:build linux
// +build linux

package tunnel

import (
	"fmt"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// netlinkMock заменяет netlink-функции в excludeHostFromTunnel/blockIPv6/
// RemoveRoutes.
type netlinkMock struct {
	routes      []netlink.Route
	links       map[int]netlink.Link
	linksByName map[string]netlink.Link
	adds        []*netlink.Route
	replaces    []*netlink.Route
	dels        []*netlink.Route
	addErr      error // если задан — возвращается из RouteAdd
	delErr      error // если задан — возвращается из RouteDel
}

func (m *netlinkMock) install(t *testing.T) {
	t.Helper()
	orig := struct {
		l  func(netlink.Link, int) ([]netlink.Route, error)
		bi func(int) (netlink.Link, error)
		bn func(string) (netlink.Link, error)
		a  func(*netlink.Route) error
		r  func(*netlink.Route) error
		d  func(*netlink.Route) error
	}{netlinkRouteList, netlinkLinkByIndex, netlinkLinkByName, netlinkRouteAdd, netlinkRouteReplace, netlinkRouteDel}

	netlinkRouteList = func(_ netlink.Link, _ int) ([]netlink.Route, error) { return m.routes, nil }
	netlinkLinkByIndex = func(idx int) (netlink.Link, error) {
		l, ok := m.links[idx]
		if !ok {
			return nil, fmt.Errorf("link %d not found", idx)
		}
		return l, nil
	}
	netlinkLinkByName = func(name string) (netlink.Link, error) {
		l, ok := m.linksByName[name]
		if !ok {
			return nil, fmt.Errorf("link %q not found", name)
		}
		return l, nil
	}
	netlinkRouteAdd = func(r *netlink.Route) error {
		m.adds = append(m.adds, r)
		return m.addErr
	}
	netlinkRouteReplace = func(r *netlink.Route) error {
		m.replaces = append(m.replaces, r)
		return nil
	}
	netlinkRouteDel = func(r *netlink.Route) error {
		m.dels = append(m.dels, r)
		return m.delErr
	}
	t.Cleanup(func() {
		netlinkRouteList, netlinkLinkByIndex, netlinkLinkByName, netlinkRouteAdd, netlinkRouteReplace, netlinkRouteDel =
			orig.l, orig.bi, orig.bn, orig.a, orig.r, orig.d
	})
}

func TestExcludeHostFromTunnel(t *testing.T) {
	m := &netlinkMock{
		links: map[int]netlink.Link{
			1: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}},
			2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0"}},
		},
		routes: []netlink.Route{
			{Dst: nil, Gw: net.ParseIP("192.168.1.1"), LinkIndex: 1},                                // физический default
			{Dst: nil, Gw: net.ParseIP("10.0.0.1"), LinkIndex: 2},                                   // туннельный default (stale)
			{Dst: &net.IPNet{IP: net.ParseIP("10.0.0.0"), Mask: net.CIDRMask(8, 32)}, LinkIndex: 1}, // не default — игнорируется
		},
	}
	m.install(t)

	if err := excludeHostFromTunnel("tun0", "203.0.113.9"); err != nil {
		t.Fatalf("excludeHostFromTunnel: %v", err)
	}
	if len(m.adds) != 1 {
		t.Fatalf("route add calls = %d, want 1", len(m.adds))
	}
	r := m.adds[0]
	if r.Dst == nil || r.Dst.IP.String() != "203.0.113.9" || r.Dst.Mask.String() != "ffffffff" {
		t.Fatalf("unexpected dst: %v", r.Dst)
	}
	if r.LinkIndex != 1 {
		t.Fatalf("link index = %d, want 1 (physical eth0)", r.LinkIndex)
	}
	if r.Gw == nil || r.Gw.String() != "192.168.1.1" {
		t.Fatalf("gw = %v, want 192.168.1.1", r.Gw)
	}
	if r.Scope != netlink.SCOPE_UNIVERSE {
		t.Fatalf("scope = %d, want %d (universe)", r.Scope, netlink.SCOPE_UNIVERSE)
	}
}

// TestExcludeHostFromTunnelOnLink: физический default без шлюза (connected)
// → хост-маршрут со scope LINK и без шлюза.
func TestExcludeHostFromTunnelOnLink(t *testing.T) {
	m := &netlinkMock{
		links: map[int]netlink.Link{
			1: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}},
		},
		routes: []netlink.Route{
			{Dst: nil, LinkIndex: 1}, // connected default
		},
	}
	m.install(t)

	if err := excludeHostFromTunnel("tun0", "203.0.113.9"); err != nil {
		t.Fatalf("excludeHostFromTunnel: %v", err)
	}
	r := m.adds[0]
	if r.Gw != nil {
		t.Fatalf("gw = %v, want nil for on-link", r.Gw)
	}
	if r.Scope != netlink.SCOPE_LINK {
		t.Fatalf("scope = %d, want %d (link)", r.Scope, netlink.SCOPE_LINK)
	}
}

// TestExcludeHostFromTunnelNoDefault: единственный default — туннельный,
// физического нет → ошибка (исключить некуда).
func TestExcludeHostFromTunnelNoDefault(t *testing.T) {
	m := &netlinkMock{
		links: map[int]netlink.Link{
			2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0"}},
		},
		routes: []netlink.Route{
			{Dst: nil, Gw: net.ParseIP("10.0.0.1"), LinkIndex: 2},
		},
	}
	m.install(t)

	if err := excludeHostFromTunnel("tun0", "203.0.113.9"); err == nil {
		t.Fatal("expected error when only tunnel default exists")
	}
}

// TestExcludeHostFromTunnelPure: чистые ветки без netlink — невалидный
// адрес; для IPv6 без маршрута по умолчанию исключать некуда.
func TestExcludeHostFromTunnelPure(t *testing.T) {
	m := &netlinkMock{}
	m.install(t)

	if err := excludeHostFromTunnel("tun0", "not-an-ip"); err == nil {
		t.Fatal("expected error for invalid host")
	}
	if err := excludeHostFromTunnel("tun0", "2001:db8::1"); err == nil {
		t.Fatal("expected error when no IPv6 default route exists")
	}
}

// TestExcludeHostFromTunnelIPv6: для IPv6-сервера создаётся хост-маршрут
// /128 через физический интерфейс — без него маршрут ::/0 в туннель
// «съел» бы соединение с сервером.
func TestExcludeHostFromTunnelIPv6(t *testing.T) {
	m := &netlinkMock{
		links: map[int]netlink.Link{
			1: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}},
			2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0"}},
		},
		routes: []netlink.Route{
			{Dst: nil, Gw: net.ParseIP("fe80::1"), LinkIndex: 1}, // физический default v6
			{Dst: nil, LinkIndex: 2},                             // туннельный default v6
			{Dst: &net.IPNet{IP: net.ParseIP("fd00:88::"), Mask: net.CIDRMask(64, 128)}, LinkIndex: 2}, // не default
		},
	}
	m.install(t)

	if err := excludeHostFromTunnel("tun0", "2a0d:6c2:16::11c"); err != nil {
		t.Fatalf("excludeHostFromTunnel v6: %v", err)
	}
	if len(m.adds) != 1 {
		t.Fatalf("route add calls = %d, want 1", len(m.adds))
	}
	r := m.adds[0]
	if r.Dst == nil || r.Dst.IP.String() != "2a0d:6c2:16::11c" || r.Dst.Mask.String() != "ffffffffffffffffffffffffffffffff" {
		t.Fatalf("unexpected dst: %v", r.Dst)
	}
	if r.LinkIndex != 1 {
		t.Fatalf("link index = %d, want 1 (physical eth0)", r.LinkIndex)
	}
	if r.Gw == nil || r.Gw.String() != "fe80::1" {
		t.Fatalf("gw = %v, want fe80::1", r.Gw)
	}
	if r.Scope != netlink.SCOPE_UNIVERSE {
		t.Fatalf("scope = %d, want %d (universe)", r.Scope, netlink.SCOPE_UNIVERSE)
	}
}

// TestBlockIPv6: маршрут ::/0 через туннель с приоритетом 5.
func TestBlockIPv6(t *testing.T) {
	m := &netlinkMock{
		linksByName: map[string]netlink.Link{
			"tun0": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0", Index: 2}},
		},
	}
	m.install(t)

	if err := blockIPv6("tun0"); err != nil {
		t.Fatalf("blockIPv6: %v", err)
	}
	if len(m.adds) != 1 {
		t.Fatalf("route add calls = %d, want 1", len(m.adds))
	}
	r := m.adds[0]
	if r.Dst == nil || !r.Dst.IP.Equal(net.IPv6zero) {
		t.Fatalf("dst = %v, want ::/0", r.Dst)
	}
	if ones, bits := r.Dst.Mask.Size(); ones != 0 || bits != 128 {
		t.Fatalf("dst mask = %d/%d, want 0/128", ones, bits)
	}
	if r.LinkIndex != 2 {
		t.Fatalf("link index = %d, want 2 (tun0)", r.LinkIndex)
	}
	if r.Priority != ipv6BlockPriority {
		t.Fatalf("priority = %d, want %d", r.Priority, ipv6BlockPriority)
	}
}

// TestBlockIPv6Idempotent: маршрут уже существует (EEXIST) → замена.
func TestBlockIPv6Idempotent(t *testing.T) {
	m := &netlinkMock{
		linksByName: map[string]netlink.Link{
			"tun0": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0", Index: 2}},
		},
		addErr: unix.EEXIST,
	}
	m.install(t)

	if err := blockIPv6("tun0"); err != nil {
		t.Fatalf("blockIPv6: %v", err)
	}
	if len(m.adds) != 1 {
		t.Fatalf("route add calls = %d, want 1", len(m.adds))
	}
	if len(m.replaces) != 1 {
		t.Fatalf("route replace calls = %d, want 1", len(m.replaces))
	}
	r := m.replaces[0]
	if !r.Dst.IP.Equal(net.IPv6zero) || r.LinkIndex != 2 || r.Priority != ipv6BlockPriority {
		t.Fatalf("unexpected replace route: dst=%v link=%d priority=%d", r.Dst, r.LinkIndex, r.Priority)
	}
}

// TestBlockIPv6UnknownLink: интерфейс не найден → ошибка.
func TestBlockIPv6UnknownLink(t *testing.T) {
	m := &netlinkMock{}
	m.install(t)

	if err := blockIPv6("tun0"); err == nil {
		t.Fatal("expected error for unknown link")
	}
}

// TestRemoveRoutes: снимает default-маршрут через туннель, блокировку IPv6
// и host-маршруты ко всем серверам (в порядке конфигурации).
func TestRemoveRoutes(t *testing.T) {
	m := &netlinkMock{
		links: map[int]netlink.Link{
			1: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}},
			2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0"}},
		},
		linksByName: map[string]netlink.Link{
			"tun0": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0", Index: 2}},
		},
		routes: []netlink.Route{
			{Dst: nil, Gw: net.ParseIP("192.168.1.1"), LinkIndex: 1}, // физический default
		},
	}
	m.install(t)

	cfg := &InterfaceConfig{
		Routes:      []Route{{Destination: "0.0.0.0/0"}},
		BlockIPv6:   true,
		ServerHosts: []string{"203.0.113.9", "198.51.100.7"},
	}
	if err := RemoveRoutes("tun0", cfg); err != nil {
		t.Fatalf("RemoveRoutes: %v", err)
	}
	if len(m.dels) != 4 {
		t.Fatalf("route delete calls = %d, want 4 (default, ::/0, two hosts)", len(m.dels))
	}

	// 1. Default-маршрут через туннель (без шлюза — scope LINK).
	d0 := m.dels[0]
	if d0.Dst == nil || d0.Dst.IP.String() != "0.0.0.0" || d0.LinkIndex != 2 {
		t.Fatalf("del[0] = dst %v link %d, want 0.0.0.0/0 via tun0", d0.Dst, d0.LinkIndex)
	}
	if d0.Scope != netlink.SCOPE_LINK {
		t.Fatalf("del[0] scope = %d, want %d (link)", d0.Scope, netlink.SCOPE_LINK)
	}

	// 2. Блокировка IPv6 ::/0 через туннель.
	d1 := m.dels[1]
	if d1.Dst == nil || !d1.Dst.IP.Equal(net.IPv6zero) || d1.LinkIndex != 2 {
		t.Fatalf("del[1] = dst %v link %d, want ::/0 via tun0", d1.Dst, d1.LinkIndex)
	}

	// 3-4. Host-маршруты ко всем серверам через физический интерфейс.
	for i, wantHost := range cfg.ServerHosts {
		d := m.dels[2+i]
		if d.Dst == nil || d.Dst.IP.String() != wantHost || d.LinkIndex != 1 {
			t.Fatalf("del[%d] = dst %v link %d, want %s/32 via eth0", 2+i, d.Dst, d.LinkIndex, wantHost)
		}
		if d.Gw == nil || d.Gw.String() != "192.168.1.1" {
			t.Fatalf("del[%d] gw = %v, want 192.168.1.1", 2+i, d.Gw)
		}
	}
}

// TestRemoveRoutesIdempotent: отсутствующие маршруты (ESRCH) — не ошибка.
func TestRemoveRoutesIdempotent(t *testing.T) {
	m := &netlinkMock{
		linksByName: map[string]netlink.Link{
			"tun0": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0", Index: 2}},
		},
		links: map[int]netlink.Link{
			1: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}},
			2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0"}},
		},
		routes: []netlink.Route{
			{Dst: nil, Gw: net.ParseIP("192.168.1.1"), LinkIndex: 1},
		},
		delErr: unix.ESRCH,
	}
	m.install(t)

	cfg := &InterfaceConfig{
		Routes:      []Route{{Destination: "0.0.0.0/0"}},
		BlockIPv6:   true,
		ServerHosts: []string{"203.0.113.9"},
	}
	if err := RemoveRoutes("tun0", cfg); err != nil {
		t.Fatalf("RemoveRoutes should ignore missing routes, got %v", err)
	}
	if len(m.dels) != 3 {
		t.Fatalf("route delete calls = %d, want 3", len(m.dels))
	}
}

// TestRemoveRoutesUnknownLink: интерфейс не найден → ошибка.
func TestRemoveRoutesUnknownLink(t *testing.T) {
	m := &netlinkMock{}
	m.install(t)

	if err := RemoveRoutes("tun0", &InterfaceConfig{Routes: []Route{{Destination: "0.0.0.0/0"}}}); err == nil {
		t.Fatal("expected error for unknown link")
	}
}

// TestRemoveHostFromTunnelOnLink: физический default без шлюза → хост-маршрут
// удаляется со scope LINK и без шлюза.
func TestRemoveHostFromTunnelOnLink(t *testing.T) {
	m := &netlinkMock{
		links: map[int]netlink.Link{
			1: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}},
			2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0"}},
		},
		routes: []netlink.Route{
			{Dst: nil, LinkIndex: 1}, // connected default
		},
	}
	m.install(t)

	if err := removeHostFromTunnel("tun0", "203.0.113.9"); err != nil {
		t.Fatalf("removeHostFromTunnel: %v", err)
	}
	if len(m.dels) != 1 {
		t.Fatalf("route delete calls = %d, want 1", len(m.dels))
	}
	r := m.dels[0]
	if r.Gw != nil {
		t.Fatalf("gw = %v, want nil for on-link", r.Gw)
	}
	if r.Scope != netlink.SCOPE_LINK {
		t.Fatalf("scope = %d, want %d (link)", r.Scope, netlink.SCOPE_LINK)
	}
}

// TestRemoveHostFromTunnelPure: невалидный адрес → ошибка; если default-маршрута
// нужного семейства нет — маршрута не было, удалять нечего. Заглушка netlink
// обязательна: без неё тест ходит в ядро машины, где его запустили, и на хосте
// с IPv6 default-маршрутом падает с EPERM у непривилегированного пользователя.
func TestRemoveHostFromTunnelPure(t *testing.T) {
	m := &netlinkMock{}
	m.install(t)

	if err := removeHostFromTunnel("tun0", "not-an-ip"); err == nil {
		t.Fatal("expected error for invalid host")
	}
	if err := removeHostFromTunnel("tun0", "2001:db8::1"); err != nil {
		t.Fatalf("no IPv6 default route should not be an error: %v", err)
	}
	if len(m.dels) != 0 {
		t.Fatalf("route delete calls = %d, want 0", len(m.dels))
	}
}

// TestRemoveHostFromTunnelIPv6: host-маршрут /128 к IPv6-серверу снимается
// через физический интерфейс (зеркально TestExcludeHostFromTunnelIPv6).
func TestRemoveHostFromTunnelIPv6(t *testing.T) {
	m := &netlinkMock{
		links: map[int]netlink.Link{
			1: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}},
			2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tun0"}},
		},
		routes: []netlink.Route{
			{Dst: nil, Gw: net.ParseIP("fe80::1"), LinkIndex: 1}, // физический default v6
			{Dst: nil, LinkIndex: 2},                             // туннельный default v6
		},
	}
	m.install(t)

	if err := removeHostFromTunnel("tun0", "2a0d:6c2:16::11c"); err != nil {
		t.Fatalf("removeHostFromTunnel v6: %v", err)
	}
	if len(m.dels) != 1 {
		t.Fatalf("route delete calls = %d, want 1", len(m.dels))
	}
	d := m.dels[0]
	if d.Dst == nil || d.Dst.IP.String() != "2a0d:6c2:16::11c" || d.Dst.Mask.String() != "ffffffffffffffffffffffffffffffff" {
		t.Fatalf("unexpected dst: %v", d.Dst)
	}
	if d.LinkIndex != 1 {
		t.Fatalf("link index = %d, want 1 (physical eth0)", d.LinkIndex)
	}
	if d.Gw == nil || d.Gw.String() != "fe80::1" {
		t.Fatalf("gw = %v, want fe80::1", d.Gw)
	}
	if d.Scope != netlink.SCOPE_UNIVERSE {
		t.Fatalf("scope = %d, want %d (universe)", d.Scope, netlink.SCOPE_UNIVERSE)
	}
}

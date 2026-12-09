package auth

import (
	"net"
	"testing"
)

// TestIPPoolAcquireUnique проверяет, что пул выдаёт уникальные адреса
// и корректно сообщает об исчерпании.
func TestIPPoolAcquireUnique(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/29")
	gateway := net.ParseIP("10.0.0.1")
	pool := NewIPPool(subnet, gateway)

	// /29: 10.0.0.0-10.0.0.7, gateway = .1, broadcast = .7.
	// Доступно клиентам: .2, .3, .4, .5, .6 — 5 адресов.
	seen := make(map[string]bool)
	for i := 0; i < 5; i++ {
		ip, err := pool.Acquire()
		if err != nil {
			t.Fatalf("Acquire #%d: unexpected error: %v", i, err)
		}
		if !subnet.Contains(ip) {
			t.Fatalf("Acquire #%d: address %s outside subnet %s", i, ip, subnet)
		}
		if seen[ip.String()] {
			t.Fatalf("Acquire #%d: duplicate address %s", i, ip)
		}
		seen[ip.String()] = true
	}

	if _, err := pool.Acquire(); err != ErrPoolExhausted {
		t.Fatalf("expected ErrPoolExhausted, got %v", err)
	}
}

// TestIPPoolSkipsGatewayAndBroadcast проверяет, что шлюз и
// широковещательный адрес не выдаются клиентам.
func TestIPPoolSkipsGatewayAndBroadcast(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/30") // .1-.2 usable (с gateway .1 → только .2)
	gateway := net.ParseIP("10.0.0.1")
	pool := NewIPPool(subnet, gateway)

	ip, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Acquire: unexpected error: %v", err)
	}
	if !ip.Equal(net.ParseIP("10.0.0.2")) {
		t.Fatalf("expected 10.0.0.2, got %s", ip)
	}

	if _, err := pool.Acquire(); err != ErrPoolExhausted {
		t.Fatalf("expected ErrPoolExhausted, got %v", err)
	}
}

// TestIPPoolRelease проверяет, что освобождённый адрес можно выдать снова.
func TestIPPoolRelease(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/29")
	pool := NewIPPool(subnet, net.ParseIP("10.0.0.1"))

	first, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Acquire: unexpected error: %v", err)
	}

	pool.Release(first)

	second, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Acquire after release: unexpected error: %v", err)
	}
	if !first.Equal(second) {
		t.Fatalf("expected released address %s to be reissued, got %s", first, second)
	}
}

// TestNextIP проверяет инкремент IP-адреса.
func TestNextIP(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"10.0.0.1", "10.0.0.2"},
		{"10.0.0.255", "10.0.1.0"},
		{"255.255.255.255", "0.0.0.0"},
	}

	for _, tt := range tests {
		got := nextIP(net.ParseIP(tt.in).To4()).String()
		if got != tt.want {
			t.Errorf("nextIP(%s) = %s, want %s", tt.in, got, tt.want)
		}
	}
}

// TestIPPoolIPv6 проверяет пул IPv6: шлюз не выдаётся, «широковещательного»
// адреса в IPv6 нет, поэтому последний адрес подсети доступен клиентам.
func TestIPPoolIPv6(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("fd00:88::/126")
	pool := NewIPPool(subnet, net.ParseIP("fd00:88::1"))

	first, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Acquire #1: %v", err)
	}
	if !first.Equal(net.ParseIP("fd00:88::2")) {
		t.Fatalf("first = %s, want fd00:88::2", first)
	}

	// ::3 — адрес с единичными битами хоста: в IPv6 он не зарезервирован.
	second, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Acquire #2: %v", err)
	}
	if !second.Equal(net.ParseIP("fd00:88::3")) {
		t.Fatalf("second = %s, want fd00:88::3", second)
	}

	if _, err := pool.Acquire(); err != ErrPoolExhausted {
		t.Fatalf("expected ErrPoolExhausted, got %v", err)
	}

	pool.Release(second)
	again, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	if !again.Equal(second) {
		t.Fatalf("reissued = %s, want %s", again, second)
	}
}
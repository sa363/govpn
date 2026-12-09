package client

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"testing"

	"vpn/internal/tunnel"
)

// fakeTUN — мок tunnel.Tunnel для тестов применения адреса.
type fakeTUN struct {
	name string
}

func (f *fakeTUN) Read(p []byte) (int, error)  { return 0, nil }
func (f *fakeTUN) Write(p []byte) (int, error) { return 0, nil }
func (f *fakeTUN) Close() error                { return nil }
func (f *fakeTUN) Name() string                { return f.name }
func (f *fakeTUN) MTU() int                    { return 1400 }

// reapplyRecorder записывает вызовы восстановления маршрутов интерфейса
// (reapplyRoutes): пары "имя-интерфейса:адрес" в порядке вызовов.
type reapplyRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *reapplyRecorder) add(name, addr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, fmt.Sprintf("%s:%s", name, addr))
}

func (r *reapplyRecorder) len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *reapplyRecorder) at(i int) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[i]
}

// newAssignTestClient создаёт клиент, у которого конфиг-адрес (10.0.0.10/24)
// отличается от выдаваемого сервером (10.0.0.2/24) — сценарий бага. Мок
// setIfaceAddr записывает все попытки смены адреса интерфейса; мок
// reapplyRoutes — все попытки восстановления маршрутов.
func newAssignTestClient(t *testing.T) (*Client, *fakeTUN, *[]string, *sync.Mutex, *reapplyRecorder) {
	t.Helper()
	opts, err := OptionsFromConfig(minimalClientConfig())
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	opts.LocalAddr = "10.0.0.10/24"

	c, err := New(&tls.Config{}, opts, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tun := &fakeTUN{name: "vpnclient0"}
	c.tunnel = tun
	c.mu.Lock()
	c.ifaceAddr = opts.LocalAddr
	c.mu.Unlock()

	var mu sync.Mutex
	var calls []string
	c.setIfaceAddr = func(name, addr string) error {
		mu.Lock()
		calls = append(calls, addr)
		mu.Unlock()
		return nil
	}
	c.setIfaceAddr6 = func(name, addr string) error {
		mu.Lock()
		calls = append(calls, "v6:"+addr)
		mu.Unlock()
		return nil
	}

	rr := &reapplyRecorder{}
	c.reapplyRoutes = func(name string, cfg *tunnel.InterfaceConfig) error {
		rr.add(name, cfg.Address)
		return nil
	}
	return c, tun, &calls, &mu, rr
}

// TestEffectiveLocalIPBeforeAssign: до получения MsgAssignIP эффективным
// адресом служит local_addr из конфига.
func TestEffectiveLocalIPBeforeAssign(t *testing.T) {
	c, _, _, _, _ := newAssignTestClient(t)
	if got := c.effectiveLocalIP(); got != "10.0.0.10" {
		t.Fatalf("effectiveLocalIP = %q, want 10.0.0.10 (config addr)", got)
	}
}

// TestApplyAssignedIPDifferent: сервер выдал адрес, отличный от конфиг-адреса
// (сценарий бага: конфиг 10.0.0.10, выдано 10.0.0.2). Клиент должен
// переустановить адрес интерфейса, восстановить его маршруты и использовать
// выданный адрес в проверках.
func TestApplyAssignedIPDifferent(t *testing.T) {
	c, tun, calls, mu, rr := newAssignTestClient(t)

	if err := c.applyAssignedIP("10.0.0.2", 24, "", 0); err != nil {
		t.Fatalf("applyAssignedIP: %v", err)
	}

	// Адрес интерфейса переустановлен на выданный.
	mu.Lock()
	if len(*calls) != 1 || (*calls)[0] != "10.0.0.2/24" {
		t.Fatalf("setIfaceAddr calls = %v, want [10.0.0.2/24]", *calls)
	}
	if got := tun.Name(); got != "vpnclient0" {
		t.Fatalf("tunnel name = %q, want vpnclient0", got)
	}
	mu.Unlock()

	// Маршруты интерфейса восстановлены: reapplyRoutes вызван ровно один раз
	// с новым адресом (Windows-сценарий: netsh сносит маршруты интерфейса).
	if rr.len() != 1 || rr.at(0) != "vpnclient0:10.0.0.2/24" {
		t.Fatalf("reapplyRoutes calls = %d, want [vpnclient0:10.0.0.2/24]", rr.len())
	}

	// Эффективный адрес — выданный сервером, не конфиг-адрес.
	if got := c.effectiveLocalIP(); got != "10.0.0.2" {
		t.Fatalf("effectiveLocalIP = %q, want 10.0.0.2 (assigned addr)", got)
	}

	// Пакеты с src конфиг-адреса больше не проходят анти-спуфинг:
	// исходящий трафик должен исходить от выданного адреса.
	pkt := buildIPv4("10.0.0.10", "10.0.0.1")
	if srcMatches(pkt, c.effectiveLocalIP()) {
		t.Fatal("src 10.0.0.10 must not match effective addr 10.0.0.2")
	}
	pkt = buildIPv4("10.0.0.2", "10.0.0.1")
	if !srcMatches(pkt, c.effectiveLocalIP()) {
		t.Fatal("src 10.0.0.2 must match effective addr")
	}
	// Входящие пакеты от сервера адресуются выданному адресу — проходят.
	pkt = buildIPv4("10.0.0.1", "10.0.0.2")
	if !dstMatches(pkt, c.effectiveLocalIP()) {
		t.Fatal("dst 10.0.0.2 must match effective addr")
	}
}

// TestApplyAssignedIPIdempotent: повторное получение того же адреса не
// трогает интерфейс (сеть и маршруты не переустанавливаются на каждое
// подключение).
func TestApplyAssignedIPIdempotent(t *testing.T) {
	c, _, calls, mu, rr := newAssignTestClient(t)

	if err := c.applyAssignedIP("10.0.0.2", 24, "", 0); err != nil {
		t.Fatalf("applyAssignedIP: %v", err)
	}
	if err := c.applyAssignedIP("10.0.0.2", 24, "", 0); err != nil {
		t.Fatalf("applyAssignedIP (2nd): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*calls) != 1 {
		t.Fatalf("setIfaceAddr calls = %d, want 1 (idempotent)", len(*calls))
	}
	if rr.len() != 1 {
		t.Fatalf("reapplyRoutes calls = %d, want 1 (idempotent)", rr.len())
	}
}

// TestApplyAssignedIPMatchesConfig: если выданный адрес совпадает с
// конфиг-адресом, интерфейс и маршруты не трогаются вовсе — обычный случай.
func TestApplyAssignedIPMatchesConfig(t *testing.T) {
	c, _, calls, mu, rr := newAssignTestClient(t)

	if err := c.applyAssignedIP("10.0.0.10", 24, "", 0); err != nil {
		t.Fatalf("applyAssignedIP: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*calls) != 0 {
		t.Fatalf("setIfaceAddr calls = %v, want none (addr already configured)", *calls)
	}
	if rr.len() != 0 {
		t.Fatalf("reapplyRoutes calls = %d, want none (addr already configured)", rr.len())
	}
}

// buildIPv4 собирает минимальный IPv4-пакет с заданными src/dst.
func buildIPv4(src, dst string) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	pkt[2] = 0
	pkt[3] = 20
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	return pkt
}

// TestApplyAssignedIPv6Different: сервер выдал IPv6-адрес — клиент
// назначает его интерфейсу, восстанавливает маршруты и принимает пакеты
// с нового адреса.
func TestApplyAssignedIPv6Different(t *testing.T) {
	c, _, calls, mu, rr := newAssignTestClient(t)

	if err := c.applyAssignedIP("10.0.0.10", 24, "fd00:88::2", 64); err != nil {
		t.Fatalf("applyAssignedIP: %v", err)
	}

	// IPv4 не менялся (совпал с конфиг-адресом) — трогаем только IPv6.
	mu.Lock()
	if len(*calls) != 1 || (*calls)[0] != "v6:fd00:88::2/64" {
		t.Fatalf("address calls = %v, want [v6:fd00:88::2/64]", *calls)
	}
	mu.Unlock()

	if rr.len() != 1 || rr.at(0) != "vpnclient0:10.0.0.10/24" {
		t.Fatalf("reapplyRoutes calls = %d, want [vpnclient0:10.0.0.10/24]", rr.len())
	}

	// Пакет с IPv6-source проходит анти-спуфинг, с чужим — нет.
	pkt := buildIPv6("fd00:88::2", "2001:db8::1")
	if got := c.expectedAddrFor(pkt); got != "fd00:88::2" {
		t.Fatalf("expectedAddrFor(v6) = %q, want fd00:88::2", got)
	}
	if !srcMatches(pkt, c.expectedAddrFor(pkt)) {
		t.Fatal("IPv6 source must match assigned address")
	}
	other := buildIPv6("fd00:88::3", "2001:db8::1")
	if srcMatches(other, c.expectedAddrFor(other)) {
		t.Fatal("foreign IPv6 source must not match")
	}

	// IPv6-адрес, выданный повторно, интерфейс не трогает.
	if err := c.applyAssignedIP("10.0.0.10", 24, "fd00:88::2", 64); err != nil {
		t.Fatalf("applyAssignedIP (2nd): %v", err)
	}
	if rr.len() != 1 {
		t.Fatalf("reapplyRoutes calls = %d, want 1 (idempotent)", rr.len())
	}
}

// buildIPv6 собирает минимальный IPv6-пакет с заданными src/dst.
func buildIPv6(src, dst string) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x60
	copy(pkt[8:24], net.ParseIP(src).To16())
	copy(pkt[24:40], net.ParseIP(dst).To16())
	return pkt
}

// TestIgnorablePacketSource: служебные source (link-local, ::, multicast)
// отбрасываются без предупреждения как трафик самого интерфейса.
func TestIgnorablePacketSource(t *testing.T) {
	cases := []struct {
		src  string
		want bool
	}{
		{"fe80::1", true},
		{"::", true},
		{"ff02::1", true},
		{"fd00:88::2", false},
		{"10.88.0.2", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := ignorablePacketSource(tc.src); got != tc.want {
			t.Errorf("ignorablePacketSource(%q) = %v, want %v", tc.src, got, tc.want)
		}
	}
}

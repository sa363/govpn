package tunnel

import "testing"

func TestParseDefaultRouteOldFormat(t *testing.T) {
	const out = `Publish  Type      Met  Network Destination      Gateway  If  Interface name
-------  --------  ---  ---------------------  ----------  --  ---------------
No       Manual    10   0.0.0.0/0                10.0.0.1  17  VPN
No       System    25   0.0.0.0/0              192.168.1.1   4  Ethernet
`
	// Туннельный интерфейс (VPN) исключается — остаётся физический Ethernet.
	gw, idx, err := parseDefaultRoute(out, "VPN")
	if err != nil {
		t.Fatalf("parseDefaultRoute: %v", err)
	}
	if gw != "192.168.1.1" || idx != 4 {
		t.Fatalf("got gw=%s idx=%d, want 192.168.1.1/4", gw, idx)
	}
}

func TestParseDefaultRouteNewFormat(t *testing.T) {
	// Новый формат netsh (Windows 11): Prefix Idx Gateway/Interface Name.
	const out = `Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    0.0.0.0/0                  18  192.168.2.1
No       System    256  127.0.0.0/8                 1  Loopback Pseudo-Interface 1
No       System    256  172.22.48.0/20             33  vEthernet (Default Switch)
`
	gw, idx, err := parseDefaultRoute(out, "VPN")
	if err != nil {
		t.Fatalf("parseDefaultRoute: %v", err)
	}
	if gw != "192.168.2.1" || idx != 18 {
		t.Fatalf("got gw=%s idx=%d, want 192.168.2.1/18", gw, idx)
	}
}

func TestParseDefaultRouteNewFormatSkipsTunnel(t *testing.T) {
	// В новом формате туннельный on-link default (имя интерфейса в колонке
	// Gateway/Interface Name) исключается, остаётся физический.
	const out = `No       Manual    0    0.0.0.0/0                  17  VPN
No       Manual    0    0.0.0.0/0                  18  192.168.2.1
`
	gw, idx, err := parseDefaultRoute(out, "VPN")
	if err != nil {
		t.Fatalf("parseDefaultRoute: %v", err)
	}
	if gw != "192.168.2.1" || idx != 18 {
		t.Fatalf("got gw=%s idx=%d, want 192.168.2.1/18", gw, idx)
	}
}

func TestParseDefaultRouteNewFormatOnLink(t *testing.T) {
	// on-link default в новом формате: вместо шлюза — имя интерфейса.
	const out = `No       System    25   0.0.0.0/0                  4  Ethernet
`
	gw, idx, err := parseDefaultRoute(out, "VPN")
	if err != nil {
		t.Fatalf("parseDefaultRoute: %v", err)
	}
	if gw != "0.0.0.0" || idx != 4 {
		t.Fatalf("got gw=%s idx=%d, want 0.0.0.0/4", gw, idx)
	}
}

// TestParseDefaultRouteSkipsTunnel: единственный default — туннельный,
// исключается → ошибки нет, но физического маршрута тоже нет.
func TestParseDefaultRouteSkipsTunnel(t *testing.T) {
	const out = `No       Manual    10   0.0.0.0/0                10.0.0.1  17  VPN
`
	if _, _, err := parseDefaultRoute(out, "VPN"); err == nil {
		t.Fatal("expected error when only tunnel default exists")
	}
}

// TestParseDefaultRouteOnLink: шлюз "On-link" заменяется на 0.0.0.0.
func TestParseDefaultRouteOnLink(t *testing.T) {
	const out = `No       System    25   0.0.0.0/0                 On-link       4  Ethernet
`
	gw, idx, err := parseDefaultRoute(out, "VPN")
	if err != nil {
		t.Fatalf("parseDefaultRoute: %v", err)
	}
	if gw != "0.0.0.0" || idx != 4 {
		t.Fatalf("got gw=%s idx=%d, want 0.0.0.0/4", gw, idx)
	}
}

// TestParseDefaultRouteLocalizedOnLink: в не-английской локали netsh выводит
// локализованный токен on-link — любой не-IP токен должен трактоваться
// как on-link (0.0.0.0), иначе host-маршрут к серверу не создаётся (route loop).
func TestParseDefaultRouteLocalizedOnLink(t *testing.T) {
	const out = `No       System    25   0.0.0.0/0                 Подключение     4  Ethernet
`
	gw, idx, err := parseDefaultRoute(out, "VPN")
	if err != nil {
		t.Fatalf("parseDefaultRoute: %v", err)
	}
	if gw != "0.0.0.0" || idx != 4 {
		t.Fatalf("got gw=%s idx=%d, want 0.0.0.0/4", gw, idx)
	}
}

// TestParseDefaultRouteIgnoresNonDefault: маршруты не-0.0.0.0/0 пропускаются.
func TestParseDefaultRouteIgnoresNonDefault(t *testing.T) {
	const out = `No       System    25   10.0.0.0/24                On-link      17  VPN
No       System    25   0.0.0.0/0              192.168.1.1   4  Ethernet
`
	gw, idx, err := parseDefaultRoute(out, "")
	if err != nil {
		t.Fatalf("parseDefaultRoute: %v", err)
	}
	if gw != "192.168.1.1" || idx != 4 {
		t.Fatalf("got gw=%s idx=%d, want 192.168.1.1/4", gw, idx)
	}
}

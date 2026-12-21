package client

import (
	"crypto/tls"
	"net"
	"reflect"
	"strings"
	"testing"

	"vpn/internal/config"
	vtls "vpn/internal/tls"
	"vpn/internal/tunnel"
)

// minimalClientConfig возвращает минимальный валидный конфиг клиента.
func minimalClientConfig() *config.Config {
	return &config.Config{
		Client: &config.ClientConfig{
			ServerAddr: "vpn.example.com:443",
			CertFile:   "certs/client.crt",
			KeyFile:    "certs/client.key",
			CAFile:     "certs/ca.crt",
			LocalAddr:  "10.0.0.2",
			RemoteAddr: "10.0.0.1",
		},
		Network: &config.NetworkConfig{
			Subnet:  "10.0.0.0/24",
			Gateway: "10.0.0.1",
		},
	}
}

// TestOptionsFromConfigRoutesNil: ключ routes отсутствует → полный туннель
// (default route через шлюз).
func TestOptionsFromConfigRoutesNil(t *testing.T) {
	opts, err := OptionsFromConfig(minimalClientConfig())
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	want := []tunnel.Route{
		{Destination: "0.0.0.0/0", Gateway: "10.0.0.1"},
	}
	if !reflect.DeepEqual(opts.Routes, want) {
		t.Fatalf("routes = %+v, want %+v", opts.Routes, want)
	}
}

// TestOptionsFromConfigRoutesEmpty: явный routes: [] → без маршрутов.
func TestOptionsFromConfigRoutesEmpty(t *testing.T) {
	cfg := minimalClientConfig()
	cfg.Network.Routes = []config.Route{}
	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if len(opts.Routes) != 0 {
		t.Fatalf("routes = %+v, want empty", opts.Routes)
	}
}

// TestOptionsFromConfigRoutesShorthand: строковая форма → прямой маршрут
// через туннель (gateway пустой).
func TestOptionsFromConfigRoutesShorthand(t *testing.T) {
	cfg := minimalClientConfig()
	cfg.Network.Routes = []config.Route{
		{Destination: "10.20.0.0/16"},
	}
	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	want := []tunnel.Route{
		{Destination: "10.20.0.0/16", Gateway: ""},
	}
	if !reflect.DeepEqual(opts.Routes, want) {
		t.Fatalf("routes = %+v, want %+v", opts.Routes, want)
	}
}

// TestOptionsFromConfigRoutesGateway: объектная форма с gateway сохраняет его.
func TestOptionsFromConfigRoutesGateway(t *testing.T) {
	cfg := minimalClientConfig()
	cfg.Network.Routes = []config.Route{
		{Destination: "10.20.0.0/16", Gateway: "10.0.0.1"},
	}
	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	want := []tunnel.Route{
		{Destination: "10.20.0.0/16", Gateway: "10.0.0.1"},
	}
	if !reflect.DeepEqual(opts.Routes, want) {
		t.Fatalf("routes = %+v, want %+v", opts.Routes, want)
	}
}

// TestOptionsFromConfigTransportDefault: пустой transport → "auto"
// (QUIC-first с переключением на TCP).
func TestOptionsFromConfigTransportDefault(t *testing.T) {
	opts, err := OptionsFromConfig(minimalClientConfig())
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if opts.Transport != "auto" {
		t.Fatalf("transport = %q, want %q", opts.Transport, "auto")
	}
	if opts.DialTimeout <= 0 {
		t.Fatalf("DialTimeout = %v, want > 0", opts.DialTimeout)
	}
}

// TestOptionsFromConfigTransportQuic: явный transport сохраняется.
func TestOptionsFromConfigTransportQuic(t *testing.T) {
	cfg := minimalClientConfig()
	cfg.Client.Transport = "quic"
	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if opts.Transport != "quic" {
		t.Fatalf("transport = %q, want %q", opts.Transport, "quic")
	}
}

// TestOptionsBlockIPv6DefaultFullTunnel: по умолчанию блокировка IPv6
// включена при полном туннеле (routes не задан → default-маршрут).
func TestOptionsBlockIPv6DefaultFullTunnel(t *testing.T) {
	opts, err := OptionsFromConfig(minimalClientConfig())
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if !opts.BlockIPv6 {
		t.Fatal("BlockIPv6 = false, want true (default for full tunnel)")
	}
}

// TestOptionsBlockIPv6DefaultSplit: при split-tunnel (без default-маршрута)
// блокировка по умолчанию выключена — v6 маршрутизацией не мешаем.
func TestOptionsBlockIPv6DefaultSplit(t *testing.T) {
	cfg := minimalClientConfig()
	cfg.Network.Routes = []config.Route{{Destination: "10.20.0.0/16"}}
	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if opts.BlockIPv6 {
		t.Fatal("BlockIPv6 = true, want false (split tunnel default)")
	}
}

// TestOptionsBlockIPv6Explicit: явный block_ipv6 переопределяет поведение
// при любых маршрутах.
func TestOptionsBlockIPv6Explicit(t *testing.T) {
	// Явный false при full-tunnel.
	falseV := false
	cfg := minimalClientConfig()
	cfg.Network.BlockIPv6 = &falseV
	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if opts.BlockIPv6 {
		t.Fatal("BlockIPv6 = true, want false (explicit block_ipv6: false)")
	}

	// Явный true при split-tunnel.
	trueV := true
	cfg2 := minimalClientConfig()
	cfg2.Network.Routes = []config.Route{{Destination: "10.20.0.0/16"}}
	cfg2.Network.BlockIPv6 = &trueV
	opts2, err := OptionsFromConfig(cfg2)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if !opts2.BlockIPv6 {
		t.Fatal("BlockIPv6 = false, want true (explicit block_ipv6: true)")
	}
}

// TestResolveServerHosts: IP-адреса для исключения из туннеля — литералы и
// hostname, без дубликатов, с учётом ip_family. Hostname проверяется на
// localhost (резолвится локально, без DNS).
func TestResolveServerHosts(t *testing.T) {
	t.Run("literals and dedupe", func(t *testing.T) {
		hosts, errs := resolveServerHosts([]string{
			"10.0.0.1:443", "[::1]:443", "10.0.0.1:8443",
		}, "auto")
		if len(errs) != 0 {
			t.Fatalf("unexpected errors: %v", errs)
		}
		want := []string{"10.0.0.1", "::1"}
		if !reflect.DeepEqual(hosts, want) {
			t.Fatalf("hosts = %v, want %v (dedupe by IP)", hosts, want)
		}
	})

	t.Run("family filter", func(t *testing.T) {
		hosts, errs := resolveServerHosts([]string{"10.0.0.1:443"}, "ipv4")
		if len(errs) != 0 || !reflect.DeepEqual(hosts, []string{"10.0.0.1"}) {
			t.Fatalf("ipv4: hosts = %v, errs = %v", hosts, errs)
		}
		hosts, errs = resolveServerHosts([]string{"[::1]:443"}, "ipv6")
		if len(errs) != 0 || !reflect.DeepEqual(hosts, []string{"::1"}) {
			t.Fatalf("ipv6: hosts = %v, errs = %v", hosts, errs)
		}
	})

	t.Run("mismatched family", func(t *testing.T) {
		hosts, errs := resolveServerHosts([]string{"10.0.0.1:443"}, "ipv6")
		if len(hosts) != 0 || len(errs) != 1 {
			t.Fatalf("hosts = %v, errs = %v, want one error", hosts, errs)
		}
	})

	t.Run("hostname", func(t *testing.T) {
		hosts, errs := resolveServerHosts([]string{"localhost:443"}, "auto")
		if len(errs) != 0 || len(hosts) == 0 {
			t.Fatalf("hosts = %v, errs = %v", hosts, errs)
		}
		for _, h := range hosts {
			if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
				t.Fatalf("hostname resolved to %q, want a loopback IP", h)
			}
		}
	})

	t.Run("bad entries do not block others", func(t *testing.T) {
		hosts, errs := resolveServerHosts([]string{"10.0.0.1:443", ""}, "auto")
		if !reflect.DeepEqual(hosts, []string{"10.0.0.1"}) || len(errs) != 1 {
			t.Fatalf("hosts = %v, errs = %v", hosts, errs)
		}
	})
}

// TestNewClientRejectsUnknownTransport: неизвестный транспорт отклоняется.
func TestNewClientRejectsUnknownTransport(t *testing.T) {
	cfg := minimalClientConfig()
	cfg.Client.Transport = "udp"
	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}

	_, err = New(&tls.Config{}, opts, nil)
	if err == nil {
		t.Fatal("expected error for unknown transport, got nil")
	}
}

// TestOptionsALPN: по умолчанию ALPN = ["h2"], явный пустой список его
// отключает.
func TestOptionsALPN(t *testing.T) {
	opts, err := OptionsFromConfig(minimalClientConfig())
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if !reflect.DeepEqual(opts.ALPN, []string{"h2"}) {
		t.Fatalf("ALPN = %v, want [h2]", opts.ALPN)
	}

	cfg := minimalClientConfig()
	cfg.TLS = &config.TLSConfig{ALPN: []string{}}
	opts, err = OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if len(opts.ALPN) != 0 {
		t.Fatalf("ALPN = %v, want empty", opts.ALPN)
	}
}

// TestOptionsFingerprint: отпечаток нормализуется, проверяется на
// известность и несовместимость с QUIC.
func TestOptionsFingerprint(t *testing.T) {
	cfg := minimalClientConfig()
	cfg.TLS = &config.TLSConfig{Fingerprint: " Chrome "}
	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if opts.Fingerprint != "chrome" {
		t.Fatalf("fingerprint = %q, want chrome", opts.Fingerprint)
	}

	cfg.Client.Transport = "quic"
	if _, err := OptionsFromConfig(cfg); err == nil {
		t.Fatal("expected error for fingerprint with transport: quic")
	}

	cfg = minimalClientConfig()
	cfg.TLS = &config.TLSConfig{Fingerprint: "netscape"}
	if _, err := OptionsFromConfig(cfg); err == nil {
		t.Fatal("expected error for unknown fingerprint")
	}
}

// TestOptionsKeyExchange: tls.key_exchange нормализуется и проверяется, а
// заданный режим попадает в TLS-конфиг, который клиент собирает на каждый
// dial.
func TestOptionsKeyExchange(t *testing.T) {
	cfg := minimalClientConfig()
	cfg.TLS = &config.TLSConfig{KeyExchange: " Classical "}
	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if opts.KeyExchange != "classical" {
		t.Fatalf("key_exchange = %q, want classical", opts.KeyExchange)
	}

	cfg = minimalClientConfig()
	cfg.TLS = &config.TLSConfig{KeyExchange: "quantum"}
	if _, err := OptionsFromConfig(cfg); err == nil {
		t.Fatal("expected error for unknown key_exchange")
	}
	opts.KeyExchange = "quantum"
	if _, err := New(&tls.Config{}, opts, nil); err == nil {
		t.Fatal("expected error for unknown key_exchange in New")
	}

	// Хранилище нужно только для сборки конфига: сертификаты читаются при
	// handshake, до которого тест не доходит.
	c := &Client{opts: Options{CertStore: &vtls.CertStore{}, KeyExchange: "classical"}}
	dialCfg, err := c.dialTLSConfig("127.0.0.1")
	if err != nil {
		t.Fatalf("dialTLSConfig: %v", err)
	}
	wantClassical := []tls.CurveID{tls.X25519, tls.CurveP256}
	if !reflect.DeepEqual(dialCfg.CurvePreferences, wantClassical) {
		t.Fatalf("classical CurvePreferences = %v, want %v", dialCfg.CurvePreferences, wantClassical)
	}

	c.opts.KeyExchange = ""
	dialCfg, err = c.dialTLSConfig("127.0.0.1")
	if err != nil {
		t.Fatalf("dialTLSConfig: %v", err)
	}
	wantHybrid := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	if !reflect.DeepEqual(dialCfg.CurvePreferences, wantHybrid) {
		t.Fatalf("default CurvePreferences = %v, want hybrid %v", dialCfg.CurvePreferences, wantHybrid)
	}
}

// TestOptionsIPFamily: по умолчанию auto, допустимые значения читаются,
// неизвестное — ошибка.
func TestOptionsIPFamily(t *testing.T) {
	opts, err := OptionsFromConfig(minimalClientConfig())
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if opts.IPFamily != "auto" {
		t.Fatalf("ip_family = %q, want auto", opts.IPFamily)
	}

	cfg := minimalClientConfig()
	cfg.Client.IPFamily = "IPv6"
	opts, err = OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: %v", err)
	}
	if opts.IPFamily != "ipv6" {
		t.Fatalf("ip_family = %q, want ipv6", opts.IPFamily)
	}

	cfg.Client.IPFamily = "ipx"
	if _, err := OptionsFromConfig(cfg); err == nil {
		t.Fatal("expected error for unknown ip_family")
	}
}

// TestDialAddrForFamily: auto не меняет адрес; для литералов проверяется
// семейство; hostname разрешается в адрес нужного семейства.
func TestDialAddrForFamily(t *testing.T) {
	if got, err := dialAddrForFamily("[::1]:443", "auto"); err != nil || got != "[::1]:443" {
		t.Fatalf("auto = %q, %v", got, err)
	}
	if got, err := dialAddrForFamily("[::1]:443", "ipv6"); err != nil || got != "[::1]:443" {
		t.Fatalf("ipv6 literal = %q, %v", got, err)
	}
	if _, err := dialAddrForFamily("[::1]:443", "ipv4"); err == nil {
		t.Fatal("expected error: IPv6 literal with ip_family ipv4")
	}
	if got, err := dialAddrForFamily("127.0.0.1:443", "ipv4"); err != nil || got != "127.0.0.1:443" {
		t.Fatalf("ipv4 literal = %q, %v", got, err)
	}
	if _, err := dialAddrForFamily("127.0.0.1:443", "ipv6"); err == nil {
		t.Fatal("expected error: IPv4 literal with ip_family ipv6")
	}

	// localhost имеет оба семейства — выбирается нужное.
	got, err := dialAddrForFamily("localhost:443", "ipv4")
	if err != nil {
		t.Fatalf("localhost ipv4: %v", err)
	}
	if ip := net.ParseIP(strings.Split(got, ":")[0]); ip == nil || ip.To4() == nil {
		t.Fatalf("localhost ipv4 resolved to %q", got)
	}
}

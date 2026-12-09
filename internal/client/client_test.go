package client

import (
	"crypto/tls"
	"net"
	"reflect"
	"strings"
	"testing"

	"vpn/internal/config"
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

// TestResolveServerHost: извлечение IP-адреса сервера (IPv4 или IPv6) для
// исключения из туннеля. Hostname не тестируется (требует DNS).
func TestResolveServerHost(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "host:port", in: "10.0.0.1:443", want: "10.0.0.1"},
		{name: "bare ip", in: "10.0.0.1", want: "10.0.0.1"},
		{name: "ipv6 host:port", in: "[::1]:443", want: "::1"},
		{name: "bare ipv6", in: "2a0d:6c2:16::11c", want: "2a0d:6c2:16::11c"},
		{name: "empty", in: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveServerHost(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("resolveServerHost(%q): expected error, got %q", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveServerHost(%q): unexpected error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("resolveServerHost(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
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

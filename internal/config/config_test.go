package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"vpn/pkg/crypto"
)

// TestLoadRoutesShorthand проверяет краткую строковую форму маршрутов.
func TestLoadRoutesShorthand(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	cfgData := `
client:
  server_addr: "vpn.example.com:443"
  cert_file: "certs/client.crt"
  key_file: "certs/client.key"
  ca_file: "certs/ca.crt"
  local_addr: "10.0.0.2"

network:
  subnet: "10.0.0.0/24"
  routes:
    - "10.20.0.0/16"
    - "192.168.10.0/24"
`
	if err := os.WriteFile(path, []byte(cfgData), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Network == nil || len(cfg.Network.Routes) != 2 {
		t.Fatalf("routes = %+v, want 2 entries", cfg.Network.Routes)
	}
	want := []Route{
		{Destination: "10.20.0.0/16"},
		{Destination: "192.168.10.0/24"},
	}
	if !reflect.DeepEqual(cfg.Network.Routes, want) {
		t.Fatalf("routes = %+v, want %+v", cfg.Network.Routes, want)
	}
}

// TestLoadRoutesMapping проверяет полную объектную форму маршрутов.
func TestLoadRoutesMapping(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	cfgData := `
client:
  server_addr: "vpn.example.com:443"
  cert_file: "certs/client.crt"
  key_file: "certs/client.key"
  ca_file: "certs/ca.crt"
  local_addr: "10.0.0.2"

network:
  subnet: "10.0.0.0/24"
  routes:
    - destination: "10.20.0.0/16"
      gateway: "10.0.0.1"
`
	if err := os.WriteFile(path, []byte(cfgData), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []Route{
		{Destination: "10.20.0.0/16", Gateway: "10.0.0.1"},
	}
	if !reflect.DeepEqual(cfg.Network.Routes, want) {
		t.Fatalf("routes = %+v, want %+v", cfg.Network.Routes, want)
	}
}

// TestLoadTransport проверяет парсинг transport для клиента и сервера.
func TestLoadTransport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfgData := `
client:
  server_addr: "vpn.example.com:443"
  cert_file: "certs/client.crt"
  key_file: "certs/client.key"
  ca_file: "certs/ca.crt"
  local_addr: "10.0.0.2"
  transport: "tcp"

server:
  listen: "0.0.0.0:443"
  cert_file: "certs/server.crt"
  key_file: "certs/server.key"
  ca_file: "certs/ca.crt"
  transport: "dual"

network:
  subnet: "10.0.0.0/24"
`
	if err := os.WriteFile(path, []byte(cfgData), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Client == nil || cfg.Client.Transport != "tcp" {
		t.Fatalf("client transport = %+v, want %q", cfg.Client, "tcp")
	}
	if cfg.Server == nil || cfg.Server.Transport != "dual" {
		t.Fatalf("server transport = %+v, want %q", cfg.Server, "dual")
	}
}

// TestLoadBlockIPv6 проверяет парсинг network.block_ipv6 (true/false/пусто).
func TestLoadBlockIPv6(t *testing.T) {
	for _, tt := range []struct {
		name string
		key  string
		want *bool
	}{
		{name: "explicit false", key: "  block_ipv6: false\n", want: boolPtr(false)},
		{name: "explicit true", key: "  block_ipv6: true\n", want: boolPtr(true)},
		{name: "absent", key: "", want: nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "client.yaml")
			cfgData := `
client:
  server_addr: "vpn.example.com:443"
  cert_file: "certs/client.crt"
  key_file: "certs/client.key"
  ca_file: "certs/ca.crt"
  local_addr: "10.0.0.2"

network:
  subnet: "10.0.0.0/24"
` + tt.key
			if err := os.WriteFile(path, []byte(cfgData), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if tt.want == nil {
				if cfg.Network.BlockIPv6 != nil {
					t.Fatalf("BlockIPv6 = %v, want nil (absent)", *cfg.Network.BlockIPv6)
				}
				return
			}
			if cfg.Network.BlockIPv6 == nil || *cfg.Network.BlockIPv6 != *tt.want {
				t.Fatalf("BlockIPv6 = %v, want %v", cfg.Network.BlockIPv6, *tt.want)
			}
		})
	}
}

func boolPtr(b bool) *bool { return &b }

// TestLoadServerRotationDefaults проверяет значения по умолчанию для
// автоматического продления: cert_watch_interval, ca_key_file, cert_push
// и отдельный срок клиентских листов (30 дней).
func TestLoadServerRotationDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	cfgData := `
server:
  listen_addr: ":8443"
  cert_file: "certs/server.crt"
  key_file: "certs/server.key"
  ca_file: "certs/ca.crt"
`
	if err := os.WriteFile(path, []byte(cfgData), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.CertWatchInterval <= 0 {
		t.Fatalf("CertWatchInterval = %v, want > 0 (auto-rotation enabled)", cfg.Server.CertWatchInterval)
	}
	if cfg.Server.CAKeyFile != "certs/ca.key" {
		t.Fatalf("CAKeyFile = %q, want %q (derived from ca_file)", cfg.Server.CAKeyFile, "certs/ca.key")
	}
	if !cfg.Server.CertPushEnabled() {
		t.Fatal("CertPushEnabled() = false, want true (default enabled with ca_key_file)")
	}
	if cfg.Server.ClientLeafValidity != crypto.DefaultClientLeafValidity {
		t.Fatalf("ClientLeafValidity = %v, want %v (default)", cfg.Server.ClientLeafValidity, crypto.DefaultClientLeafValidity)
	}
}

// TestLoadClientLeafValidity проверяет client_leaf_validity: он не зависит
// от leaf_validity (срок серверного листа), а без явного значения действует
// 30-дневный срок — клиент может быть офлайн дольше серверного листа.
func TestLoadClientLeafValidity(t *testing.T) {
	for _, tt := range []struct {
		name string
		key  string
		want time.Duration
	}{
		{name: "default", key: "", want: crypto.DefaultClientLeafValidity},
		{name: "independent from leaf_validity", key: "  leaf_validity: \"2h\"\n", want: crypto.DefaultClientLeafValidity},
		{name: "explicit client", key: "  client_leaf_validity: \"720h\"\n", want: 720 * time.Hour},
		{name: "both explicit", key: "  leaf_validity: \"2h\"\n  client_leaf_validity: \"720h\"\n", want: 720 * time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "server.yaml")
			cfgData := `
server:
  listen_addr: ":8443"
  cert_file: "certs/server.crt"
  key_file: "certs/server.key"
  ca_file: "certs/ca.crt"
` + tt.key
			if err := os.WriteFile(path, []byte(cfgData), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Server.ClientLeafValidity != tt.want {
				t.Fatalf("ClientLeafValidity = %v, want %v", cfg.Server.ClientLeafValidity, tt.want)
			}
		})
	}
}

// TestLoadServerRotationExplicitFalse проверяет, что явный cert_push: false
// уважается (не переопределяется значением по умолчанию).
func TestLoadServerRotationExplicitFalse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	cfgData := `
server:
  listen_addr: ":8443"
  cert_file: "certs/server.crt"
  key_file: "certs/server.key"
  ca_file: "certs/ca.crt"
  cert_push: false
`
	if err := os.WriteFile(path, []byte(cfgData), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.CertPushEnabled() {
		t.Fatal("CertPushEnabled() = true, want false (explicit cert_push: false)")
	}
}

// TestLoadRoutesInvalid проверяет понятную ошибку для неподдерживаемой формы.
func TestLoadRoutesInvalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	cfgData := `
client:
  server_addr: "vpn.example.com:443"
  cert_file: "certs/client.crt"
  key_file: "certs/client.key"
  ca_file: "certs/ca.crt"
  local_addr: "10.0.0.2"

network:
  subnet: "10.0.0.0/24"
  routes:
    - 42
`
	if err := os.WriteFile(path, []byte(cfgData), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load: expected error for integer route")
	}
	if !strings.Contains(err.Error(), "route must be a string") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// clientConfigWithTLS собирает минимальный конфиг клиента с TLS-секцией.
func clientConfigWithTLS(t *testing.T, tlsSection string) *Config {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	data := `
client:
  server_addr: "vpn.example.com:443"
  cert_file: "certs/client.crt"
  key_file: "certs/client.key"
  ca_file: "certs/ca.crt"
  local_addr: "10.0.0.2"

network:
  subnet: "10.0.0.0/24"
` + tlsSection
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cfg
}

// TestALPNProtos: по умолчанию ALPN = ["h2"] (маскировка), явный список
// сохраняется, явный пустой отключает ALPN.
func TestALPNProtos(t *testing.T) {
	cases := []struct {
		name string
		tls  string
		want []string
	}{
		{"default", "", []string{"h2"}},
		{"explicit", "tls:\n  alpn:\n    - h2\n    - http/1.1\n", []string{"h2", "http/1.1"}},
		{"disabled", "tls:\n  alpn: []\n", []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := clientConfigWithTLS(t, tc.tls)
			if got := cfg.ALPNProtos(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ALPNProtos() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestClientFingerprint: tls.fingerprint читается как есть (нормализация —
// на стороне клиента).
func TestClientFingerprint(t *testing.T) {
	if got := clientConfigWithTLS(t, "").ClientFingerprint(); got != "" {
		t.Fatalf("default fingerprint = %q, want empty", got)
	}
	cfg := clientConfigWithTLS(t, "tls:\n  fingerprint: \"Chrome\"\n")
	if got := cfg.ClientFingerprint(); got != "Chrome" {
		t.Fatalf("fingerprint = %q, want Chrome", got)
	}
}

// TestServerCA: по умолчанию проверка pinned (""), значение читается как есть.
func TestServerCA(t *testing.T) {
	if got := clientConfigWithTLS(t, "").ServerCA(); got != "" {
		t.Fatalf("default server_ca = %q, want empty (pinned)", got)
	}
	cfg := clientConfigWithTLS(t, "tls:\n  server_ca: \"system\"\n")
	if got := cfg.ServerCA(); got != "system" {
		t.Fatalf("server_ca = %q, want system", got)
	}
}

// TestTLSKeyExchange: по умолчанию ключ не задан ("" — гибрид), значение
// читается как есть (разбор — на стороне сервера и клиента).
func TestTLSKeyExchange(t *testing.T) {
	if got := clientConfigWithTLS(t, "").TLSKeyExchange(); got != "" {
		t.Fatalf("default key_exchange = %q, want empty (hybrid)", got)
	}
	cfg := clientConfigWithTLS(t, "tls:\n  key_exchange: \"classical\"\n")
	if got := cfg.TLSKeyExchange(); got != "classical" {
		t.Fatalf("key_exchange = %q, want classical", got)
	}
}

// TestServerAddresses: адреса для перебора — server_addr первым, затем
// server_addrs; пустые строки и дубликаты отбрасываются.
func TestServerAddresses(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		want []string
	}{
		{
			name: "only server_addr (old configs)",
			cfg:  &Config{Client: &ClientConfig{ServerAddr: "a.example.com:443"}},
			want: []string{"a.example.com:443"},
		},
		{
			name: "server_addr plus list",
			cfg: &Config{Client: &ClientConfig{
				ServerAddr:  "a.example.com:443",
				ServerAddrs: []string{"b.example.com:443", "c.example.com:443"},
			}},
			want: []string{"a.example.com:443", "b.example.com:443", "c.example.com:443"},
		},
		{
			name: "only list",
			cfg: &Config{Client: &ClientConfig{
				ServerAddrs: []string{"b.example.com:443"},
			}},
			want: []string{"b.example.com:443"},
		},
		{
			name: "trim, skip empty, dedupe case-insensitive",
			cfg: &Config{Client: &ClientConfig{
				ServerAddr:  " a.example.com:443 ",
				ServerAddrs: []string{"", "A.EXAMPLE.COM:443", "b.example.com:443"},
			}},
			want: []string{"a.example.com:443", "b.example.com:443"},
		},
		{name: "empty", cfg: &Config{Client: &ClientConfig{}}, want: nil},
		{name: "no client section", cfg: &Config{}, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.ServerAddresses(); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ServerAddresses() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestLoadServerAddrsAndServerName: ключи server_addrs и tls.server_name
// читаются из YAML.
func TestLoadServerAddrsAndServerName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	cfgData := `
client:
  server_addr: "vpn.example.com:443"
  server_addrs:
    - "vpn2.example.com:443"
    - "203.0.113.10:443"
  cert_file: "certs/client.crt"
  key_file: "certs/client.key"
  ca_file: "certs/ca.crt"
  local_addr: "10.0.0.2"

tls:
  server_name: "vpn.example.com"

network:
  subnet: "10.0.0.0/24"
`
	if err := os.WriteFile(path, []byte(cfgData), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"vpn.example.com:443", "vpn2.example.com:443", "203.0.113.10:443"}
	if got := cfg.ServerAddresses(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ServerAddresses() = %v, want %v", got, want)
	}
	if got := cfg.ClientServerName(); got != "vpn.example.com" {
		t.Fatalf("ClientServerName() = %q, want vpn.example.com", got)
	}
}

// TestCertAutoRenewEnabled: по умолчанию включено, явный false выключает,
// значение читается из YAML.
func TestCertAutoRenewEnabled(t *testing.T) {
	if !(&ServerConfig{}).CertAutoRenewEnabled() {
		t.Fatal("default cert_auto_renew = false, want true")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	data := `
server:
  listen_addr: ":443"
  transport: "tcp"
  cert_file: "certs/server.crt"
  key_file: "certs/server.key"
  ca_file: "certs/ca.crt"
  cert_auto_renew: false
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.CertAutoRenewEnabled() {
		t.Fatal("cert_auto_renew: false not applied")
	}
}

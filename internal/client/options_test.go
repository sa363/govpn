package client

import (
	"strings"
	"testing"

	"vpn/internal/config"
)

func TestOptionsFromConfigDefaultRoute(t *testing.T) {
	cfg := &config.Config{
		Client: &config.ClientConfig{
			ServerAddr: "vpn.example.com:443",
			CertFile:   "certs/client.crt",
			KeyFile:    "certs/client.key",
			CAFile:     "certs/ca.crt",
			TUNDevice:  "tun0",
			LocalAddr:  "10.0.0.2",
			RemoteAddr: "10.0.0.1",
			MTU:        1400,
		},
		Network: &config.NetworkConfig{
			Subnet:     "10.0.0.0/24",
			Gateway:    "10.0.0.1",
			DNSServers: []string{"8.8.8.8", "8.8.4.4"},
		},
	}

	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: unexpected error: %v", err)
	}

	if opts.ServerAddr != "vpn.example.com:443" {
		t.Errorf("ServerAddr = %q, want vpn.example.com:443", opts.ServerAddr)
	}
	if opts.LocalAddr != "10.0.0.2/24" {
		t.Errorf("LocalAddr = %q, want 10.0.0.2/24", opts.LocalAddr)
	}
	if opts.RemoteAddr != "10.0.0.1" {
		t.Errorf("RemoteAddr = %q, want 10.0.0.1", opts.RemoteAddr)
	}
	if opts.MTU != 1400 {
		t.Errorf("MTU = %d, want 1400", opts.MTU)
	}

	// Без явных маршрутов — полный туннель (default route).
	if len(opts.Routes) != 1 {
		t.Fatalf("expected 1 default route, got %d", len(opts.Routes))
	}
	if opts.Routes[0].Destination != "0.0.0.0/0" {
		t.Errorf("route destination = %q, want 0.0.0.0/0", opts.Routes[0].Destination)
	}
	if opts.Routes[0].Gateway != "10.0.0.1" {
		t.Errorf("route gateway = %q, want 10.0.0.1", opts.Routes[0].Gateway)
	}
}

func TestOptionsFromConfigSplitTunneling(t *testing.T) {
	cfg := &config.Config{
		Client: &config.ClientConfig{
			ServerAddr: "vpn.example.com:443",
			LocalAddr:  "10.0.0.2",
		},
		Network: &config.NetworkConfig{
			Subnet:  "10.0.0.0/24",
			Gateway: "10.0.0.1",
			Routes: []config.Route{
				{Destination: "10.20.0.0/16", Gateway: "10.0.0.1"},
				{Destination: "192.168.0.0/16"},
			},
		},
	}

	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: unexpected error: %v", err)
	}

	if len(opts.Routes) != 2 {
		t.Fatalf("expected 2 routes, got %d", len(opts.Routes))
	}
	if opts.Routes[0].Destination != "10.20.0.0/16" {
		t.Errorf("route[0] destination = %q", opts.Routes[0].Destination)
	}
	if opts.Routes[1].Gateway != "" {
		t.Errorf("route[1] gateway = %q, want empty (direct)", opts.Routes[1].Gateway)
	}
}

func TestOptionsFromConfigExplicitEmptyRoutes(t *testing.T) {
	// Явный пустой список routes: [] — НЕ добавлять default route.
	// Отличается от отсутствия ключа (nil), который даёт полный туннель.
	cfg := &config.Config{
		Client: &config.ClientConfig{
			ServerAddr: "vpn.example.com:443",
			LocalAddr:  "10.0.0.2",
		},
		Network: &config.NetworkConfig{
			Subnet:  "10.0.0.0/24",
			Gateway: "10.0.0.1",
			Routes:  []config.Route{},
		},
	}

	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: unexpected error: %v", err)
	}

	if opts.Routes == nil {
		t.Fatal("Routes = nil, want non-nil empty slice")
	}
	if len(opts.Routes) != 0 {
		t.Fatalf("expected 0 routes, got %d: %v", len(opts.Routes), opts.Routes)
	}
}

func TestOptionsFromConfigDefaults(t *testing.T) {
	cfg := &config.Config{
		Client: &config.ClientConfig{
			ServerAddr: "vpn.example.com:443",
			LocalAddr:  "10.0.0.2",
		},
		Network: &config.NetworkConfig{
			Subnet:  "10.0.0.0/24",
			Gateway: "10.0.0.1",
		},
	}

	opts, err := OptionsFromConfig(cfg)
	if err != nil {
		t.Fatalf("OptionsFromConfig: unexpected error: %v", err)
	}

	// Дефолты: tun0, MTU 1400, remote = gateway.
	if opts.TUNDevice != "tun0" {
		t.Errorf("TUNDevice = %q, want tun0", opts.TUNDevice)
	}
	if opts.MTU != 1400 {
		t.Errorf("MTU = %d, want 1400", opts.MTU)
	}
	if opts.RemoteAddr != "10.0.0.1" {
		t.Errorf("RemoteAddr = %q, want 10.0.0.1", opts.RemoteAddr)
	}
}

func TestOptionsFromConfigErrors(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *config.Config
		wantErr string
	}{
		{
			name:    "missing client section",
			cfg:     &config.Config{},
			wantErr: "client section",
		},
		{
			name: "missing server address",
			cfg: &config.Config{
				Client:  &config.ClientConfig{LocalAddr: "10.0.0.2"},
				Network: &config.NetworkConfig{Subnet: "10.0.0.0/24", Gateway: "10.0.0.1"},
			},
			wantErr: "server_addr",
		},
		{
			name: "missing local address",
			cfg: &config.Config{
				Client:  &config.ClientConfig{ServerAddr: "vpn:443"},
				Network: &config.NetworkConfig{Subnet: "10.0.0.0/24", Gateway: "10.0.0.1"},
			},
			wantErr: "local_addr",
		},
		{
			name: "missing subnet",
			cfg: &config.Config{
				Client:  &config.ClientConfig{ServerAddr: "vpn:443", LocalAddr: "10.0.0.2"},
				Network: &config.NetworkConfig{Gateway: "10.0.0.1"},
			},
			wantErr: "network.subnet",
		},
		{
			name: "missing remote address",
			cfg: &config.Config{
				Client:  &config.ClientConfig{ServerAddr: "vpn:443", LocalAddr: "10.0.0.2"},
				Network: &config.NetworkConfig{Subnet: "10.0.0.0/24"},
			},
			wantErr: "remote_addr",
		},
		{
			name: "invalid subnet",
			cfg: &config.Config{
				Client:  &config.ClientConfig{ServerAddr: "vpn:443", LocalAddr: "10.0.0.2"},
				Network: &config.NetworkConfig{Subnet: "not-a-cidr", Gateway: "10.0.0.1"},
			},
			wantErr: "parse subnet",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := OptionsFromConfig(tt.cfg)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

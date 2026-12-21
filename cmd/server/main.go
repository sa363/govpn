//go:build linux
// +build linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"vpn/internal/auth"
	"vpn/internal/config"
	"vpn/internal/router"
	"vpn/internal/server"
	"vpn/internal/tls"
	"vpn/internal/tunnel"
	"vpn/pkg/logger"
)

func main() {
	log := logger.New("info", "text", os.Stderr)

	cfgPath := os.Getenv("VPN_CONFIG")
	if cfgPath == "" {
		cfgPath = "configs/server.yaml"
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}

	if cfg.Server == nil {
		fmt.Fprintln(os.Stderr, "config must define a server section")
		os.Exit(1)
	}

	log.Info("starting SSL VPN server",
		"listen_addr", cfg.Server.ListenAddr,
		"mtu", cfg.Server.MTU,
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := runServer(ctx, cfg, log); err != nil {
		log.Error("server error", "error", err)
		os.Exit(1)
	}
}

func runServer(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	// TLS конфигурация с mTLS и поддержкой ротации сертификатов.
	crlPath := filepath.Join(filepath.Dir(cfg.Server.CAFile), "crl.json")

	// Диапазон версий TLS из секции tls (по умолчанию — строго TLS 1.3).
	var vr tls.VersionRange
	if cfg.TLS != nil {
		var err error
		vr, err = tls.ParseVersionRange(cfg.TLS.MinVersion, cfg.TLS.MaxVersion)
		if err != nil {
			return err
		}
	}

	// Обмен ключами из секции tls (по умолчанию — гибридный постквантовый).
	kex, err := tls.ParseKeyExchange(cfg.TLSKeyExchange(), vr)
	if err != nil {
		return err
	}

	tlsConfig, certStore, err := tls.NewServerConfigALPN(cfg.Server.CertFile, cfg.Server.KeyFile, cfg.Server.CAFile, crlPath, cfg.ALPNProtos(), kex, vr)
	if err != nil {
		return fmt.Errorf("tls config: %w", err)
	}

	// Параметры сети и TUN-интерфейса.
	subnet, gateway, subnet6, gateway6, err := parseNetwork(cfg.Network)
	if err != nil {
		return err
	}

	mtu := tunSettings(cfg)

	tunDev, err := tunnel.NewTUN(mtu)
	if err != nil {
		return fmt.Errorf("create TUN device: %w", err)
	}

	// Настройка интерфейса: адреса шлюза (IPv4 и, если настроен, IPv6)
	// + MTU. Имя интерфейса выбирает ядро (первый свободный tunN) —
	// берём фактическое из устройства.
	ifaceCfg := &tunnel.InterfaceConfig{
		Address: (&net.IPNet{IP: gateway, Mask: subnet.Mask}).String(),
		MTU:     mtu,
	}
	if subnet6 != nil {
		ifaceCfg.Address6 = (&net.IPNet{IP: gateway6, Mask: subnet6.Mask}).String()
	}
	if err := tunnel.ConfigureInterface(tunDev.Name(), ifaceCfg); err != nil {
		_ = tunDev.Close()
		return fmt.Errorf("configure TUN interface: %w", err)
	}

	// NAT для выхода клиентов в интернет (опционально).
	if cfg.Network != nil && cfg.Network.NAT {
		natIface := cfg.Network.NATInterface
		if err := tunnel.EnableNAT(cfg.Network.Subnet, natIface); err != nil {
			log.Warn("NAT enabled in config but could not be applied; clients will not reach the internet",
				"error", err)
		} else {
			log.Info("NAT enabled for VPN subnet", "subnet", cfg.Network.Subnet, "interface", natIface)
		}
		if subnet6 != nil {
			if err := tunnel.EnableNAT6(cfg.Network.Subnet6, natIface); err != nil {
				log.Warn("IPv6 NAT enabled in config but could not be applied; clients will not reach IPv6 internet",
					"error", err)
			} else {
				log.Info("NAT66 enabled for VPN IPv6 subnet",
					"subnet", cfg.Network.Subnet6, "interface", natIface)
			}
		}
	}

	// Firewall: запрет доступа VPN-клиентов к выбранным сетям (опционально).
	// Правила ставятся отдельно для IPv4- и IPv6-подсети; из списка deny
	// каждая семья берёт только свои сети.
	if cfg.Network != nil && len(cfg.Network.FirewallDeny) > 0 {
		subnets := []string{cfg.Network.Subnet}
		if subnet6 != nil {
			subnets = append(subnets, cfg.Network.Subnet6)
		}
		for _, s := range subnets {
			if err := tunnel.ConfigureFirewall(s, cfg.Network.FirewallDeny); err != nil {
				log.Warn("firewall_deny configured but could not be applied",
					"subnet", s, "error", err)
			} else {
				log.Info("firewall rules applied for VPN subnet",
					"subnet", s,
					"deny", cfg.Network.FirewallDeny)
			}
		}
	}

	// Аутентификатор по сертификатам CA + CRL.
	authenticator, err := auth.NewCertAuthenticatorWithIPv6(
		cfg.Server.CAFile, crlPath, subnet, gateway, subnet6, gateway6)
	if err != nil {
		_ = tunDev.Close()
		return fmt.Errorf("init auth: %w", err)
	}

	// Маршрутизатор между клиентами.
	route := router.NewRouter(subnet)
	if subnet6 != nil {
		route.AddSubnet(subnet6)
	}

	// VPN-сервер.
	srv, err := server.New(cfg.Server, tlsConfig, tunDev, authenticator, route, log)
	if err != nil {
		_ = tunDev.Close()
		return err
	}
	srv.SetCertStore(certStore)

	if err := srv.Start(); err != nil {
		_ = tunDev.Close()
		return err
	}

	log.Info("SSL VPN server started",
		"tun", tunDev.Name(),
		"subnet", subnet.String(),
		"gateway", gateway.String(),
		"subnet6", ipNetString(subnet6),
		"gateway6", ipAddrString(gateway6),
		"key_exchange", kex)

	// Ротация сертификатов по SIGUSR1 (полезно после обновления
	// ca.crt/server.crt на диске, когда cert_watch_interval выключен).
	// Всегда перечитывает серверный сертификат/CA/CRL; при включённом
	// cert_push дополнительно рассылает клиентам новые листовые
	// сертификаты (см. Server.Rotate).
	usr1 := make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	defer signal.Stop(usr1)
	go func() {
		for range usr1 {
			log.Info("SIGUSR1 received, rotating certificates")
			if err := srv.Rotate(); err != nil {
				log.Error("cert rotation failed", "error", err)
			}
		}
	}()

	<-ctx.Done()
	log.Info("server shutting down")
	return srv.Close()
}

// parseNetwork разбирает IPv4- и (опционально) IPv6-подсети и адреса
// шлюзов из конфигурации. subnet6/gateway6 равны nil, если IPv6-подсеть
// не задана; задавать их нужно одновременно.
func parseNetwork(nc *config.NetworkConfig) (subnet *net.IPNet, gateway net.IP, subnet6 *net.IPNet, gateway6 net.IP, err error) {
	if nc == nil || nc.Subnet == "" || nc.Gateway == "" {
		return nil, nil, nil, nil, fmt.Errorf("network config requires subnet and gateway")
	}

	_, subnet, err = net.ParseCIDR(nc.Subnet)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse subnet %q: %w", nc.Subnet, err)
	}

	gateway = net.ParseIP(nc.Gateway)
	if gateway == nil {
		return nil, nil, nil, nil, fmt.Errorf("parse gateway %q: invalid IP", nc.Gateway)
	}

	if !subnet.Contains(gateway) {
		return nil, nil, nil, nil, fmt.Errorf("gateway %s is outside subnet %s", gateway, subnet)
	}

	if nc.Subnet6 == "" && nc.Gateway6 == "" {
		return subnet, gateway, nil, nil, nil
	}
	if nc.Subnet6 == "" || nc.Gateway6 == "" {
		return nil, nil, nil, nil, fmt.Errorf("network subnet6 and gateway6 must be set together")
	}

	_, subnet6, err = net.ParseCIDR(nc.Subnet6)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse subnet6 %q: %w", nc.Subnet6, err)
	}
	gateway6 = net.ParseIP(nc.Gateway6)
	if gateway6 == nil || gateway6.To4() != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse gateway6 %q: invalid IPv6 address", nc.Gateway6)
	}
	if !subnet6.Contains(gateway6) {
		return nil, nil, nil, nil, fmt.Errorf("gateway6 %s is outside subnet6 %s", nc.Gateway6, subnet6)
	}

	return subnet, gateway, subnet6, gateway6, nil
}

// ipNetString возвращает подсеть строкой; пустая строка для nil.
func ipNetString(n *net.IPNet) string {
	if n == nil {
		return ""
	}
	return n.String()
}

// ipAddrString возвращает адрес строкой; пустая строка для nil.
func ipAddrString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

// tunSettings возвращает MTU с приоритетом tunnel-секции.
func tunSettings(cfg *config.Config) int {
	mtu := 1400

	if cfg.Tunnel != nil && cfg.Tunnel.MTU > 0 {
		mtu = cfg.Tunnel.MTU
	} else if cfg.Server != nil && cfg.Server.MTU > 0 {
		mtu = cfg.Server.MTU
	}

	return mtu
}

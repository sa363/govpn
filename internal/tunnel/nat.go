//go:build linux
// +build linux

package tunnel

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"

	"github.com/vishvananda/netlink"
)

// DefaultInterface returns the name of the interface used by the default route
// (IPv4). It is used to pick the outgoing interface for NAT when none was
// explicitly configured.
func DefaultInterface() (string, error) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return "", fmt.Errorf("list routes: %w", err)
	}
	for _, r := range routes {
		// The default route has no destination (nil means 0.0.0.0/0).
		if r.Dst == nil || r.Dst.IP.Equal(net.IPv4zero) {
			link, err := netlink.LinkByIndex(r.LinkIndex)
			if err != nil {
				return "", fmt.Errorf("link by index %d: %w", r.LinkIndex, err)
			}
			return link.Attrs().Name, nil
		}
	}
	return "", fmt.Errorf("no default route found")
}

// EnableNAT turns the host into a gateway for the given VPN subnet:
//   - enables IPv4 forwarding (net.ipv4.ip_forward=1),
//   - adds an iptables MASQUERADE rule for traffic leaving iface,
//   - allows FORWARDing packets from the VPN subnet.
//
// If iface is empty, the interface of the default route is used.
// The function is idempotent: existing rules are not duplicated.
func EnableNAT(subnetCIDR, iface string) error {
	ipNet, err := parseSubnet(subnetCIDR)
	if err != nil {
		return err
	}

	if iface == "" {
		iface, err = DefaultInterface()
		if err != nil {
			return fmt.Errorf("nat: determine default interface: %w", err)
		}
	}

	// 1. Enable IPv4 forwarding.
	if err := enableForwarding(); err != nil {
		return err
	}

	// 2. Masquerade traffic from the VPN subnet going out through iface.
	if _, err := iptables("-t", "nat", "-C", "POSTROUTING",
		"-s", ipNet, "-o", iface, "-j", "MASQUERADE"); err != nil {
		if _, err := iptables("-t", "nat", "-A", "POSTROUTING",
			"-s", ipNet, "-o", iface, "-j", "MASQUERADE"); err != nil {
			return fmt.Errorf("nat: add MASQUERADE rule: %w", err)
		}
	}

	// 3. Allow forwarding packets from the VPN subnet.
	if _, err := iptables("-C", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
		if _, err := iptables("-A", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("nat: add FORWARD rule: %w", err)
		}
	}

	return nil
}

// DisableNAT removes the IPv4 rules added by EnableNAT. Errors are non-fatal
// for individual rules; the function returns the first error encountered.
func DisableNAT(subnetCIDR, iface string) error {
	ipNet, err := parseSubnet(subnetCIDR)
	if err != nil {
		return err
	}
	if iface == "" {
		if iface, err = DefaultInterface(); err != nil {
			return fmt.Errorf("nat: determine default interface: %w", err)
		}
	}

	var firstErr error
	if _, err := iptables("-t", "nat", "-D", "POSTROUTING",
		"-s", ipNet, "-o", iface, "-j", "MASQUERADE"); err != nil {
		firstErr = err
	}
	if _, err := iptables("-D", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// EnableNAT6 включает IPv6-маршрутизацию для VPN-подсети (NAT66):
//   - включает IPv6-форвардинг (net.ipv6.conf.all.forwarding=1),
//   - добавляет правило ip6tables MASQUERADE для трафика из подсети
//     через iface,
//   - разрешает FORWARD из подсети.
//
// Если iface пуст, используется интерфейс IPv4-маршрута по умолчанию.
// Функция идемпотентна.
func EnableNAT6(subnetCIDR, iface string) error {
	ipNet, err := parseSubnet(subnetCIDR)
	if err != nil {
		return err
	}
	if iface == "" {
		if iface, err = DefaultInterface(); err != nil {
			return fmt.Errorf("nat6: determine default interface: %w", err)
		}
	}

	if err := enableForwarding6(iface); err != nil {
		return err
	}

	if _, err := ip6tables("-t", "nat", "-C", "POSTROUTING",
		"-s", ipNet, "-o", iface, "-j", "MASQUERADE"); err != nil {
		if _, err := ip6tables("-t", "nat", "-A", "POSTROUTING",
			"-s", ipNet, "-o", iface, "-j", "MASQUERADE"); err != nil {
			return fmt.Errorf("nat6: add MASQUERADE rule: %w", err)
		}
	}

	if _, err := ip6tables("-C", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
		if _, err := ip6tables("-A", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("nat6: add FORWARD rule: %w", err)
		}
	}

	return nil
}

// DisableNAT6 удаляет правила, добавленные EnableNAT6.
func DisableNAT6(subnetCIDR, iface string) error {
	ipNet, err := parseSubnet(subnetCIDR)
	if err != nil {
		return err
	}
	if iface == "" {
		if iface, err = DefaultInterface(); err != nil {
			return fmt.Errorf("nat6: determine default interface: %w", err)
		}
	}

	var firstErr error
	if _, err := ip6tables("-t", "nat", "-D", "POSTROUTING",
		"-s", ipNet, "-o", iface, "-j", "MASQUERADE"); err != nil {
		firstErr = err
	}
	if _, err := ip6tables("-D", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// parseSubnet validates and normalizes a CIDR subnet (e.g. "10.0.0.0/24").
// Host bits are masked off (net.ParseCIDR semantics).
func parseSubnet(subnetCIDR string) (string, error) {
	_, ipNet, err := net.ParseCIDR(subnetCIDR)
	if err != nil {
		return "", fmt.Errorf("nat: parse subnet %q: %w", subnetCIDR, err)
	}
	return ipNet.String(), nil
}

// enableForwarding writes 1 to /proc/sys/net/ipv4/ip_forward.
func enableForwarding() error {
	return writeSysctl("/proc/sys/net/ipv4/ip_forward", "1\n")
}

// enableForwarding6 включает IPv6-форвардинг. Дополнительно, если задан
// интерфейс, выставляется accept_ra=2: при forwarding=1 ядро иначе
// перестаёт принимать Router Advertisement, и хост с адресом по SLAAC
// потерял бы IPv6-маршрут по умолчанию. Ошибки accept_ra нефатальны
// (интерфейс может быть без IPv6).
func enableForwarding6(iface string) error {
	if err := writeSysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1\n"); err != nil {
		return err
	}
	if iface != "" {
		_ = writeSysctl("/proc/sys/net/ipv6/conf/"+iface+"/accept_ra", "2\n")
	}
	return nil
}

// writeSysctl записывает значение в файл sysctl, если оно ещё не задано.
func writeSysctl(path, value string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("nat: read %s: %w", path, err)
	}
	if strings.TrimSpace(string(data)) == strings.TrimSpace(value) {
		return nil
	}
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		return fmt.Errorf("nat: write %s: %w", path, err)
	}
	return nil
}

// iptables runs an iptables command. It returns the combined output and an
// error if the command failed. When the command is a check (-C), an error
// means the rule does not exist yet.
func iptables(args ...string) (string, error) {
	return runFirewallCmd("iptables", args...)
}

// ip6tables runs an ip6tables command (IPv6 firewall/NAT).
func ip6tables(args ...string) (string, error) {
	return runFirewallCmd("ip6tables", args...)
}

// runFirewallCmd запускает команду пакетного фильтра и оборачивает ошибку
// выводом (в нём видна причина: нет прав, неизвестная цепь и т.п.).
func runFirewallCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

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

// DisableNAT removes the rules added by EnableNAT. Errors are non-fatal for
// individual rules; the function returns the first error encountered.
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
	const sysctlFile = "/proc/sys/net/ipv4/ip_forward"
	data, err := os.ReadFile(sysctlFile)
	if err != nil {
		return fmt.Errorf("nat: read %s: %w", sysctlFile, err)
	}
	if strings.TrimSpace(string(data)) == "1" {
		return nil
	}
	if err := os.WriteFile(sysctlFile, []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("nat: enable ip_forward: %w", err)
	}
	return nil
}

// iptables runs an iptables command. It returns the combined output and an
// error if the command failed. When the command is a check (-C), an error
// means the rule does not exist yet.
func iptables(args ...string) (string, error) {
	out, err := exec.Command("iptables", args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("iptables %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

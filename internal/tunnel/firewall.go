//go:build linux
// +build linux

package tunnel

import (
	"fmt"
	"net"
)

// ConfigureFirewall настраивает FORWARD-правила для VPN-подсети:
//
//   - включает форвардинг нужного семейства (IPv4 или IPv6),
//   - вставляет правило DROP для каждой сети из denied того же семейства
//     (в начало цепочки FORWARD, чтобы запрет срабатывал раньше
//     разрешающих правил),
//   - разрешает остальной трафик из VPN-подсети (FORWARD ACCEPT).
//
// Семейство определяется по subnetCIDR; для IPv6 используются ip6tables.
// Сети другого семейства в denied пропускаются, поэтому один и тот же
// список подходит и для IPv4-, и для IPv6-подсети.
// Функция идемпотентна: повторный вызов не дублирует правила.
func ConfigureFirewall(subnetCIDR string, denied []string) error {
	ipNet, err := parseSubnet(subnetCIDR)
	if err != nil {
		return err
	}
	v6 := isIPv6CIDR(ipNet)
	fw := firewallCmd(v6)

	// 1. Включаем форвардинг нужного семейства.
	if v6 {
		if err := enableForwarding6(""); err != nil {
			return err
		}
	} else if err := enableForwarding(); err != nil {
		return err
	}

	// 2. DROP-правила для запрещённых сетей (вставляем в начало цепочки).
	for _, cidr := range denied {
		deniedNet, err := parseSubnet(cidr)
		if err != nil {
			return fmt.Errorf("firewall: invalid denied cidr %q: %w", cidr, err)
		}
		if isIPv6CIDR(deniedNet) != v6 {
			continue // сеть другого семейства — не для этой подсети
		}
		// -C: проверить наличие; -I: вставить в позицию 1 (перед ACCEPT).
		if _, err := fw("-C", "FORWARD", "-s", ipNet, "-d", deniedNet, "-j", "DROP"); err != nil {
			if _, err := fw("-I", "FORWARD", "1", "-s", ipNet, "-d", deniedNet, "-j", "DROP"); err != nil {
				return fmt.Errorf("firewall: add DROP rule for %s: %w", deniedNet, err)
			}
		}
	}

	// 3. Разрешаем трафик из VPN-подсети (после DROP-правил).
	if _, err := fw("-C", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
		if _, err := fw("-A", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("firewall: add FORWARD ACCEPT rule: %w", err)
		}
	}

	return nil
}

// DisableFirewall удаляет правила, добавленные ConfigureFirewall.
// Возвращает первую встреченную ошибку.
func DisableFirewall(subnetCIDR string, denied []string) error {
	ipNet, err := parseSubnet(subnetCIDR)
	if err != nil {
		return err
	}
	v6 := isIPv6CIDR(ipNet)
	fw := firewallCmd(v6)

	var firstErr error
	for _, cidr := range denied {
		deniedNet, err := parseSubnet(cidr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if isIPv6CIDR(deniedNet) != v6 {
			continue
		}
		if _, err := fw("-D", "FORWARD", "-s", ipNet, "-d", deniedNet, "-j", "DROP"); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if _, err := fw("-D", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// firewallCmd возвращает команду пакетного фильтра для семейства адресов.
func firewallCmd(v6 bool) func(args ...string) (string, error) {
	if v6 {
		return ip6tables
	}
	return iptables
}

// isIPv6CIDR сообщает, что нормализованная подсеть — IPv6.
func isIPv6CIDR(cidr string) bool {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	return ip.To4() == nil
}

// NormalizeCIDRs валидирует список CIDR и возвращает его в нормализованном
// виде (маска хостов сброшена). Дубликаты удаляются.
func NormalizeCIDRs(cidrs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(cidrs))
	out := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q: %w", cidr, err)
		}
		norm := ipNet.String()
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

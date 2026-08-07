//go:build linux
// +build linux

package tunnel

import (
	"fmt"
	"net"
)

// ConfigureFirewall настраивает FORWARD-правила iptables для VPN-подсети:
//
//   - включает IPv4-форвардинг,
//   - вставляет правило DROP для каждой сети из denied (в начало цепочки
//     FORWARD, чтобы запрет срабатывал раньше разрешающих правил),
//   - разрешает остальной трафик из VPN-подсети (FORWARD ACCEPT).
//
// Функция идемпотентна: повторный вызов не дублирует правила.
// denied — списки CIDR; пустой список не создаёт DROP-правил, но всё равно
// разрешает форвардинг из подсети.
func ConfigureFirewall(subnetCIDR string, denied []string) error {
	ipNet, err := parseSubnet(subnetCIDR)
	if err != nil {
		return err
	}

	// 1. Включаем IPv4-форвардинг.
	if err := enableForwarding(); err != nil {
		return err
	}

	// 2. DROP-правила для запрещённых сетей (вставляем в начало цепочки).
	for _, cidr := range denied {
		deniedNet, err := parseSubnet(cidr)
		if err != nil {
			return fmt.Errorf("firewall: invalid denied cidr %q: %w", cidr, err)
		}
		// -C: проверить наличие; -I: вставить в позицию 1 (перед ACCEPT).
		if _, err := iptables("-C", "FORWARD", "-s", ipNet, "-d", deniedNet, "-j", "DROP"); err != nil {
			if _, err := iptables("-I", "FORWARD", "1", "-s", ipNet, "-d", deniedNet, "-j", "DROP"); err != nil {
				return fmt.Errorf("firewall: add DROP rule for %s: %w", deniedNet, err)
			}
		}
	}

	// 3. Разрешаем трафик из VPN-подсети (после DROP-правил).
	if _, err := iptables("-C", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
		if _, err := iptables("-A", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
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

	var firstErr error
	for _, cidr := range denied {
		deniedNet, err := parseSubnet(cidr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if _, err := iptables("-D", "FORWARD", "-s", ipNet, "-d", deniedNet, "-j", "DROP"); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if _, err := iptables("-D", "FORWARD", "-s", ipNet, "-j", "ACCEPT"); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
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

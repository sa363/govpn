package tunnel

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// parseDefaultRoute находит маршрут 0.0.0.0/0, не принадлежащий
// туннельному интерфейсу, и возвращает шлюз и индекс интерфейса.
// Если шлюз on-link (строка "On-link"/локализованный токен или имя
// интерфейса в новом формате netsh), возвращается "0.0.0.0".
//
// netsh interface ipv4 show route выводит два варианта колонок:
//
//	Старый:  Publish  Type    Met  Network Destination  Gateway    If  Interface name
//	         No       Manual  10   0.0.0.0/0            10.0.0.1   17  VPN
//	Новый:   Publish  Type    Met  Prefix                Idx  Gateway/Interface Name
//	         No       Manual  0    0.0.0.0/0             18   192.168.2.1
//
// Форматы различаются полем 4: в новом это индекс интерфейса (число),
// в старом — шлюз.
func parseDefaultRoute(out, excludeIfName string) (gw string, ifIdx int, err error) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		if fields[3] != "0.0.0.0/0" {
			continue
		}

		// Новый формат: "Prefix Idx Gateway/Interface Name".
		if idx, err := strconv.Atoi(fields[4]); err == nil {
			if excludeIfName != "" && strings.EqualFold(strings.Join(fields[5:], " "), excludeIfName) {
				continue // туннельный интерфейс — его default добавляем сами
			}
			gw = fields[5]
			if net.ParseIP(gw) == nil {
				gw = "0.0.0.0" // on-link: имя интерфейса или локализованный токен
			}
			return gw, idx, nil
		}

		// Старый формат: "Gateway If Interface name".
		ifIdx, err = strconv.Atoi(fields[5])
		if err != nil {
			continue
		}
		if excludeIfName != "" && strings.EqualFold(strings.Join(fields[6:], " "), excludeIfName) {
			continue
		}
		gw = fields[4]
		if net.ParseIP(gw) == nil {
			gw = "0.0.0.0" // On-link / локализованный эквивалент
		}
		return gw, ifIdx, nil
	}
	return "", 0, fmt.Errorf("no default route found (excluding interface %q)", excludeIfName)
}

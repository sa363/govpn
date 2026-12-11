//go:build windows
// +build windows

package tunnel

import (
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
)

// interfaceMetric — метрика VPN-интерфейса. Низкое значение гарантирует
// приоритет туннельных маршрутов над маршрутом по умолчанию физического
// адаптера (обычно ~25 у Ethernet).
const interfaceMetric = 5

// routeMetric — метрика туннельных маршрутов.
const routeMetric = 5

// ConfigureInterface настраивает Wintun-интерфейс на Windows:
// адрес, MTU + метрику интерфейса и маршруты через netsh/route.
//
// Требуется запуск от Administrator. Идемпотентна: повторный вызов
// заменяет адрес/MTU/маршруты, а не дублирует их.
func ConfigureInterface(name string, config *InterfaceConfig) error {
	if name == "" {
		return fmt.Errorf("%w: interface name cannot be empty", ErrTUNInvalidName)
	}
	if config == nil {
		return fmt.Errorf("%w: config cannot be nil", ErrTUNInvalidName)
	}

	// Wintun-адаптер должен существовать (создан NewTUN).
	idx, err := interfaceIndex(name)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: err}
	}

	// 1. Адрес + включение интерфейса (source=static заменяет прежний).
	if config.Address != "" {
		if err := setAddress(name, config.Address); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}
	// 1.1. IPv6-адрес (dual-stack туннель), если задан.
	if config.Address6 != "" {
		if err := setAddress6(name, config.Address6); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}

	// 2. MTU интерфейса.
	if config.MTU > 0 {
		if err := runCmd("netsh", "interface", "ipv4", "set", "subinterface", name,
			fmt.Sprintf("mtu=%d", config.MTU),
			"store=active"); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}

	// 2.1. Метрика интерфейса — отдельной командой, независимо от MTU.
	// Низкое значение (5) гарантирует приоритет туннельных маршрутов над
	// физическим default-маршрутом; раньше метрика выставлялась только
	// внутри `if config.MTU > 0`, т.е. скрыто зависела от MTU.
	if err := runCmd("netsh", "interface", "ipv4", "set", "subinterface", name,
		fmt.Sprintf("metric=%d", interfaceMetric),
		"store=active"); err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: err}
	}

	// 2.2. Метрика IPv6-части интерфейса — при dual-stack туннеле, чтобы
	// маршрут ::/0 через туннель выигрывал у физического.
	if config.Address6 != "" {
		if err := runCmd("netsh", "interface", "ipv6", "set", "subinterface", name,
			fmt.Sprintf("metric=%d", interfaceMetric),
			"store=active"); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}

	// 2.5–3. Маршрутная часть конфигурации: исключение адреса сервера из
	// туннеля, блокировка IPv6 и туннельные маршруты.
	if err := applyRoutes(name, idx, config); err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: err}
	}

	return nil
}

// applyRoutes применяет маршрутную часть конфигурации интерфейса:
// host-маршрут /32 к VPN-серверу через физический интерфейс, блокировку
// IPv6 (::/0 через туннель) и туннельные маршруты. Используется как при
// начальной настройке (ConfigureInterface), так и при восстановлении после
// смены адреса (ReapplyRoutes). Идемпотентна: существующие маршруты
// заменяются, а не дублируются.
func applyRoutes(name string, idx int, config *InterfaceConfig) error {
	// Адреса VPN-серверов исключаем из туннеля хост-маршрутами /32 (или
	// /128) через физический интерфейс: иначе default-маршрут через туннель
	// «съедает» трафик к самому серверу и соединение рвётся (route loop).
	// Адресов может быть несколько (резервные серверы) — исключаются все.
	for _, host := range config.ServerHosts {
		if host == "" {
			continue
		}
		if err := excludeHostFromTunnel(name, host); err != nil {
			return err
		}
	}

	// Защита от утечки IPv6 / маршрут IPv6 в туннель: ::/0 через
	// туннельный интерфейс (метрика 5). Если сервер выдал IPv6-адрес,
	// трафик идёт в туннель и далее через NAT66; если нет — гасится на
	// сервере. Маршрут исчезает при удалении адаптера (WintunCloseAdapter).
	if config.BlockIPv6 {
		if err := blockIPv6(idx); err != nil {
			return err
		}
	}

	// Маршруты через туннельный интерфейс.
	for _, route := range config.Routes {
		if route.Destination == "" {
			continue
		}
		if err := addRoute(idx, route); err != nil {
			return err
		}
	}

	return nil
}

// SetInterfaceAddress заменяет IPv4-адрес интерфейса на Windows.
// netsh set address source=static уже заменяет прежний адрес (идемпотентно),
// поэтому достаточно повторить назначение. Применяется клиентом после
// получения назначенного сервером адреса (MsgAssignIP), когда он отличается
// от local_addr из конфига.
//
// ВАЖНО: netsh set address source=static пересоздаёт конфигурацию IPv4
// интерфейса и удаляет его статические маршруты (включая default-маршрут
// через туннель). После смены адреса маршруты необходимо восстановить
// вызовом ReapplyRoutes — иначе трафик перестанет ходить через VPN.
func SetInterfaceAddress(name, addr string) error {
	if err := setAddress(name, addr); err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: err}
	}
	return nil
}

// SetInterfaceAddress6 заменяет IPv6-адрес интерфейса на Windows: старый
// адрес удаляется, новый добавляется (идемпотентно — отсутствие старого
// адреса не считается ошибкой). Применяется клиентом после получения
// назначенного сервером IPv6-адреса (MsgAssignIP).
//
// ВАЖНО: netsh-операции с адресами могут пересоздавать конфигурацию
// интерфейса; после смены адреса клиент восстанавливает маршруты вызовом
// ReapplyRoutes.
func SetInterfaceAddress6(name, addr string) error {
	if err := setAddress6(name, addr); err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: err}
	}
	return nil
}

// setAddress6 назначает IPv6-адрес интерфейсу: старый глобальный адрес
// удаляется (link-local остаётся), новый добавляется.
func setAddress6(name, addr string) error {
	ip, ipNet, err := net.ParseCIDR(addr)
	if err != nil {
		return fmt.Errorf("parse address6 %q: %w", addr, err)
	}
	ones, _ := ipNet.Mask.Size()
	prefix := fmt.Sprintf("%s/%d", ip.String(), ones)

	// Удаляем прежние глобальные адреса (link-local не трогаем): иначе на
	// интерфейсе остались бы два адреса, и ядро могло бы выбрать прежний
	// как source (сервер отбросит пакеты как spoofed).
	removeGlobalIPv6Addresses(name)

	if err := runCmd("netsh", "interface", "ipv6", "add", "address",
		fmt.Sprintf("name=%s", name), fmt.Sprintf("address=%s", prefix)); err != nil {
		return fmt.Errorf("add ipv6 address %s: %w", prefix, err)
	}
	return nil
}

// removeGlobalIPv6Addresses удаляет глобальные IPv6-адреса интерфейса.
// Link-local (fe80::/10) сохраняется — он нужен для NDP. Ошибки
// игнорируются: удалять может быть нечего.
func removeGlobalIPv6Addresses(name string) {
	esc := strings.ReplaceAll(name, "'", "''")
	script := fmt.Sprintf(
		"Get-NetIPAddress -InterfaceAlias '%s' -AddressFamily IPv6 -ErrorAction SilentlyContinue | "+
			"Where-Object { -not $_.IPAddress.StartsWith('fe80') } | "+
			"ForEach-Object { Remove-NetIPAddress -InterfaceAlias '%s' -IPAddress $_.IPAddress -Confirm:$false -ErrorAction SilentlyContinue }",
		esc, esc)
	_ = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Run()
}

// ReapplyRoutes восстанавливает маршруты интерфейса после смены адреса
// (SetInterfaceAddress): netsh set address source=static пересоздаёт
// конфигурацию IPv4 интерфейса и сносит его статические маршруты — в том
// числе default-маршрут через туннель и блокировку IPv6. Повторное
// применение маршрутной части конфигурации (host-маршрут к серверу,
// ::/0-блокировка, туннельные маршруты) идемпотентно: существующие
// маршруты заменяются, а не дублируются.
func ReapplyRoutes(name string, config *InterfaceConfig) error {
	if name == "" {
		return fmt.Errorf("%w: interface name cannot be empty", ErrTUNInvalidName)
	}
	if config == nil {
		return fmt.Errorf("%w: config cannot be nil", ErrTUNInvalidName)
	}

	idx, err := interfaceIndex(name)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: err}
	}
	if err := applyRoutes(name, idx, config); err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: err}
	}
	return nil
}

// RemoveRoutes снимает маршруты туннельной конфигурации: туннельные
// маршруты (включая default через туннель), блокировку IPv6 и
// host-маршрут к серверу. Применяется при паузе (tray «disconnect»),
// чтобы трафик не уходил в закрытый туннель и сеть работала напрямую.
// Идемпотентна: отсутствующие маршруты не считаются ошибкой.
func RemoveRoutes(name string, config *InterfaceConfig) error {
	if name == "" {
		return fmt.Errorf("%w: interface name cannot be empty", ErrTUNInvalidName)
	}
	if config == nil {
		return fmt.Errorf("%w: config cannot be nil", ErrTUNInvalidName)
	}

	idx, err := interfaceIndex(name)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: err}
	}

	// Туннельные маршруты.
	for _, route := range config.Routes {
		if route.Destination == "" {
			continue
		}
		if err := delRoute(idx, route); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}

	// Блокировка IPv6 (::/0 через туннель).
	if config.BlockIPv6 {
		if err := delBlockIPv6(idx); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}

	// Host-маршруты к серверам (через физический интерфейс).
	for _, host := range config.ServerHosts {
		if host == "" {
			continue
		}
		if err := delHostFromTunnel(name, host); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}
	return nil
}

// delRoute удаляет маршрут через туннельный интерфейс. Идемпотентна:
// отсутствующий маршрут (route not found) не считается ошибкой.
func delRoute(idx int, route Route) error {
	ip, ipNet, err := net.ParseCIDR(route.Destination)
	if err != nil {
		return fmt.Errorf("parse destination %q: %w", route.Destination, err)
	}
	if ip.To4() == nil {
		return delRoute6(idx, ipNet)
	}
	dest := ipNet.IP.String()
	mask := net.IP(ipNet.Mask).String()

	// Формат route delete повторяет add: dest, mask, шлюз, IF.
	args := []string{"delete", dest, "mask", mask}
	if route.Gateway == "" {
		// Прямой маршрут через интерфейс (как в addRoute: шлюз 0.0.0.0).
		args = append(args, "0.0.0.0")
	} else {
		gw := net.ParseIP(route.Gateway)
		if gw == nil {
			return fmt.Errorf("parse gateway %q: invalid IP", route.Gateway)
		}
		args = append(args, gw.String())
	}
	args = append(args, "IF", strconv.Itoa(idx))

	if err := runCmd("route", args...); err != nil && !isRouteNotFound(err) {
		return fmt.Errorf("delete route %s: %w", route.Destination, err)
	}
	return nil
}

// delBlockIPv6 удаляет маршрут ::/0 через туннельный интерфейс
// (блокировку IPv6). Идемпотентна: отсутствующий маршрут — не ошибка.
func delBlockIPv6(idx int) error {
	if err := runCmd("netsh", "interface", "ipv6", "delete", "route",
		"prefix=::/0", fmt.Sprintf("interface=%d", idx)); err != nil && !isRouteNotFound(err) {
		return fmt.Errorf("delete ipv6 block route via interface %d: %w", idx, err)
	}
	return nil
}

// delHostFromTunnel удаляет хост-маршрут к адресу VPN-сервера (/32 для
// IPv4, /128 для IPv6). Идемпотентна: отсутствующий маршрут — не ошибка.
func delHostFromTunnel(tunName, host string) error {
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("invalid server host %q", host)
	}
	if ip.To4() == nil {
		// Для IPv6 интерфейс маршрута ищем по физическому default; если
		// его нет — маршрут не добавлялся, удалять нечего.
		tunIdx, err := interfaceIndex(tunName)
		if err != nil {
			return nil
		}
		ifIdx, _, err := ipv6PhysicalDefault(tunIdx)
		if err != nil {
			return nil
		}
		derr := runCmd("netsh", "interface", "ipv6", "delete", "route",
			fmt.Sprintf("prefix=%s/128", ip.String()),
			fmt.Sprintf("interface=%d", ifIdx))
		if derr != nil && !isRouteNotFound(derr) {
			return fmt.Errorf("delete host route for server %s: %w", host, derr)
		}
		return nil
	}
	if err := runCmd("route", "delete", ip.String(), "mask", "255.255.255.255"); err != nil && !isRouteNotFound(err) {
		return fmt.Errorf("delete host route for server %s: %w", host, err)
	}
	return nil
}

// excludeHost6 добавляет хост-маршрут /128 к IPv6-адресу VPN-сервера
// через физический интерфейс маршрута по умолчанию.
func excludeHost6(tunName string, ip net.IP) error {
	tunIdx, err := interfaceIndex(tunName)
	if err != nil {
		return err
	}
	ifIdx, nextHop, err := ipv6PhysicalDefault(tunIdx)
	if err != nil {
		return err
	}

	args := []string{"interface", "ipv6", "add", "route",
		fmt.Sprintf("prefix=%s/128", ip.String()),
		fmt.Sprintf("interface=%d", ifIdx),
		"metric=5"}
	if nextHop != "" {
		args = append(args, fmt.Sprintf("nexthop=%s", nextHop))
	}
	if err := runCmd("netsh", args...); err != nil {
		args[2] = "set" // маршрут уже существует — заменяем
		if serr := runCmd("netsh", args...); serr != nil {
			return fmt.Errorf("add host route for server %s via interface %d: %w", ip, ifIdx, serr)
		}
	}
	return nil
}

// ipv6PhysicalDefault находит физический маршрут по умолчанию IPv6
// (индекс интерфейса не равен tunIdx) и возвращает его интерфейс и
// next hop ("" для on-link маршрута). Используется PowerShell
// Get-NetRoute: разбор `netsh interface ipv6 show route` зависит от локали.
func ipv6PhysicalDefault(tunIdx int) (int, string, error) {
	script := fmt.Sprintf(
		"Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | "+
			"Where-Object { $_.InterfaceIndex -ne %d } | Sort-Object RouteMetric | "+
			"Select-Object -First 1 | ForEach-Object { \"$($_.InterfaceIndex)|$($_.NextHop)\" }",
		tunIdx)
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return 0, "", fmt.Errorf("powershell Get-NetRoute: %w", err)
	}
	line := strings.TrimSpace(string(out))
	if line == "" {
		return 0, "", fmt.Errorf("no physical IPv6 default route found")
	}
	parts := strings.SplitN(line, "|", 2)
	ifIdx, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, "", fmt.Errorf("parse ipv6 route interface %q: %w", parts[0], err)
	}
	nextHop := ""
	if len(parts) == 2 {
		nextHop = strings.TrimSpace(parts[1])
		if nextHop == "::" {
			nextHop = "" // on-link
		}
	}
	return ifIdx, nextHop, nil
}

// isRouteNotFound определяет, что ошибка связана с отсутствием маршрута —
// штатная ситуация при идемпотентном удалении. Проверяется по выводу
// команды: локаль может быть английской («The route was not found.»)
// или русской («Маршрут не найден.»).
func isRouteNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") || strings.Contains(msg, "не найден")
}

// setAddress назначает статический IPv4-адрес интерфейсу через netsh
// (source=static заменяет прежний адрес).
func setAddress(name, addr string) error {
	ip, ipNet, err := net.ParseCIDR(addr)
	if err != nil {
		return fmt.Errorf("parse address %q: %w", addr, err)
	}
	return runCmd("netsh", "interface", "ip", "set", "address",
		fmt.Sprintf("name=%s", name), "source=static",
		fmt.Sprintf("addr=%s", ip.String()),
		fmt.Sprintf("mask=%s", net.IP(ipNet.Mask).String()),
		"gateway=none")
}

// addRoute добавляет маршрут через туннельный интерфейс. Идемпотентна:
// если маршрут уже существует, он заменяется командой `route change`
// (аналог RouteReplace на Linux).
func addRoute(idx int, route Route) error {
	ip, ipNet, err := net.ParseCIDR(route.Destination)
	if err != nil {
		return fmt.Errorf("parse destination %q: %w", route.Destination, err)
	}
	if ip.To4() == nil {
		return addRoute6(idx, ipNet, route.Gateway)
	}
	dest := ipNet.IP.String()
	mask := net.IP(ipNet.Mask).String()

	if route.Gateway == "" {
		// Прямой маршрут через интерфейс — индекс обязателен.
		args := []string{"add", dest, "mask", mask, "0.0.0.0",
			"metric", strconv.Itoa(routeMetric), "IF", strconv.Itoa(idx)}
		if err := runCmd("route", args...); err != nil {
			args[0] = "change"
			if cerr := runCmd("route", args...); cerr != nil {
				// Ошибка add «маршрут уже существует» штатна — диагностика
				// должна отражать реальную причину неудачи замены (change).
				return fmt.Errorf("add route %s via interface: %w", route.Destination, cerr)
			}
		}
		return nil
	}

	gw := net.ParseIP(route.Gateway)
	if gw == nil {
		return fmt.Errorf("parse gateway %q: invalid IP", route.Gateway)
	}
	args := []string{"add", dest, "mask", mask, gw.String(),
		"metric", strconv.Itoa(routeMetric), "IF", strconv.Itoa(idx)}
	if err := runCmd("route", args...); err != nil {
		args[0] = "change"
		if cerr := runCmd("route", args...); cerr != nil {
			return fmt.Errorf("add route %s via %s: %w", route.Destination, route.Gateway, cerr)
		}
	}
	return nil
}

// addRoute6 добавляет IPv6-маршрут через туннельный интерфейс через netsh.
// Идемпотентна: существующий маршрут заменяется (add → set).
func addRoute6(idx int, ipNet *net.IPNet, gateway string) error {
	args := []string{"interface", "ipv6", "add", "route",
		fmt.Sprintf("prefix=%s", ipNet.String()),
		fmt.Sprintf("interface=%d", idx),
		fmt.Sprintf("metric=%d", routeMetric)}
	if gateway != "" {
		gw := net.ParseIP(gateway)
		if gw == nil || gw.To4() != nil {
			return fmt.Errorf("parse gateway %q: want IPv6 address", gateway)
		}
		args = append(args, fmt.Sprintf("nexthop=%s", gw.String()))
	}
	if err := runCmd("netsh", args...); err != nil {
		args[2] = "set"
		if serr := runCmd("netsh", args...); serr != nil {
			return fmt.Errorf("add route %s via interface: %w", ipNet, serr)
		}
	}
	return nil
}

// delRoute6 удаляет IPv6-маршрут через туннельный интерфейс.
// Идемпотентна: отсутствующий маршрут не считается ошибкой.
func delRoute6(idx int, ipNet *net.IPNet) error {
	err := runCmd("netsh", "interface", "ipv6", "delete", "route",
		fmt.Sprintf("prefix=%s", ipNet.String()),
		fmt.Sprintf("interface=%d", idx))
	if err != nil && !isRouteNotFound(err) {
		return fmt.Errorf("delete route %s: %w", ipNet, err)
	}
	return nil
}

// excludeHostFromTunnel добавляет хост-маршрут (/32 для IPv4, /128 для
// IPv6) к адресу VPN-сервера через физический интерфейс (интерфейс
// маршрута по умолчанию, не туннельный). Без этого default-маршрут через
// туннель «съедает» трафик к самому серверу, и соединение рвётся
// (route loop).
func excludeHostFromTunnel(tunName, host string) error {
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("invalid server host %q", host)
	}
	if ip.To4() == nil {
		return excludeHost6(tunName, ip)
	}

	out, err := exec.Command("netsh", "interface", "ipv4", "show", "route").Output()
	if err != nil {
		return fmt.Errorf("netsh show route: %w", err)
	}
	gw, ifIdx, err := parseDefaultRoute(string(out), tunName)
	if err != nil {
		return err
	}
	// Метрика выше метрики туннельных маршрутов, но host-маршрут всё равно
	// выигрывает по длине префикса; метрика страхует от конфликтов.
	args := []string{"add", ip.String(), "mask", "255.255.255.255", gw,
		"metric", "5", "IF", strconv.Itoa(ifIdx)}
	if err := runCmd("route", args...); err != nil {
		args[0] = "change" // маршрут уже существует — заменяем
		if cerr := runCmd("route", args...); cerr != nil {
			return fmt.Errorf("add host route for server %s via interface %d: %w", host, ifIdx, cerr)
		}
	}
	return nil
}

// blockIPv6 добавляет маршрут ::/0 через туннельный интерфейс: если сервер
// выдал клиенту IPv6-адрес, трафик идёт через NAT66; если IPv6 в туннеле
// нет — это защита от утечки: v6-пакеты гасятся на сервере, а не уходят
// мимо VPN. Идемпотентна: существующий маршрут заменяется через `set`.
// Метрика 5 ниже типичной метрики физического default-маршрута (~25) —
// туннельный маршрут выигрывает.
func blockIPv6(idx int) error {
	if err := runCmd("netsh", blockIPv6Args(idx, false)...); err != nil {
		// Маршрут уже существует (повторное применение, например после
		// ReapplyRoutes) — заменяем add на set: netsh interface ipv6
		// set route ... См. blockIPv6Args.
		if serr := runCmd("netsh", blockIPv6Args(idx, true)...); serr != nil {
			// Возвращаем ошибку от set (последней выполненной команды):
			// add падает штатно на существующем маршруте, реальную причину
			// несёт именно результат замены.
			return fmt.Errorf("add ipv6 block route via interface %d: %w", idx, serr)
		}
	}
	return nil
}

// interfaceIndex возвращает индекс интерфейса Windows по имени.
// Парсит вывод `netsh interface ipv4 show interfaces`:
// первое поле — индекс, имя — всё после колонки State (может содержать
// пробелы). Заголовок и разделители пропускаются (они не числовые).
func interfaceIndex(name string) (int, error) {
	out, err := exec.Command("netsh", "interface", "ipv4", "show", "interfaces").Output()
	if err != nil {
		return 0, fmt.Errorf("netsh show interfaces: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		idx, err := strconv.Atoi(fields[0])
		if err != nil {
			continue // заголовок
		}
		if strings.EqualFold(strings.Join(fields[4:], " "), name) {
			return idx, nil
		}
	}
	return 0, fmt.Errorf("interface %q not found", name)
}

// runCmd выполняет внешнюю команду и возвращает ошибку с выводом.
func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

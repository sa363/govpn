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
	// Адрес VPN-сервера исключаем из туннеля хост-маршрутом /32 через
	// физический интерфейс: иначе default-маршрут через туннель «съедает»
	// трафик к самому серверу и соединение рвётся (route loop).
	if config.ServerHost != "" {
		if err := excludeHostFromTunnel(name, config.ServerHost); err != nil {
			return err
		}
	}

	// Защита от утечки IPv6: ::/0 через туннельный интерфейс
	// (метрика 5). Туннель IPv4-only — v6 гасится на сервере, а не уходит
	// мимо VPN. Маршрут исчезает при удалении адаптера (WintunCloseAdapter).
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

	// Host-маршрут к серверу (через физический интерфейс).
	if config.ServerHost != "" {
		if err := delHostFromTunnel(config.ServerHost); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}
	return nil
}

// delRoute удаляет маршрут через туннельный интерфейс. Идемпотентна:
// отсутствующий маршрут (route not found) не считается ошибкой.
func delRoute(idx int, route Route) error {
	_, ipNet, err := net.ParseCIDR(route.Destination)
	if err != nil {
		return fmt.Errorf("parse destination %q: %w", route.Destination, err)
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

// delHostFromTunnel удаляет хост-маршрут /32 к адресу VPN-сервера.
// Идемпотентна: отсутствующий маршрут — не ошибка. IPv6-адреса
// пропускаются (см. excludeHostFromTunnel).
func delHostFromTunnel(host string) error {
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("invalid server host %q", host)
	}
	if ip.To4() == nil {
		return nil
	}
	if err := runCmd("route", "delete", ip.String(), "mask", "255.255.255.255"); err != nil && !isRouteNotFound(err) {
		return fmt.Errorf("delete host route for server %s: %w", host, err)
	}
	return nil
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
	_, ipNet, err := net.ParseCIDR(route.Destination)
	if err != nil {
		return fmt.Errorf("parse destination %q: %w", route.Destination, err)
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

// excludeHostFromTunnel добавляет хост-маршрут /32 к адресу VPN-сервера
// через физический интерфейс (интерфейс маршрута по умолчанию, не
// туннельный). Без этого default-маршрут через туннель «съедает» трафик
// к самому серверу, и соединение рвётся (route loop).
//
// IPv6-адреса пропускаются: туннель IPv4-only, трафик к v6-серверу и так
// не попадает в туннель — исключение не требуется.
func excludeHostFromTunnel(tunName, host string) error {
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("invalid server host %q", host)
	}
	if ip.To4() == nil {
		return nil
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

// blockIPv6 добавляет маршрут ::/0 через туннельный интерфейс — защита от
// утечки IPv6 при полном туннеле: v6-трафик уходит в туннель и гасится
// на сервере (v6-клиентов в v4-подсети нет), а не мимо VPN. Идемпотентна:
// существующий маршрут заменяется через `set route`. Метрика 5 ниже
// типичной метрики физического default-маршрута (~25) — блокировка
// выигрывает.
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

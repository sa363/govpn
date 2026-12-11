//go:build linux
// +build linux

package tunnel

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ConfigureInterface configures a TUN interface with the given IP address and routes.
// It sets the interface up, assigns the IP address, and adds the specified routes.
func ConfigureInterface(name string, config *InterfaceConfig) error {
	if name == "" {
		return fmt.Errorf("%w: interface name cannot be empty", ErrTUNInvalidName)
	}
	if config == nil {
		return fmt.Errorf("%w: config cannot be nil", ErrTUNInvalidName)
	}

	link, err := netlink.LinkByName(name)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("find link: %w", err)}
	}

	// Bring the interface up
	if err := netlink.LinkSetUp(link); err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("set link up: %w", err)}
	}

	// Set MTU if specified
	if config.MTU > 0 {
		if err := netlink.LinkSetMTU(link, config.MTU); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("set MTU: %w", err)}
		}
	}

	// Assign IP address if specified
	if config.Address != "" {
		addr, err := netlink.ParseAddr(config.Address)
		if err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("parse address %q: %w", config.Address, err)}
		}

		if err := netlink.AddrAdd(link, addr); err != nil {
			// If address already exists, that's fine
			if !isAddrExists(err) {
				return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("add address %q: %w", config.Address, err)}
			}
		}
	}

	// Assign IPv6 address if specified (dual-stack tunnel).
	if config.Address6 != "" {
		addr6, err := netlink.ParseAddr(config.Address6)
		if err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("parse address6 %q: %w", config.Address6, err)}
		}
		if err := netlink.AddrAdd(link, addr6); err != nil && !isAddrExists(err) {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("add address6 %q: %w", config.Address6, err)}
		}
	}

	// Адреса VPN-серверов исключаем из туннеля хост-маршрутами через
	// физический шлюз: иначе default-маршрут через туннель «съедает»
	// трафик к самому серверу и соединение рвётся (route loop). Адресов
	// может быть несколько (резервные серверы) — исключаются все.
	for _, host := range config.ServerHosts {
		if host == "" {
			continue
		}
		if err := excludeHostFromTunnel(name, host); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}

	// Защита от утечки IPv6 / маршрут IPv6 в туннель: ::/0 через
	// туннельный интерфейс (приоритет 5). Если сервер выдал IPv6-адрес,
	// трафик идёт в туннель и далее через NAT66; если нет — пакеты
	// гасятся на сервере и не уходят мимо VPN.
	if config.BlockIPv6 {
		if err := blockIPv6(name); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}

	// Add routes
	for _, route := range config.Routes {
		if route.Destination == "" {
			continue
		}

		dst, err := netlink.ParseIPNet(route.Destination)
		if err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("parse destination %q: %w", route.Destination, err)}
		}

		var gw net.IP
		if route.Gateway != "" {
			gw = net.ParseIP(route.Gateway)
			if gw == nil {
				return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("parse gateway %q: invalid IP", route.Gateway)}
			}
		}

		nlRoute := &netlink.Route{
			Dst:       dst,
			Gw:        gw,
			LinkIndex: link.Attrs().Index,
			Scope:     netlink.SCOPE_UNIVERSE,
		}
		// Маршрут без шлюза — прямой (connected) маршрут через интерфейс.
		if route.Gateway == "" {
			nlRoute.Scope = netlink.SCOPE_LINK
		}

		if err := netlink.RouteAdd(nlRoute); err != nil {
			// Маршрут в эту сеть уже существует (например, default через
			// eth0): заменяем его маршрутом через туннель, иначе трафик
			// продолжал бы ходить мимо VPN.
			if isRouteExists(err) {
				if rerr := netlink.RouteReplace(nlRoute); rerr != nil {
					return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("replace route %s via %s: %w", route.Destination, route.Gateway, rerr)}
				}
				continue
			}
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("add route %s via %s: %w", route.Destination, route.Gateway, err)}
		}
	}

	return nil
}

// ipv6BlockPriority — приоритет маршрута-блокировки IPv6. Меньше типичного
// приоритета физического default-маршрута (RA ~1024) — блокировка выигрывает.
const ipv6BlockPriority = 5

// blockIPv6 добавляет маршрут ::/0 через туннельный интерфейс: исходящий
// IPv6 уходит в туннель. Если сервер выдал IPv6-адрес, трафик идёт через
// NAT66; если IPv6 в туннеле нет — пакеты гасятся на сервере и не уходят
// мимо VPN (защита от утечки при full-tunnel). Идемпотентна: при уже
// существующем маршруте — замена. Маршрут привязан к интерфейсу и
// автоматически исчезает при его удалении.
func blockIPv6(tunName string) error {
	link, err := netlinkLinkByName(tunName)
	if err != nil {
		return fmt.Errorf("find link: %w", err)
	}
	dst := &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	r := &netlink.Route{
		Dst:       dst,
		LinkIndex: link.Attrs().Index,
		Priority:  ipv6BlockPriority,
	}
	if err := netlinkRouteAdd(r); err != nil {
		if isRouteExists(err) {
			if rerr := netlinkRouteReplace(r); rerr != nil {
				return fmt.Errorf("replace ipv6 block route: %w", rerr)
			}
			return nil
		}
		return fmt.Errorf("add ipv6 block route: %w", err)
	}
	return nil
}

// isAddrExists returns true if the error indicates the address already exists.
func isAddrExists(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, unix.EEXIST) ||
		containsErrMsg(err, "file exists") ||
		containsErrMsg(err, "already exists")
}

// Индирекция netlink для тестирования excludeHostFromTunnel/blockIPv6 без root.
var (
	netlinkRouteList    = netlink.RouteList
	netlinkLinkByIndex  = netlink.LinkByIndex
	netlinkLinkByName   = netlink.LinkByName
	netlinkRouteAdd     = netlink.RouteAdd
	netlinkRouteReplace = netlink.RouteReplace
	netlinkRouteDel     = netlink.RouteDel
	netlinkAddrList     = netlink.AddrList
	netlinkAddrAdd      = netlink.AddrAdd
	netlinkAddrDel      = netlink.AddrDel
)

// SetInterfaceAddress заменяет IPv4-адрес интерфейса: удаляет текущие
// адреса и назначает новый (addr — "ip/mask"). Применяется клиентом после
// получения назначенного сервером адреса (MsgAssignIP), когда он отличается
// от local_addr из конфига. Удаление старых адресов обязательно: иначе на
// интерфейсе повисли бы два адреса, и ядро могло бы выбирать прежний как
// source для исходящих пакетов (сервер отбросил бы их как spoofed).
//
// Маршруты через интерфейс при этом НЕ затрагиваются: они привязаны
// к индексу интерфейса, а не к адресу, поэтому ReapplyRoutes после смены
// адреса на Linux не требуется.
func SetInterfaceAddress(name, addr string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("find link: %w", err)}
	}

	addrs, err := netlinkAddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("list addresses: %w", err)}
	}
	for i := range addrs {
		if err := netlinkAddrDel(link, &addrs[i]); err != nil && !isAddrExists(err) {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("delete address %s: %w", addrs[i].String(), err)}
		}
	}

	parsed, err := netlink.ParseAddr(addr)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("parse address %q: %w", addr, err)}
	}
	if err := netlinkAddrAdd(link, parsed); err != nil && !isAddrExists(err) {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("add address %q: %w", addr, err)}
	}
	return nil
}

// SetInterfaceAddress6 заменяет глобальные IPv6-адреса интерфейса:
// удаляет текущие (кроме link-local, который нужен для NDP) и назначает
// новый (addr — "ip/prefix"). Применяется клиентом после получения
// назначенного сервером IPv6-адреса (MsgAssignIP).
func SetInterfaceAddress6(name, addr string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("find link: %w", err)}
	}

	addrs, err := netlinkAddrList(link, netlink.FAMILY_V6)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("list ipv6 addresses: %w", err)}
	}
	for i := range addrs {
		// Link-local (fe80::/10) не трогаем: используется для NDP.
		if addrs[i].IP.IsLinkLocalUnicast() {
			continue
		}
		if err := netlinkAddrDel(link, &addrs[i]); err != nil && !isAddrExists(err) {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("delete ipv6 address %s: %w", addrs[i].String(), err)}
		}
	}

	parsed, err := netlink.ParseAddr(addr)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("parse address6 %q: %w", addr, err)}
	}
	if err := netlinkAddrAdd(link, parsed); err != nil && !isAddrExists(err) {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("add address6 %q: %w", addr, err)}
	}
	return nil
}

// ReapplyRoutes восстанавливает маршруты интерфейса после смены адреса.
// На Linux — no-op: смена адреса через netlink (AddrDel/AddrAdd) не удаляет
// маршруты через интерфейс (они привязаны к индексу интерфейса, а не к
// адресу). На Windows аналог netsh set address пересоздаёт конфигурацию
// интерфейса и сносит его маршруты — там ReapplyRoutes обязательна.
func ReapplyRoutes(name string, config *InterfaceConfig) error {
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

	link, err := netlinkLinkByName(name)
	if err != nil {
		return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("find link: %w", err)}
	}

	// Туннельные маршруты.
	for _, route := range config.Routes {
		if route.Destination == "" {
			continue
		}
		dst, err := netlink.ParseIPNet(route.Destination)
		if err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("parse destination %q: %w", route.Destination, err)}
		}
		nlRoute := &netlink.Route{
			Dst:       dst,
			LinkIndex: link.Attrs().Index,
			Scope:     netlink.SCOPE_UNIVERSE,
		}
		if route.Gateway != "" {
			gw := net.ParseIP(route.Gateway)
			if gw == nil {
				return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("parse gateway %q: invalid IP", route.Gateway)}
			}
			nlRoute.Gw = gw
		} else {
			nlRoute.Scope = netlink.SCOPE_LINK
		}
		if err := netlinkRouteDel(nlRoute); err != nil && !isRouteMissing(err) {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("delete route %s: %w", route.Destination, err)}
		}
	}

	// Блокировка IPv6 (::/0 через туннель).
	if config.BlockIPv6 {
		dst := &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
		r := &netlink.Route{
			Dst:       dst,
			LinkIndex: link.Attrs().Index,
			Priority:  ipv6BlockPriority,
		}
		if err := netlinkRouteDel(r); err != nil && !isRouteMissing(err) {
			return &ErrTUNConfigureFailed{Name: name, Err: fmt.Errorf("delete ipv6 block route: %w", err)}
		}
	}

	// Host-маршруты к серверам (через физический интерфейс).
	for _, host := range config.ServerHosts {
		if host == "" {
			continue
		}
		if err := removeHostFromTunnel(name, host); err != nil {
			return &ErrTUNConfigureFailed{Name: name, Err: err}
		}
	}
	return nil
}

// removeHostFromTunnel удаляет хост-маршрут к адресу VPN-сервера
// (/32 для IPv4, /128 для IPv6). Идемпотентна: отсутствующий маршрут —
// не ошибка; если default-маршрут найти нельзя, маршрут не добавлялся —
// тоже не ошибка.
func removeHostFromTunnel(tunName, host string) error {
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("invalid server host %q", host)
	}
	family, maskBits := routeFamily(ip)

	routes, err := netlinkRouteList(nil, family)
	if err != nil {
		return fmt.Errorf("list routes: %w", err)
	}
	for _, r := range routes {
		if !isDefaultRoute(r) {
			continue
		}
		link, err := netlinkLinkByIndex(r.LinkIndex)
		if err != nil {
			return fmt.Errorf("link by index %d: %w", r.LinkIndex, err)
		}
		if link.Attrs().Name == tunName {
			// Default уже через туннель — host-маршрут не добавлялся.
			continue
		}

		hostRoute := &netlink.Route{
			Dst:       &net.IPNet{IP: ip, Mask: net.CIDRMask(maskBits, maskBits)},
			LinkIndex: r.LinkIndex,
		}
		if r.Gw != nil {
			hostRoute.Gw = r.Gw
			hostRoute.Scope = netlink.SCOPE_UNIVERSE
		} else {
			hostRoute.Scope = netlink.SCOPE_LINK
		}
		if err := netlinkRouteDel(hostRoute); err != nil && !isRouteMissing(err) {
			return fmt.Errorf("delete host route for server %s via %s: %w", host, link.Attrs().Name, err)
		}
		return nil
	}
	return nil
}

// isRouteMissing определяет, что ошибка связана с отсутствием маршрута —
// штатная ситуация при идемпотентном удалении.
func isRouteMissing(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, unix.ESRCH) ||
		errors.Is(err, unix.ENETUNREACH) ||
		containsErrMsg(err, "no such process") ||
		containsErrMsg(err, "network unreachable")
}

// excludeHostFromTunnel добавляет хост-маршрут (/32 для IPv4, /128 для
// IPv6) к адресу VPN-сервера через физический интерфейс (интерфейс
// маршрута по умолчанию, не туннельный). Без этого default-маршрут через
// туннель «съедает» трафик к самому серверу, и соединение рвётся
// (route loop). Поддерживаются IPv4 и IPv6: при IPv6-транспорте и
// маршруте ::/0 в туннель исключение обязательно.
func excludeHostFromTunnel(tunName, host string) error {
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("invalid server host %q", host)
	}
	family, maskBits := routeFamily(ip)

	routes, err := netlinkRouteList(nil, family)
	if err != nil {
		return fmt.Errorf("list routes: %w", err)
	}
	for _, r := range routes {
		if !isDefaultRoute(r) {
			continue
		}
		link, err := netlinkLinkByIndex(r.LinkIndex)
		if err != nil {
			return fmt.Errorf("link by index %d: %w", r.LinkIndex, err)
		}
		if link.Attrs().Name == tunName {
			// default уже через туннель (повторное применение) — пропускаем
			continue
		}

		hostRoute := &netlink.Route{
			Dst:       &net.IPNet{IP: ip, Mask: net.CIDRMask(maskBits, maskBits)},
			LinkIndex: r.LinkIndex,
		}
		if r.Gw != nil {
			hostRoute.Gw = r.Gw
			hostRoute.Scope = netlink.SCOPE_UNIVERSE
		} else {
			hostRoute.Scope = netlink.SCOPE_LINK
		}
		if err := netlinkRouteAdd(hostRoute); err != nil && !isRouteExists(err) {
			return fmt.Errorf("add host route for server %s via %s: %w", host, link.Attrs().Name, err)
		}
		return nil
	}
	return fmt.Errorf("no default route found to exclude server host %s", host)
}

// routeFamily возвращает семейство netlink-маршрутов и длину маски
// хост-маршрута для адреса (32 для IPv4, 128 для IPv6).
func routeFamily(ip net.IP) (family int, maskBits int) {
	if ip.To4() != nil {
		return netlink.FAMILY_V4, 32
	}
	return netlink.FAMILY_V6, 128
}

// isDefaultRoute сообщает, является ли маршрут маршрутом по умолчанию
// (0.0.0.0/0 или ::/0). netlink представляет default как Dst == nil либо
// как сеть с нулевой маской.
func isDefaultRoute(r netlink.Route) bool {
	if r.Dst == nil {
		return true
	}
	ones, _ := r.Dst.Mask.Size()
	return ones == 0 && r.Dst.IP.IsUnspecified()
}

// isRouteExists returns true if the error indicates the route already exists.
func isRouteExists(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, unix.EEXIST) ||
		containsErrMsg(err, "file exists") ||
		containsErrMsg(err, "already exists") ||
		containsErrMsg(err, "NLM_F_CREATE")
}

// containsErrMsg checks if the error or any of its wrapped errors contain the given message.
func containsErrMsg(err error, msg string) bool {
	for err != nil {
		if err.Error() == msg {
			return true
		}
		err = errors.Unwrap(err)
	}
	return false
}

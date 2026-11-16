//go:build darwin

package awg

import (
	"fmt"
	"net"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"golang.org/x/sys/unix"
)

// bindToInterface привязывает UDP-сокеты амнезии к физическому интерфейсу
// (IP_BOUND_IF / IPV6_BOUND_IF), как делает WireGuard для iOS. Нужно для
// замера строки при поднятом VPN на iPhone: приложение на iOS из туннеля не
// исключить, без привязки рукопожатие уходит в наш же туннель и пинга нет.
func bindToInterface(b conn.Bind, iface string) error {
	if iface == "" {
		return nil
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("интерфейс %s: %w", iface, err)
	}
	peek, ok := b.(conn.PeekLookAtSocketFd)
	if !ok {
		return fmt.Errorf("движок не отдаёт сокет для привязки")
	}
	bound := 0
	if fd, err := peek.PeekLookAtSocketFd4(); err == nil && fd >= 0 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, ifi.Index); err != nil {
			return fmt.Errorf("IP_BOUND_IF: %w", err)
		}
		bound++
	}
	if fd, err := peek.PeekLookAtSocketFd6(); err == nil && fd >= 0 {
		// IPv6 у интерфейса может не быть -- ошибку привязки v6 не считаем фатальной.
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifi.Index)
	}
	if bound == 0 {
		return fmt.Errorf("сокет IPv4 движка не найден")
	}
	return nil
}

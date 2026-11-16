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


// boundBind открывает сокеты движка и сразу привязывает их к интерфейсу --
// до первого рукопожатия (иначе первое уходит в VPN, а повтор WireGuard
// только через 5 с) и заново при каждом переоткрытии (смена сети).
type boundBind struct {
	conn.Bind
	iface string
}

func (b *boundBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, p, err := b.Bind.Open(port)
	if err != nil {
		return fns, p, err
	}
	if err := bindToInterface(b.Bind, b.iface); err != nil {
		_ = b.Bind.Close()
		return nil, 0, err
	}
	return fns, p, nil
}

func newBind(iface string) conn.Bind {
	if iface == "" {
		return conn.NewDefaultBind()
	}
	return &boundBind{Bind: conn.NewDefaultBind(), iface: iface}
}

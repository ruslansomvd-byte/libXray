//go:build darwin

package directhttp

import "golang.org/x/sys/unix"

func bindFD(fd int, network string, index int) error {
	if network == "tcp6" || network == "udp6" {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
}

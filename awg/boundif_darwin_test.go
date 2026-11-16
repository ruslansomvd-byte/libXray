//go:build darwin

package awg

import (
	"net"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"golang.org/x/sys/unix"

	"github.com/xtls/libxray/xray"
)

// Сокет движка после привязки действительно несёт IP_BOUND_IF нужного интерфейса.
func TestBindToInterfaceSetsBoundIf(t *testing.T) {
	b := conn.NewDefaultBind()
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := bindToInterface(b, "lo0"); err != nil {
		t.Fatal(err)
	}
	fd, err := b.(conn.PeekLookAtSocketFd).PeekLookAtSocketFd4()
	if err != nil {
		t.Fatal(err)
	}
	got, err := unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF)
	if err != nil {
		t.Fatal(err)
	}
	lo, _ := net.InterfaceByName("lo0")
	if got != lo.Index {
		t.Fatalf("IP_BOUND_IF=%d, ждали %d (lo0)", got, lo.Index)
	}
	if err := bindToInterface(b, "нет-такого"); err == nil {
		t.Fatal("несуществующий интерфейс должен давать ошибку")
	}
	if err := bindToInterface(b, ""); err != nil {
		t.Fatal("пустой интерфейс -- без привязки, без ошибки")
	}
}

// Живая проверка: DNS-запрос к 1.1.1.1 через сокет движка, привязанный к
// физическому интерфейсу, получает ответ (на маке с включённым VPN -- мимо него).
func TestBindToPhysicalInterfaceReachesInternet(t *testing.T) {
	iface := xray.PhysicalInterface()
	if iface == "" {
		t.Skip("нет физического интерфейса")
	}
	b := conn.NewDefaultBind()
	recvs, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := bindToInterface(b, iface); err != nil {
		t.Fatal(err)
	}
	ep, err := b.ParseEndpoint("1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	// запрос A example.com
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	got := make(chan bool, 1)
	go func() {
		bufs := [][]byte{make([]byte, 1500)}
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		for _, r := range recvs {
			n, err := r(bufs, sizes, eps)
			if err == nil && n > 0 && sizes[0] > 2 && bufs[0][0] == 0x12 && bufs[0][1] == 0x34 {
				got <- true
				return
			}
		}
	}()
	for i := 0; i < 3; i++ {
		_ = b.Send([][]byte{q}, ep)
		select {
		case <-got:
			t.Logf("ответ DNS получен через %s", iface)
			return
		case <-time.After(2 * time.Second):
		}
	}
	t.Fatalf("нет ответа через %s", iface)
}

// Обёртка привязывает сокет в момент Open (до первого рукопожатия) и при переоткрытии.
func TestBoundBindBindsOnEveryOpen(t *testing.T) {
	b := newBind("lo0")
	lo, _ := net.InterfaceByName("lo0")
	for i := 0; i < 2; i++ {
		if _, _, err := b.Open(0); err != nil {
			t.Fatal(err)
		}
		fd, err := b.(*boundBind).Bind.(conn.PeekLookAtSocketFd).PeekLookAtSocketFd4()
		if err != nil {
			t.Fatal(err)
		}
		got, _ := unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF)
		if got != lo.Index {
			t.Fatalf("открытие %d: IP_BOUND_IF=%d, ждали %d", i+1, got, lo.Index)
		}
		_ = b.Close()
	}
	if _, ok := newBind("").(*boundBind); ok {
		t.Fatal("без интерфейса -- обычный движок")
	}
}

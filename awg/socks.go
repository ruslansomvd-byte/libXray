package awg

// Амнезия как обычный выход Xray.
//
// Зачем: в режиме туннеля AmneziaWG забирает весь трафик устройства, и
// Xray с его правилами (российские сайты напрямую, балансир, наблюдатель)
// в этот момент не работает вовсе. Поднятая здесь амнезия живёт целиком в
// юзерспейсе (gvisor netstack, без tun и без root), а наружу смотрит
// socks5 на 127.0.0.1. Xray видит её как самый обычный socks-выход: на неё
// действуют все правила маршрутизации, она попадает в балансир, и
// наблюдатель ядра её измеряет — у строки появляется пинг.
//
// Форк Xray с полями амнезии в outbound wireguard не берём сознательно:
// в основной ветке эту поддержку закрыли как «не планируется», и форк
// пришлось бы догонять на каждом обновлении ядра.

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/xtls/libxray/awg/netstack"
)

// Network — то, через что socks-сервер ходит наружу. В бою это сетевой
// стек амнезии, в тестах — обычная сеть.
type Network interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	// ListenPacket — несвязанный UDP-сокет нужного семейства.
	ListenPacket(ipv6 bool) (net.PacketConn, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// SocksServer — минимальный socks5 с логином и паролем: CONNECT и UDP ASSOCIATE.
//
// Логин и пароль случайные на каждый запуск (07.11). Без них любое
// приложение на телефоне находило этот порт перебором 127.0.0.1 -- loopback
// общий для всех приложений и на Android, и на iOS -- и узнавало, что VPN
// включён и какой у него выход (так российские приложения и ловят VPN), а
// заодно могло ходить через ключ клиента. Знает их только Xray: libXray
// сам вписывает их в socks-выход (PrepareXrayJSON).
//
// UDP обязателен: правила приложения отправляют в выход и tcp, и udp, а
// в прямом режиме амнезия возит UDP (звонки, игры, QUIC). Выход без UDP
// был бы шагом назад.
//
// Слушает строго 127.0.0.1: на любом другом адресе это открытый прокси в
// туннель для всей локальной сети.
type SocksServer struct {
	nw   Network
	ln   net.Listener
	wg   sync.WaitGroup
	once sync.Once
	user string
	pass string
}

// Credentials — логин и пароль этого запуска.
func (s *SocksServer) Credentials() (user, pass string) { return s.user, s.pass }

func randomToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ServeSocks поднимает socks5 на 127.0.0.1 и свободном порту.
func ServeSocks(nw Network) (*SocksServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	user, err := randomToken()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	pass, err := randomToken()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	s := &SocksServer{nw: nw, ln: ln, user: user, pass: pass}
	s.wg.Add(1)
	go s.accept()
	return s, nil
}

// Port — на каком порту слушает сервер.
func (s *SocksServer) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// Close останавливает приём. Уже открытые соединения доживают сами.
func (s *SocksServer) Close() error {
	var err error
	s.once.Do(func() {
		err = s.ln.Close()
		s.wg.Wait()
	})
	return err
}

func (s *SocksServer) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *SocksServer) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	cmd, target, err := socksHandshake(c, s.user, s.pass)
	if err != nil {
		return
	}
	if cmd == cmdUDPAssociate {
		s.udpAssociate(c)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	up, err := s.nw.DialContext(ctx, "tcp", target)
	cancel()
	if err != nil {
		// 0x05 — «соединение отклонено»: Xray поймёт отказ сразу, а не по
		// таймауту, и наблюдатель честно запишет ноду в мёртвые.
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); closeWrite(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

const (
	cmdConnect      = 1
	cmdUDPAssociate = 3
)

const (
	methodUserPass   = 2
	methodNoAccept   = 0xFF
	authSubVersion   = 1
	authStatusOK     = 0
	authStatusFailed = 1
)

// socksHandshake читает приветствие, проверяет логин и пароль (RFC 1929) и
// читает запрос; возвращает команду и адрес. Клиент без логина и пароля
// получает «нет подходящего метода» и отказ.
func socksHandshake(c net.Conn, user, pass string) (byte, string, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return 0, "", err
	}
	if hdr[0] != 5 {
		return 0, "", errors.New("не socks5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return 0, "", err
	}
	offered := false
	for _, m := range methods {
		if m == methodUserPass {
			offered = true
		}
	}
	if !offered {
		_, _ = c.Write([]byte{5, methodNoAccept})
		return 0, "", errors.New("клиент без логина и пароля")
	}
	if _, err := c.Write([]byte{5, methodUserPass}); err != nil {
		return 0, "", err
	}
	if err := checkUserPass(c, user, pass); err != nil {
		return 0, "", err
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return 0, "", err
	}
	if req[0] != 5 {
		return 0, "", errors.New("не socks5")
	}
	if req[1] != cmdConnect && req[1] != cmdUDPAssociate {
		// 0x07 — команда не поддерживается (BIND нам не нужен).
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return 0, "", fmt.Errorf("команда %d не поддерживается", req[1])
	}

	host, port, err := readAddr(c, req[3])
	if err != nil {
		return 0, "", err
	}
	return req[1], net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// checkUserPass -- подпереговоры RFC 1929: версия 1, логин, пароль.
func checkUserPass(c net.Conn, user, pass string) error {
	ver := make([]byte, 2)
	if _, err := io.ReadFull(c, ver); err != nil {
		return err
	}
	if ver[0] != authSubVersion {
		return errors.New("не та версия авторизации")
	}
	u := make([]byte, ver[1])
	if _, err := io.ReadFull(c, u); err != nil {
		return err
	}
	pl := make([]byte, 1)
	if _, err := io.ReadFull(c, pl); err != nil {
		return err
	}
	p := make([]byte, pl[0])
	if _, err := io.ReadFull(c, p); err != nil {
		return err
	}
	okUser := subtle.ConstantTimeCompare(u, []byte(user)) == 1
	okPass := subtle.ConstantTimeCompare(p, []byte(pass)) == 1
	if !okUser || !okPass {
		_, _ = c.Write([]byte{authSubVersion, authStatusFailed})
		return errors.New("неверный логин или пароль")
	}
	_, err := c.Write([]byte{authSubVersion, authStatusOK})
	return err
}

// readAddr читает адрес socks5 (тип уже прочитан) и порт.
func readAddr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4([4]byte(b)).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16([16]byte(b)).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", 0, err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	default:
		return "", 0, errors.New("неизвестный тип адреса")
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(r, p); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(p), nil
}

// Userspace — амнезия в юзерспейсе с socks5 перед ней.
type Userspace struct {
	dev   *device.Device
	socks *SocksServer
}

// StartUserspace поднимает амнезию из .conf панели без tun и отдаёт socks.
func StartUserspace(confText string) (*Userspace, error) {
	return StartUserspaceBound(confText, "")
}

// StartUserspaceBound -- то же, но UDP движка привязан к интерфейсу iface
// (замер мимо поднятого VPN на iOS, 17.11). Пустой iface -- без привязки.
func StartUserspaceBound(confText, iface string) (*Userspace, error) {
	p, err := ParseConf(confText)
	if err != nil {
		return nil, fmt.Errorf("конфигурация не разобрана: %w", err)
	}
	var addrs, dns []netip.Addr
	for _, a := range p.Addresses {
		pr, err := netip.ParsePrefix(a)
		if err != nil {
			return nil, fmt.Errorf("адрес %q: %w", a, err)
		}
		addrs = append(addrs, pr.Addr())
	}
	for _, d := range p.DNS {
		if ip, err := netip.ParseAddr(d); err == nil {
			dns = append(dns, ip)
		}
	}
	mtu := p.MTU
	if mtu <= 0 {
		mtu = 1280
	}
	tunDev, tnet, err := netstack.CreateNetTUN(addrs, dns, mtu)
	if err != nil {
		return nil, fmt.Errorf("сетевой стек: %w", err)
	}
	bind := conn.NewDefaultBind()
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelError, "[awg] "))
	if err := dev.IpcSet(p.UAPI); err != nil {
		dev.Close()
		return nil, fmt.Errorf("конфигурация не принята ядром: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("не удалось поднять движок: %w", err)
	}
	if err := bindToInterface(bind, iface); err != nil {
		dev.Close()
		return nil, fmt.Errorf("привязка к %s: %w", iface, err)
	}
	s, err := ServeSocks(newCachedNetwork(&stackNetwork{tnet: tnet, addrs: addrs}))
	if err != nil {
		dev.Close()
		return nil, err
	}
	u := &Userspace{dev: dev, socks: s}
	if u.waitHandshake(handshakeWait) {
		sacrificeFirstPacket(tnet, dns)
	}
	return u, nil
}

// sacrificeFirstPacket отправляет в туннель один пакет, которому суждено
// пропасть.
//
// Замер 11.10 (cmd/awgdns, ключ владельца, сервер amnz): после рукопожатия
// САМЫЙ ПЕРВЫЙ пакет данных не доходит — сырой UDP к 1.1.1.1:53 первым ждёт
// 6 с впустую, вторым отвечает за 96 мс; первое разрешение имени 5,1 с,
// следующие ~90 мс. В режиме туннеля это один повтор TCP и незаметно, а
// проба пинга с таймаутом 3 с из-за этого всегда проваливалась. Пусть
// пропадает этот, а не первый запрос пользователя.
func sacrificeFirstPacket(tnet *netstack.Net, dns []netip.Addr) {
	target := netip.MustParseAddr("1.1.1.1")
	for _, d := range dns {
		if d.Is4() {
			target = d
			break
		}
	}
	c, err := tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(target, 53))
	if err != nil {
		return
	}
	// Пустой запрос DNS (корень, тип A): что бы ни случилось с ответом, он
	// никому не нужен.
	_, _ = c.Write([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1})
	_ = c.Close()
	time.Sleep(50 * time.Millisecond)
}

// handshakeWait — сколько ждать рукопожатия перед тем, как отдать порт.
//
// Без ожидания первый DNS-запрос уходил в туннель раньше рукопожатия,
// терялся, и DNS-клиент стека повторял его только через 5 с. Замер 11.10:
// первый запрос по имени 5,33 с, второй 0,28 с; проба пинга приложения
// ждёт 3 с — строка амнезии всегда оставалась без пинга. Рукопожатие само
// занимает ~100 мс. Не дождались — порт отдаём всё равно: сервер может
// лежать, и проба должна честно это показать, а не повиснуть здесь.
var handshakeWait = 3 * time.Second

func (u *Userspace) waitHandshake(limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if u.Stats().LastHandshake > 0 {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// Port — порт socks5 на 127.0.0.1.
func (u *Userspace) Port() int { return u.socks.Port() }

// Credentials -- логин и пароль socks этого движка.
func (u *Userspace) Credentials() (string, string) { return u.socks.Credentials() }

// Stats — счётчики и время последнего рукопожатия.
func (u *Userspace) Stats() Stats {
	raw, err := u.dev.IpcGet()
	if err != nil {
		return Stats{}
	}
	return parseStats(raw)
}

// Close гасит socks и движок.
func (u *Userspace) Close() {
	_ = u.socks.Close()
	u.dev.Close()
}

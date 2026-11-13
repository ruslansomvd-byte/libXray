package xray

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
)

// Пинг мимо туннеля (13.11.2026).
//
// На iPhone приложение из своего VPN не исключить, и замер узлов шёл через
// поднятый туннель -- поэтому приложение опускало VPN на всё время замера
// (до 30 с без интернета, а сразу после опускания сеть ещё «оседает», и часть
// узлов выходила «без ответа»). INCY привязывает пробы к физическому
// интерфейсу (Network.framework requiredInterface), в Happ есть IP_BOUND_IF.
// У Xray то же самое -- sockopt.interface (на darwin это IP_BOUND_IF): соединение
// выходит прямо в Wi-Fi или сотовую сеть, мимо utun, туннель не трогается.
// Не работает, только если у VPN включено includeAllNetworks (блокировка без
// VPN) -- тогда приложение мерит по-старому.

// physicalPreference -- порядок интерфейсов iOS/macOS: Wi-Fi, сотовая, прочие.
var physicalPreference = []string{"en0", "pdp_ip0", "pdp_ip1", "pdp_ip2", "pdp_ip3", "en1", "en2"}

type ifaceInfo struct {
	name  string
	up    bool
	hasV4 bool
}

func listInterfaces() []ifaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]ifaceInfo, 0, len(ifaces))
	for _, i := range ifaces {
		info := ifaceInfo{name: i.Name, up: i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0}
		if addrs, err := i.Addrs(); err == nil {
			for _, a := range addrs {
				ipn, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
					info.hasV4 = true
				}
			}
		}
		out = append(out, info)
	}
	return out
}

// pickPhysical выбирает физический интерфейс с IPv4 по [physicalPreference];
// туннельные (utun*, ipsec*) не берутся никогда.
func pickPhysical(ifaces []ifaceInfo) string {
	usable := map[string]bool{}
	for _, i := range ifaces {
		if i.up && i.hasV4 && !strings.HasPrefix(i.name, "utun") && !strings.HasPrefix(i.name, "ipsec") {
			usable[i.name] = true
		}
	}
	for _, name := range physicalPreference {
		if usable[name] {
			return name
		}
	}
	return ""
}

// PhysicalInterface -- имя физического интерфейса для замера мимо туннеля, или "".
func PhysicalInterface() string {
	return pickPhysical(listInterfaces())
}

// ResolveBindInterface: "auto" -- определить самому; иначе имя как есть.
func ResolveBindInterface(requested string) (string, error) {
	if requested == "" {
		return "", nil
	}
	if requested != "auto" {
		return requested, nil
	}
	name := PhysicalInterface()
	if name == "" {
		return "", errors.New("физический интерфейс с IPv4 не найден")
	}
	return name, nil
}

// BindOutboundsToInterface ставит sockopt.interface = [iface] всем выходам
// конфига [xrayJSON]. Остальное в конфиге не трогается.
func BindOutboundsToInterface(xrayJSON, iface string) (string, error) {
	if iface == "" {
		return xrayJSON, nil
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(xrayJSON), &cfg); err != nil {
		return "", err
	}
	outs, _ := cfg["outbounds"].([]any)
	for _, o := range outs {
		ob, ok := o.(map[string]any)
		if !ok {
			continue
		}
		ss, _ := ob["streamSettings"].(map[string]any)
		if ss == nil {
			ss = map[string]any{}
		}
		so, _ := ss["sockopt"].(map[string]any)
		if so == nil {
			so = map[string]any{}
		}
		so["interface"] = iface
		ss["sockopt"] = so
		ob["streamSettings"] = ss
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

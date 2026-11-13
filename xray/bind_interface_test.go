package xray

import (
	"encoding/json"
	"testing"
)

func TestPickPhysicalПредпочитаетWiFiИНеБерётТуннель(t *testing.T) {
	ifs := []ifaceInfo{
		{name: "utun4", up: true, hasV4: true},
		{name: "pdp_ip0", up: true, hasV4: true},
		{name: "en0", up: true, hasV4: true},
	}
	if got := pickPhysical(ifs); got != "en0" {
		t.Fatalf("got %q, want en0", got)
	}
}

func TestPickPhysicalСотоваяКогдаWiFiНет(t *testing.T) {
	ifs := []ifaceInfo{
		{name: "utun4", up: true, hasV4: true},
		{name: "en0", up: true, hasV4: false}, // Wi-Fi включён, но не подключён
		{name: "pdp_ip0", up: true, hasV4: true},
	}
	if got := pickPhysical(ifs); got != "pdp_ip0" {
		t.Fatalf("got %q, want pdp_ip0", got)
	}
}

func TestPickPhysicalТолькоТуннель(t *testing.T) {
	if got := pickPhysical([]ifaceInfo{{name: "utun9", up: true, hasV4: true}}); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestBindOutboundsToInterface(t *testing.T) {
	in := `{"outbounds":[{"tag":"a","protocol":"vless","streamSettings":{"network":"tcp","sockopt":{"tcpKeepAliveIdle":30}}},{"tag":"b","protocol":"freedom"}]}`
	out, err := BindOutboundsToInterface(in, "pdp_ip0")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []struct {
			StreamSettings struct {
				Network string         `json:"network"`
				Sockopt map[string]any `json:"sockopt"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatal(err)
	}
	for i, ob := range cfg.Outbounds {
		if ob.StreamSettings.Sockopt["interface"] != "pdp_ip0" {
			t.Fatalf("outbound %d: interface = %v", i, ob.StreamSettings.Sockopt["interface"])
		}
	}
	if cfg.Outbounds[0].StreamSettings.Sockopt["tcpKeepAliveIdle"] != float64(30) || cfg.Outbounds[0].StreamSettings.Network != "tcp" {
		t.Fatal("прочие настройки выхода потеряны")
	}
	if same, _ := BindOutboundsToInterface(in, ""); same != in {
		t.Fatal("пустой интерфейс должен вернуть конфиг без изменений")
	}
}

func TestResolveBindInterface(t *testing.T) {
	if n, err := ResolveBindInterface(""); n != "" || err != nil {
		t.Fatal("пусто -- без привязки")
	}
	if n, _ := ResolveBindInterface("en5"); n != "en5" {
		t.Fatal("явное имя -- как есть")
	}
}

package xray

import (
	"os"
	"testing"
)

// SFERA_LIVE_CONF=<config> go test ./xray -run Live -v
func TestProbePathLive(t *testing.T) {
	p := os.Getenv("SFERA_LIVE_CONF")
	if p == "" {
		t.Skip("no live config")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunXray(string(b)); err != nil {
		t.Fatal(err)
	}
	defer StopXray()
	for i := 0; i < 3; i++ {
		r, err := ProbePath("https://speed.cloudflare.com/__down?bytes=262144", 262144, 10, "cloudflare.com")
		t.Logf("%+v %v", r, err)
	}
	tr, _ := GetTunTraffic("tun-in")
	t.Logf("tun-in %+v", tr)
}

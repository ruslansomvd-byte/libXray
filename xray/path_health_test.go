package xray

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A body that arrives in full passes; one that stops after the first chunk --
// what a frozen flow looks like -- fails, with the bytes that did arrive.
func TestProbePathDownloadFullAndFrozen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/frozen" {
			w.Write(make([]byte, 16384))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		w.Write(make([]byte, 65536))
	}))
	defer srv.Close()

	config := `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","tag":"out"}]}`
	if err := RunXray(config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })

	ok, err := ProbePath(srv.URL+"/full", 65536, 3, "")
	if err != nil || !ok.DownloadOK || ok.DownloadBytes != 65536 {
		t.Fatalf("full body: %+v %v", ok, err)
	}
	started := time.Now()
	bad, err := ProbePath(srv.URL+"/frozen", 65536, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if bad.DownloadOK || bad.DownloadBytes != 16384 || bad.DownloadError == "" {
		t.Fatalf("frozen body reported as fine: %+v", bad)
	}
	if time.Since(started) > 4*time.Second {
		t.Fatalf("frozen probe overran its deadline: %v", time.Since(started))
	}
}

// NXDOMAIN is an answer; a server that never replies is the failure.
func TestProbePathDNSAnswerVersusSilence(t *testing.T) {
	// A UDP "server" that answers every query with NXDOMAIN.
	answering, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer answering.Close()
	go func() {
		b := make([]byte, 1500)
		for {
			n, addr, err := answering.ReadFrom(b)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := append([]byte(nil), b[:n]...)
			resp[2] = 0x81 // QR, RD
			resp[3] = 0x83 // RA, NXDOMAIN
			answering.WriteTo(resp, addr)
		}
	}()
	// One that swallows everything.
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() { io.Copy(io.Discard, readerOf(silent)) }()

	run := func(addr string) PathProbeResult {
		host, port, _ := net.SplitHostPort(addr)
		config := fmt.Sprintf(`{"log":{"loglevel":"none"},
		  "dns":{"servers":[{"address":"%s","port":%s,"timeoutMs":800}],"disableFallback":true},
		  "outbounds":[{"protocol":"freedom","tag":"out"}]}`, host, port)
		if err := RunXray(config); err != nil {
			t.Fatal(err)
		}
		defer StopXray()
		r, err := ProbePath("", 0, 2, "example.com")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run(answering.LocalAddr().String()); !r.DNSOK {
		t.Fatalf("NXDOMAIN counted as failure: %+v", r)
	}
	if r := run(silent.LocalAddr().String()); r.DNSOK {
		t.Fatalf("silent server counted as answer: %+v", r)
	}
}

type packetReader struct{ c net.PacketConn }

func (p packetReader) Read(b []byte) (int, error) { n, _, err := p.c.ReadFrom(b); return n, err }
func readerOf(c net.PacketConn) io.Reader         { return packetReader{c} }

// Counters are read from the stats manager when the config enables inbound
// stats, and reported as not counted when it does not.
func TestTunTrafficCounters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 5000)))
	}))
	defer srv.Close()
	port := freeTCPPort(t)
	config := fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
	  "policy":{"system":{"statsInboundUplink":true,"statsInboundDownlink":true}},
	  "inbounds":[{"tag":"tun-in","protocol":"http","listen":"127.0.0.1","port":%d}],
	  "outbounds":[{"protocol":"freedom","tag":"out"}]}`, port)
	if err := RunXray(config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	proxy := &http.Transport{Proxy: func(*http.Request) (*urlT, error) { return parseURL(fmt.Sprintf("http://127.0.0.1:%d", port)) }}
	resp, err := (&http.Client{Transport: proxy, Timeout: 3 * time.Second}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	time.Sleep(200 * time.Millisecond)
	tr, err := GetTunTraffic("tun-in")
	if err != nil || !tr.Counted || tr.Downlink < 5000 || tr.Uplink == 0 {
		t.Fatalf("counters: %+v %v", tr, err)
	}
	StopXray()
	if err := RunXray(`{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom"}]}`); err != nil {
		t.Fatal(err)
	}
	if tr, _ := GetTunTraffic("tun-in"); tr.Counted {
		t.Fatalf("no stats in config, yet counted: %+v", tr)
	}
}

func freeTCPPort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type urlT = url.URL

func parseURL(s string) (*url.URL, error) { return url.Parse(s) }

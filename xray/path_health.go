package xray

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/stats"
)

// 17.11.2026. The background watch asked one question -- does the pinned
// outbound answer a tiny probe -- and the owner's iPhone answered "yes, 116 ms"
// while every app on the phone hung until he toggled the tunnel. The probe is
// dialled straight into the outbound: it skips the tun stack, the DNS module
// and routing, which is exactly the path the apps take. These two calls look
// at that path instead.

// TunTraffic is what the tun inbound has carried since the core started:
// uplink is what the apps sent into the core, downlink what came back.
type TunTraffic struct {
	Uplink   int64
	Downlink int64
	// Counted is false when the config does not enable inbound stats; the
	// numbers are then meaningless and the caller must not judge by them.
	Counted bool
}

// GetTunTraffic reads the inbound counters of [tag] without resetting them.
func GetTunTraffic(tag string) (TunTraffic, error) {
	coreServerMu.Lock()
	server := coreServer
	coreServerMu.Unlock()
	if server == nil || !server.IsRunning() {
		return TunTraffic{}, errors.New("tun traffic: no running instance")
	}
	manager, ok := server.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok || manager == nil {
		return TunTraffic{}, nil
	}
	up := manager.GetCounter("inbound>>>" + tag + ">>>traffic>>>uplink")
	down := manager.GetCounter("inbound>>>" + tag + ">>>traffic>>>downlink")
	if up == nil || down == nil {
		return TunTraffic{}, nil
	}
	return TunTraffic{Uplink: up.Value(), Downlink: down.Value(), Counted: true}, nil
}

// PathProbeResult says which stage of the apps' path failed.
type PathProbeResult struct {
	DNSOK    bool
	DNSMs    int64
	DNSError string
	// Bytes is how much of the body arrived before the deadline.
	DownloadOK    bool
	DownloadMs    int64
	DownloadBytes int64
	DownloadError string
}

// ProbePath resolves a name nobody has cached through the core's own DNS
// module (the servers the apps' queries go to), then downloads [url] through
// routing with no outbound forced -- the same rules and balancer an app's
// connection meets. [minBytes] of body must arrive within [timeout] seconds;
// a frozen flow answers the handshake and the first few KB and then nothing,
// so a 204 proves too little.
func ProbePath(url string, minBytes int64, timeout int, dnsDomain string) (PathProbeResult, error) {
	var result PathProbeResult
	if timeout <= 0 {
		return result, errors.New("probe path: timeout must be greater than zero")
	}
	coreServerMu.Lock()
	server := coreServer
	coreServerMu.Unlock()
	if server == nil || !server.IsRunning() {
		return result, errors.New("probe path: no running instance")
	}

	if dnsDomain != "" {
		result.DNSOK, result.DNSMs, result.DNSError = probeDNS(server, dnsDomain, timeout)
	}
	if url != "" {
		result.DownloadOK, result.DownloadMs, result.DownloadBytes, result.DownloadError =
			probeDownload(server, url, minBytes, timeout)
	}
	return result, nil
}

// A random label under [domain]: never in any cache, so the query really
// travels. NXDOMAIN is an answer -- the round trip worked; only a timeout
// counts as failure.
func probeDNS(server *core.Instance, domain string, timeout int) (bool, int64, string) {
	client, ok := server.GetFeature(dns.ClientType()).(dns.Client)
	if !ok || client == nil {
		return false, 0, "no dns client"
	}
	label := make([]byte, 6)
	_, _ = rand.Read(label)
	name := "sfera-" + hex.EncodeToString(label) + "." + strings.TrimPrefix(domain, ".")
	type answer struct{ err error }
	done := make(chan answer, 1)
	started := time.Now()
	go func() {
		_, _, err := client.LookupIP(name, dns.IPOption{IPv4Enable: true, FakeEnable: false})
		done <- answer{err}
	}()
	select {
	case a := <-done:
		ms := time.Since(started).Milliseconds()
		if a.err == nil {
			return true, ms, ""
		}
		// Only an rcode proves a reply. A server that never answered comes
		// back as "record not found" (checked: Xray 26.11.9), the same words
		// as a real empty answer -- so that one counts as failure, and the
		// probe uses a random name under a domain without a wildcard, which
		// gets NXDOMAIN ("rcode: 3") when the path works.
		text := a.err.Error()
		// Live through the tunnel (tcp://1.1.1.1) NXDOMAIN reads "features/dns:
		// empty response"; from a UDP server it reads "rcode: 3". Both are replies.
		answered := strings.Contains(text, "rcode:") || strings.Contains(text, "empty response")
		if answered && !isTimeoutText(text) {
			return true, ms, ""
		}
		return false, ms, text
	case <-time.After(time.Duration(timeout) * time.Second):
		return false, time.Since(started).Milliseconds(), "timeout"
	}
}

func isTimeoutText(text string) bool {
	t := strings.ToLower(text)
	return strings.Contains(t, "timeout") || strings.Contains(t, "deadline") ||
		strings.Contains(t, "canceled") || strings.Contains(t, "cancelled") ||
		strings.Contains(t, "i/o timeout")
}

func probeDownload(server *core.Instance, url string, minBytes int64, timeout int) (bool, int64, int64, string) {
	deadline := time.Duration(timeout) * time.Second
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, fmt.Errorf("unsupported network %q", network)
			}
			destination, err := xrayNet.ParseDestination("tcp:" + address)
			if err != nil {
				return nil, err
			}
			return core.Dial(ctx, server, destination)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: deadline}
	started := time.Now()
	resp, err := client.Get(url)
	if err != nil {
		return false, time.Since(started).Milliseconds(), 0, err.Error()
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, minBytes))
	ms := time.Since(started).Milliseconds()
	if n >= minBytes {
		return true, ms, n, ""
	}
	if err == nil {
		err = fmt.Errorf("short body (%d of %d, HTTP %d)", n, minBytes, resp.StatusCode)
	}
	return false, ms, n, err.Error()
}

// Package directhttp sends one HTTP request past a running VPN tunnel: the
// socket is bound to the physical interface (IP_BOUND_IF on Darwin) and the
// name is resolved by a resolver whose socket is bound the same way.
//
// 17.11.2026: with the tunnel up but carrying nothing, the app could not send
// its own log -- on iOS every socket of the app enters the tunnel, the
// "direct" rule for our hosts included, because "direct" is decided inside
// the core that was stuck. A log is needed exactly then.
package directhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"
)

// Request is one call. Body is sent as is with ContentType.
type Request struct {
	Method      string
	URL         string
	Headers     map[string]string
	Body        []byte
	ContentType string
	Interface   string // physical interface name; "" = no binding
	DNS         string // resolver "ip:53" reached over the same interface
	Timeout     time.Duration
}

// Response is what came back; Body is capped at 64 KB.
type Response struct {
	Status int
	Body   []byte
}

func control(iface string) func(network, address string, c syscall.RawConn) error {
	if iface == "" {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			return fmt.Errorf("interface %s: %w", iface, err)
		}
		var serr error
		if err := c.Control(func(fd uintptr) { serr = bindFD(int(fd), network, ifi.Index) }); err != nil {
			return err
		}
		return serr
	}
}

// Do sends [req] and returns the response.
func Do(req Request) (Response, error) {
	if req.URL == "" {
		return Response{}, errors.New("directhttp: no url")
	}
	if req.Timeout <= 0 {
		req.Timeout = 20 * time.Second
	}
	if req.Method == "" {
		req.Method = http.MethodPost
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: control(req.Interface)}
	if req.DNS != "" {
		dnsAddr := req.DNS
		dialer.Resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 5 * time.Second, Control: control(req.Interface)}
				return d.DialContext(ctx, network, dnsAddr)
			},
		}
	}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: req.Timeout}
	r, err := http.NewRequest(req.Method, req.URL, bytes.NewReader(req.Body))
	if err != nil {
		return Response{}, err
	}
	for k, v := range req.Headers {
		r.Header.Set(k, v)
	}
	if req.ContentType != "" {
		r.Header.Set("Content-Type", req.ContentType)
	}
	resp, err := client.Do(r)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return Response{Status: resp.StatusCode, Body: body}, nil
}

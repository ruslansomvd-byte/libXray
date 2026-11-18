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
	"strings"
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
	// MaxBody caps the response body; 0 = 64 KB. 18.11.2026: the app also
	// fetches its subscription this way (tens to hundreds of KB), so the cap
	// is the caller's choice, bounded by maxBodyLimit.
	MaxBody int64
}

// DefaultMaxBody is the body cap when Request.MaxBody is 0.
const DefaultMaxBody = 64 << 10

// maxBodyLimit is the hard ceiling for Request.MaxBody.
const maxBodyLimit = 8 << 20

// Response is what came back; Body is capped at Request.MaxBody.
// Headers carries the first value of every response header, lower-cased
// names (a subscription's profile-title, subscription-userinfo, ...).
type Response struct {
	Status    int
	Body      []byte
	Headers   map[string]string
	Truncated bool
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
	limit := req.MaxBody
	if limit <= 0 {
		limit = DefaultMaxBody
	}
	if limit > maxBodyLimit {
		limit = maxBodyLimit
	}
	// One byte over the cap tells a body that fits exactly from a cut one.
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return Response{}, err
	}
	truncated := int64(len(body)) > limit
	if truncated {
		body = body[:limit]
	}
	headers := make(map[string]string, len(resp.Header))
	for k, v := range resp.Header {
		if len(v) > 0 {
			headers[strings.ToLower(k)] = v[0]
		}
	}
	return Response{Status: resp.StatusCode, Body: body, Headers: headers, Truncated: truncated}, nil
}

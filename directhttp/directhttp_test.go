package directhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestDoPostsBodyAndHeaders(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 100)
		n, _ := r.Body.Read(b)
		got = r.Method + " " + r.Header.Get("X-T") + " " + r.Header.Get("Content-Type") + " " + string(b[:n])
		w.WriteHeader(201)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	r, err := Do(Request{URL: srv.URL, Headers: map[string]string{"X-T": "1"}, Body: []byte("hello"), ContentType: "text/plain", Timeout: 3 * time.Second})
	if err != nil || r.Status != 201 || string(r.Body) != "ok" {
		t.Fatalf("%+v %v", r, err)
	}
	if got != "POST 1 text/plain hello" {
		t.Fatalf("server saw %q", got)
	}
}

func TestDoReturnsHeadersAndHonoursBodyCap(t *testing.T) {
	big := make([]byte, 200<<10)
	for i := range big {
		big[i] = 'a'
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Profile-Title", "base64:U0ZFUkE=")
		w.Header().Set("Subscription-Userinfo", "upload=1; download=2")
		w.Write(big)
	}))
	defer srv.Close()
	// Default cap: 64 KB, flagged as truncated.
	r, err := Do(Request{Method: "GET", URL: srv.URL, Timeout: 3 * time.Second})
	if err != nil || len(r.Body) != DefaultMaxBody || !r.Truncated {
		t.Fatalf("default cap: len=%d truncated=%v err=%v", len(r.Body), r.Truncated, err)
	}
	// Caller's cap large enough: whole body, not truncated, headers lower-cased.
	r, err = Do(Request{Method: "GET", URL: srv.URL, Timeout: 3 * time.Second, MaxBody: 1 << 20})
	if err != nil || len(r.Body) != len(big) || r.Truncated {
		t.Fatalf("big cap: len=%d truncated=%v err=%v", len(r.Body), r.Truncated, err)
	}
	if r.Headers["profile-title"] != "base64:U0ZFUkE=" || r.Headers["subscription-userinfo"] != "upload=1; download=2" {
		t.Fatalf("headers %v", r.Headers)
	}
	// Exactly at the cap is not truncated.
	r, _ = Do(Request{Method: "GET", URL: srv.URL, Timeout: 3 * time.Second, MaxBody: int64(len(big))})
	if len(r.Body) != len(big) || r.Truncated {
		t.Fatalf("exact cap: len=%d truncated=%v", len(r.Body), r.Truncated)
	}
}

// SFERA_DIRECT_IFACE=en0 go test ./directhttp -run Live -v
func TestDoLiveBound(t *testing.T) {
	iface := os.Getenv("SFERA_DIRECT_IFACE")
	if iface == "" {
		t.Skip("no interface")
	}
	r, err := Do(Request{Method: "GET", URL: "https://ya.ru/", Interface: iface, DNS: "77.88.8.8:53", Timeout: 10 * time.Second})
	t.Logf("%d %v", r.Status, err)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Do(Request{Method: "GET", URL: "https://ya.ru/", Interface: "nosuch0", DNS: "77.88.8.8:53", Timeout: 5 * time.Second}); err == nil {
		t.Fatal("a missing interface must fail, not silently use the default route")
	}
}

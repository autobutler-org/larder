package upstream

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCheckPublic(t *testing.T) {
	for address, public := range map[string]bool{
		"1.1.1.1:443":                  true,
		"[2606:4700::1111]:443":        true,
		"[::ffff:1.1.1.1]:443":         true,
		"[64:ff9b::1.1.1.1]:443":       true,
		"127.0.0.1:443":                false,
		"[::1]:443":                    false,
		"0.0.0.0:443":                  false,
		"[::]:443":                     false,
		"10.1.2.3:443":                 false,
		"172.16.0.1:443":               false,
		"192.168.1.1:443":              false,
		"169.254.169.254:80":           false,
		"100.64.0.1:443":               false,
		"224.0.0.1:443":                false,
		"255.255.255.255:443":          false,
		"[fe80::1%en0]:443":            false,
		"[fd00:ec2::254]:80":           false,
		"[::ffff:10.0.0.1]:443":        false,
		"[64:ff9b::169.254.169.254]:1": false,
		"[2002:a00:1::1]:443":          false,
		"localhost:443":                false,
	} {
		if err := checkPublic(address); (err == nil) != public {
			t.Errorf("%s gave %v, want public %v", address, err, public)
		}
	}
}

func TestRedirectToALocalNameIsRefused(t *testing.T) {
	inside := &recorder{}
	srv := httptest.NewServer(inside)
	defer srv.Close()
	// The name is public knowledge; the address it resolves to is not.
	target := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/" {
			http.Redirect(w, r, target+"/x", http.StatusTemporaryRedirect)
		}
	}))
	defer registry.Close()
	resp, err := newClient(t, registry.URL).Get(t.Context(), "r", "blobs", "x", nil)
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "refused to connect") {
		t.Errorf("got %v, want a refusal", err)
	}
	if seen := inside.got(); len(seen) != 0 {
		t.Errorf("the private server was sent %q", seen)
	}
}

// The content and the login are both redirected to another host.
func TestCredentialsStayWithTheirHost(t *testing.T) {
	var registry, other *httptest.Server
	seen := &recorder{}
	other = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.ServeHTTP(httptest.NewRecorder(), r)
		_, _ = io.WriteString(w, `{"token":"canary-token"}`)
	}))
	defer other.Close()
	sent := ""
	registry = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent += r.Header.Get("Authorization") + "\n"
		switch r.URL.Path {
		case "/v2/":
			w.Header().Set("WWW-Authenticate", `Bearer realm="http://registry.example/token",service="x"`)
			w.WriteHeader(http.StatusUnauthorized)
		default: // /token and the blob
			http.Redirect(w, r, "http://sub.registry.example"+r.URL.Path, http.StatusTemporaryRedirect)
		}
	}))
	defer registry.Close()
	c := newClient(t, "http://registry.example")
	c.trust(&http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		target := map[string]*httptest.Server{"registry.example:80": registry, "sub.registry.example:80": other}[address]
		if target == nil {
			return nil, errors.New("no such host")
		}
		return new(net.Dialer).DialContext(ctx, network, target.Listener.Addr().String())
	}})
	resp, err := c.Get(t.Context(), "r", "blobs", "x", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !strings.Contains(sent, "Basic ") || !strings.Contains(sent, "Bearer canary-token") {
		t.Errorf("the registry itself was sent %q, want both logins", sent)
	}
	got := seen.got()
	if len(got) != 2 {
		t.Fatalf("the other host was sent %q, want two requests", got)
	}
	for _, request := range got {
		if !strings.HasSuffix(request, " ") {
			t.Errorf("the other host was sent a login: %q", request)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		"30":                            30 * time.Second,
		"0":                             time.Second,
		"":                              time.Minute,
		"soon":                          time.Minute,
		"-5":                            time.Minute,
		"999999999":                     24 * time.Hour,
		"Sat, 26 Dec 2026 12:02:00 GMT": 2 * time.Minute,
		"Sat, 26 Dec 2026 11:00:00 GMT": time.Second,
	} {
		if got := retryAfter(value, now); got != want {
			t.Errorf("%q is %s, want %s", value, got, want)
		}
	}
	for path, limited := range map[string]bool{"/v2/": true, "/token": true, "/v2/r/blobs/x": true, "": false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case path:
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(http.StatusTooManyRequests)
			case "/token":
				_, _ = io.WriteString(w, `{"token":"t"}`)
			case "/v2/":
				w.Header().Set("WWW-Authenticate", `Bearer realm="http://`+r.Host+`/token",service="x"`)
				w.WriteHeader(http.StatusUnauthorized)
			default:
				w.WriteHeader(http.StatusServiceUnavailable) // without Retry-After
			}
		}))
		_, err := newClient(t, srv.URL).Get(t.Context(), "r", "blobs", "x", nil) //nolint:bodyclose // there is none with an error
		srv.Close()
		limit, ok := errors.AsType[*LimitedError](err)
		if ok != limited || ok && limit.Wait != 7*time.Second {
			t.Errorf("429 on %q gave %v", path, err)
		}
	}
}

func TestStalledBodyEnds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			return
		}
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "x")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	c := newClient(t, srv.URL)
	c.stall = 50 * time.Millisecond
	resp, err := c.Get(t.Context(), "r", "blobs", "x", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); string(body) != "x" || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "stopped sending") {
		t.Errorf("read %q, %v; want errStalled", body, err)
	}
}

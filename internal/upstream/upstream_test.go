package upstream

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// recorder is a server that writes down what it was sent.
type recorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, req.URL.Path+" "+req.Header.Get("Authorization"))
	if req.Header.Get("Authorization") == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func (r *recorder) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen
}

func newClient(t *testing.T, address string) *Client {
	t.Helper()
	credentials := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(credentials, []byte("user:hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	tel, err := telemetry.New(t.Context(), "test", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New("a.io", config.Upstream{URL: address, CredentialsFile: credentials}, tel)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Someone between larder and the registry blocks TLS and answers on http. The
// registry client tries that by itself for hosts it takes for local ones.
func TestHTTPSUpstreamIsNeverAskedOverHTTP(t *testing.T) {
	attacker := &recorder{}
	srv := httptest.NewServer(attacker)
	defer srv.Close()
	c := newClient(t, strings.Replace(srv.URL, "http://", "https://", 1))
	if resp, err := c.Get(t.Context(), "r", "manifests", "latest", nil); err == nil {
		_ = resp.Body.Close()
		t.Error("the request worked")
	}
	if seen := attacker.got(); len(seen) != 0 {
		t.Errorf("sent over http: %q", seen)
	}
}

func TestHTTPSUpstreamCannotLeadToHTTP(t *testing.T) {
	for name, answer := range map[string]func(w http.ResponseWriter, r *http.Request, plain string){
		"a redirect of the content": func(w http.ResponseWriter, r *http.Request, plain string) {
			if r.URL.Path != "/v2/" {
				http.Redirect(w, r, plain+"/content", http.StatusTemporaryRedirect)
			}
		},
		"a redirect of the login": func(w http.ResponseWriter, r *http.Request, plain string) {
			http.Redirect(w, r, plain+"/v2/", http.StatusTemporaryRedirect)
		},
		"a token endpoint": func(w http.ResponseWriter, _ *http.Request, plain string) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+plain+`/token",service="x"`)
			w.WriteHeader(http.StatusUnauthorized)
		},
		"a redirect of the token endpoint": func(w http.ResponseWriter, r *http.Request, plain string) {
			if r.URL.Path == "/token" {
				http.Redirect(w, r, plain+"/token", http.StatusTemporaryRedirect)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+r.Host+`/token",service="x"`)
			w.WriteHeader(http.StatusUnauthorized)
		},
	} {
		t.Run(name, func(t *testing.T) {
			attacker := &recorder{}
			plain := httptest.NewServer(attacker)
			defer plain.Close()
			registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, r, plain.URL) }))
			defer registry.Close()
			c := newClient(t, registry.URL)
			c.trust(registry.Client().Transport)
			if resp, err := c.Get(t.Context(), "r", "blobs", "x", nil); err == nil {
				_ = resp.Body.Close()
				t.Error("the request worked")
			}
			if seen := attacker.got(); len(seen) != 0 {
				t.Errorf("sent over http: %q", seen)
			}
		})
	}
}

// An upstream's redirect can point into the network larder is in, so what an
// answer holds must not get into an error, which is logged.
func TestErrorsHoldNoResponseBody(t *testing.T) {
	for _, path := range []string{"/v2/", "/token", "/v2/r/blobs/x"} {
		for _, body := range []string{"canary-body", `{"errors":[{"code":"canary-code","message":"canary-message"}]}`} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case path:
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, body)
				case "/token":
					_, _ = io.WriteString(w, `{"token":"t"}`)
				case "/v2/":
					w.Header().Set("WWW-Authenticate", `Bearer realm="http://`+r.Host+`/token",service="x"`)
					w.WriteHeader(http.StatusUnauthorized)
				}
			}))
			_, err := newClient(t, srv.URL).Get(t.Context(), "r", "blobs", "x", nil) //nolint:bodyclose // there is none with an error
			srv.Close()
			if err == nil || strings.Contains(err.Error(), "canary") {
				t.Errorf("%s: error %v", path, err)
			}
		}
	}
}

package doctor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/jackc/pgx/v5"
)

func write(t *testing.T, name string, text []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func noTelemetry(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "OTEL_") {
			t.Setenv(name, "")
		}
	}
}

// closed returns an address nothing listens on.
func closed(t *testing.T) string {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// fixed checks that a result failed with want in it, and says what to do.
func fixed(t *testing.T, r Result, want string) {
	t.Helper()
	if r.Err == nil {
		t.Errorf("%s did not fail: %s", r.Name, r)
		return
	}
	problem, fix, _ := strings.Cut(r.String(), "\n")
	if !strings.HasPrefix(problem, "failed ") || !strings.Contains(r.String(), want) || strings.TrimSpace(fix) == "" {
		t.Errorf("%s said %q; want %q, and a line with the fix", r.Name, r, want)
	}
}

// Nothing that the configuration names works, and still every check runs and
// each failure has its fix.
func TestEveryFailureHasAFix(t *testing.T) {
	noTelemetry(t)
	down := closed(t)
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer refusing.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+down)
	t.Setenv("OTEL_LOGS_EXPORTER", "none")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "authorization=hunter2")
	login := write(t, "login", []byte("user:hunter2"))
	bucket := config.Storage{Endpoint: "http://" + down, Bucket: "b", CredentialsFile: login}
	cfg := config.Config{
		TLS:        config.TLS{CertFile: "/none.crt", KeyFile: "/none.key"},
		Database:   config.Database{URLFile: write(t, "url", []byte("postgres://larder:hunter2@"+down+"/larder"))},
		Storage:    bucket,
		Backup:     &bucket,
		Encryption: config.Encryption{RootKeyFiles: []string{"/none.key"}},
		AgeGate:    config.AgeGate{ExceptionsFile: write(t, "exceptions", []byte("deny: ["))},
		OCI: config.OCI{Upstreams: map[string]config.Upstream{
			"down.io":     {URL: "http://" + down},
			"refusing.io": {URL: refusing.URL, CredentialsFile: login},
		}},
		NPM:  config.Packages{URL: "http://" + down},
		Pub:  config.Packages{URL: refusing.URL},
		Go:   &config.Go{URL: "http://" + down, Index: "http://" + down, SumDB: "sum.golang.org http://" + down},
		Auth: config.Auth{Issuers: []config.Issuer{{Name: "ci", URL: "https://" + down}, {Name: "file", URL: "https://x", KeysFile: "/none.json"}}},
	}
	want := map[string]string{
		"certificate": "none.crt", "database": "reach the database", "root key": "larder key generate", "exceptions": "parse YAML",
		"bucket": "storage.endpoint", "backup bucket": "backup.endpoint", "issuer ci": "keys_file", "issuer file": "none.json",
		"upstream down.io": "oci.upstreams.down.io", "upstream refusing.io": "credentials_file", "upstream npm": "npm.url", "upstream pub": "pub.url",
		"upstream go": "go.url", "upstream go-index": "go.index", "upstream go-sumdb": "go.sumdb", "telemetry": "OTEL_EXPORTER_OTLP_ENDPOINT",
	}
	for _, r := range Run(t.Context(), cfg, Options{}) {
		if strings.Contains(r.String(), "hunter2") {
			t.Errorf("%s shows a secret: %q", r.Name, r)
		}
		if text, ok := want[r.Name]; ok {
			fixed(t, r, text)
			delete(want, r.Name)
		} else if !r.Skipped {
			t.Errorf("%s neither failed nor was skipped: %q", r.Name, r)
		}
	}
	if len(want) != 0 {
		t.Errorf("not checked: %v", want)
	}
}

func TestWhatWorksPasses(t *testing.T) {
	noTelemetry(t)
	// Answers as a registry that wants a login for private images.
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, password, _ := r.BasicAuth(); r.URL.Path == "/v2/" && password != "right" {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer registry.Close()
	login := write(t, "login", []byte("user:right"))
	rootKey := filepath.Join(t.TempDir(), "root.key")
	if err := keys.Generate(rootKey); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		Database:   config.Database{URLFile: "/none"},
		Storage:    config.Storage{Endpoint: "http://" + closed(t), Bucket: "b", CredentialsFile: login},
		Encryption: config.Encryption{RootKeyFiles: []string{rootKey}},
		OCI:        config.OCI{Upstreams: map[string]config.Upstream{"open.io": {URL: registry.URL}, "ours.io": {URL: registry.URL, CredentialsFile: login}}},
		NPM:        config.Packages{URL: registry.URL},
	}
	for _, r := range Run(t.Context(), cfg, Options{}) {
		if r.Err != nil && r.Name != "database" && r.Name != "bucket" {
			t.Errorf("failed: %s", r)
		}
	}
}

func TestJudgments(t *testing.T) {
	fail := func(_ string, err error) error { return err }
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"current Postgres":        {fail(checkVersion(170002)), ""},
		"old Postgres":            {fail(checkVersion(160009)), "Upgrade"},
		"clocks agree":            {fail(checkSkew(-2 * time.Second)), ""},
		"clock ahead":             {fail(checkSkew(time.Minute)), "ahead of"},
		"clock behind":            {fail(checkSkew(-time.Minute)), "behind"},
		"enough connections":      {fail(checkConnections(97, 10, 2, true)), ""},
		"too few connections":     {fail(checkConnections(22, 10, 2, false)), "pool_max_conns=5"},
		"hardly any connections":  {fail(checkConnections(1, 4, 0, false)), "pool_max_conns=1"},
		"recent backup":           {fail(checkBackupAge(time.Hour, nil)), ""},
		"no backup yet":           {fail(checkBackupAge(0, pgx.ErrNoRows)), ""},
		"old backup":              {fail(checkBackupAge(4*time.Hour, nil)), "larder backup"},
		"age of a backup unknown": {fail(checkBackupAge(0, errors.New("gone"))), "database's log"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.want != "" {
				fixed(t, Result{Name: name, Err: tc.err}, tc.want)
			} else if tc.err != nil {
				t.Error(tc.err)
			}
		})
	}
}

func TestCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: []string{"larder.example.com"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{PublicURL: "https://larder.example.com", TLS: config.TLS{
		CertFile: write(t, "tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyFile:  write(t, "tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})),
	}}
	if r := checkCertificate(cfg, now); r.Err != nil {
		t.Error(r)
	}
	fixed(t, checkCertificate(cfg, now.Add(2*time.Hour)), "expired")
	cfg.PublicURL = "https://other.example.com"
	fixed(t, checkCertificate(cfg, now), "not for other.example.com")
}

func TestAddressesLoseTheirSecrets(t *testing.T) {
	text := Result{Name: "x", Err: errors.New("get https://user:hunter2@a.io/b?sig=hunter2: no\nfix")}.String()
	if strings.Contains(text, "hunter2") {
		t.Error(text)
	}
}

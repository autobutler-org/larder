package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/go-jose/go-jose/v4"
)

const audience = "https://larder.example.com"

// issuer is an OpenID Connect issuer that, like a Kubernetes API server, asks
// for a bearer token and has a certificate of its own authority.
type issuer struct {
	*httptest.Server
	key  *ecdsa.PrivateKey
	down atomic.Bool
	asks atomic.Int64
	// The files a configuration names.
	caFile, tokenFile string
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	i := &issuer{key: key, caFile: filepath.Join(t.TempDir(), "ca.crt"), tokenFile: filepath.Join(t.TempDir(), "token")}
	i.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.asks.Add(1)
		if i.down.Load() || r.Header.Get("Authorization") != "Bearer canary-cluster-token" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": i.URL, "jwks_uri": i.URL + "/keys"})
		case "/keys":
			_, _ = w.Write(i.keySet())
		}
	}))
	t.Cleanup(i.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.Certificate().Raw})
	for path, text := range map[string][]byte{i.caFile: ca, i.tokenFile: []byte("canary-cluster-token\n")} {
		if err := os.WriteFile(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return i
}

func (i *issuer) keySet() []byte {
	raw, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: i.key.Public(), KeyID: "one", Algorithm: "ES256", Use: "sig"}}})
	return raw
}

// config accepts the issuer's tokens for one subject.
func (i *issuer) config(read []string) config.Auth {
	return config.Auth{
		Issuers: []config.Issuer{{Name: "cluster", URL: i.URL, Audience: audience, CAFile: i.caFile, TokenFile: i.tokenFile}},
		Rules:   []config.Rule{{Issuer: "cluster", Match: map[string]string{"sub": "runner"}, Read: read}},
	}
}

func (i *issuer) claims() map[string]any {
	return map[string]any{
		"iss": i.URL, "aud": []string{audience}, "sub": "runner", "secret_claim": "canary-claim",
		"iat": time.Now().Unix(), "exp": time.Now().Add(10 * time.Minute).Unix(),
	}
}

func (i *issuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	return signWith(t, jose.ES256, i.key, claims)
}

func signWith(t *testing.T, algorithm jose.SignatureAlgorithm, key any, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: jose.JSONWebKey{Key: key, KeyID: "one"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// exchange posts an issuer's token and returns the status and larder's token.
func (l *larder) exchange(t *testing.T, token string) (status int, got string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, l.URL+"/auth/oidc", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := l.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var answer struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, answer.Token
}

func (l *larder) status(t *testing.T, path, token string) int {
	t.Helper()
	resp, _ := l.get(t, path, "Authorization", "Bearer "+token)
	return resp.StatusCode
}

func TestEverythingButTheProbesNeedsALogin(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, _ := firstLayer(t, img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.pull(t, "a.io/r:latest")
	for _, login := range []string{"", "Bearer ", "Bearer nonsense", "Basic bm9uc2Vuc2U6bm9uc2Vuc2U=", "Digest x"} {
		for _, path := range []string{
			"/", "/nowhere", "/v2", "/v2/", "/v2/nowhere", "/v2/a.io/r/manifests/latest", "/v2/a.io/r/blobs/" + digest,
			"/v2/a.io/r/blobs/bad", "/v1/larder/health", "/token", "//healthz/../v1/larder/health", "/healthz/x", "/go/", "/go/x.test/y/@v/list", "/go/sumdb/x/supported",
		} {
			resp, body := l.get(t, path, "Authorization", login)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s with %q: %d %s, want 401", path, login, resp.StatusCode, body)
			}
			want := `Basic realm="larder"`
			if strings.HasPrefix(path, "/v2") {
				want = `Bearer realm="` + l.URL + `/token",service="larder"`
			}
			// Clients ask for the access the challenge names.
			if strings.HasPrefix(path, "/v2/a.io/r/") {
				want += `,scope="repository:a.io/r:pull"`
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != want {
				t.Errorf("%s: challenge %q, want %q", path, got, want)
			}
		}
		if resp, _ := l.do(t, "POST", "/v2/a.io/r/blobs/uploads/", "Authorization", login); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("push with %q: %d, want 401", login, resp.StatusCode)
		}
		for _, path := range []string{"/healthz", "/readyz"} {
			if resp, _ := l.get(t, path, "Authorization", login); resp.StatusCode != http.StatusOK {
				t.Errorf("%s: %d, want 200", path, resp.StatusCode)
			}
		}
	}
}

func TestIssuerTokens(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := func(i *issuer) []byte {
		raw, err := x509.MarshalPKIXPublicKey(i.key.Public())
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	with := func(i *issuer, claim string, value any) map[string]any {
		claims := maps.Clone(i.claims())
		claims[claim] = value
		if value == nil {
			delete(claims, claim)
		}
		return claims
	}
	tests := map[string]struct {
		token          func(i *issuer) string
		status         int
		issuer, reason string
	}{
		"good":              {func(i *issuer) string { return i.sign(t, i.claims()) }, 200, "", ""},
		"one audience":      {func(i *issuer) string { return i.sign(t, with(i, "aud", audience)) }, 200, "", ""},
		"another issuer":    {func(i *issuer) string { return i.sign(t, with(i, "iss", "https://evil.example.com")) }, 401, "unknown", auth.ReasonIssuer},
		"another audience":  {func(i *issuer) string { return i.sign(t, with(i, "aud", "https://other.example.com")) }, 401, "cluster", auth.ReasonAudience},
		"expired":           {func(i *issuer) string { return i.sign(t, with(i, "exp", time.Now().Add(-time.Second).Unix())) }, 401, "cluster", auth.ReasonExpired},
		"no expiry":         {func(i *issuer) string { return i.sign(t, with(i, "exp", nil)) }, 401, "cluster", auth.ReasonExpired},
		"not valid yet":     {func(i *issuer) string { return i.sign(t, with(i, "nbf", time.Now().Add(time.Hour).Unix())) }, 401, "cluster", auth.ReasonMalformed},
		"another key":       {func(i *issuer) string { return signWith(t, jose.ES256, other, i.claims()) }, 401, "cluster", auth.ReasonSignature},
		"key as a password": {func(i *issuer) string { return signWith(t, jose.HS256, public(i), i.claims()) }, 401, "cluster", auth.ReasonAlgorithm},
		"unsigned": {func(i *issuer) string {
			payload := strings.Split(i.sign(t, i.claims()), ".")[1]
			return "eyJhbGciOiJub25lIn0." + payload + "."
		}, 401, "cluster", auth.ReasonAlgorithm},
		"changed": {func(i *issuer) string {
			mine, evil := strings.Split(i.sign(t, i.claims()), "."), strings.Split(i.sign(t, with(i, "sub", "admin")), ".")
			return mine[0] + "." + evil[1] + "." + mine[2]
		}, 401, "cluster", auth.ReasonSignature},
		"no rule":     {func(i *issuer) string { return i.sign(t, with(i, "sub", "someone")) }, 401, "cluster", auth.ReasonNoRule},
		"no token":    {func(*issuer) string { return "nonsense" }, 401, "unknown", auth.ReasonMalformed},
		"larder's":    {func(*issuer) string { return "larder_X_Y" }, 401, "unknown", auth.ReasonMalformed},
		"issuer down": {func(i *issuer) string { i.down.Store(true); return i.sign(t, i.claims()) }, 503, "cluster", auth.ReasonUnavailable},
	}
	for _, source := range []string{"discovery", "file"} {
		for name, tt := range tests {
			t.Run(source+"/"+name, func(t *testing.T) {
				if source == "file" && name == "issuer down" {
					t.Skip("larder never asks")
				}
				c := newCollector(t)
				i := newIssuer(t)
				up := newUpstream(t)
				up.push(t, "r", randomImage(t))
				backing := newServices(t)
				backing.auth = i.config([]string{"a.io/r"})
				if source == "file" {
					path := filepath.Join(t.TempDir(), "keys")
					if err := os.WriteFile(path, i.keySet(), 0o600); err != nil {
						t.Fatal(err)
					}
					backing.auth.Issuers[0] = config.Issuer{Name: "cluster", URL: i.URL, Audience: audience, KeysFile: path}
				}
				l := backing.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
				status, token := l.exchange(t, tt.token(i))
				if status != tt.status || (token != "") != (status == 200) {
					t.Fatalf("got %d, want %d; log %s", status, tt.status, l.logs)
				}
				if status == 200 {
					if got := l.status(t, "/v2/a.io/r/manifests/latest", token); got != 200 {
						t.Errorf("a pull with the new token: %d", got)
					}
					if got := l.status(t, "/v2/a.io/other/manifests/latest", token); got != 403 {
						t.Errorf("a pull outside the rule: %d, want 403", got)
					}
				}
				// Static tokens do not depend on any issuer.
				if got := l.status(t, "/v2/a.io/r/manifests/latest", l.token); got != 200 {
					t.Errorf("a static token: %d", got)
				}
				if source == "file" && i.asks.Load() != 0 {
					t.Error("larder asked an issuer whose keys it has")
				}
				l.flush(t)
				if tt.reason != "" {
					if got := c.sum("larder.login.failures", "issuer", tt.issuer, "reason", tt.reason); got != 1 {
						t.Errorf("%v failures for %s, %s; want 1", got, tt.issuer, tt.reason)
					}
				}
				if got := c.sum("larder.requests", "outcome", telemetry.OutcomeServerError); got != 0 {
					t.Errorf("%v requests used error budget", got)
				}
				if tt.status == 401 && c.sum("larder.requests", "operation", "oidc", "outcome", telemetry.OutcomeClientError) != 1 {
					t.Error("the failure is not a client_error")
				}
			})
		}
	}
}

// Someone who sends tokens with made-up keys must not make larder flood the
// issuer.
func TestIssuerIsNotAskedForEachBadToken(t *testing.T) {
	clearOTEL(t)
	i := newIssuer(t)
	backing := newServices(t)
	backing.auth = i.config([]string{"*"})
	l := backing.start(t, map[string]config.Upstream{"a.io": {URL: "https://a.io"}})
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if status, _ := l.exchange(t, signWith(t, jose.ES256, other, i.claims())); status == 200 {
			t.Fatal("accepted")
		}
	}
	if status, _ := l.exchange(t, i.sign(t, i.claims())); status != 200 {
		t.Errorf("a good token meanwhile: %d", status)
	}
	if asks := i.asks.Load(); asks > 4 {
		t.Errorf("the issuer got %d requests", asks)
	}
}

func TestRevokedTokenStopsEverywhere(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	i := newIssuer(t)
	shared := newServices(t)
	shared.auth = i.config([]string{"*"})
	servers := []*larder{shared.start(t, upstreams), shared.start(t, upstreams)}
	const path = "/v2/a.io/r/manifests/latest"

	_, exchanged := servers[0].exchange(t, i.sign(t, i.claims()))
	static, _ := shared.create(t, "alice", auth.Access{Read: []string{"a.io/"}}, time.Hour)
	for _, token := range []string{static, exchanged} {
		scoped := servers[0].scoped(t, token, "repository:a.io/r:pull")
		for n, l := range servers {
			if a, b := l.status(t, path, token), l.status(t, path, scoped); a != 200 || b != 200 {
				t.Errorf("server %d: %d with the token and %d with a scoped one, want 200", n, a, b)
			}
		}
		id := strings.Split(token, "_")[1]
		if found, err := shared.tokens(t).Revoke(t.Context(), id); err != nil || !found {
			t.Fatal(found, err)
		}
		for n, l := range servers {
			if a, b := l.status(t, path, token), l.status(t, path, scoped); a != 401 || b != 401 {
				t.Errorf("server %d after revoking: %d with the token and %d with a scoped one, want 401", n, a, b)
			}
		}
	}
}

// scoped fetches a token as a container client does.
func (l *larder) scoped(t *testing.T, token, scope string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, l.URL+"/token?service=larder&scope="+scope, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("anyone", token)
	resp, err := l.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var answer struct{ Token string }
	if err := json.Unmarshal(raw, &answer); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s: %v", resp.StatusCode, raw, err)
	}
	return answer.Token
}

func TestAccess(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "team/app", img)
	up.push(t, "secret/app", img)
	digest, _ := firstLayer(t, img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.pull(t, "a.io/team/app:latest")
	l.pull(t, "a.io/secret/app:latest")
	alice, _ := l.create(t, "alice", auth.Access{Read: []string{"a.io/team/"}, Push: []string{"a.io/mine/app"}}, time.Hour)
	scoped := l.scoped(t, alice, "repository:a.io/team/app:pull&scope=repository:a.io/secret/app:pull,push")

	for name, token := range map[string]string{"token": alice, "scoped": scoped} {
		if got := l.status(t, "/v2/a.io/team/app/blobs/"+digest, token); got != 200 {
			t.Errorf("%s: %d for an allowed repository", name, got)
		}
		// Cached, there but not cached, not there, no such upstream, and names
		// that only look like an allowed one.
		var first string
		requests := len(up.requests(""))
		for _, path := range []string{
			"a.io/secret/app/blobs/" + digest, "a.io/secret/app/blobs/" + unknownDigest, "a.io/none/app/blobs/" + digest,
			"b.io/team/app/blobs/" + digest, "a.io/teams/app/blobs/" + digest, "a.io/team/blobs/" + digest,
			"a.io/mine/app2/blobs/" + digest, "a.io/secret/app/manifests/latest", "a.io/secret/app/manifests/none",
		} {
			resp, body := l.get(t, "/v2/"+path, "Authorization", "Bearer "+token)
			repository := regexp.MustCompile(`/(blobs|manifests)/.*`).ReplaceAllString(path, "")
			answer := strings.ReplaceAll(resp.Status+resp.Header.Get("WWW-Authenticate"), repository, "NAME") + string(body)
			if first == "" {
				first = answer
			}
			if answer != first || resp.StatusCode != map[string]int{"token": 403, "scoped": 401}[name] {
				t.Errorf("%s, %s: %s, want %s", name, path, answer, first)
			}
		}
		if after := len(up.requests("")); after != requests {
			t.Errorf("%s: %d refused requests reached the upstream", name, after-requests)
		}
	}
	// Its contents are readable, so a client can try to write its own.
	encoded, sum, _ := strings.Cut(strings.TrimPrefix(scoped, "larder-scoped_"), ".")
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	for old, replacement := range map[string]string{"a.io/team/app": "a.io/secret/app", `"expires":`: `"expires":9`, `"alice"`: `"root"`} {
		changed := strings.Replace(string(raw), old, replacement, 1)
		if changed == string(raw) {
			t.Fatalf("%s is not in %s", old, raw)
		}
		if got := l.status(t, "/v2/", "larder-scoped_"+base64.RawURLEncoding.EncodeToString([]byte(changed))+"."+sum); got != 401 {
			t.Errorf("a scoped token with %s changed: %d, want 401", old, got)
		}
	}
	// A scoped token must not be good for another one.
	if resp, _ := l.get(t, "/token?scope=repository:a.io/team/app:pull", "Authorization", "Bearer "+scoped); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a scoped token was exchanged: %d", resp.StatusCode)
	}
}

// Someone with only database access writes the rows they like.
func TestForgedTokenRowsAreRefused(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	pool := l.pool(t)
	const path = "/v2/a.io/r/manifests/latest"
	token, id := l.create(t, "alice", auth.Access{Read: []string{"b.io/"}}, time.Hour)
	other, otherID := l.create(t, "bob", auth.Access{Read: []string{"*"}}, time.Hour)
	expired, expiredID := l.create(t, "carol", auth.Access{Read: []string{"*"}}, time.Second)

	forged := 0
	try := func(name, token, sql string, args ...any) {
		t.Helper()
		tx, err := pool.Exec(t.Context(), sql, args...)
		if err != nil || tx.RowsAffected() != 1 {
			t.Fatalf("%s: %v, %v", name, tx, err)
		}
		forged++
		if got := l.status(t, path, token); got != 401 {
			t.Errorf("%s: %d, want 401", name, got)
		}
	}
	try("more access", token, "UPDATE tokens SET read_access = '{*}' WHERE id = $1", id)
	try("more access to push", token, "UPDATE tokens SET read_access = '{b.io/}', push_access = '{*}' WHERE id = $1", id)
	try("another name", token, "UPDATE tokens SET push_access = '{}', name = 'root' WHERE id = $1", id)
	try("another row's access and mac", token, "UPDATE tokens AS t SET name = o.name, read_access = o.read_access, expires_at = o.expires_at, mac = o.mac FROM tokens AS o WHERE t.id = $1 AND o.id = $2", id, otherID)
	try("a longer life", expired, "UPDATE tokens SET expires_at = now() + interval '1 day' WHERE id = $1", expiredID)
	try("a new row", "larder_FORGED_SECRET", `INSERT INTO tokens (id, name, issuer, read_access, push_access, expires_at, token_key, mac)
		SELECT 'FORGED', 'x', '', '{*}', '{*}', now() + interval '1 day', token_key, sha256('SECRET') FROM tokens WHERE id = $1`, id)
	if got := l.status(t, path, other); got != 200 {
		t.Errorf("an untouched token: %d", got)
	}
	// A signing key of their own does not open with the root key.
	var before []byte
	if err := pool.QueryRow(t.Context(), "SELECT wrapped FROM token_keys").Scan(&before); err != nil {
		t.Fatal(err)
	}
	for name, sql := range map[string]string{"a made-up key": "UPDATE token_keys SET wrapped = 'x'", "a data key": "UPDATE token_keys SET wrapped = (SELECT wrapped FROM data_keys)"} {
		if _, err := pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
		if got := l.status(t, path, other); got != 500 {
			t.Errorf("%s: %d, want 500", name, got)
		}
	}
	l.flush(t)
	if got := c.sum("larder.login.failures", "issuer", "larder", "reason", auth.ReasonInvalid); got != float64(forged) {
		t.Errorf("%v invalid logins counted, want %d", got, forged)
	}
}

func TestTokensExpire(t *testing.T) {
	c := newCollector(t)
	l := start(t, map[string]config.Upstream{"a.io": {URL: "https://a.io"}})
	token, _ := l.create(t, "alice", auth.Access{Read: []string{"*"}}, 2*time.Second)
	scoped := l.scoped(t, token, "repository:a.io/r:pull")
	if got := l.status(t, "/v2/", token); got != 200 {
		t.Fatalf("a new token: %d", got)
	}
	time.Sleep(2100 * time.Millisecond)
	if a, b := l.status(t, "/v2/", token), l.status(t, "/v2/", scoped); a != 401 || b != 401 {
		t.Errorf("after it expired: %d with the token and %d with a scoped one", a, b)
	}
	l.flush(t)
	if got := c.sum("larder.login.failures", "reason", auth.ReasonExpired); got != 2 {
		t.Errorf("%v expired logins, want 2", got)
	}
}

// A server whose clock is wrong must neither end a token early nor keep a
// lost one alive.
func TestTokensExpireByTheDatabasesClock(t *testing.T) {
	clearOTEL(t)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: "https://a.io"}})
	read := auth.Access{Read: []string{"*"}}
	for _, offset := range []time.Duration{-3 * time.Hour, 3 * time.Hour} {
		s.set(t, offset)
		token, _ := s.create(t, "alice", read, time.Hour)
		scoped := l.scoped(t, token, "repository:a.io/r:pull")
		if a, b := l.status(t, "/v2/", token), l.status(t, "/v2/", scoped); a != 200 || b != 200 {
			t.Errorf("%s off: %d with a new token and %d with a scoped one, want 200", offset, a, b)
		}
		s.set(t, offset+auth.ScopedLifetime+time.Second)
		if a, b := l.status(t, "/v2/", token), l.status(t, "/v2/", scoped); a != 200 || b != 401 {
			t.Errorf("%s off, five minutes later: %d with the token and %d with the scoped one, want 200 and 401", offset, a, b)
		}
		s.set(t, offset+time.Hour+time.Second)
		if got := l.status(t, "/v2/", token); got != 401 {
			t.Errorf("%s off, an hour later: %d, want 401", offset, got)
		}
	}
}

// The database says which recovery key each secret is encrypted to. Someone who
// can write there must not make larder believe that of a key that is not.
func TestRecoveryKeyIsNotTakenOnTrust(t *testing.T) {
	clearOTEL(t)
	recovery, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s := newServices(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: "https://a.io"}}
	s.start(t, upstreams)
	cfg := s.config(t, upstreams)
	cfg.Encryption.RecoveryRecipient = recovery.Recipient().String()
	tables := []string{"data_keys", "token_keys"}
	for _, table := range tables {
		if _, err := s.pool(t).Exec(t.Context(), "UPDATE "+table+" SET recovery_recipient = $1", cfg.Encryption.RecoveryRecipient); err != nil {
			t.Fatal(err)
		}
	}
	wrapped := func(table string) (raw []byte) {
		t.Helper()
		if err := s.pool(t).QueryRow(t.Context(), "SELECT wrapped FROM "+table).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	s.startWith(t, cfg)
	before := map[string][]byte{}
	for _, table := range tables {
		before[table] = wrapped(table)
		if _, err := age.Decrypt(bytes.NewReader(before[table]), recovery); err != nil {
			t.Errorf("%s: larder started, and the recovery key does not open it: %v", table, err)
		}
	}
	s.startWith(t, cfg)
	for _, table := range tables {
		if !bytes.Equal(before[table], wrapped(table)) {
			t.Errorf("%s was encrypted again for the same recovery key", table)
		}
	}
	// Without a recovery key it must not open them any longer.
	s.start(t, upstreams)
	for _, table := range tables {
		if _, err := age.Decrypt(bytes.NewReader(wrapped(table)), recovery); err == nil {
			t.Errorf("%s: a recovery key that was removed still opens it", table)
		}
	}
}

func TestTokensAreNotStoredOrExported(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	i := newIssuer(t)
	backing := newServices(t)
	backing.auth = i.config([]string{"*"})
	l := backing.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	theirs := i.sign(t, i.claims())
	_, exchanged := l.exchange(t, theirs)
	scoped := l.scoped(t, exchanged, "repository:a.io/r:pull")
	bad := i.sign(t, map[string]any{"iss": i.URL, "aud": "canary-audience", "sub": "canary-subject"})
	l.exchange(t, bad)
	for _, token := range []string{exchanged, scoped, exchanged + "x", scoped + "x"} {
		l.status(t, "/v2/a.io/r/manifests/latest", token)
	}
	rows := l.dump(t)
	l.flush(t)
	if len(c.spans) == 0 || len(c.records) == 0 || !strings.Contains(l.logs.String(), "cluster:runner") {
		t.Fatal("nothing was exported, so the search proves nothing")
	}
	last := func(s, sep string) string { return s[strings.LastIndex(s, sep)+1:] }
	for name, secret := range map[string]string{
		"issuer's token": theirs, "its signature": last(theirs, "."), "exchanged token": exchanged, "its secret": last(exchanged, "_"),
		"scoped token": scoped, "its mac": last(scoped, "."), "refused token": bad, "refused audience": "canary-audience",
		"refused subject": "canary-subject", "other claim": "canary-claim", "cluster token": "canary-cluster-token",
	} {
		if found := c.find(secret); len(found) != 0 || strings.Contains(l.logs.String(), secret) {
			t.Errorf("the %s was exported or logged (%v)", name, found)
		}
		if strings.Contains(rows, secret) {
			t.Errorf("the %s is in the database", name)
		}
	}
}

// Public keys are not secrets. Someone who has the root key's public half and
// can write to the database encrypts a signing key of their own to it, and
// signs a token for everything.
func TestPlantedTokenKeyIsRefused(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	ids, err := age.ParseIdentities(strings.NewReader(l.rootKeyText(t)))
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte("k"), 32)
	var planted bytes.Buffer
	w, err := age.Encrypt(&planted, ids[0].(*age.HybridIdentity).Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, "# larder token key\n"+base64.StdEncoding.EncodeToString(key)+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	signer := hmac.New(sha256.New, key)
	fmt.Fprintf(signer, `["larder token row",{"id":"FORGED","secret":"S","name":"x","issuer":"","access":{"read":["*"],"push":[]},"expires":%d}]`+"\n", expires.Unix())
	pool := l.pool(t)
	if _, err := pool.Exec(t.Context(), "UPDATE token_keys SET wrapped = $1", planted.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO tokens (id, name, issuer, read_access, push_access, expires_at, token_key, mac)
		SELECT 'FORGED', 'x', '', '{*}', '{}', $1, id, $2 FROM token_keys`, expires, signer.Sum(nil)); err != nil {
		t.Fatal(err)
	}
	if got := l.status(t, "/v2/a.io/r/manifests/latest", "larder_FORGED_S"); got != http.StatusInternalServerError {
		t.Errorf("a forged token: %d, want 500", got)
	}
}

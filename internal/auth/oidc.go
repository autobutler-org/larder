package auth

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

const (
	// ExchangedLifetime is how long a token given for an issuer's one works.
	ExchangedLifetime = time.Hour
	// askTimeout bounds one request to an issuer.
	askTimeout = 10 * time.Second
	// askInterval is the least time between two requests for the same document
	// of an issuer. Anyone can send a token with a key larder has not seen,
	// which makes it ask again.
	askInterval = 5 * time.Second
	// keysLifetime is how long an issuer's keys are used before larder starts
	// over, so one the issuer withdrew stops working.
	keysLifetime = time.Hour
)

// algorithms are the signatures larder accepts, all with a public key.
var algorithms = []string{oidc.RS256, oidc.ES256, oidc.ES384}

// Issuers checks tokens of the configured issuers.
type Issuers struct {
	issuers map[string]*issuer
	rules   []config.Rule
}

// Identity is what an issuer's token and the rules give its holder.
type Identity struct {
	Issuer, Subject string
	Access
}

type issuer struct {
	config.Issuer
	client *http.Client

	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
	since    time.Time
}

// NewIssuers reads the files cfg names. It contacts no issuer: that happens at
// the first login, so one that is down holds up nobody else. instrument wraps
// the transport used for the issuer of that name.
func NewIssuers(cfg config.Auth, instrument func(name string, next http.RoundTripper) http.RoundTripper) (*Issuers, error) {
	all := &Issuers{issuers: map[string]*issuer{}, rules: cfg.Rules}
	for _, c := range cfg.Issuers {
		i := &issuer{Issuer: c}
		if c.KeysFile != "" {
			keys, err := readKeySet(c.KeysFile)
			if err != nil {
				return nil, fmt.Errorf("auth.issuers: %s: %w", c.Name, err)
			}
			i.verifier = i.newVerifier(keys)
			all.issuers[c.URL] = i
			continue
		}
		trusted := &tls.Config{MinVersion: tls.VersionTLS12}
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile)
			if err != nil {
				return nil, fmt.Errorf("auth.issuers: %s: read ca_file: %w", c.Name, err)
			}
			trusted.RootCAs = x509.NewCertPool()
			if !trusted.RootCAs.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("auth.issuers: %s: ca_file %s holds no certificate", c.Name, c.CAFile)
			}
		}
		i.client = &http.Client{
			Timeout: askTimeout,
			Transport: &asker{tokenFile: c.TokenFile, asked: map[string]time.Time{}, next: instrument(c.Name, &http.Transport{
				Proxy: http.ProxyFromEnvironment, TLSClientConfig: trusted, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second,
			})},
			// The documents are where the issuer says they are.
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("the issuer sent a redirect") },
		}
		all.issuers[c.URL] = i
	}
	return all, nil
}

func readKeySet(path string) (oidc.KeySet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read keys_file: %w", err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("keys_file %s is not a JSON Web Key Set", path)
	}
	var public []crypto.PublicKey
	for _, key := range set.Keys {
		// Invalid for a shared secret, which can sign as well as check.
		if key := key.Public(); key.Valid() {
			public = append(public, key.Key)
		}
	}
	if len(public) == 0 {
		return nil, fmt.Errorf("keys_file %s holds no public key", path)
	}
	return &oidc.StaticKeySet{PublicKeys: public}, nil
}

func (i *issuer) newVerifier(keys oidc.KeySet) *oidc.IDTokenVerifier {
	return oidc.NewVerifier(i.URL, watchedKeys{keys}, &oidc.Config{ClientID: i.Audience, SupportedSigningAlgs: algorithms})
}

// asker sends requests to an issuer, with its bearer token and not too often.
type asker struct {
	tokenFile string
	next      http.RoundTripper
	mu        sync.Mutex
	asked     map[string]time.Time
}

func (a *asker) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, errors.New("the issuer names an address that is not https")
	}
	a.mu.Lock()
	recent := time.Since(a.asked[req.URL.String()]) < askInterval
	if !recent {
		a.asked[req.URL.String()] = time.Now()
	}
	a.mu.Unlock()
	if recent {
		return nil, fmt.Errorf("the issuer was asked less than %s ago", askInterval)
	}
	if a.tokenFile != "" {
		// Read each time, since Kubernetes replaces it.
		token, err := os.ReadFile(a.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("read token_file: %w", err)
		}
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	return a.next.RoundTrip(req)
}

// verifierNow returns the issuer's verifier, asking the issuer where its keys
// are when that is not known or was long ago.
func (i *issuer) verifierNow(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.KeysFile != "" || i.verifier != nil && time.Since(i.since) < keysLifetime {
		return i.verifier, nil
	}
	// Not the caller's to cancel: others wait for the same answer.
	ctx = oidc.ClientContext(context.WithoutCancel(ctx), i.client)
	provider, err := oidc.NewProvider(ctx, i.URL)
	var found struct {
		Keys string `json:"jwks_uri"`
	}
	if err == nil {
		err = provider.Claims(&found)
	}
	if err != nil {
		if i.verifier != nil {
			// The keys larder has are better than none while it is down.
			return i.verifier, nil
		}
		return nil, err
	}
	i.verifier, i.since = i.newVerifier(oidc.NewRemoteKeySet(ctx, found.Keys)), time.Now()
	return i.verifier, nil
}

// watchedKeys passes on why a signature was not accepted, which the verifier
// turns into text.
type watchedKeys struct{ oidc.KeySet }

type keysErrorKey struct{}

func (w watchedKeys) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	payload, err := w.KeySet.VerifySignature(ctx, token)
	if seen, ok := ctx.Value(keysErrorKey{}).(*error); ok {
		*seen = err
	}
	return payload, err
}

// Verify checks an issuer's token and returns what the first matching rule
// gives its holder. The error is a *Refusal, and wraps the cause when the
// issuer could not be asked.
func (a *Issuers) Verify(ctx context.Context, token string) (Identity, error) {
	// Read before anything is verified, only to choose the issuer and to say
	// why a token was refused.
	var claimed struct {
		Issuer   string `json:"iss"`
		Audience any    `json:"aud"`
	}
	var header struct {
		Algorithm string `json:"alg"`
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || decode(parts[0], &header) != nil || decode(parts[1], &claimed) != nil {
		return Identity{}, &Refusal{"unknown", ReasonMalformed}
	}
	from, ok := a.issuers[claimed.Issuer]
	if !ok {
		return Identity{}, &Refusal{"unknown", ReasonIssuer}
	}
	refuse := func(reason string) (Identity, error) { return Identity{}, &Refusal{from.Name, reason} }
	if !slices.Contains(algorithms, header.Algorithm) {
		return refuse(ReasonAlgorithm)
	}
	if !holds(claimed.Audience, from.Audience) {
		return refuse(ReasonAudience)
	}
	verifier, err := from.verifierNow(ctx)
	if err != nil {
		return Identity{}, errors.Join(&Refusal{from.Name, ReasonUnavailable}, err)
	}

	var keysErr error
	verified, err := verifier.Verify(context.WithValue(ctx, keysErrorKey{}, &keysErr), token)
	if err != nil {
		if _, ok := errors.AsType[*oidc.TokenExpiredError](err); ok {
			return refuse(ReasonExpired)
		}
		switch {
		case errors.Unwrap(keysErr) != nil:
			// It could not get the keys.
			return Identity{}, errors.Join(&Refusal{from.Name, ReasonUnavailable}, keysErr)
		case keysErr != nil:
			return refuse(ReasonSignature)
		}
		return refuse(ReasonMalformed)
	}
	claims := map[string]any{}
	if err := verified.Claims(&claims); err != nil {
		return refuse(ReasonMalformed)
	}
	for _, rule := range a.rules {
		if rule.Issuer == from.Name && matches(rule.Match, claims) {
			return Identity{from.Name, verified.Subject, Access{rule.Read, rule.Push}}, nil
		}
	}
	return refuse(ReasonNoRule)
}

func decode(part string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

func holds(audience any, want string) bool {
	if list, ok := audience.([]any); ok {
		return slices.Contains(list, any(want))
	}
	return audience == any(want)
}

// matches reports whether every claim a rule names has exactly its value. A
// rule without any matches nothing.
func matches(want map[string]string, claims map[string]any) bool {
	for claim, value := range want {
		switch got := claims[claim].(type) {
		case string:
			if got != value {
				return false
			}
		case bool:
			if strconv.FormatBool(got) != value {
				return false
			}
		default:
			return false
		}
	}
	return len(want) > 0
}

package auth

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

const (
	// askTimeout bounds one attempt to get an issuer's keys.
	askTimeout = 10 * time.Second
	// askInterval is the least time between two attempts. Anyone can send a
	// token with a key larder has not seen, which makes it ask again. After
	// failures the time doubles, up to maxBackoff.
	askInterval = 5 * time.Second
	maxBackoff  = time.Minute
	// refreshAge is how old keys get before larder asks again. Logins go on
	// with the old ones meanwhile.
	refreshAge = time.Hour
	// maxAge is how old keys may be. If the issuer cannot be asked for longer,
	// one it withdrew must not work forever.
	maxAge = 24 * time.Hour
	// maxDocument is the most bytes read of an issuer's keys.
	maxDocument = 1 << 20
)

// errSignature means the token was not signed with a key of the issuer.
var errSignature = errors.New("no key of the issuer made the signature")

// keyring holds an issuer's public keys. The lock is never held while larder
// waits for the issuer.
type keyring struct {
	issuer string
	// client is nil when the keys came from a file.
	client *http.Client

	mu    sync.Mutex
	keys  []jose.JSONWebKey
	since time.Time
	// asking is the attempt in progress, if any.
	asking *asking
	// next is when larder may ask again, failures how often in a row it got
	// no keys, and err why.
	next     time.Time
	failures int
	err      error
}

// asking is closed when an attempt ended.
type asking struct {
	done chan struct{}
	err  error
}

// attempt checks one token's signature. It is the verifier's oidc.KeySet, and
// keeps its error, which the verifier turns into text.
type attempt struct {
	*keyring
	kid string
	err error
}

// VerifySignature returns the token's payload if an issuer's key signed it.
func (a *attempt) VerifySignature(ctx context.Context, token string) (payload []byte, err error) {
	defer func() { a.err = err }()
	keys, err := a.current(ctx)
	if err != nil {
		return nil, err
	}
	payload, known := check(ctx, keys, a.kid, token)
	if payload != nil {
		return payload, nil
	}
	if known || a.client == nil {
		return nil, errSignature
	}
	// The issuer may have a new key.
	if err := a.wait(ctx); err != nil {
		return nil, err
	}
	if keys, err = a.current(ctx); err != nil {
		return nil, err
	}
	if payload, _ = check(ctx, keys, a.kid, token); payload == nil {
		return nil, errSignature
	}
	return payload, nil
}

// check tries the keys a token can mean. known is true when it names one.
func check(ctx context.Context, keys []jose.JSONWebKey, kid, token string) (payload []byte, known bool) {
	for _, key := range keys {
		if kid != "" && key.KeyID != "" && key.KeyID != kid {
			continue
		}
		known = known || kid != "" && key.KeyID == kid
		one := oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key.Key}}
		if payload, err := one.VerifySignature(ctx, token); err == nil {
			return payload, true
		}
	}
	return nil, known
}

// current returns the keys. It waits only when there are none that may still
// be used, and starts an attempt in the background when they are getting old.
func (k *keyring) current(ctx context.Context) ([]jose.JSONWebKey, error) {
	if k.client == nil {
		return k.keys, nil
	}
	if keys := k.usable(ctx); keys != nil {
		return keys, nil
	}
	if err := k.wait(ctx); err != nil {
		return nil, err
	}
	if keys := k.usable(ctx); keys != nil {
		return keys, nil
	}
	return nil, errors.New("the issuer's keys are too old")
}

func (k *keyring) usable(ctx context.Context) []jose.JSONWebKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	age := time.Since(k.since)
	if len(k.keys) == 0 || age >= maxAge {
		return nil
	}
	if age >= refreshAge {
		k.ask(ctx)
	}
	return k.keys
}

// wait asks the issuer, or joins an attempt in progress, and waits for its end
// or the caller's. It returns at once when the last attempt was too recent:
// with its error, or nil when it brought the keys larder has.
func (k *keyring) wait(ctx context.Context) error {
	k.mu.Lock()
	current, last := k.ask(ctx), k.err
	k.mu.Unlock()
	if current == nil {
		return last
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-current.done:
		return current.err
	}
}

// ask starts an attempt unless there is one, which it returns, or the last one
// was too recent. The caller holds the lock.
func (k *keyring) ask(ctx context.Context) *asking {
	if k.asking != nil || time.Now().Before(k.next) {
		return k.asking
	}
	current := &asking{done: make(chan struct{})}
	k.asking = current
	// Not the caller's to cancel: others may wait for the same answer.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), askTimeout)
	go func() {
		defer cancel()
		keys, err := k.fetch(ctx)
		k.mu.Lock()
		defer k.mu.Unlock()
		pause := askInterval
		if err == nil {
			k.keys, k.since, k.failures = keys, time.Now(), 0
		} else {
			pause = min(askInterval<<min(k.failures, 10), maxBackoff)
			k.failures++
		}
		k.next, k.err, k.asking = time.Now().Add(pause), err, nil
		current.err = err
		close(current.done)
	}()
	return current
}

// fetch asks the issuer where its keys are, and then for them.
func (k *keyring) fetch(ctx context.Context) ([]jose.JSONWebKey, error) {
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, k.client), k.issuer)
	if err != nil {
		return nil, fmt.Errorf("ask the issuer where its keys are: %w", err)
	}
	var found struct {
		Keys string `json:"jwks_uri"`
	}
	if err := provider.Claims(&found); err != nil {
		return nil, fmt.Errorf("ask the issuer where its keys are: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, found.Keys, nil)
	if err != nil {
		return nil, errors.New("the issuer's jwks_uri is not an address")
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ask the issuer for its keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the issuer answered %d when asked for its keys", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument))
	if err != nil {
		return nil, fmt.Errorf("ask the issuer for its keys: %w", err)
	}
	return parseKeySet(raw)
}

func readKeySet(path string) ([]jose.JSONWebKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read keys_file: %w", err)
	}
	keys, err := parseKeySet(raw)
	if err != nil {
		return nil, fmt.Errorf("keys_file %s: %w", path, err)
	}
	return keys, nil
}

// parseKeySet returns the public keys of a JSON Web Key Set. It skips those of
// a kind larder does not know.
func parseKeySet(raw []byte) ([]jose.JSONWebKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, errors.New("it is not a JSON Web Key Set")
	}
	var keys []jose.JSONWebKey
	for _, one := range set.Keys {
		var key jose.JSONWebKey
		if json.Unmarshal(one, &key) != nil {
			continue
		}
		// Invalid for a shared secret, which can sign as well as check.
		if key = key.Public(); key.Valid() {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("it holds no public key larder can use")
	}
	return keys, nil
}

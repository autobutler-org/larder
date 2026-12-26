package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/go-jose/go-jose/v4"
)

// hangingIssuer accepts connections and, while hang is set, never answers.
type hangingIssuer struct {
	*httptest.Server
	*Issuers
	mu   sync.Mutex
	key  *ecdsa.PrivateKey
	kid  string
	hang atomic.Bool
	asks atomic.Int64
}

func newHangingIssuer(t *testing.T) *hangingIssuer {
	t.Helper()
	h := &hangingIssuer{}
	h.rotate(t, "one")
	stop := make(chan struct{})
	h.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.asks.Add(1)
		if h.hang.Load() {
			select {
			case <-stop:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/keys" {
			h.mu.Lock()
			defer h.mu.Unlock()
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: h.key.Public(), KeyID: h.kid}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": h.URL, "jwks_uri": h.URL + "/keys"})
	}))
	t.Cleanup(func() {
		close(stop)
		h.Close()
	})
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	h.Issuers, err = NewIssuers(config.Auth{
		Issuers: []config.Issuer{{Name: "cluster", URL: h.URL, Audience: "larder", CAFile: ca}},
		Rules:   []config.Rule{{Issuer: "cluster", Match: map[string]string{"sub": "runner"}, Read: []string{"*"}}},
	}, func(_ string, next http.RoundTripper) http.RoundTripper { return next })
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *hangingIssuer) rotate(t *testing.T, kid string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.key, h.kid = key, kid
}

func (h *hangingIssuer) token(t *testing.T) string {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: h.key, KeyID: h.kid}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"iss": h.URL, "aud": "larder", "sub": "runner", "exp": time.Now().Add(time.Hour).Unix()})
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

// age makes the keys larder has look as if they were fetched that long ago.
func (h *hangingIssuer) age(by time.Duration) {
	i := h.issuers[h.URL]
	i.mu.Lock()
	defer i.mu.Unlock()
	i.since = i.since.Add(-by)
	i.next = time.Time{}
}

// logins sends n logins at once and returns the errors and how long they took.
func (h *hangingIssuer) logins(ctx context.Context, token string, n int) (failed []error, took time.Duration) {
	begin := time.Now()
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { _, errs[i] = h.Verify(ctx, token) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			failed = append(failed, err)
		}
	}
	return failed, time.Since(begin)
}

func reason(err error) string {
	if refusal, ok := errors.AsType[*Refusal](err); ok {
		return refusal.Reason
	}
	return ""
}

func TestHangingIssuerDoesNotHoldUpKnownKeys(t *testing.T) {
	h := newHangingIssuer(t)
	token := h.token(t)
	if failed, _ := h.logins(t.Context(), token, 1); len(failed) != 0 {
		t.Fatal(failed)
	}
	h.hang.Store(true)
	h.age(2 * time.Hour)
	before := h.asks.Load()
	if failed, took := h.logins(t.Context(), token, 20); len(failed) != 0 || took > 2*time.Second {
		t.Errorf("20 logins took %s, and %d failed: %v", took, len(failed), failed)
	}
	if asks := h.asks.Load() - before; asks > 1 {
		t.Errorf("%d requests to the issuer, want one", asks)
	}
}

func TestLoginStopsWaitingWhenTheClientLeaves(t *testing.T) {
	h := newHangingIssuer(t)
	h.hang.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if failed, took := h.logins(ctx, h.token(t), 5); len(failed) != 5 || took > 2*time.Second {
		t.Errorf("took %s, and %d of 5 failed", took, len(failed))
	}
}

func TestKeysAreNotUsedForever(t *testing.T) {
	h := newHangingIssuer(t)
	token := h.token(t)
	if failed, _ := h.logins(t.Context(), token, 1); len(failed) != 0 {
		t.Fatal(failed)
	}
	// Refuses connections, which fails at once.
	h.Close()
	h.age(23 * time.Hour)
	if failed, _ := h.logins(t.Context(), token, 1); len(failed) != 0 {
		t.Errorf("with keys of 23 hours: %v", failed)
	}
	h.age(time.Hour)
	if failed, _ := h.logins(t.Context(), token, 1); len(failed) != 1 || reason(failed[0]) != ReasonUnavailable {
		t.Errorf("with keys of 24 hours: %v, want them refused", failed)
	}
}

func TestFailedAttemptsBackOff(t *testing.T) {
	h := newHangingIssuer(t)
	h.hang.Store(true)
	i := h.issuers[h.URL]
	i.client.Timeout = 50 * time.Millisecond
	var pauses []time.Duration
	for range 6 {
		if failed, _ := h.logins(t.Context(), h.token(t), 3); len(failed) != 3 || reason(failed[0]) != ReasonUnavailable {
			t.Fatalf("got %v", failed)
		}
		before := h.asks.Load()
		if failed, took := h.logins(t.Context(), h.token(t), 10); len(failed) != 10 || took > time.Second || h.asks.Load() != before {
			t.Errorf("while backing off, 10 logins took %s and made %d requests", took, h.asks.Load()-before)
		}
		i.mu.Lock()
		pauses = append(pauses, time.Until(i.next).Round(5*time.Second))
		i.next = time.Time{}
		i.mu.Unlock()
	}
	if want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute}; !slices.Equal(pauses, want) {
		t.Errorf("pauses %v, want %v", pauses, want)
	}
	h.hang.Store(false)
	i.client.Timeout = 0
	if failed, _ := h.logins(t.Context(), h.token(t), 5); len(failed) != 0 {
		t.Errorf("once the issuer is back: %v", failed)
	}
}

func TestNewKeyOfTheIssuerWorks(t *testing.T) {
	h := newHangingIssuer(t)
	old := h.token(t)
	if failed, _ := h.logins(t.Context(), old, 1); len(failed) != 0 {
		t.Fatal(failed)
	}
	h.rotate(t, "two")
	h.age(time.Minute)
	if failed, _ := h.logins(t.Context(), h.token(t), 5); len(failed) != 0 {
		t.Errorf("a token with the new key: %v", failed)
	}
	if failed, _ := h.logins(t.Context(), old, 1); len(failed) != 1 || reason(failed[0]) != ReasonSignature {
		t.Errorf("a token with the withdrawn key: %v", failed)
	}
}

// An issuer, or a proxy before it, can answer with anything: the request it
// got, with larder's own token, or a document that never ends.
func TestAnswersOfTheIssuerAreBoundedAndNotRepeated(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"an error that repeats the request": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, r.Header.Get("Authorization"))
		},
		"an endless document": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			for r.Context().Err() == nil {
				if _, err := w.Write(bytes.Repeat([]byte(" "), 64<<10)); err != nil {
					return
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHangingIssuer(t)
			token := h.token(t)
			h.Config.Handler = answer
			i := h.issuers[h.URL]
			i.client.Transport.(*asker).tokenFile = filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(i.client.Transport.(*asker).tokenFile, []byte("canary"), 0o600); err != nil {
				t.Fatal(err)
			}
			failed, took := h.logins(t.Context(), token, 1)
			if len(failed) != 1 || reason(failed[0]) != ReasonUnavailable || took > askTimeout/2 {
				t.Fatalf("got %v after %s, want it refused at once", failed, took)
			}
			if strings.Contains(failed[0].Error(), "canary") {
				t.Errorf("the error, which is logged, holds the token: %v", failed[0])
			}
		})
	}
}

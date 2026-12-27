// Package login is the HTTP side of internal/auth: it reads the credential of
// a request, answers those that have no access, and serves the two endpoints
// that give out tokens. It decides nothing itself.
package login

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// The paths of the token endpoints.
const (
	TokenPath = "/token"
	OIDCPath  = "/auth/oidc"
)

const (
	// maxExchange is the most bytes read of a request to OIDCPath.
	maxExchange = 64 << 10
	// maxScopes is the most repositories one scoped token is for.
	maxScopes = 100
	// RetryAfter is how many seconds a client is asked to wait when something
	// larder depends on is down.
	RetryAfter = "5"
)

// Gate lets requests through that carry a token.
type Gate struct {
	tokens    *auth.Tokens
	issuers   *auth.Issuers
	publicURL string
	tel       *telemetry.Telemetry
}

// New returns a gate. publicURL is the address clients use, or empty to use
// the one each request was sent to.
func New(tokens *auth.Tokens, issuers *auth.Issuers, publicURL string, tel *telemetry.Telemetry) *Gate {
	return &Gate{tokens: tokens, issuers: issuers, publicURL: strings.TrimSuffix(publicURL, "/"), tel: tel}
}

// What a scope asks for.
const (
	ActionsPull = "pull"
	ActionsPush = "pull,push"
)

type callerKey struct{}

// Require passes on requests with a working token and answers all others.
func (g *Gate) Require(next http.Handler) http.Handler {
	return g.RequireScope(func(*http.Request) string { return "" }, next)
}

// RequireScope is Require for the container registry protocol. scope says what
// token a request needs, from the request alone, so a client can ask for it.
func (g *Gate) RequireScope(scope func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		challenge := func() { w.Header().Set("WWW-Authenticate", `Basic realm="larder"`) }
		if registry := strings.HasPrefix(r.URL.Path, "/v2/"); registry {
			info := telemetry.Describe(r.Context())
			info.Protocol, info.Operation, info.Route = "oci", "login", "/v2/{other}"
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			challenge = func() { g.challenge(w, r, scope(r), "") }
		} else if strings.HasPrefix(r.URL.Path, "/npm/") {
			info := telemetry.Describe(r.Context())
			info.Protocol, info.Operation, info.Route = "npm", "login", "/npm/{other}"
		} else if strings.HasPrefix(r.URL.Path, "/pub/") {
			info := telemetry.Describe(r.Context())
			info.Protocol, info.Operation, info.Route = "pub", "login", "/pub/{other}"
			challenge = func() {
				w.Header().Set("WWW-Authenticate", PubMessage("log in with a larder token: dart pub token add "+g.Address(r)+"/pub"))
			}
		}
		if strings.HasPrefix(r.URL.Path, "/go/") {
			info := telemetry.Describe(r.Context())
			info.Protocol, info.Operation, info.Route = "go", "login", "/go/{other}"
		}
		caller, ok := g.check(w, r, challenge)
		if !ok {
			return
		}
		ctx := context.WithValue(r.Context(), callerKey{}, caller)
		// The name, since one caller can exchange a login for many tokens.
		next.ServeHTTP(w, r.WithContext(store.WithCaller(ctx, caller.Name)))
	})
}

// check returns who a request is from, or answers it.
func (g *Gate) check(w http.ResponseWriter, r *http.Request, challenge func()) (auth.Caller, bool) {
	token, ok := credential(r)
	if !ok {
		// Not a failure: clients ask this way how to log in.
		challenge()
		Fail(w, http.StatusUnauthorized, "UNAUTHORIZED", "log in with a larder token; larder token create makes one")
		return auth.Caller{}, false
	}
	done := g.tel.StorageOperation(r.Context(), telemetry.BackendPostgres, "login")
	caller, err := g.tokens.Check(r.Context(), token)
	if errors.Is(err, auth.ErrDatabase) {
		done(err)
	} else {
		done(nil)
	}
	if err != nil {
		g.refuse(w, r, err, challenge)
		return auth.Caller{}, false
	}
	telemetry.Describe(r.Context()).Caller = caller.Name
	return caller, true
}

// credential returns the token of a request: a bearer token, or the password
// of a Basic login, whose user name can be anything.
func credential(r *http.Request) (token string, ok bool) {
	if _, password, ok := r.BasicAuth(); ok {
		return password, true
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	return strings.TrimSpace(token), strings.EqualFold(scheme, "Bearer")
}

// refuse answers a login that did not work. The answer never says why: that is
// in the log and the metrics.
func (g *Gate) refuse(w http.ResponseWriter, r *http.Request, err error, challenge func()) {
	info := telemetry.Describe(r.Context())
	info.Err = err
	refusal, refused := errors.AsType[*auth.Refusal](err)
	if refused {
		g.tel.LoginFailure(r.Context(), refusal.Issuer, refusal.Reason)
	}
	switch {
	case r.Context().Err() != nil:
		info.Outcome = telemetry.OutcomeClientError
		w.WriteHeader(telemetry.StatusClientGone)
	case refused && refusal.Reason == auth.ReasonUnavailable:
		info.Outcome, info.Upstream = telemetry.OutcomeUpstreamError, refusal.Issuer
		w.Header().Set("Retry-After", RetryAfter)
		Fail(w, http.StatusServiceUnavailable, "UNAVAILABLE", "the issuer of the token cannot be asked for its keys; try again shortly")
	case refused:
		challenge()
		Fail(w, http.StatusUnauthorized, "UNAUTHORIZED", "the token was refused; larder's log has the reason")
	case errors.Is(err, auth.ErrDatabase):
		info.Outcome = telemetry.OutcomeServerError
		w.Header().Set("Retry-After", RetryAfter)
		Fail(w, http.StatusServiceUnavailable, "UNAVAILABLE", "larder's database is unavailable; try again shortly")
	default:
		info.Outcome = telemetry.OutcomeServerError
		Fail(w, http.StatusInternalServerError, "UNKNOWN", "larder failed; its log has the cause")
	}
}

// CanRead reports whether the caller of a request that passed Require may read
// name, or answers it. The answer is the same whatever larder has.
func (g *Gate) CanRead(w http.ResponseWriter, r *http.Request, name string) bool {
	return MayRead(r, name) || g.deny(w, r, name, ActionsPull)
}

// CanPush does the same for pushing and deleting.
func (g *Gate) CanPush(w http.ResponseWriter, r *http.Request, name string) bool {
	return caller(r).CanPush(name) || g.deny(w, r, name, ActionsPush)
}

// MayRead is CanRead without an answer.
func MayRead(r *http.Request, name string) bool { return caller(r).CanRead(name) }

func caller(r *http.Request) auth.Caller {
	c, _ := r.Context().Value(callerKey{}).(auth.Caller)
	return c
}

// Scope names access to a repository as the container registry protocol does.
func Scope(name, actions string) string { return "repository:" + name + ":" + actions }

// deny always returns false.
func (g *Gate) deny(w http.ResponseWriter, r *http.Request, name, actions string) bool {
	status := http.StatusForbidden
	if caller(r).Scoped {
		// The client can fetch a token for this repository, if its login may.
		g.challenge(w, r, Scope(name, actions), "insufficient_scope")
		status = http.StatusUnauthorized
	}
	Fail(w, status, "DENIED", "the token does not give access to this repository")
	return false
}

// Address returns the address clients use for larder, without a slash at its
// end.
func (g *Gate) Address(r *http.Request) string {
	if g.publicURL != "" {
		return g.publicURL
	}
	// Only on a loopback address, where the client is on this machine.
	here := url.URL{Scheme: "http", Host: r.Host}
	if r.TLS != nil {
		here.Scheme = "https"
	}
	return here.String()
}

// PubMessage is a WWW-Authenticate header with a message. dart pub shows its
// users nothing else of a 401 or a 403.
func PubMessage(message string) string {
	message = strings.Map(func(c rune) rune {
		if c < ' ' || c > '~' {
			return ' '
		}
		return c
	}, message)
	return `Bearer realm="pub", message="` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(message) + `"`
}

// challenge tells a container client where to get a token. scope must be free
// of quotes.
func (g *Gate) challenge(w http.ResponseWriter, r *http.Request, scope, failure string) {
	value := `Bearer realm="` + g.Address(r) + TokenPath + `",service="larder"`
	if scope != "" {
		value += `,scope="` + scope + `"`
	}
	if failure != "" {
		value += `,error="` + failure + `"`
	}
	w.Header().Set("WWW-Authenticate", value)
}

// Token serves the token endpoint of the container registry protocol: a login
// goes in, and a token for the repositories asked for comes out.
func (g *Gate) Token(w http.ResponseWriter, r *http.Request) {
	info := telemetry.Describe(r.Context())
	info.Protocol, info.Operation, info.Route = "auth", "token", TokenPath
	if r.Method != http.MethodGet {
		// Clients that try OAuth with POST first then use GET.
		w.Header().Set("Allow", http.MethodGet)
		Fail(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "use GET with a Basic login")
		return
	}
	challenge := func() { w.Header().Set("WWW-Authenticate", `Basic realm="larder"`) }
	caller, ok := g.check(w, r, challenge)
	if !ok {
		return
	}
	want, ok := scopes(r.URL.Query()["scope"])
	if !ok {
		Fail(w, http.StatusBadRequest, "UNSUPPORTED", "the request names too many repositories")
		return
	}
	token, lifetime, err := g.tokens.Scope(r.Context(), caller, want)
	if err != nil {
		g.refuse(w, r, err, challenge)
		return
	}
	answer(w, token, lifetime)
}

// scopes reads "repository:<name>:pull,push" entries. It skips what larder
// does not know, as the protocol asks.
func scopes(values []string) (want auth.Access, ok bool) {
	for _, value := range values {
		for scope := range strings.FieldsSeq(value) {
			rest, isRepository := strings.CutPrefix(scope, "repository:")
			// The name can hold a colon, before a port.
			last := strings.LastIndex(rest, ":")
			if !isRepository || last < 0 {
				continue
			}
			name := rest[:last]
			for action := range strings.SplitSeq(rest[last+1:], ",") {
				switch action {
				case "pull":
					want.Read = append(want.Read, name)
				case "push", "delete":
					// Whoever may push may delete.
					want.Push = append(want.Push, name)
				}
			}
			if len(want.Read)+len(want.Push) > maxScopes {
				return want, false
			}
		}
	}
	return want, true
}

// Exchange gives a one-hour token for the token of a configured issuer, sent
// as {"token": "..."}.
func (g *Gate) Exchange(w http.ResponseWriter, r *http.Request) {
	info := telemetry.Describe(r.Context())
	info.Protocol, info.Operation, info.Route = "auth", "oidc", OIDCPath
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		Fail(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "use POST")
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxExchange)).Decode(&body); err != nil || body.Token == "" {
		Fail(w, http.StatusBadRequest, "UNSUPPORTED", `send {"token": "..."} with the issuer's token`)
		return
	}
	none := func() {}
	identity, err := g.issuers.Verify(r.Context(), body.Token)
	if err != nil {
		g.refuse(w, r, err, none)
		return
	}
	info.Caller = identity.Issuer + ":" + identity.Subject
	token, _, err := g.tokens.Create(r.Context(), identity.Subject, identity.Issuer, identity.Access, auth.ExchangedLifetime)
	if err != nil {
		g.refuse(w, r, err, none)
		return
	}
	answer(w, token, auth.ExchangedLifetime)
}

// answer sends a token under both names clients look for.
func answer(w http.ResponseWriter, token string, lifetime time.Duration) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"token": token, "access_token": token, "expires_in": int(lifetime.Seconds())})
}

// Fail answers in the error format of the OCI distribution specification. npm
// shows its users only what is in "error".
func Fail(w http.ResponseWriter, status int, code, message string) {
	type entry struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []entry{{code, message}}, "error": message})
}

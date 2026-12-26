// Package goproxy serves the GOPROXY protocol under /go/, and passes on the
// checksum database that goes with it. It parses requests, calls
// internal/registry and shapes the answers; it decides nothing about caching or
// age.
//
// A refusal is a 403. With 404 or 410 the go command would go on to the next
// entry of GOPROXY, such as direct.
package goproxy

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/login"
	"github.com/autobutler-org/larder/internal/registry"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/upstream"
	"golang.org/x/mod/module"
)

// Prefix is the path the go command is pointed at.
const Prefix = "/go/"

// indexRetry is how many seconds a client is asked to wait while the Go index
// is read for the first time.
const indexRetry = "60"

// The path templates, used as the http.route label.
const (
	routeList   = "/go/{module}/@v/list"
	routeLatest = "/go/{module}/@latest"
	routeFile   = "/go/{module}/@v/{version}"
	routeSumDB  = "/go/sumdb/{name}/{path}"
)

// sumPath matches what the checksum database protocol asks for.
var sumPath = regexp.MustCompile(`^/(latest|lookup/[^?#%]+@[^/?#%]+|tile/[0-9]+/(data|[0-9]+)(/x?[0-9]{3})+(\.p/[0-9]+)?)$`)

// Handler serves every path under Prefix from reg, to callers gate lets in.
func Handler(reg *registry.Registry, gate *login.Gate) http.Handler {
	return gate.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := telemetry.Describe(r.Context())
		info.Operation = "other"
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "larder only serves downloads", http.StatusMethodNotAllowed)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, Prefix)
		if rest, ok := strings.CutPrefix(path, "sumdb/"); ok {
			checksums(w, r, reg, gate, rest)
			return
		}
		escaped, file, ok := strings.Cut(path, "/@")
		if !ok {
			http.Error(w, "larder does not serve this path", http.StatusNotFound)
			return
		}
		mod, err := module.UnescapePath(escaped)
		if err != nil {
			http.Error(w, "this is not a module path", http.StatusBadRequest)
			return
		}
		serve(w, r, reg, gate, mod, file)
	}))
}

func serve(w http.ResponseWriter, r *http.Request, reg *registry.Registry, gate *login.Gate, mod, file string) {
	info := telemetry.Describe(r.Context())
	info.Name = mod
	switch file {
	case "v/list":
		info.Operation, info.Route = "list", routeList
		if !gate.CanRead(w, r, Prefix[1:]+mod) {
			return
		}
		versions, cache, stale, err := reg.GoList(r.Context(), mod)
		if err != nil {
			fail(w, r, err)
			return
		}
		found(w, r, cache, stale)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, version := range versions {
			_, _ = io.WriteString(w, version+"\n")
		}
	case "latest":
		info.Operation, info.Route = "latest", routeLatest
		if !gate.CanRead(w, r, Prefix[1:]+mod) {
			return
		}
		send(w, r, func(ctx context.Context) (*registry.Answer, error) { return reg.GoLatest(ctx, mod) })
	default:
		escaped, isFile := strings.CutPrefix(file, "v/")
		dot := strings.LastIndex(escaped, ".")
		if !isFile || dot < 0 {
			http.Error(w, "larder does not serve this path", http.StatusNotFound)
			return
		}
		extension := escaped[dot:]
		operation, known := map[string]string{".info": "info", ".mod": "mod", ".zip": "zip"}[extension]
		if !known {
			http.Error(w, "larder does not serve this path", http.StatusNotFound)
			return
		}
		info.Operation, info.Route = operation, routeFile+extension
		version, err := module.UnescapeVersion(escaped[:dot])
		if err != nil || extension != ".info" && module.CanonicalVersion(version) != version {
			http.Error(w, "this is not a module version", http.StatusBadRequest)
			return
		}
		info.Reference = version
		if !gate.CanRead(w, r, Prefix[1:]+mod) {
			return
		}
		send(w, r, func(ctx context.Context) (*registry.Answer, error) {
			return reg.GoFile(ctx, mod, version, extension, r.Method == http.MethodGet)
		})
	}
}

// send answers with the content find returns.
func send(w http.ResponseWriter, r *http.Request, find func(context.Context) (*registry.Answer, error)) {
	answer, err := find(r.Context())
	if err != nil {
		fail(w, r, err)
		return
	}
	defer answer.Close()
	found(w, r, answer.Cache, answer.Stale)
	w.Header().Set("Content-Type", answer.MediaType)
	w.Header().Set("Content-Length", strconv.FormatInt(answer.Size, 10))
	if r.Method == http.MethodHead {
		return
	}
	_, err = io.Copy(w, answer)
	if r.Context().Err() == nil && (errors.Is(err, store.ErrBucket) || errors.Is(err, store.ErrDamaged)) {
		// The answer is cut short, and net/http closes the connection because
		// it promised more bytes.
		info := telemetry.Describe(r.Context())
		info.Outcome, info.Err = telemetry.OutcomeServerError, err
	}
}

// found tells telemetry, and the client if it matters, how an answer was found.
func found(w http.ResponseWriter, r *http.Request, cache string, stale error) {
	info := telemetry.Describe(r.Context())
	info.Cache = cache
	if stale != nil {
		info.Err = stale
		w.Header().Set("Warning", `110 larder "the module mirror did not confirm this answer, which may have changed since"`)
	}
}

// checksums passes on a request to the checksum database. Its answers are
// signed, and the go command checks that.
func checksums(w http.ResponseWriter, r *http.Request, reg *registry.Registry, gate *login.Gate, path string) {
	info := telemetry.Describe(r.Context())
	info.Operation, info.Route = "sumdb", routeSumDB
	name, rest, _ := strings.Cut(path, "/")
	if name != reg.GoSumDB() {
		http.Error(w, "larder passes on only the checksum database of its configuration", http.StatusNotFound)
		return
	}
	rest = "/" + rest
	if rest == "/supported" {
		// The go command asks this first, to learn that it need not go there
		// by itself.
		return
	}
	if !sumPath.MatchString(rest) {
		http.Error(w, "larder does not serve this path", http.StatusNotFound)
		return
	}
	mod := ""
	if lookup, ok := strings.CutPrefix(rest, "/lookup/"); ok {
		escapedPath, escapedVersion, _ := strings.Cut(lookup, "@")
		var err, versionErr error
		mod, err = module.UnescapePath(escapedPath)
		info.Reference, versionErr = module.UnescapeVersion(escapedVersion)
		if err != nil || versionErr != nil {
			http.Error(w, "this is not a module version", http.StatusBadRequest)
			return
		}
		info.Name = mod
		if !gate.CanRead(w, r, Prefix[1:]+mod) {
			return
		}
	}
	raw, err := reg.GoChecksums(r.Context(), mod, rest)
	if err != nil {
		fail(w, r, err)
		return
	}
	info.Cache = telemetry.CacheMiss
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(raw)
}

// fail answers with why there is no content, as text, which the go command
// shows.
func fail(w http.ResponseWriter, r *http.Request, err error) {
	info := telemetry.Describe(r.Context())
	if refused, ok := errors.AsType[*agegate.RefusedError](err); ok {
		info.Outcome = telemetry.OutcomePolicyDenied
		http.Error(w, refused.Message(), http.StatusForbidden)
		return
	}
	if errors.Is(err, registry.ErrPrivate) {
		http.Error(w, "larder: go.private in larder's configuration covers this module, so larder does not ask for it. Set GOPRIVATE to get it from its own repository.", http.StatusForbidden)
		return
	}
	info.Err, info.Cache, info.Upstream = err, telemetry.CacheMiss, config.GoMirror
	if info.Operation == "sumdb" {
		info.Upstream = config.GoSumDB
	}
	limit, limited := errors.AsType[*upstream.LimitedError](err)
	switch {
	case r.Context().Err() != nil:
		// The client left while larder worked. Nobody reads this answer.
		info.Outcome = telemetry.OutcomeClientError
		w.WriteHeader(telemetry.StatusClientGone)
	case errors.Is(err, registry.ErrIndexUnread):
		info.Outcome, info.Cache, info.Upstream = telemetry.OutcomeUpstreamError, telemetry.CacheNone, config.GoIndex
		w.Header().Set("Retry-After", indexRetry)
		http.Error(w, "larder: the Go index is still being read for the first time, which takes minutes; try again later", http.StatusServiceUnavailable)
	case errors.Is(err, store.ErrDatabase), errors.Is(err, store.ErrBucket):
		info.Outcome = telemetry.OutcomeServerError
		w.Header().Set("Retry-After", login.RetryAfter)
		http.Error(w, "larder: its database or its bucket is unavailable; try again shortly", http.StatusServiceUnavailable)
	case errors.Is(err, registry.ErrNotFound):
		http.Error(w, "not found: the module mirror or the checksum database does not have it", http.StatusNotFound)
	case limited:
		info.Outcome = telemetry.OutcomeUpstreamError
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(limit.Wait.Seconds()))))
		http.Error(w, "larder: the module mirror limits larder's requests and there is no copy; try again after the time in Retry-After", http.StatusServiceUnavailable)
	case errors.Is(err, context.DeadlineExceeded):
		info.Outcome = telemetry.OutcomeUpstreamError
		http.Error(w, "larder: the module mirror took too long", http.StatusGatewayTimeout)
	case errors.Is(err, registry.ErrUpstream):
		info.Outcome = telemetry.OutcomeUpstreamError
		http.Error(w, "larder: the module mirror failed or sent something unusable; larder's log has the cause", http.StatusBadGateway)
	default:
		info.Outcome = telemetry.OutcomeServerError
		http.Error(w, "larder failed; its log has the cause", http.StatusInternalServerError)
	}
}

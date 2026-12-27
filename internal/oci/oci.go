// Package oci serves the OCI distribution API: pulls for every name, and
// pushes for hosted ones (push.go). It parses requests, calls
// internal/registry and internal/store, and shapes the answers; it decides
// nothing about caching or age.
package oci

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/login"
	"github.com/autobutler-org/larder/internal/registry"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/upstream"
)

// The path templates, used as the http.route label.
const (
	routeBase      = "/v2/"
	routeManifest  = "/v2/{name}/manifests/{reference}"
	routeBlob      = "/v2/{name}/blobs/{digest}"
	routeUploads   = "/v2/{name}/blobs/uploads/"
	routeUpload    = "/v2/{name}/blobs/uploads/{id}"
	routeTags      = "/v2/{name}/tags/list"
	routeReferrers = "/v2/{name}/referrers/{digest}"
	routeOther     = "/v2/{other}"
)

const maxName = 255

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$`)
	firstPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]*$`)
	tagPattern    = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// target is what a path names. Its route is one of the templates above.
type target struct {
	route, operation string
	// name is the repository, and reference a tag, a digest or an upload's id.
	name, reference string
}

// parse reads a path below /v2/. It looks from the end, since a repository may
// be named "blobs".
func parse(path string) target {
	parts := strings.Split(path, "/")
	n := len(parts)
	name := func(rest int) string { return strings.Join(parts[:n-rest], "/") }
	last := parts[n-1]
	switch {
	case path == "":
		return target{route: routeBase, operation: "ping"}
	case n > 3 && parts[n-3] == "blobs" && parts[n-2] == "uploads" && last != "":
		return target{routeUpload, "upload", name(3), last}
	case n > 3 && parts[n-3] == "blobs" && parts[n-2] == "uploads":
		return target{routeUploads, "upload", name(3), ""}
	case n > 2 && parts[n-2] == "blobs" && last == "uploads":
		return target{routeUploads, "upload", name(2), ""}
	case n > 2 && parts[n-2] == "manifests":
		return target{routeManifest, "manifest", name(2), last}
	case n > 2 && parts[n-2] == "blobs":
		return target{routeBlob, "blob", name(2), last}
	case n > 2 && parts[n-2] == "tags" && last == "list":
		return target{routeTags, "tags", name(2), ""}
	case n > 2 && parts[n-2] == "referrers":
		return target{routeReferrers, "referrers", name(2), last}
	}
	return target{route: routeOther, operation: "other"}
}

// pulls reports whether a request only reads content.
func (on target) pulls(method string) bool {
	return (method == http.MethodGet || method == http.MethodHead) && on.route != routeUpload
}

// validName reports whether name is an upstream, or the first part of a hosted
// prefix, and a repository.
func validName(name string) bool {
	first, repository, _ := strings.Cut(name, "/")
	return len(name) <= maxName && firstPattern.MatchString(first) && namePattern.MatchString(repository)
}

// scope names the access a request needs, or is empty.
func scope(r *http.Request) string {
	on := parse(strings.TrimPrefix(r.URL.Path, "/v2/"))
	switch {
	case !validName(on.name):
		return ""
	case on.pulls(r.Method):
		return login.Scope(on.name, login.ActionsPull)
	}
	return login.Scope(on.name, login.ActionsPush)
}

type handler struct {
	reg   *registry.Registry
	store *store.Store
	gate  *login.Gate
}

// Handler serves every path under /v2/ from reg and st, to callers gate lets
// in.
func Handler(reg *registry.Registry, st *store.Store, gate *login.Gate) http.Handler {
	return gate.RequireScope(scope, handler{reg, st, gate})
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	info := telemetry.Describe(r.Context())
	on := parse(strings.TrimPrefix(r.URL.Path, "/v2/"))
	info.Protocol, info.Operation, info.Route = "oci", on.operation, on.route
	allowed := map[string]string{
		routeManifest: "GET, HEAD, PUT, DELETE", routeBlob: "GET, HEAD, DELETE",
		routeUploads: "POST", routeUpload: "GET, PATCH, PUT, DELETE",
	}[on.route]
	if allowed == "" {
		allowed = "GET, HEAD"
	}
	if !slices.Contains(strings.Split(allowed, ", "), r.Method) {
		w.Header().Set("Allow", allowed)
		login.Fail(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "this path does not take this method")
		return
	}
	switch on.route {
	case routeBase:
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
		return
	case routeOther:
		login.Fail(w, http.StatusNotFound, "UNSUPPORTED", "larder does not serve this path")
		return
	case routeManifest:
		if tagPattern.MatchString(on.reference) || digestPattern.MatchString(on.reference) {
			break
		}
		if on.pulls(r.Method) {
			// Nothing can have such a name.
			login.Fail(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "the reference is neither a tag nor a sha256 digest")
		} else {
			login.Fail(w, http.StatusBadRequest, "MANIFEST_INVALID", "the reference is neither a tag nor a sha256 digest")
		}
		return
	case routeBlob, routeReferrers:
		if !digestPattern.MatchString(on.reference) {
			login.Fail(w, http.StatusBadRequest, "DIGEST_INVALID", "the digest is not a sha256 digest")
			return
		}
	}
	if !validName(on.name) {
		login.Fail(w, http.StatusBadRequest, "NAME_INVALID", "an image name is an upstream and a repository, such as docker.io/library/alpine")
		return
	}
	info.Name, info.Reference = on.name, on.reference
	// Before anything is looked up, also the upstream.
	pulls := on.pulls(r.Method)
	if pulls && !h.gate.CanRead(w, r, on.name) || !pulls && !h.gate.CanPush(w, r, on.name) {
		return
	}
	if h.reg.Hosted(on.name) {
		info.Cache = telemetry.CacheHosted
		h.hosted(w, r, on)
		return
	}
	upstreamName, repository, _ := strings.Cut(on.name, "/")
	switch {
	case !pulls && h.reg.Upstream(upstreamName):
		w.Header().Set("Allow", "GET, HEAD")
		login.Fail(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "larder only caches "+upstreamName+"; push to a prefix from oci.hosted")
	case !pulls:
		login.Fail(w, http.StatusNotFound, "NAME_UNKNOWN", "larder hosts nothing of that name; it must start with a prefix from oci.hosted")
	case on.route == routeManifest:
		serve(w, r, upstreamName, repository, on.reference, "MANIFEST_UNKNOWN", h.reg.Manifest)
	case on.route == routeBlob:
		serve(w, r, upstreamName, repository, on.reference, "BLOB_UNKNOWN", h.reg.Blob)
	default:
		login.Fail(w, http.StatusNotFound, "UNSUPPORTED", "larder does not serve this path for a cached registry")
	}
}

type lookup func(ctx context.Context, upstreamName, repository, reference string, whole bool) (*registry.Answer, error)

// serve answers with what find returns for a repository of an upstream.
func serve(w http.ResponseWriter, r *http.Request, upstreamName, repository, reference, unknown string, find lookup) {
	answer, err := find(r.Context(), upstreamName, repository, reference, Whole(r))
	if err != nil {
		Refuse(w, r, upstreamName, unknown, err)
		return
	}
	if answer.Pending != nil {
		stream(w, r, upstreamName, unknown, answer.Pending)
		return
	}
	Send(w, r, answer)
}

// Refuse answers a request that internal/registry returned err for. unknown is
// the code for content the upstream does not have.
func Refuse(w http.ResponseWriter, r *http.Request, upstreamName, unknown string, err error) {
	info := telemetry.Describe(r.Context())
	if errors.Is(err, registry.ErrUnknownUpstream) {
		login.Fail(w, http.StatusNotFound, "NAME_UNKNOWN", "larder has no upstream of that name; the first path segment must be one from oci.upstreams")
		return
	}
	if refused, ok := errors.AsType[*agegate.RefusedError](err); ok {
		info.Outcome = telemetry.OutcomePolicyDenied
		login.Fail(w, http.StatusForbidden, "DENIED", refused.Message())
		return
	}
	info.Cache, info.Upstream = telemetry.CacheMiss, upstreamName
	info.Err = err
	limit, limited := errors.AsType[*upstream.LimitedError](err)
	switch {
	case r.Context().Err() != nil:
		// The client left while larder worked. Nobody reads this answer.
		info.Outcome = telemetry.OutcomeClientError
		w.WriteHeader(telemetry.StatusClientGone)
	case unavailable(w, info, err):
	case errors.Is(err, registry.ErrNotFound):
		login.Fail(w, http.StatusNotFound, unknown, "the upstream does not have it")
	case limited:
		info.Outcome = telemetry.OutcomeUpstreamError
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(limit.Wait.Seconds()))))
		login.Fail(w, http.StatusServiceUnavailable, "UNAVAILABLE", "the upstream limits larder's requests and there is no copy; try again after the time in Retry-After")
	case errors.Is(err, context.DeadlineExceeded):
		info.Outcome = telemetry.OutcomeUpstreamError
		login.Fail(w, http.StatusGatewayTimeout, "UNKNOWN", "the upstream took too long")
	case errors.Is(err, upstream.ErrDenied):
		info.Outcome = telemetry.OutcomeUpstreamError
		login.Fail(w, http.StatusBadGateway, "UNKNOWN", upstream.ErrDenied.Error())
	case errors.Is(err, registry.ErrUpstream):
		info.Outcome = telemetry.OutcomeUpstreamError
		login.Fail(w, http.StatusBadGateway, "UNKNOWN", "the upstream failed or sent content that does not match its digest; larder's log has the cause")
	default:
		info.Outcome = telemetry.OutcomeServerError
		login.Fail(w, http.StatusInternalServerError, "UNKNOWN", "larder failed; its log has the cause")
	}
}

// stream answers with a layer that is still being fetched. The status goes out
// before larder knows that the layer is good. If it is not, the answer is cut
// short.
func stream(w http.ResponseWriter, r *http.Request, upstreamName, unknown string, layer *registry.Pending) {
	ctx, info := r.Context(), telemetry.Describe(r.Context())
	info.Cache = telemetry.CacheMiss
	whole := Whole(r)
	size := layer.Size(ctx, !whole)
	status, start, streams := http.StatusOK, int64(0), whole || r.Method == http.MethodHead && size >= 0 && r.Header.Get("Range") == ""
	if first, open := strings.CutSuffix(strings.TrimPrefix(r.Header.Get("Range"), "bytes="), "-"); open && r.Method == http.MethodGet && r.Header.Get("If-Range") == "" {
		// A client that goes on with a download. Any other range is rare, and
		// waits for the layer: the encrypted parts can only be read from the start.
		if n, err := strconv.ParseUint(first, 10, 63); err == nil && int64(n) < size { // #nosec G115 -- it has 63 bits
			status, start, streams = http.StatusPartialContent, int64(n), true // #nosec G115
		}
	}
	if !streams {
		content, err := layer.Stored(ctx, whole)
		if err != nil {
			Refuse(w, r, upstreamName, unknown, err)
			return
		}
		send(w, r, content)
		return
	}
	h := w.Header()
	describe(h, "application/octet-stream", layer.Digest)
	h.Set("Accept-Ranges", "bytes")
	if status == http.StatusPartialContent {
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, size-1, size))
	}
	if size >= 0 {
		h.Set("Content-Length", strconv.FormatInt(size-start, 10))
	}
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	// Fails only where there is no connection to flush.
	_ = http.NewResponseController(w).Flush()
	if err := layer.Copy(ctx, w, start); err != nil {
		if errors.Is(err, registry.ErrCaller) || errors.Is(err, store.ErrTooSlow) {
			info.Outcome, info.Err = telemetry.OutcomeClientError, err
		} else {
			// Only for what it says about the request: the status is out.
			Refuse(nowhere{}, r, upstreamName, unknown, err)
			info.Outcome = cmp.Or(info.Outcome, telemetry.OutcomeClientError)
		}
		panic(http.ErrAbortHandler)
	}
}

// nowhere drops an answer.
type nowhere struct{}

func (nowhere) Header() http.Header         { return http.Header{} }
func (nowhere) Write(p []byte) (int, error) { return len(p), nil }
func (nowhere) WriteHeader(int)             {}

// describe sets the headers of content.
func describe(h http.Header, mediaType, digest string) {
	h.Set("Content-Type", mediaType)
	h.Set("Docker-Content-Digest", digest)
	h.Set("ETag", `"`+digest+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
}

// StaleWarning is the Warning header of an answer the upstream did not confirm.
const StaleWarning = `110 larder "the upstream did not confirm this answer, which may have changed since"`

// Send answers with content, or the part of it that is asked for, and closes
// it.
func Send(w http.ResponseWriter, r *http.Request, answer *registry.Answer) {
	info := telemetry.Describe(r.Context())
	info.Cache = answer.Cache
	if answer.Stale != nil {
		info.Err = answer.Stale
		w.Header().Set("Warning", StaleWarning)
	}
	send(w, r, answer.Content)
}

// SendDocument answers with JSON about a package.
func SendDocument(w http.ResponseWriter, r *http.Request, found *registry.Document, mediaType string) {
	info, h := telemetry.Describe(r.Context()), w.Header()
	info.Cache = found.Cache
	if found.Stale != nil {
		info.Err = found.Stale
		h.Set("Warning", StaleWarning)
	}
	sum := sha256.Sum256(found.Body)
	h.Set("Content-Type", mediaType)
	h.Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(found.Body))
}

// Whole reports whether r asks for content from start to end. It makes r do so
// when r wants several ranges: for those net/http reads from a goroutine that
// can outlive the request, and so the content. No registry client asks for them.
func Whole(r *http.Request) bool {
	if strings.Contains(r.Header.Get("Range"), ",") {
		r.Header.Del("Range")
	}
	return r.Method == http.MethodGet && r.Header.Get("Range") == ""
}

// unavailable answers when err says that the database or the bucket is down.
func unavailable(w http.ResponseWriter, info *telemetry.Request, err error) bool {
	message := "larder's database is unavailable"
	if errors.Is(err, store.ErrBucket) {
		message = "larder's bucket is unavailable"
	} else if !errors.Is(err, store.ErrDatabase) {
		return false
	}
	info.Outcome = telemetry.OutcomeServerError
	w.Header().Set("Retry-After", login.RetryAfter)
	login.Fail(w, http.StatusServiceUnavailable, "UNAVAILABLE", message+"; try again shortly")
	return true
}

// send answers with content and closes it.
func send(w http.ResponseWriter, r *http.Request, content *store.Content) {
	info := telemetry.Describe(r.Context())
	defer content.Close()
	// A client that stops reading must not hold the answer open for longer than
	// the store lets it read. It fails only where there is no connection to time.
	conn := http.NewResponseController(w)
	_ = conn.SetWriteDeadline(time.Now().Add(store.ReadLimit + time.Minute))
	defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	h := w.Header()
	describe(h, content.MediaType, content.Digest)
	stored := &checkedReader{Content: content, header: h}
	http.ServeContent(w, r, "", time.Time{}, stored)
	if errors.Is(stored.err, store.ErrTooSlow) {
		info.Outcome, info.Err = telemetry.OutcomeClientError, stored.err
	} else if stored.err != nil {
		// The answer is cut short, and net/http closes the connection because
		// it promised more bytes.
		info.Outcome, info.Err = telemetry.OutcomeServerError, stored.err
	}
}

// checkedReader remembers a read error, which http.ServeContent drops. Before
// the first read it passes on where the range ends that ServeContent chose.
type checkedReader struct {
	*store.Content
	header http.Header
	begun  bool
	err    error
}

func (c *checkedReader) Read(p []byte) (int, error) {
	if !c.begun {
		c.begun = true
		var first, last int64
		if _, err := fmt.Sscanf(c.header.Get("Content-Range"), "bytes %d-%d/", &first, &last); err == nil {
			c.Until(last + 1)
		}
	}
	n, err := c.Content.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		c.err = err
	}
	return n, err
}

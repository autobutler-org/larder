// Package oci serves the read side of the OCI distribution API. It parses
// requests, calls internal/registry and shapes the answers; it decides
// nothing about caching or age.
package oci

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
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
	routeBase     = "/v2/"
	routeManifest = "/v2/{name}/manifests/{reference}"
	routeBlob     = "/v2/{name}/blobs/{digest}"
	routeOther    = "/v2/{other}"
)

const maxName = 255

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$`)
	tagPattern    = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// Handler serves every path under /v2/ from reg, to callers gate lets in.
func Handler(reg *registry.Registry, gate *login.Gate) http.Handler {
	return gate.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := telemetry.Describe(r.Context())
		info.Protocol, info.Operation, info.Route = "oci", "other", routeOther
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			login.Fail(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "larder only serves pulls")
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/v2/")
		if path == "" {
			info.Operation, info.Route = "ping", routeBase
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{}")
			return
		}
		if name, reference, ok := cutLast(path, "/manifests/"); ok {
			info.Operation, info.Route = "manifest", routeManifest
			if !tagPattern.MatchString(reference) && !digestPattern.MatchString(reference) {
				login.Fail(w, http.StatusBadRequest, "MANIFEST_INVALID", "the reference is neither a tag nor a sha256 digest")
				return
			}
			serve(w, r, gate, name, reference, "MANIFEST_UNKNOWN", reg.Manifest)
			return
		}
		if name, digest, ok := cutLast(path, "/blobs/"); ok {
			info.Operation, info.Route = "blob", routeBlob
			if !digestPattern.MatchString(digest) {
				login.Fail(w, http.StatusBadRequest, "DIGEST_INVALID", "the digest is not a sha256 digest")
				return
			}
			serve(w, r, gate, name, digest, "BLOB_UNKNOWN", reg.Blob)
			return
		}
		login.Fail(w, http.StatusNotFound, "UNSUPPORTED", "larder does not serve this path")
	}))
}

// cutLast cuts s at the last sep, since a repository may be named "blobs".
func cutLast(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return "", "", false
	}
	return s[:i], s[i+len(sep):], true
}

type lookup func(ctx context.Context, upstreamName, repository, reference string, whole bool) (*registry.Answer, error)

// serve answers with what find returns for name, whose first segment is the
// upstream.
func serve(w http.ResponseWriter, r *http.Request, gate *login.Gate, name, reference, unknown string, find lookup) {
	info := telemetry.Describe(r.Context())
	upstreamName, repository, _ := strings.Cut(name, "/")
	if len(name) > maxName || !namePattern.MatchString(repository) {
		login.Fail(w, http.StatusBadRequest, "NAME_INVALID", "an image name is an upstream and a repository, such as docker.io/library/alpine")
		return
	}
	info.Name, info.Reference = name, reference
	// Before anything is looked up, also the upstream.
	if !gate.CanRead(w, r, name) {
		return
	}
	if strings.Contains(r.Header.Get("Range"), ",") {
		// For several ranges net/http reads from a goroutine that can outlive
		// the request, and so the content. No registry client asks for them.
		r.Header.Del("Range")
	}
	whole := r.Method == http.MethodGet && r.Header.Get("Range") == ""
	answer, err := find(r.Context(), upstreamName, repository, reference, whole)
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
	if err != nil {
		info.Err = err
		limit, limited := errors.AsType[*upstream.LimitedError](err)
		switch {
		case r.Context().Err() != nil:
			// The client left while larder worked. Nobody reads this answer.
			info.Outcome = telemetry.OutcomeClientError
			w.WriteHeader(telemetry.StatusClientGone)
		case errors.Is(err, store.ErrDatabase), errors.Is(err, store.ErrBucket):
			info.Outcome = telemetry.OutcomeServerError
			message := "larder's database is unavailable"
			if errors.Is(err, store.ErrBucket) {
				message = "larder's bucket is unavailable"
			}
			w.Header().Set("Retry-After", login.RetryAfter)
			login.Fail(w, http.StatusServiceUnavailable, "UNAVAILABLE", message+"; try again shortly")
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
		return
	}
	content := answer.Content
	defer content.Close()
	h := w.Header()
	info.Cache = answer.Cache
	if answer.Stale != nil {
		info.Err = answer.Stale
		h.Set("Warning", `110 larder "the upstream did not confirm this tag, which may have moved since"`)
	}
	h.Set("Content-Type", content.MediaType)
	h.Set("Docker-Content-Digest", content.Digest)
	h.Set("ETag", `"`+content.Digest+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	stored := &checkedReader{Content: content, header: h}
	http.ServeContent(w, r, "", time.Time{}, stored)
	if stored.err != nil {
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

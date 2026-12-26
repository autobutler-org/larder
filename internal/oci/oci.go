// Package oci serves the read side of the OCI distribution API. It parses
// requests, calls internal/registry and shapes the answers; it decides
// nothing about caching.
package oci

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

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

// retryAfter is how many seconds a client is asked to wait when larder's
// database or bucket is down.
const retryAfter = "5"

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$`)
	tagPattern    = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// Handler serves every path under /v2/ from reg.
func Handler(reg *registry.Registry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := telemetry.Describe(r.Context())
		info.Protocol, info.Operation, info.Route = "oci", "other", routeOther
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "larder only serves pulls")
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
				fail(w, http.StatusBadRequest, "MANIFEST_INVALID", "the reference is neither a tag nor a sha256 digest")
				return
			}
			serve(w, r, name, reference, "MANIFEST_UNKNOWN", reg.Manifest)
			return
		}
		if name, digest, ok := cutLast(path, "/blobs/"); ok {
			info.Operation, info.Route = "blob", routeBlob
			if !digestPattern.MatchString(digest) {
				fail(w, http.StatusBadRequest, "DIGEST_INVALID", "the digest is not a sha256 digest")
				return
			}
			serve(w, r, name, digest, "BLOB_UNKNOWN", reg.Blob)
			return
		}
		fail(w, http.StatusNotFound, "UNSUPPORTED", "larder does not serve this path")
	})
}

// cutLast cuts s at the last sep, since a repository may be named "blobs".
func cutLast(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return "", "", false
	}
	return s[:i], s[i+len(sep):], true
}

type lookup func(ctx context.Context, upstreamName, repository, reference string) (*store.Content, bool, error)

// serve answers with what find returns for name, whose first segment is the
// upstream.
func serve(w http.ResponseWriter, r *http.Request, name, reference, unknown string, find lookup) {
	info := telemetry.Describe(r.Context())
	upstreamName, repository, _ := strings.Cut(name, "/")
	if len(name) > maxName || !namePattern.MatchString(repository) {
		fail(w, http.StatusBadRequest, "NAME_INVALID", "an image name is an upstream and a repository, such as docker.io/library/alpine")
		return
	}
	info.Name, info.Reference = name, reference
	content, cached, err := find(r.Context(), upstreamName, repository, reference)
	if errors.Is(err, registry.ErrUnknownUpstream) {
		fail(w, http.StatusNotFound, "NAME_UNKNOWN", "larder has no upstream of that name; the first path segment must be one from oci.upstreams")
		return
	}
	info.Cache = telemetry.CacheMiss
	if cached {
		info.Cache = telemetry.CacheHit
	}
	if err != nil {
		info.Err = err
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
			w.Header().Set("Retry-After", retryAfter)
			fail(w, http.StatusServiceUnavailable, "UNAVAILABLE", message+"; try again shortly")
		case errors.Is(err, registry.ErrNotFound):
			fail(w, http.StatusNotFound, unknown, "the upstream does not have it")
		case errors.Is(err, context.DeadlineExceeded):
			info.Outcome = telemetry.OutcomeUpstreamError
			fail(w, http.StatusGatewayTimeout, "UNKNOWN", "the upstream took too long")
		case errors.Is(err, upstream.ErrDenied):
			info.Outcome = telemetry.OutcomeUpstreamError
			fail(w, http.StatusBadGateway, "UNKNOWN", upstream.ErrDenied.Error())
		case errors.Is(err, registry.ErrUpstream):
			info.Outcome = telemetry.OutcomeUpstreamError
			fail(w, http.StatusBadGateway, "UNKNOWN", "the upstream failed or sent content that does not match its digest; larder's log has the cause")
		default:
			info.Outcome = telemetry.OutcomeServerError
			fail(w, http.StatusInternalServerError, "UNKNOWN", "larder failed; its log has the cause")
		}
		return
	}
	defer content.Close()
	h := w.Header()
	h.Set("Content-Type", content.MediaType)
	h.Set("Docker-Content-Digest", content.Digest)
	h.Set("ETag", `"`+content.Digest+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	if strings.Contains(r.Header.Get("Range"), ",") {
		// For several ranges net/http reads from a goroutine that can outlive
		// the request, and so the content. No registry client asks for them.
		r.Header.Del("Range")
	}
	stored := &checkedReader{ReadSeeker: content}
	http.ServeContent(w, r, "", time.Time{}, stored)
	if stored.err != nil {
		// The answer is cut short, and net/http closes the connection because
		// it promised more bytes.
		info.Outcome, info.Err = telemetry.OutcomeServerError, stored.err
	}
}

// checkedReader remembers a read error, which http.ServeContent drops.
type checkedReader struct {
	io.ReadSeeker
	err error
}

func (c *checkedReader) Read(p []byte) (int, error) {
	n, err := c.ReadSeeker.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		c.err = err
	}
	return n, err
}

// fail answers in the error format of the distribution specification.
func fail(w http.ResponseWriter, status int, code, message string) {
	type entry struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string][]entry{"errors": {{code, message}}})
}

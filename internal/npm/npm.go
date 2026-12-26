// Package npm serves the read side of the npm registry API. It parses
// requests, calls internal/registry and shapes the answers; it decides
// nothing about caching or age.
package npm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/login"
	"github.com/autobutler-org/larder/internal/oci"
	"github.com/autobutler-org/larder/internal/registry"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// The path templates, used as the http.route label.
const (
	routePackage = "/npm/{name}"
	routeVersion = "/npm/{name}/{version}"
	routeTarball = "/npm/{name}/-/{file}"
	routeTags    = "/npm/-/package/{name}/dist-tags"
	routePing    = "/npm/-/ping"
	routeOther   = "/npm/{other}"
)

const (
	// maxName is npm's own limit.
	maxName = 214
	name    = `((?:@[a-zA-Z0-9~_-][a-zA-Z0-9~._-]*/)?[a-zA-Z0-9~_][a-zA-Z0-9~._-]*)`
	word    = `([a-zA-Z0-9~_][a-zA-Z0-9~._+-]*)`
	// shortFormat is the media type of a document with only what an
	// installation needs.
	shortFormat = "application/vnd.npm.install-v1+json"
)

var (
	packagePath = regexp.MustCompile(`^` + name + `$`)
	versionPath = regexp.MustCompile(`^` + name + `/` + word + `$`)
	tarballPath = regexp.MustCompile(`^` + name + `/-/` + word + `$`)
	tagsPath    = regexp.MustCompile(`^-/package/` + name + `/dist-tags$`)
)

// Handler serves every path under /npm/ from reg, to callers gate lets in. Of
// other paths it serves only tarballs.
func Handler(reg *registry.Registry, gate *login.Gate) http.Handler {
	return gate.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ok := strings.CutPrefix(r.URL.Path, "/npm/")
		if !ok {
			path = strings.TrimPrefix(path, "/")
			if !tarballPath.MatchString(path) || !strings.HasSuffix(path, ".tgz") {
				http.NotFound(w, r)
				return
			}
		}
		info := telemetry.Describe(r.Context())
		info.Protocol, info.Operation, info.Route = "npm", "other", routeOther
		if strings.HasPrefix(path, "-/npm/v1/security/") {
			login.Fail(w, http.StatusNotFound, "UNSUPPORTED", "larder has no audit data; run npm audit with --registry=https://registry.npmjs.org")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			message := "larder does not accept npm packages or changes to them; publish to the registry itself"
			if strings.HasPrefix(path, "-/user/") || strings.HasPrefix(path, "-/v1/login") {
				message = "larder has no npm login; make a token with larder token create and set it as _authToken in .npmrc"
			}
			login.Fail(w, http.StatusMethodNotAllowed, "UNSUPPORTED", message)
			return
		}
		if path == "-/ping" {
			info.Operation, info.Route = "ping", routePing
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{}")
			return
		}
		if m := tagsPath.FindStringSubmatch(path); m != nil {
			info.Operation, info.Route = "dist_tags", routeTags
			document(w, r, gate, m[1], "", "application/json", func(ctx context.Context) (*registry.Document, error) { return reg.PackageTags(ctx, m[1]) })
			return
		}
		if m := packagePath.FindStringSubmatch(path); m != nil {
			info.Operation, info.Route = "package", routePackage
			w.Header().Set("Vary", "Accept")
			short, mediaType := strings.Contains(r.Header.Get("Accept"), shortFormat), "application/json"
			if short {
				mediaType = shortFormat
			}
			document(w, r, gate, m[1], "", mediaType, func(ctx context.Context) (*registry.Document, error) { return reg.Package(ctx, m[1], short) })
			return
		}
		if m := versionPath.FindStringSubmatch(path); m != nil {
			info.Operation, info.Route = "version", routeVersion
			document(w, r, gate, m[1], m[2], "application/json", func(ctx context.Context) (*registry.Document, error) { return reg.PackageVersion(ctx, m[1], m[2]) })
			return
		}
		if m := tarballPath.FindStringSubmatch(path); m != nil && strings.HasSuffix(m[2], ".tgz") {
			info.Operation, info.Route = "tarball", routeTarball
			if !allowed(w, r, gate, m[1], m[2]) {
				return
			}
			answer, err := reg.Tarball(r.Context(), m[1], m[2], oci.Whole(r))
			if err != nil {
				refuse(w, r, err)
				return
			}
			oci.Send(w, r, answer)
			return
		}
		login.Fail(w, http.StatusNotFound, "UNSUPPORTED", "larder does not serve this path of the npm registry; it serves packages, their tags and their tarballs")
	}))
}

// allowed checks the name and the caller's access to it, before anything is
// looked up, or answers the request.
func allowed(w http.ResponseWriter, r *http.Request, gate *login.Gate, name, reference string) bool {
	if len(name) > maxName {
		login.Fail(w, http.StatusBadRequest, "NAME_INVALID", "a package name has at most 214 characters")
		return false
	}
	info := telemetry.Describe(r.Context())
	info.Name, info.Reference = name, reference
	return gate.CanRead(w, r, config.NPMName+"/"+name)
}

// document answers with the JSON that find returns.
func document(w http.ResponseWriter, r *http.Request, gate *login.Gate, name, reference, mediaType string, find func(context.Context) (*registry.Document, error)) {
	if !allowed(w, r, gate, name, reference) {
		return
	}
	found, err := find(r.Context())
	if err != nil {
		refuse(w, r, err)
		return
	}
	info, h := telemetry.Describe(r.Context()), w.Header()
	info.Cache, info.Upstream = found.Cache, config.NPMName
	if found.Stale != nil {
		info.Err = found.Stale
		h.Set("Warning", oci.StaleWarning)
	}
	sum := sha256.Sum256(found.Body)
	h.Set("Content-Type", mediaType)
	h.Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(found.Body))
}

func refuse(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, registry.ErrPrivate):
		login.Fail(w, http.StatusNotFound, "NAME_UNKNOWN", "the package is private by npm.private, so larder does not ask the registry for it, and larder does not have it")
	case errors.Is(err, registry.ErrUnknownUpstream):
		login.Fail(w, http.StatusNotFound, "NAME_UNKNOWN", "larder does not serve npm packages; set npm.url in its configuration")
	default:
		oci.Refuse(w, r, config.NPMName, "NAME_UNKNOWN", err)
	}
}

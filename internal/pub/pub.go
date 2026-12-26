// Package pub serves the read side of the pub repository API, which dart and
// flutter use. It parses requests, calls internal/registry and shapes the
// answers; it decides nothing about caching or age.
package pub

import (
	"context"
	"errors"
	"net/http"
	"regexp"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/login"
	"github.com/autobutler-org/larder/internal/oci"
	"github.com/autobutler-org/larder/internal/registry"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// The path templates, used as the http.route label.
const (
	routePackage    = "/pub/api/packages/{name}"
	routeAdvisories = "/pub/api/packages/{name}/advisories"
	routeArchive    = "/pub/api/archives/{name}-{version}.tar.gz"
	routeOther      = "/pub/{other}"
)

const (
	mediaType = "application/vnd.pub.v2+json"
	archives  = "/pub/api/archives/"
	// 64 characters is pub.dev's limit.
	name = `([a-zA-Z0-9_]{1,64})`
)

var (
	packagePath = regexp.MustCompile(`^/pub/api/packages/` + name + `(/advisories)?$`)
	archivePath = regexp.MustCompile(`^` + archives + name + `-([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?)\.tar\.gz$`)
)

// Handler serves every path under /pub/ from reg, to callers gate lets in.
func Handler(reg *registry.Registry, gate *login.Gate) http.Handler {
	return gate.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := telemetry.Describe(r.Context())
		info.Protocol, info.Operation, info.Route = "pub", "other", routeOther
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			login.Fail(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "larder does not accept pub packages; publish to the registry itself")
			return
		}
		if m := packagePath.FindStringSubmatch(r.URL.Path); m != nil {
			find := func(ctx context.Context) (*registry.Document, error) {
				return reg.PubPackage(ctx, m[1], gate.Address(r)+archives)
			}
			info.Operation, info.Route = "package", routePackage
			if m[2] != "" {
				find = func(ctx context.Context) (*registry.Document, error) { return reg.PubAdvisories(ctx, m[1]) }
				info.Operation, info.Route = "advisories", routeAdvisories
			}
			if !allowed(w, r, gate, m[1], "") {
				return
			}
			found, err := find(r.Context())
			if err != nil {
				refuse(w, r, err)
				return
			}
			info.Upstream = config.PubName
			oci.SendDocument(w, r, found, mediaType)
			return
		}
		if m := archivePath.FindStringSubmatch(r.URL.Path); m != nil {
			info.Operation, info.Route = "archive", routeArchive
			if !allowed(w, r, gate, m[1], m[2]) {
				return
			}
			answer, err := reg.PubArchive(r.Context(), m[1], m[2], oci.Whole(r))
			if err != nil {
				refuse(w, r, err)
				return
			}
			oci.Send(w, r, answer)
			return
		}
		login.Fail(w, http.StatusNotFound, "UNSUPPORTED", "larder does not serve this path of a pub registry; it serves packages, their advisories and their archives")
	}))
}

// allowed checks the caller's access to a name before anything is looked up,
// or answers the request.
func allowed(w http.ResponseWriter, r *http.Request, gate *login.Gate, name, version string) bool {
	info := telemetry.Describe(r.Context())
	info.Name, info.Reference = name, version
	access := config.PubName + "/" + name
	if !login.MayRead(r, access) {
		w.Header().Set("WWW-Authenticate", login.PubMessage("the token does not give access to "+access))
	}
	return gate.CanRead(w, r, access)
}

func refuse(w http.ResponseWriter, r *http.Request, err error) {
	if refused, ok := errors.AsType[*agegate.RefusedError](err); ok {
		w.Header().Set("WWW-Authenticate", login.PubMessage(refused.Message()))
	}
	switch {
	case errors.Is(err, registry.ErrPrivate):
		login.Fail(w, http.StatusNotFound, "NAME_UNKNOWN", "the package is private by pub.private, so larder does not ask the registry for it, and larder does not have it")
	case errors.Is(err, registry.ErrUnknownUpstream):
		login.Fail(w, http.StatusNotFound, "NAME_UNKNOWN", "larder does not serve pub packages; set pub.url in its configuration")
	default:
		oci.Refuse(w, r, config.PubName, "NAME_UNKNOWN", err)
	}
}

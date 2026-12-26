package upstream

import (
	"context"
	"io"
	"net/http"
	"net/url"

	"github.com/autobutler-org/larder/internal/telemetry"
)

// Pub requests content from a registry like pub.dev, without a login.
type Pub struct{ packages }

// NewPub returns a client for the registry at address. It makes no request.
func NewPub(upstreamName, address string, tel *telemetry.Telemetry) (*Pub, error) {
	p, err := newPackages(upstreamName, "pub", address, tel)
	return &Pub{p}, err
}

const pubFormat = "application/vnd.pub.v2+json"

// Listing requests every version of a package. The caller closes it.
func (p *Pub) Listing(ctx context.Context, name string) (io.ReadCloser, error) {
	return p.document(ctx, "/api/packages/"+name, pubFormat)
}

// Advisories requests what is known about flaws of a package. The caller
// closes it.
func (p *Pub) Advisories(ctx context.Context, name string) (io.ReadCloser, error) {
	return p.document(ctx, "/api/packages/"+name+"/advisories", pubFormat)
}

// Archive requests the archive of a version. The caller closes the body. The
// address is the one pub.dev uses. It is not taken from the listing, so the
// listing cannot send larder elsewhere.
func (p *Pub) Archive(ctx context.Context, name, version string) (*http.Response, error) {
	return p.get(ctx, "/api/archives/"+name+"-"+url.QueryEscape(version)+".tar.gz", http.Header{})
}

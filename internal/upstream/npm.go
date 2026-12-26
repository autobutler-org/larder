package upstream

import (
	"context"
	"io"
	"net/http"
	"net/url"

	"github.com/autobutler-org/larder/internal/telemetry"
)

// NPM requests content from an npm registry, without a login.
type NPM struct{ packages }

// NewNPM returns a client for the registry at address. It makes no request.
func NewNPM(upstreamName, address string, tel *telemetry.Telemetry) (*NPM, error) {
	p, err := newPackages(upstreamName, "npm", address, tel)
	return &NPM{p}, err
}

// Document requests the full document of a package, the only one with the
// times its versions were published. The caller closes it. Some are 30 MB, and
// a tenth of that compressed.
func (n *NPM) Document(ctx context.Context, name string) (io.ReadCloser, error) {
	return n.document(ctx, "/"+url.PathEscape(name), "application/json")
}

// Tarball requests a file of a package. The caller closes the body. The
// address is made here and not taken from the document, so the document
// cannot send larder elsewhere.
func (n *NPM) Tarball(ctx context.Context, name, file string) (*http.Response, error) {
	return n.get(ctx, "/"+name+"/-/"+url.PathEscape(file), http.Header{})
}

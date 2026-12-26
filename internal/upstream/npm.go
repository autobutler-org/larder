package upstream

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/autobutler-org/larder/internal/telemetry"
)

// NPM requests content from an npm registry, without a login.
type NPM struct {
	base   string
	client *http.Client
}

// NewNPM returns a client for the registry at address. It makes no request.
func NewNPM(upstreamName, address string, tel *telemetry.Telemetry) (*NPM, error) {
	base, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("upstream %s: the url is not valid", upstreamName)
	}
	rt := guard{httpsOnly: base.Scheme == "https", next: tel.Transport(upstreamName, "npm", false, newRouter(base))}
	return &NPM{base: base.Scheme + "://" + base.Host, client: &http.Client{Transport: rt}}, nil
}

// Document requests the full document of a package, the only one with the
// times its versions were published. The caller closes it.
func (n *NPM) Document(ctx context.Context, name string) (io.ReadCloser, error) {
	// Some documents are 30 MB, and a tenth of that compressed.
	resp, err := n.get(ctx, "/"+url.PathEscape(name), http.Header{"Accept": {"application/json"}, "Accept-Encoding": {"gzip"}})
	if err != nil {
		return nil, err
	}
	if resp.Header.Get("Content-Encoding") != "gzip" {
		return resp.Body, nil
	}
	plain, err := gzip.NewReader(resp.Body)
	if err != nil {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("decompress the document: %w", err)
	}
	return struct {
		io.Reader
		io.Closer
	}{plain, resp.Body}, nil
}

// Tarball requests a file of a package. The caller closes the body. The
// address is made here and not taken from the document, so the document
// cannot send larder elsewhere.
func (n *NPM) Tarball(ctx context.Context, name, file string) (*http.Response, error) {
	return n.get(ctx, "/"+name+"/-/"+url.PathEscape(file), http.Header{})
}

func (n *NPM) get(ctx context.Context, path string, header http.Header) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.base+path, nil)
	if err != nil {
		cancel(nil)
		return nil, fmt.Errorf("build the request: %w", err)
	}
	req.Header = header
	resp, err := n.client.Do(req)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel(nil)
		err := fmt.Errorf("the registry answered %d", resp.StatusCode)
		switch resp.StatusCode {
		case http.StatusNotFound:
			return nil, fmt.Errorf("%w: %w", ErrNotFound, err)
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, fmt.Errorf("%w: %w", ErrDenied, err)
		}
		return nil, err
	}
	resp.Body = newStallGuard(ctx, cancel, resp.Body, stallTimeout)
	return resp, nil
}

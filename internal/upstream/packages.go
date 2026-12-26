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

// packages requests content from a registry of packages, without a login.
type packages struct {
	base   string
	client *http.Client
}

func newPackages(upstreamName, protocol, address string, tel *telemetry.Telemetry) (packages, error) {
	base, err := url.Parse(address)
	if err != nil {
		return packages{}, fmt.Errorf("upstream %s: the url is not valid", upstreamName)
	}
	rt := guard{httpsOnly: base.Scheme == "https", next: tel.Transport(upstreamName, protocol, false, newRouter(base))}
	return packages{base: base.Scheme + "://" + base.Host, client: &http.Client{Transport: rt}}, nil
}

// document requests JSON, compressed on the way. The caller closes it.
func (p packages) document(ctx context.Context, path, accept string) (io.ReadCloser, error) {
	resp, err := p.get(ctx, path, http.Header{"Accept": {accept}, "Accept-Encoding": {"gzip"}})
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

func (p packages) get(ctx context.Context, path string, header http.Header) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+path, nil)
	if err != nil {
		cancel(nil)
		return nil, fmt.Errorf("build the request: %w", err)
	}
	req.Header = header
	resp, err := p.client.Do(req)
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

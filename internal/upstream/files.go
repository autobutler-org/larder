package upstream

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/autobutler-org/larder/internal/telemetry"
)

// Files requests files from a server that needs no login, such as a Go module
// mirror. Redirects are followed as for a registry.
type Files struct {
	base   string
	client *http.Client
	// stall is how long a body may send nothing.
	stall time.Duration
}

// NewFiles returns a client for the server at address, which metrics call
// upstreamName. It makes no request.
func NewFiles(upstreamName, address, protocol string, tel *telemetry.Telemetry) (*Files, error) {
	base, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("upstream %s: the url is not valid", upstreamName)
	}
	rt := guard{httpsOnly: base.Scheme == "https", next: tel.Transport(upstreamName, protocol, false, newRouter(base))}
	return &Files{base: base.Scheme + "://" + base.Host, client: &http.Client{Transport: rt}, stall: stallTimeout}, nil
}

// Get requests the file at path, which starts with a slash and is not escaped.
// On success the caller closes the body. A *LimitedError says when to ask
// again.
func (f *Files) Get(ctx context.Context, path string, query url.Values) (*http.Response, error) {
	target := f.base + (&url.URL{Path: path, RawQuery: query.Encode()}).String()
	ctx, cancel := context.WithCancelCause(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		cancel(nil)
		return nil, fmt.Errorf("build the request: %w", err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel(nil)
		switch resp.StatusCode {
		case http.StatusNotFound, http.StatusGone:
			return nil, ErrNotFound
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, ErrDenied
		}
		return nil, fmt.Errorf("the server answered with status %d", resp.StatusCode)
	}
	resp.Body = newStallGuard(ctx, cancel, resp.Body, f.stall)
	return resp, nil
}

// Package upstream talks to a remote container registry: it logs in as the
// registry asks and requests manifests and blobs. It does not check digests
// and stores nothing.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

var (
	// ErrNotFound means the registry has no such content.
	ErrNotFound = errors.New("the registry does not have it")
	// ErrDenied means the registry refused larder's credentials, or asked for
	// some. Docker Hub also answers this for a repository that does not exist.
	ErrDenied = errors.New("the registry denied access; the repository may not exist, or needs credentials")
)

// maxSessions bounds the logins kept, since clients choose repository names.
const maxSessions = 1000

// Client requests content from one registry.
type Client struct {
	base     string
	registry name.Registry
	auth     authn.Authenticator
	rt       http.RoundTripper

	mu       sync.Mutex
	sessions map[string]*http.Client
}

// New returns a client for the registry called upstreamName in the
// configuration. It reads the credentials file and makes no request.
func New(upstreamName string, cfg config.Upstream, tel *telemetry.Telemetry) (*Client, error) {
	base, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("upstream %s: the url is not valid", upstreamName)
	}
	var opts []name.Option
	if base.Scheme == "http" {
		opts = append(opts, name.Insecure)
	}
	registry, err := name.NewRegistry(base.Host, opts...)
	if err != nil {
		return nil, fmt.Errorf("upstream %s: %w", upstreamName, err)
	}
	auth := authn.Anonymous
	if cfg.CredentialsFile != "" {
		user, password, err := config.ReadPair(cfg.CredentialsFile)
		if err != nil {
			return nil, fmt.Errorf("upstream %s: %w", upstreamName, err)
		}
		auth = &authn.Basic{Username: user, Password: password}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &Client{
		base:     base.Scheme + "://" + base.Host,
		registry: registry,
		auth:     auth,
		rt: guard{httpsOnly: base.Scheme == "https", next: tel.Transport(upstreamName, "oci", cfg.Trace, &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			// Layers are compressed already, and a digest covers the bytes as sent.
			DisableCompression: true,
		})},
		sessions: map[string]*http.Client{},
	}, nil
}

// guard is under everything that talks to a registry: the content, the login,
// token endpoints and every redirect.
type guard struct {
	// httpsOnly refuses http. The registry library tries it by itself when
	// https fails for a host it takes for a local one, and would send the
	// credentials there.
	httpsOnly bool
	next      http.RoundTripper
}

func (g guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if g.httpsOnly && req.URL.Scheme != "https" {
		return nil, errors.New("refused a request without TLS, since the upstream's url is https")
	}
	resp, err := g.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		// The library puts the body of an error into its own error, which is
		// logged. A redirect can lead anywhere, so that could be anything.
		// Reading a little first lets the connection be used again.
		_, _ = io.CopyN(io.Discard, resp.Body, 4<<10)
		_ = resp.Body.Close()
		resp.Body, resp.ContentLength = http.NoBody, 0
	}
	return resp, nil
}

// Get requests kind ("manifests" or "blobs") reference of repository. On
// success the caller closes the body.
func (c *Client) Get(ctx context.Context, repository, kind, reference string, accept []string) (*http.Response, error) {
	session, err := c.session(ctx, repository)
	if err != nil {
		return nil, classify(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v2/"+repository+"/"+kind+"/"+reference, nil)
	if err != nil {
		return nil, fmt.Errorf("build the request: %w", err)
	}
	for _, a := range accept {
		req.Header.Add("Accept", a)
	}
	resp, err := session.Do(req)
	if err != nil {
		return nil, classify(err)
	}
	if err := transport.CheckError(resp, http.StatusOK); err != nil {
		_ = resp.Body.Close()
		return nil, classify(err)
	}
	return resp, nil
}

// session returns a client logged in to pull from repository. The login
// renews its own token when the registry refuses it.
func (c *Client) session(ctx context.Context, repository string) (*http.Client, error) {
	c.mu.Lock()
	session := c.sessions[repository]
	c.mu.Unlock()
	if session != nil {
		return session, nil
	}
	rt, err := transport.NewWithContext(ctx, c.registry, c.auth, c.rt, []string{"repository:" + repository + ":pull"})
	if err != nil {
		return nil, err
	}
	session = &http.Client{Transport: rt}
	c.mu.Lock()
	defer c.mu.Unlock()
	// ponytail: starting over loses at most one login per repository in use.
	// Evict the least recently used one if that ever shows up in latency.
	if len(c.sessions) >= maxSessions {
		clear(c.sessions)
	}
	c.sessions[repository] = session
	return session, nil
}

func classify(err error) error {
	if te, ok := errors.AsType[*transport.Error](err); ok {
		switch te.StatusCode {
		case http.StatusNotFound:
			return fmt.Errorf("%w: %w", ErrNotFound, err)
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Errorf("%w: %w", ErrDenied, err)
		}
	}
	return err
}

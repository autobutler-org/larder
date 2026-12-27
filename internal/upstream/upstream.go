// Package upstream talks to remote registries. For containers it logs in as the
// registry asks and requests manifests, blobs and lists of tags, and asks Docker
// Hub's API when a tag was pushed; npm.go and pub.go request packages. It follows
// redirects only to public addresses, without credentials. It does not check digests and
// stores nothing.
package upstream

import (
	"context"
	"errors"
	"fmt"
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

// stallTimeout is far more than a slow registry needs between two reads.
const stallTimeout = time.Minute

// Client requests content from one registry.
type Client struct {
	base     string
	registry name.Registry
	auth     authn.Authenticator
	rt       http.RoundTripper
	// hub is Docker Hub's API, or nil.
	hub *hub
	// stall is how long a body may send nothing.
	stall time.Duration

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
	return &Client{
		hub:      newHub(upstreamName, base, cfg, tel),
		base:     base.Scheme + "://" + base.Host,
		registry: registry,
		auth:     auth,
		rt:       guard{httpsOnly: base.Scheme == "https", next: tel.Transport(upstreamName, "oci", cfg.Trace, newRouter(base))},
		stall:    stallTimeout,
		sessions: map[string]*http.Client{},
	}, nil
}

// Get requests kind ("manifests" or "blobs") reference of repository. On
// success the caller closes the body. A *LimitedError says when to ask again.
func (c *Client) Get(ctx context.Context, repository, kind, reference string, accept []string) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	resp, err := c.do(ctx, http.MethodGet, repository, kind+"/"+reference, accept)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	resp.Body = newStallGuard(ctx, cancel, resp.Body, c.stall)
	return resp, nil
}

// Digest asks what a tag points to without pulling it, which Docker Hub does
// not count against its limit. It returns "" when the registry does not say.
func (c *Client) Digest(ctx context.Context, repository, tag string, accept []string) (string, error) {
	resp, err := c.do(ctx, http.MethodHead, repository, "manifests/"+tag, accept)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	return resp.Header.Get("Docker-Content-Digest"), nil
}

// Check asks the registry the question every client starts with, which is no
// pull. With credentials the registry has to accept them. Without, it may
// answer that it wants some, since it can still serve public images.
func (c *Client) Check(ctx context.Context) error {
	client := &http.Client{Transport: c.rt}
	if c.auth != authn.Anonymous {
		rt, err := transport.NewWithContext(ctx, c.registry, c.auth, c.rt, nil)
		if err != nil {
			return classify(err)
		}
		client.Transport = rt
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v2/", nil)
	if err != nil {
		return fmt.Errorf("build the request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return classify(err)
	}
	defer resp.Body.Close()
	if c.auth == authn.Anonymous && resp.StatusCode == http.StatusUnauthorized {
		return nil
	}
	return classify(transport.CheckError(resp, http.StatusOK))
}

func (c *Client) do(ctx context.Context, method, repository, path string, accept []string) (*http.Response, error) {
	session, err := c.session(ctx, repository)
	if err != nil {
		return nil, classify(err)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/v2/"+repository+"/"+path, nil)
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

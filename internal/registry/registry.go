// Package registry is the pull-through cache: it answers from the store, and
// on a miss fetches from the upstream, verifies the digest and stores the
// content before returning it. All servers together fetch an item once
// (fetch.go), and a tag whose upstream fails is served from an older copy. The
// package knows nothing about serving HTTP.
package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/upstream"
)

// maxManifest is the size the OCI distribution specification asks registries
// to accept.
const maxManifest = 4 << 20

// manifestTypes are the manifests larder understands and asks for.
var manifestTypes = []string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}

var (
	// ErrUnknownUpstream means no upstream has that name in the configuration.
	ErrUnknownUpstream = errors.New("no such upstream in the configuration")
	// ErrNotFound means the upstream does not have the content.
	ErrNotFound = errors.New("not found upstream")
	// ErrUpstream means the upstream failed or sent something unusable.
	ErrUpstream = errors.New("upstream failed")
)

// Registry serves the configured upstreams through one store.
type Registry struct {
	store     *store.Store
	upstreams map[string]*source
	freshFor  time.Duration
	tel       *telemetry.Telemetry
	fetcher
}

// source is an upstream and the room for fetches from it.
type source struct {
	*upstream.Client
	name  string
	slots chan struct{}
}

// New returns a registry for the configured upstreams. Close it.
func New(cfg config.OCI, st *store.Store, tel *telemetry.Telemetry) (*Registry, error) {
	r := &Registry{store: st, upstreams: map[string]*source{}, freshFor: cfg.FreshFor, tel: tel, fetcher: newFetcher()}
	for name, up := range cfg.Upstreams {
		client, err := upstream.New(name, up, tel)
		if err != nil {
			return nil, err
		}
		limit := up.MaxFetches
		if limit == 0 {
			limit = config.DefaultMaxFetches
		}
		tel.FetchLimit(context.Background(), name, limit)
		r.upstreams[name] = &source{Client: client, name: name, slots: make(chan struct{}, limit)}
	}
	return r, nil
}

// Answer is content to serve and how it was found.
type Answer struct {
	*store.Content
	// Cache is telemetry.CacheHit, CacheMiss when the upstream was asked first,
	// or CacheStale.
	Cache string
	// Stale is why the upstream could not confirm a stale copy, or nil.
	Stale error
}

// Manifest returns a manifest by tag or digest. The caller closes it.
func (r *Registry) Manifest(ctx context.Context, upstreamName, repository, reference string) (*Answer, error) {
	return r.answer(ctx, store.Item{Upstream: upstreamName, Repository: repository, Kind: store.KindManifest, Reference: reference})
}

// Blob returns a blob by digest. The caller closes it.
func (r *Registry) Blob(ctx context.Context, upstreamName, repository, digest string) (*Answer, error) {
	return r.answer(ctx, store.Item{Upstream: upstreamName, Repository: repository, Kind: store.KindBlob, Reference: digest})
}

// answer serves item from the store if the copy there is fresh. Otherwise it
// waits for the upstream, and falls back to a copy that is not too old.
func (r *Registry) answer(ctx context.Context, item store.Item) (*Answer, error) {
	from, ok := r.upstreams[item.Upstream]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownUpstream, item.Upstream)
	}
	old, err := r.store.Find(ctx, item)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err == nil && r.fresh(old) {
		return &Answer{Content: old, Cache: telemetry.CacheHit}, nil
	}
	patience := fetchTimeout
	if old != nil {
		defer func() {
			if old != nil {
				_ = old.Close()
			}
		}()
		if old.Age < config.MaxStale {
			patience = stalePatience
		}
	}
	if err := r.refresh(ctx, from, item, patience); err != nil {
		if old == nil || old.Age >= config.MaxStale || ctx.Err() != nil || !errors.Is(err, ErrUpstream) {
			return nil, err
		}
		stale := &Answer{Content: old, Cache: telemetry.CacheStale, Stale: err}
		old = nil
		return stale, nil
	}
	content, err := r.store.Find(ctx, item)
	if errors.Is(err, store.ErrNotFound) {
		// The same bytes were stored for another repository, and someone
		// removed that object. Get has forgotten it, so the next try works.
		return nil, fmt.Errorf("%w: %s was removed from it", store.ErrBucket, item.Reference)
	}
	if err != nil {
		return nil, err
	}
	return &Answer{Content: content, Cache: telemetry.CacheMiss}, nil
}

// fresh reports whether content can be served without asking the upstream. Its
// Age is 0 for a digest.
func (r *Registry) fresh(content *store.Content) bool {
	return content.Age == 0 || content.Age < r.freshFor
}

// download gets what lease is for from the upstream and stores it, which ends
// the lease. known says that the store has an older answer for a tag.
func (r *Registry) download(ctx context.Context, from *source, lease *store.Lease, known bool) error {
	if known {
		digest, err := from.Digest(ctx, lease.Item.Repository, lease.Item.Reference, manifestTypes)
		if err != nil {
			return upstreamError(err)
		}
		if digest != "" {
			if err := lease.Confirm(ctx, digest); !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
	}
	if lease.Item.Kind == store.KindManifest {
		return r.fetchManifest(ctx, from, lease)
	}
	resp, err := from.Get(ctx, lease.Item.Repository, "blobs", lease.Item.Reference, nil)
	if err != nil {
		return upstreamError(err)
	}
	defer resp.Body.Close()
	return r.save(ctx, lease, lease.Item.Reference, "application/octet-stream", resp.ContentLength, resp.Body)
}

func (r *Registry) fetchManifest(ctx context.Context, from *source, lease *store.Lease) error {
	resp, err := from.Get(ctx, lease.Item.Repository, "manifests", lease.Item.Reference, manifestTypes)
	if err != nil {
		return upstreamError(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return upstreamError(err)
	}
	if len(raw) > maxManifest {
		return fmt.Errorf("%w: the manifest is larger than %d bytes", ErrUpstream, maxManifest)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !slices.Contains(manifestTypes, mediaType) {
		return fmt.Errorf("%w: unsupported manifest type %q", ErrUpstream, mediaType)
	}
	digest := lease.Item.Reference
	if lease.Item.IsTag() {
		// Nothing but the upstream says what a tag points to. When it names
		// the digest too, the bytes must agree.
		sum := sha256.Sum256(raw)
		digest = "sha256:" + hex.EncodeToString(sum[:])
		if claimed := resp.Header.Get("Docker-Content-Digest"); strings.HasPrefix(claimed, "sha256:") {
			digest = claimed
		}
	}
	return r.save(ctx, lease, digest, mediaType, int64(len(raw)), bytes.NewReader(raw))
}

// save verifies and stores what an upstream sent.
func (r *Registry) save(ctx context.Context, lease *store.Lease, digest, mediaType string, size int64, body io.Reader) error {
	err := lease.Save(ctx, digest, mediaType, size, body)
	if errors.Is(err, store.ErrDigestMismatch) {
		r.tel.IntegrityFailure(ctx, telemetry.SourceUpstream)
		return fmt.Errorf("%w: %s: %w", ErrUpstream, digest, err)
	}
	if se, ok := errors.AsType[*store.SourceError](err); ok {
		return upstreamError(se.Err)
	}
	return err
}

func upstreamError(err error) error {
	if errors.Is(err, upstream.ErrNotFound) {
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	}
	return fmt.Errorf("%w: %w", ErrUpstream, err)
}

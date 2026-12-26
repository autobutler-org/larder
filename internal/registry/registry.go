// Package registry is the pull-through cache: it answers from the store, and
// on a miss fetches from the upstream, verifies the digest and stores the
// content before returning it. It knows nothing about serving HTTP.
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

const (
	// maxManifest is the size the OCI distribution specification asks
	// registries to accept.
	maxManifest = 4 << 20
	// fetchTimeout bounds one fetch, body included.
	fetchTimeout = 30 * time.Minute
)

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
	upstreams map[string]*upstream.Client
	tel       *telemetry.Telemetry
}

// New returns a registry for the configured upstreams.
func New(upstreams map[string]config.Upstream, st *store.Store, tel *telemetry.Telemetry) (*Registry, error) {
	r := &Registry{store: st, upstreams: map[string]*upstream.Client{}, tel: tel}
	for name, cfg := range upstreams {
		client, err := upstream.New(name, cfg, tel)
		if err != nil {
			return nil, err
		}
		r.upstreams[name] = client
	}
	return r, nil
}

// Manifest returns a manifest by tag or digest, and whether it was cached. A
// tag is always looked up upstream, since it can move. The caller closes the
// content.
func (r *Registry) Manifest(ctx context.Context, upstreamName, repository, reference string) (content *store.Content, cached bool, err error) {
	client, ok := r.upstreams[upstreamName]
	if !ok {
		return nil, false, fmt.Errorf("%w: %s", ErrUnknownUpstream, upstreamName)
	}
	key := store.Key{Upstream: upstreamName, Repository: repository, Kind: store.KindManifest}
	if strings.Contains(reference, ":") {
		key.Digest = reference
		if content, err := r.store.Get(ctx, key); !errors.Is(err, store.ErrNotFound) {
			return content, err == nil, err
		}
	}

	if key, err = r.fetchManifest(ctx, client, key, reference); err != nil {
		return nil, false, err
	}
	content, err = r.reopen(ctx, key)
	return content, false, err
}

// fetchManifest stores the manifest reference names and returns its key.
func (r *Registry) fetchManifest(ctx context.Context, client *upstream.Client, key store.Key, reference string) (store.Key, error) {
	defer r.tel.Fetch(ctx, key.Upstream)()
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	resp, err := client.Get(ctx, key.Repository, "manifests", reference, manifestTypes)
	if err != nil {
		return key, upstreamError(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return key, upstreamError(err)
	}
	if len(raw) > maxManifest {
		return key, fmt.Errorf("%w: the manifest is larger than %d bytes", ErrUpstream, maxManifest)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !slices.Contains(manifestTypes, mediaType) {
		return key, fmt.Errorf("%w: unsupported manifest type %q", ErrUpstream, mediaType)
	}
	if key.Digest == "" {
		// Nothing but the upstream says what a tag points to. When it names
		// the digest too, the bytes must agree.
		sum := sha256.Sum256(raw)
		key.Digest = "sha256:" + hex.EncodeToString(sum[:])
		if claimed := resp.Header.Get("Docker-Content-Digest"); strings.HasPrefix(claimed, "sha256:") {
			key.Digest = claimed
		}
	}
	return key, r.save(ctx, key, mediaType, int64(len(raw)), bytes.NewReader(raw))
}

// Blob returns a blob by digest, and whether it was cached. The caller closes
// the content.
func (r *Registry) Blob(ctx context.Context, upstreamName, repository, digest string) (content *store.Content, cached bool, err error) {
	client, ok := r.upstreams[upstreamName]
	if !ok {
		return nil, false, fmt.Errorf("%w: %s", ErrUnknownUpstream, upstreamName)
	}
	key := store.Key{Upstream: upstreamName, Repository: repository, Kind: store.KindBlob, Digest: digest}
	if content, err := r.store.Get(ctx, key); !errors.Is(err, store.ErrNotFound) {
		return content, err == nil, err
	}

	if err := r.fetchBlob(ctx, client, key); err != nil {
		return nil, false, err
	}
	content, err = r.reopen(ctx, key)
	return content, false, err
}

func (r *Registry) fetchBlob(ctx context.Context, client *upstream.Client, key store.Key) error {
	defer r.tel.Fetch(ctx, key.Upstream)()
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	resp, err := client.Get(ctx, key.Repository, "blobs", key.Digest, nil)
	if err != nil {
		return upstreamError(err)
	}
	defer resp.Body.Close()
	return r.save(ctx, key, "application/octet-stream", resp.ContentLength, resp.Body)
}

// save verifies and stores what an upstream sent.
func (r *Registry) save(ctx context.Context, key store.Key, mediaType string, size int64, body io.Reader) error {
	err := r.store.Save(ctx, key, mediaType, size, body)
	if errors.Is(err, store.ErrDigestMismatch) {
		r.tel.IntegrityFailure(ctx, telemetry.SourceUpstream)
		return fmt.Errorf("%w: %s: %w", ErrUpstream, key.Digest, err)
	}
	if se, ok := errors.AsType[*store.SourceError](err); ok {
		return upstreamError(se.Err)
	}
	return err
}

// reopen opens what was just stored. Its bytes are read with ctx, so that must
// not be the context of the fetch, which has ended.
func (r *Registry) reopen(ctx context.Context, key store.Key) (*store.Content, error) {
	content, err := r.store.Get(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		// The same bytes were stored for another repository, and someone
		// removed that object. Get has forgotten it, so the next try works.
		return nil, fmt.Errorf("%w: %s was removed from it", store.ErrBucket, key.Digest)
	}
	return content, err
}

func upstreamError(err error) error {
	if errors.Is(err, upstream.ErrNotFound) {
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	}
	return fmt.Errorf("%w: %w", ErrUpstream, err)
}

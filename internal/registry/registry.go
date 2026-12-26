// Package registry is the pull-through cache: it answers from the store, and
// on a miss fetches from the upstream, verifies the digest and stores the
// content before returning it. The age gate decides about every request, by
// what the store remembers of the manifests it has seen; judge.go has how
// layers and signatures follow a manifest. It knows nothing about serving HTTP.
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
	"sync/atomic"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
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
	policy    atomic.Pointer[agegate.Policy]
}

// New returns a registry for the configured upstreams.
func New(upstreams map[string]config.Upstream, policy agegate.Policy, st *store.Store, tel *telemetry.Telemetry) (*Registry, error) {
	r := &Registry{store: st, upstreams: map[string]*upstream.Client{}, tel: tel}
	r.SetPolicy(policy)
	for name, cfg := range upstreams {
		client, err := upstream.New(name, cfg, tel)
		if err != nil {
			return nil, err
		}
		r.upstreams[name] = client
	}
	return r, nil
}

// SetPolicy changes the rules of the age gate for requests from now on.
func (r *Registry) SetPolicy(policy agegate.Policy) { r.policy.Store(&policy) }

// Manifest returns a manifest by tag or digest, and whether it was cached. A
// tag is always looked up upstream, since it can move. The caller closes the
// content. The error is an *agegate.RefusedError if the age gate refuses it.
// whole is as for store.Get.
func (r *Registry) Manifest(ctx context.Context, upstreamName, repository, reference string, whole bool) (content *store.Content, cached bool, err error) {
	client, ok := r.upstreams[upstreamName]
	if !ok {
		return nil, false, fmt.Errorf("%w: %s", ErrUnknownUpstream, upstreamName)
	}
	key := store.Key{Upstream: upstreamName, Repository: repository, Kind: store.KindManifest}
	if strings.Contains(reference, ":") {
		key.Digest = reference
		return r.manifestByDigest(ctx, client, key, whole)
	}
	return r.manifestByTag(ctx, client, key, reference, whole)
}

func (r *Registry) manifestByDigest(ctx context.Context, client *upstream.Client, key store.Key, whole bool) (*store.Content, bool, error) {
	j, err := r.judge(ctx, key, key.Digest)
	if err != nil {
		return nil, false, err
	}
	decision := j.manifest(key.Digest, true)
	var got *manifest
	if _, known := j.seen[key.Digest]; !known && decision.Verdict != agegate.Reject {
		// Its clock starts now, also if larder has a copy: then the record was
		// lost. Its layers need the record even if it is allowed already.
		if got, err = r.find(ctx, client, key); err != nil {
			return nil, false, err
		}
		if err := r.remember(ctx, got, ""); err != nil {
			return nil, false, err
		}
		if j, err = r.judge(ctx, key, key.Digest); err != nil {
			return nil, false, err
		}
		decision = j.manifest(key.Digest, true)
	}
	if err := r.settle(ctx, j.name, key.Digest, decision); err != nil {
		return nil, false, err
	}
	return r.serveManifest(ctx, client, key, got, whole)
}

func (r *Registry) manifestByTag(ctx context.Context, client *upstream.Client, key store.Key, tag string, whole bool) (*store.Content, bool, error) {
	got, err := r.fetchManifest(ctx, client, key, tag)
	if err != nil {
		return nil, false, err
	}
	if err := r.remember(ctx, got, tag); err != nil {
		return nil, false, err
	}
	history, err := r.store.PointTag(ctx, key, tag, got.key.Digest)
	if err != nil {
		return nil, false, err
	}
	j, err := r.judge(ctx, key, history...)
	if err != nil {
		return nil, false, err
	}
	// Only the tags made for it give a manifest the age of what it describes.
	describes := aboutPattern.MatchString(tag)
	current := j.manifest(got.key.Digest, describes)
	if current.Allowed() {
		if err := r.settle(ctx, j.name, got.key.Digest, current); err != nil {
			return nil, false, err
		}
		if err := r.saveManifest(ctx, got); err != nil {
			return nil, false, err
		}
		content, err := r.reopen(ctx, got.key, whole)
		return content, false, err
	}
	for _, digest := range history[1:] {
		decision := j.manifest(digest, describes)
		if !decision.Allowed() {
			continue
		}
		older := key
		older.Digest = digest
		content, cached, err := r.serveManifest(ctx, client, older, nil, whole)
		if errors.Is(err, ErrNotFound) {
			// Removed upstream before larder had a copy.
			continue
		}
		if err != nil {
			return nil, false, err
		}
		if err := r.settle(ctx, j.name, digest, decision); err != nil {
			return nil, false, errors.Join(err, content.Close())
		}
		r.tel.Logger().InfoContext(ctx, "age gate held a tag back", "name", j.name, "tag", tag, "digest", got.key.Digest, "serving", digest,
			"caller", telemetry.Describe(ctx).Caller)
		return content, cached, nil
	}
	return nil, false, r.settle(ctx, j.name, got.key.Digest, current)
}

// manifest is one that was fetched and matches its digest.
type manifest struct {
	key       store.Key
	mediaType string
	raw       []byte
	// stored means the bytes came from the store.
	stored bool
}

// find returns a manifest by digest from the store, or else from the upstream
// without storing it: one that is refused must not outlive its removal there.
func (r *Registry) find(ctx context.Context, client *upstream.Client, key store.Key) (*manifest, error) {
	content, err := r.store.Get(ctx, key, true)
	if errors.Is(err, store.ErrNotFound) {
		return r.fetchManifest(ctx, client, key, key.Digest)
	}
	if err != nil {
		return nil, err
	}
	defer content.Close()
	raw, err := io.ReadAll(content)
	if err != nil {
		return nil, fmt.Errorf("read the stored manifest: %w", err)
	}
	return &manifest{key, content.MediaType, raw, true}, nil
}

// remember starts the clock of a manifest, unless it runs already.
func (r *Registry) remember(ctx context.Context, m *manifest, tag string) error {
	seen, err := describe(m.key.Digest, tag, m.raw)
	if err != nil {
		return err
	}
	return r.store.Remember(ctx, m.key, seen)
}

// serveManifest opens a manifest that may be served. got is the manifest if it
// was fetched already.
func (r *Registry) serveManifest(ctx context.Context, client *upstream.Client, key store.Key, got *manifest, whole bool) (content *store.Content, cached bool, err error) {
	if got == nil || got.stored {
		if content, err := r.store.Get(ctx, key, whole); !errors.Is(err, store.ErrNotFound) {
			return content, err == nil, err
		}
		if got, err = r.fetchManifest(ctx, client, key, key.Digest); err != nil {
			return nil, false, err
		}
	}
	if err := r.saveManifest(ctx, got); err != nil {
		return nil, false, err
	}
	content, err = r.reopen(ctx, key, whole)
	return content, false, err
}

func (r *Registry) saveManifest(ctx context.Context, m *manifest) error {
	return r.save(ctx, m.key, m.mediaType, int64(len(m.raw)), bytes.NewReader(m.raw))
}

// fetchManifest gets the manifest reference names and checks its digest.
func (r *Registry) fetchManifest(ctx context.Context, client *upstream.Client, key store.Key, reference string) (*manifest, error) {
	defer r.tel.Fetch(ctx, key.Upstream)()
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	resp, err := client.Get(ctx, key.Repository, "manifests", reference, manifestTypes)
	if err != nil {
		return nil, upstreamError(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return nil, upstreamError(err)
	}
	if len(raw) > maxManifest {
		return nil, fmt.Errorf("%w: the manifest is larger than %d bytes", ErrUpstream, maxManifest)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !slices.Contains(manifestTypes, mediaType) {
		return nil, fmt.Errorf("%w: unsupported manifest type %q", ErrUpstream, mediaType)
	}
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if key.Digest == "" {
		// Nothing but the upstream says what a tag points to. When it names
		// the digest too, the bytes must agree.
		key.Digest = digest
		if claimed := resp.Header.Get("Docker-Content-Digest"); strings.HasPrefix(claimed, "sha256:") {
			key.Digest = claimed
		}
	}
	if key.Digest != digest {
		return nil, r.mismatch(ctx, key, store.ErrDigestMismatch)
	}
	return &manifest{key, mediaType, raw, false}, nil
}

// mismatch counts and reports content that is not what its digest says.
func (r *Registry) mismatch(ctx context.Context, key store.Key, err error) error {
	r.tel.IntegrityFailure(ctx, telemetry.SourceUpstream)
	return fmt.Errorf("%w: %s: %w", ErrUpstream, key.Digest, err)
}

// Blob returns a blob by digest, and whether it was cached. The caller closes
// the content. The error is an *agegate.RefusedError if no manifest that names
// the blob is allowed. whole is as for store.Get.
func (r *Registry) Blob(ctx context.Context, upstreamName, repository, digest string, whole bool) (content *store.Content, cached bool, err error) {
	client, ok := r.upstreams[upstreamName]
	if !ok {
		return nil, false, fmt.Errorf("%w: %s", ErrUnknownUpstream, upstreamName)
	}
	key := store.Key{Upstream: upstreamName, Repository: repository, Kind: store.KindBlob, Digest: digest}
	j, err := r.judge(ctx, key, digest)
	if err != nil {
		return nil, false, err
	}
	if err := r.settle(ctx, j.name, digest, j.blob(digest)); err != nil {
		return nil, false, err
	}
	if content, err := r.store.Get(ctx, key, whole); !errors.Is(err, store.ErrNotFound) {
		return content, err == nil, err
	}

	if err := r.fetchBlob(ctx, client, key); err != nil {
		return nil, false, err
	}
	content, err = r.reopen(ctx, key, whole)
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
		return r.mismatch(ctx, key, err)
	}
	if se, ok := errors.AsType[*store.SourceError](err); ok {
		return upstreamError(se.Err)
	}
	return err
}

// reopen opens what was just stored. Its bytes are read with ctx, so that must
// not be the context of the fetch, which has ended.
func (r *Registry) reopen(ctx context.Context, key store.Key, whole bool) (*store.Content, error) {
	content, err := r.store.Get(ctx, key, whole)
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

// Package registry is the pull-through cache: it answers from the store, and
// on a miss fetches from the upstream, verifies the digest and stores the
// content before returning it. All servers together fetch an item once
// (fetch.go), callers get a large layer while that goes on (pending.go), and a tag whose upstream fails resolves as it last did. The age
// gate decides about every request for such content, by what the store
// remembers of the manifests it has seen; judge.go has how layers and
// signatures follow a manifest. packages.go does the same for packages, whose
// documents say when each version was published, with npm.go and pub.go for what
// differs. The package also watches the tags of the repositories in use, so that
// this memory begins at a release (watch.go), and decides which names are hosted
// and what a pushed manifest must look like (hosted.go). It knows nothing about
// serving HTTP.
package registry

import (
	"bytes"
	"cmp"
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
	// ErrNotFound means the upstream, or the hosted repository, does not have
	// the content.
	ErrNotFound = errors.New("not found")
	// ErrUpstream means the upstream failed or sent something unusable.
	ErrUpstream = errors.New("upstream failed")
)

// Registry serves the configured upstreams through one store.
type Registry struct {
	store     *store.Store
	upstreams map[string]*source
	hosted    []string
	// npm and pub are nil unless they are configured.
	npm      *npm
	pub      *pub
	freshFor time.Duration
	tel      *telemetry.Telemetry
	policy   atomic.Pointer[agegate.Policy]
	// golang is nil when larder serves no Go modules.
	golang *golang
	fetcher
}

// source is an upstream and the room for fetches from it.
type source struct {
	// Client is nil for registries of packages.
	*upstream.Client
	name  string
	slots chan struct{}
	// freshFor is how long an answer that current gave is not checked again.
	freshFor time.Duration
	// present reports whether the store has what a fetch of item would give.
	// known says that it has an older answer.
	present func(ctx context.Context, item store.Item) (present, known bool, err error)
	// download gets what lease is for and ends the lease.
	download func(ctx context.Context, lease *store.Lease, known bool) error
}

func newSlots(name string, limit int, tel *telemetry.Telemetry) chan struct{} {
	if limit == 0 {
		limit = config.DefaultMaxFetches
	}
	tel.FetchLimit(context.Background(), name, limit)
	return make(chan struct{}, limit)
}

// New returns a registry for the configured upstreams and hosted prefixes.
// modules is nil to serve no Go modules. Close it.
func New(cfg config.OCI, npm, pub config.Packages, modules *config.Go, policy agegate.Policy, st *store.Store, tel *telemetry.Telemetry) (*Registry, error) {
	r := &Registry{store: st, upstreams: map[string]*source{}, hosted: cfg.Hosted, freshFor: time.Duration(cfg.FreshFor), tel: tel, fetcher: newFetcher()}
	r.SetPolicy(policy)
	if modules != nil {
		var err error
		if r.golang, err = r.newGolang(*modules); err != nil {
			return nil, err
		}
	}
	for name, up := range cfg.Upstreams {
		client, err := upstream.New(name, up, tel)
		if err != nil {
			return nil, err
		}
		from := &source{Client: client, name: name, slots: newSlots(name, up.MaxFetches, tel), freshFor: r.freshFor, present: r.present}
		from.download = func(ctx context.Context, lease *store.Lease, known bool) error {
			return r.download(ctx, from, lease, known)
		}
		r.upstreams[name] = from
	}
	var err error
	if npm.URL != "" {
		if r.npm, err = r.newNPM(npm); err != nil {
			return nil, err
		}
	}
	if pub.URL != "" {
		if r.pub, err = r.newPub(pub); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// SetPolicy changes the rules of the age gate for requests from now on.
func (r *Registry) SetPolicy(policy agegate.Policy) { r.policy.Store(&policy) }

// Answer is content to serve and how it was found.
type Answer struct {
	*store.Content
	// Pending is set in place of Content while a layer is still being fetched.
	Pending *Pending
	// Cache is telemetry.CacheHit, CacheMiss when the upstream was asked first,
	// or CacheStale.
	Cache string
	// Stale is why the upstream could not confirm a stale tag, or nil.
	Stale error
}

// Manifest returns a manifest by tag or digest. The caller closes it. The error
// is an *agegate.RefusedError if the age gate refuses it. whole is as for
// store.Get.
func (r *Registry) Manifest(ctx context.Context, upstreamName, repository, reference string, whole bool) (*Answer, error) {
	from, ok := r.upstreams[upstreamName]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownUpstream, upstreamName)
	}
	item := store.Item{Upstream: upstreamName, Repository: repository, Kind: store.KindManifest, Reference: reference}
	answer, err := r.manifest(ctx, from, item, whole)
	// Clients choose the names, so only a repository the upstream has counts.
	// One that is denied may never have been looked up.
	refused, ok := errors.AsType[*agegate.RefusedError](err)
	if err == nil || ok && refused.Verdict == agegate.Refuse {
		if err := r.store.Use(ctx, item); err != nil && ctx.Err() == nil {
			r.tel.Logger().WarnContext(ctx, "the use of a repository was not recorded, so its tags may not be watched", "name", upstreamName+"/"+repository, "err", err)
		}
	}
	return answer, err
}

func (r *Registry) manifest(ctx context.Context, from *source, item store.Item, whole bool) (*Answer, error) {
	if item.IsTag() {
		return r.manifestByTag(ctx, from, item, whole)
	}
	return r.manifestByDigest(ctx, from, item, whole)
}

func (r *Registry) manifestByDigest(ctx context.Context, from *source, item store.Item, whole bool) (*Answer, error) {
	digest := item.Reference
	j, err := r.judge(ctx, item.Key(digest), digest)
	if err != nil {
		return nil, err
	}
	decision := j.manifest(digest, true)
	if _, known := j.seen[digest]; !known && decision.Verdict != agegate.Reject {
		// Its clock starts now, also if larder has a copy: then the record was
		// lost. Its layers need the record even if it is allowed already.
		if err := r.refresh(ctx, from, item, fetchTimeout); err != nil {
			return nil, err
		}
		if j, err = r.judge(ctx, item.Key(digest), digest); err != nil {
			return nil, err
		}
		decision = j.manifest(digest, true)
	}
	if err := r.settle(ctx, j.name, digest, decision); err != nil {
		return nil, err
	}
	return r.open(ctx, from, item, whole, fetchTimeout)
}

func (r *Registry) manifestByTag(ctx context.Context, from *source, item store.Item, whole bool) (*Answer, error) {
	key, tag := item.Key(""), item.Reference
	history, cache, stale, err := r.current(ctx, from, item)
	if err != nil {
		return nil, err
	}
	j, err := r.judge(ctx, key, history...)
	if err != nil {
		return nil, err
	}
	// Only the tags made for it give a manifest the age of what it describes.
	describes := aboutPattern.MatchString(tag)
	var missing error
	for i, digest := range history {
		decision := j.manifest(digest, describes)
		if !decision.Allowed() {
			continue
		}
		exact := item
		exact.Reference = digest
		answer, err := r.open(ctx, from, exact, whole, fetchTimeout)
		if errors.Is(err, ErrNotFound) {
			// Removed upstream before larder had a copy.
			missing = cmp.Or(missing, err)
			continue
		}
		if errors.Is(err, ErrUpstream) && ctx.Err() == nil {
			// An older image that larder has is better than none.
			missing, stale = err, cmp.Or(stale, err)
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := r.settle(ctx, j.name, digest, decision); err != nil {
			return nil, errors.Join(err, answer.Close())
		}
		if i > 0 {
			r.tel.Logger().InfoContext(ctx, "age gate held a tag back", "name", j.name, "tag", tag, "digest", history[0], "serving", digest,
				"caller", telemetry.Describe(ctx).Caller)
		}
		if cache == telemetry.CacheMiss {
			answer.Cache = cache
		}
		if stale != nil {
			answer.Cache, answer.Stale = telemetry.CacheStale, stale
		}
		return answer, nil
	}
	if errors.Is(missing, ErrUpstream) {
		return nil, missing
	}
	if err := r.settle(ctx, j.name, history[0], j.manifest(history[0], describes)); err != nil {
		return nil, err
	}
	return nil, missing
}

// current returns what the tag item names points to, the latest digest first,
// after asking the upstream if the last answer is too old. When the upstream
// fails, that answer still counts for a while, and stale says why.
func (r *Registry) current(ctx context.Context, from *source, item store.Item) (history []string, cache string, stale, err error) {
	history, age, err := r.store.Tag(ctx, item)
	if err != nil {
		return nil, "", nil, err
	}
	cache = telemetry.CacheHit
	if len(history) == 0 || age >= from.freshFor {
		cache = telemetry.CacheMiss
		usable, patience := len(history) > 0 && age < config.MaxStale, fetchTimeout
		if usable {
			patience = stalePatience
		}
		if err := r.refresh(ctx, from, item, patience); err != nil {
			if !usable || ctx.Err() != nil || !errors.Is(err, ErrUpstream) {
				return nil, "", nil, err
			}
			stale = err
		} else if history, _, err = r.store.Tag(ctx, item); err != nil {
			return nil, "", nil, err
		}
	}
	if len(history) == 0 {
		return nil, "", nil, fmt.Errorf("%w: the tag %s was removed from it", store.ErrDatabase, item.Reference)
	}
	return history, cache, stale, nil
}

// Blob returns a blob by digest. The caller closes it. The error is an
// *agegate.RefusedError if no manifest that names the blob is allowed. whole is
// as for store.Get. A blob that is not fetched within a few seconds is Pending.
func (r *Registry) Blob(ctx context.Context, upstreamName, repository, digest string, whole bool) (*Answer, error) {
	from, ok := r.upstreams[upstreamName]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownUpstream, upstreamName)
	}
	item := store.Item{Upstream: upstreamName, Repository: repository, Kind: store.KindBlob, Reference: digest}
	j, err := r.judge(ctx, item.Key(digest), digest)
	if err != nil {
		return nil, err
	}
	if err := r.settle(ctx, j.name, digest, j.blob(digest)); err != nil {
		return nil, err
	}
	answer, err := r.open(ctx, from, item, whole, layerPatience)
	if errors.Is(err, errPatience) && ctx.Err() == nil {
		return &Answer{Pending: r.follow(ctx, from, item), Cache: telemetry.CacheMiss}, nil
	}
	return answer, err
}

// open returns content by digest that may be served, and fetches it if the
// store has no copy. The error is errPatience if that takes longer than patience.
func (r *Registry) open(ctx context.Context, from *source, item store.Item, whole bool, patience time.Duration) (*Answer, error) {
	key := item.Key(item.Reference)
	content, err := r.store.Get(ctx, key, whole)
	if err == nil {
		return &Answer{Content: content, Cache: telemetry.CacheHit}, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err := r.refresh(ctx, from, item, patience); err != nil {
		return nil, err
	}
	if content, err = r.fetched(ctx, key, whole); err != nil {
		return nil, err
	}
	return &Answer{Content: content, Cache: telemetry.CacheMiss}, nil
}

// fetched opens what a fetch has just stored. Its bytes are read with ctx,
// since the context of the fetch has ended.
func (r *Registry) fetched(ctx context.Context, key store.Key, whole bool) (*store.Content, error) {
	content, err := r.store.Get(ctx, key, whole)
	if errors.Is(err, store.ErrNotFound) {
		// Evicted at once, or the same bytes were stored for another repository
		// and someone removed that object. Get has forgotten it, so the next
		// try works.
		return nil, fmt.Errorf("%w: %s was removed from it", store.ErrBucket, key.Digest)
	}
	return content, err
}

// present reports whether the store has what a fetch of item would give.
// known says that it has an older answer for a tag.
func (r *Registry) present(ctx context.Context, item store.Item) (present, known bool, err error) {
	if item.IsTag() {
		history, age, err := r.store.Tag(ctx, item)
		return len(history) > 0 && age < r.freshFor, len(history) > 0, err
	}
	key := item.Key(item.Reference)
	seen := true
	if item.Kind == store.KindManifest {
		j, err := r.judge(ctx, key, key.Digest)
		if err != nil {
			return false, false, err
		}
		if _, seen = j.seen[key.Digest]; seen && !j.manifest(key.Digest, true).Allowed() {
			// Refused content is not stored.
			return true, false, nil
		}
	}
	content, err := r.store.Get(ctx, key, !seen)
	if errors.Is(err, store.ErrNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer content.Close()
	if !seen {
		raw, err := io.ReadAll(content)
		if err != nil {
			return false, false, fmt.Errorf("read the stored manifest: %w", err)
		}
		if err := r.remember(ctx, key, "", raw); err != nil {
			return false, false, err
		}
	}
	return true, false, nil
}

// remember starts the clock of a manifest, unless it runs already.
func (r *Registry) remember(ctx context.Context, key store.Key, tag string, raw []byte) error {
	seen, err := describe(key.Digest, tag, raw)
	if err != nil {
		return err
	}
	return r.store.Remember(ctx, key, seen)
}

// download gets what lease is for from the upstream and ends the lease. known
// is what present returned.
func (r *Registry) download(ctx context.Context, from *source, lease *store.Lease, known bool) error {
	item := lease.Item
	if known {
		digest, err := from.Digest(ctx, item.Repository, item.Reference, manifestTypes)
		if err != nil {
			return upstreamError(err)
		}
		if digestPattern.MatchString(digest) {
			j, _, err := r.appraise(ctx, from, item, digest)
			if err != nil {
				return err
			}
			if _, seen := j.seen[digest]; seen {
				return lease.Confirm(ctx, digest)
			}
		}
	}
	if item.Kind == store.KindManifest {
		return r.downloadManifest(ctx, from, lease)
	}
	resp, err := from.Get(ctx, item.Repository, "blobs", item.Reference, nil)
	if err != nil {
		return upstreamError(err)
	}
	defer resp.Body.Close()
	return r.save(ctx, lease, item.Reference, "application/octet-stream", resp.ContentLength, resp.Body)
}

// downloadManifest records the manifest lease is for. It stores it only if it
// may be served: one that is refused must not outlive its removal upstream.
func (r *Registry) downloadManifest(ctx context.Context, from *source, lease *store.Lease) error {
	item := lease.Item
	resp, err := from.Get(ctx, item.Repository, "manifests", item.Reference, manifestTypes)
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
	sum := sha256.Sum256(raw)
	digest, tag, want := "sha256:"+hex.EncodeToString(sum[:]), "", item.Reference
	if item.IsTag() {
		// Nothing but the upstream says what a tag points to. When it names
		// the digest too, the bytes must agree.
		tag, want = item.Reference, digest
		if claimed := resp.Header.Get("Docker-Content-Digest"); strings.HasPrefix(claimed, "sha256:") {
			want = claimed
		}
	}
	if digest != want {
		return r.mismatch(ctx, want, store.ErrDigestMismatch)
	}
	key := item.Key(digest)
	if err := r.remember(ctx, key, tag, raw); err != nil {
		return err
	}
	_, allowed, err := r.appraise(ctx, from, item, digest)
	if err != nil {
		return err
	}
	if allowed {
		return r.save(ctx, lease, digest, mediaType, int64(len(raw)), bytes.NewReader(raw))
	}
	return lease.Confirm(ctx, digest)
}

// mismatch counts and reports content that is not what its digest says.
func (r *Registry) mismatch(ctx context.Context, digest string, err error) error {
	r.tel.IntegrityFailure(ctx, telemetry.SourceUpstream)
	return fmt.Errorf("%w: %s: %w", ErrUpstream, digest, err)
}

// save verifies and stores what an upstream sent.
func (r *Registry) save(ctx context.Context, lease *store.Lease, digest, mediaType string, size int64, body io.Reader) error {
	return r.saved(ctx, digest, lease.Save(ctx, digest, mediaType, size, body))
}

// saved tells an upstream's failures from the store's in the result of a save.
func (r *Registry) saved(ctx context.Context, digest string, err error) error {
	if errors.Is(err, store.ErrDigestMismatch) {
		return r.mismatch(ctx, digest, err)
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

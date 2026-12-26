package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/upstream"
)

// ErrPrivate means the configuration keeps the name from every upstream.
var ErrPrivate = errors.New("the name is private and larder does not have it")

const (
	// maxPackument is far more than the largest package documents, which have
	// tens of megabytes.
	maxPackument = 128 << 20
	// documentTag is the store's tag for the document of a package. The tags
	// next to it are checksums (sha512-...), which point to the digest of a
	// tarball, and file names (*.tgz), which point to a release.
	documentTag = "document"
)

// npm is the npm registry.
type npm struct {
	source
	client *upstream.NPM
	cfg    config.NPM
	// parsing has room for the documents parsed at once, each of which can
	// take a few hundred megabytes.
	parsing chan struct{}
}

func newNPM(cfg config.NPM, tel *telemetry.Telemetry) (*npm, error) {
	client, err := upstream.NewNPM(config.NPMName, cfg.URL, tel)
	if err != nil {
		return nil, err
	}
	return &npm{
		source: source{name: config.NPMName, slots: newSlots(config.NPMName, cfg.MaxFetches, tel)},
		client: client, cfg: cfg, parsing: make(chan struct{}, runtime.GOMAXPROCS(0)),
	}, nil
}

// Document is a JSON answer about a package.
type Document struct {
	Body []byte
	// Cache and Stale are as in Answer.
	Cache string
	Stale error
}

// gated is a package document and what the age gate says of each version.
type gated struct {
	*packument
	decisions map[string]agegate.Decision
	cache     string
	stale     error
	leave     func()
}

func (g *gated) answer(body []byte) *Document {
	return &Document{Body: body, Cache: g.cache, Stale: g.stale}
}

// Package returns the document of a package without the versions the age gate
// refuses, in the full or the short format. The error is an
// *agegate.RefusedError if it refuses all of them.
func (r *Registry) Package(ctx context.Context, name string, abbreviated bool) (*Document, error) {
	return r.listing(ctx, name, func(kept *packument) ([]byte, error) { return kept.encode(abbreviated) })
}

// PackageTags returns the tags of a package as Package has them.
func (r *Registry) PackageTags(ctx context.Context, name string) (*Document, error) {
	return r.listing(ctx, name, func(kept *packument) ([]byte, error) { return encodeJSON(kept.tags) })
}

func (r *Registry) listing(ctx context.Context, name string, encode func(*packument) ([]byte, error)) (*Document, error) {
	if err := r.checkPackage(name); err != nil {
		return nil, err
	}
	g, err := r.gated(ctx, name)
	if err != nil {
		return nil, err
	}
	defer g.leave()
	kept := g.keep(g.decisions)
	if len(kept.versions) == 0 {
		version := g.tags.text("latest")
		if g.versions[version] == nil {
			version = g.highest()
		}
		return nil, r.settle(ctx, name, version, g.decisions[version])
	}
	if held := len(g.versions) - len(kept.versions); held > 0 {
		r.tel.Logger().InfoContext(ctx, "age gate held versions back", "protocol", agegate.NPM, "name", name, "versions", held,
			"latest", g.tags.text("latest"), "serving", kept.tags.text("latest"), "caller", telemetry.Describe(ctx).Caller)
	}
	r.tel.AgeGateDecision(ctx, agegate.NPM, string(agegate.Accept), r.policy.Load().Mode)
	body, err := encode(kept)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUpstream, err)
	}
	return g.answer(body), nil
}

// PackageVersion returns the document of one version, by its number or a tag.
func (r *Registry) PackageVersion(ctx context.Context, name, reference string) (*Document, error) {
	if err := r.checkPackage(name); err != nil {
		return nil, err
	}
	g, err := r.gated(ctx, name)
	if err != nil {
		return nil, err
	}
	defer g.leave()
	version := reference
	if g.versions[version] == nil {
		if version = g.keep(g.decisions).tags.text(reference); version == "" {
			// Dropped because its version is refused, if there is one.
			version = g.tags.text(reference)
		}
	}
	raw := g.versions[version]
	if raw == nil {
		return nil, fmt.Errorf("%w: the package has no version %s", ErrNotFound, reference)
	}
	if err := r.settle(ctx, name, version, g.decisions[version]); err != nil {
		return nil, err
	}
	return g.answer(raw), nil
}

// Tarball returns a file of a package. The caller closes it. whole is as for
// store.Get.
//
// Once a version has reached its age, the store remembers that under the name
// of its file. It is then served without the package document, also after the
// registry removed it.
func (r *Registry) Tarball(ctx context.Context, name, file string, whole bool) (*Answer, error) {
	if err := r.checkPackage(name); err != nil {
		return nil, err
	}
	record := store.Item{Upstream: config.NPMName, Repository: name, Kind: store.KindBlob, Reference: file}
	history, _, err := r.store.Tag(ctx, record)
	if err != nil {
		return nil, err
	}
	if len(history) > 0 {
		known, err := parseRelease(history[0])
		if err != nil {
			return nil, err
		}
		now, err := r.store.Now(ctx)
		if err != nil {
			return nil, err
		}
		d := r.policy.Load().Decide(now, agegate.Item{Protocol: agegate.NPM, Name: name, Version: known.version, Released: known.published})
		if err := r.settle(ctx, name, known.version, d); err != nil {
			return nil, err
		}
		return r.tarball(ctx, name, file, known.integrity, whole)
	}

	found, decision, cache, stale, err := r.release(ctx, name, file)
	if err != nil {
		return nil, err
	}
	if err := r.settle(ctx, name, found.version, decision); err != nil {
		return nil, err
	}
	answer, err := r.tarball(ctx, name, file, found.integrity, whole)
	if err != nil {
		return nil, err
	}
	if cache != telemetry.CacheHit {
		answer.Cache, answer.Stale = cache, stale
	}
	// Not for one that only an exception or observe mode lets through.
	if decision.Verdict == agegate.Accept {
		if err := r.store.Point(ctx, record, found.String()); err != nil {
			return nil, errors.Join(err, answer.Close())
		}
	}
	return answer, nil
}

// release finds the version whose tarball is called file in the document.
func (r *Registry) release(ctx context.Context, name, file string) (found release, d agegate.Decision, cache string, stale, err error) {
	g, err := r.gated(ctx, name)
	if err != nil {
		return found, d, "", nil, err
	}
	defer g.leave()
	version := g.versionOf(file, g.decisions)
	if version == "" {
		return found, d, "", nil, fmt.Errorf("%w: no version of the package has the file %s", ErrNotFound, file)
	}
	found, d = release{version: version, integrity: g.integrity(version), published: g.published(version)}, g.decisions[version]
	if found.integrity == "" && d.Allowed() {
		return found, d, "", nil, fmt.Errorf("%w: version %s has no checksum larder can verify", ErrUpstream, version)
	}
	return found, d, g.cache, g.stale, nil
}

// release is what the store remembers of a version that reached its age.
type release struct {
	version, integrity string
	published          time.Time
}

func (r release) String() string {
	return r.published.UTC().Format(time.RFC3339Nano) + " " + r.integrity + " " + r.version
}

func parseRelease(text string) (release, error) {
	parts := strings.SplitN(text, " ", 3)
	if len(parts) == 3 {
		if at, err := time.Parse(time.RFC3339Nano, parts[0]); err == nil {
			return release{version: parts[2], integrity: parts[1], published: at}, nil
		}
	}
	return release{}, fmt.Errorf("the record of a package is not readable: %q", text)
}

// checkPackage must come before anything that could ask the registry.
func (r *Registry) checkPackage(name string) error {
	if r.npm == nil {
		return fmt.Errorf("%w: npm.url is not set", ErrUnknownUpstream)
	}
	if r.npm.cfg.IsPrivate(name) {
		return ErrPrivate
	}
	return nil
}

// gated returns the document of a package with the decisions about its
// versions. It waits until there is room for the document in memory; call
// leave once it is no longer needed.
func (r *Registry) gated(ctx context.Context, name string) (_ *gated, err error) {
	g := &gated{decisions: map[string]agegate.Decision{}}
	content, confirmed, err := r.document(ctx, name, g)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	// Only now, so a slow registry does not keep others from what is stored.
	select {
	case r.npm.parsing <- struct{}{}:
		g.leave = func() { <-r.npm.parsing }
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() {
		if err != nil {
			g.leave()
		}
	}()
	raw, err := io.ReadAll(content)
	if err != nil {
		return nil, fmt.Errorf("read the stored document: %w", err)
	}
	if g.packument, err = parsePackument(raw); err != nil {
		return nil, err
	}
	if len(g.versions) == 0 {
		return nil, fmt.Errorf("%w: the package was removed", ErrNotFound)
	}
	now, err := r.store.Now(ctx)
	if err != nil {
		return nil, err
	}
	policy := r.policy.Load()
	for version := range g.versions {
		g.decisions[version] = policy.Decide(now, agegate.Item{
			Protocol: agegate.NPM, Name: name, Version: version, Released: g.published(version), Confirmed: confirmed,
		})
	}
	return g, nil
}

// document opens the document of a package as the registry sent it, says when
// the registry last did, and notes in g how it was found. An older one is good
// enough while the registry fails, as for the tag of an image.
func (r *Registry) document(ctx context.Context, name string, g *gated) (content *store.Content, confirmed time.Time, err error) {
	g.cache = telemetry.CacheHit
	item := store.Item{Upstream: config.NPMName, Repository: name, Kind: store.KindManifest, Reference: documentTag}
	from := r.npm.source
	from.present = func(ctx context.Context, item store.Item) (present, known bool, err error) {
		content, age, err := r.latest(ctx, item, false)
		if errors.Is(err, store.ErrNotFound) {
			return false, false, nil
		}
		if err != nil {
			return false, false, err
		}
		return age < time.Duration(r.npm.cfg.FreshFor), true, content.Close()
	}
	from.download = func(ctx context.Context, lease *store.Lease, _ bool) error { return r.downloadDocument(ctx, lease) }

	// Before the document's age is asked for, so confirmed is never too late.
	now, err := r.store.Now(ctx)
	if err != nil {
		return nil, confirmed, err
	}
	content, age, err := r.latest(ctx, item, true)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, confirmed, err
	}
	if content == nil || age >= time.Duration(r.npm.cfg.FreshFor) {
		g.cache = telemetry.CacheMiss
		usable, patience := content != nil && age < config.MaxStale, fetchTimeout
		if usable {
			patience = stalePatience
		}
		if content != nil {
			// It would hold a download slot during the fetch.
			_ = content.Close()
		}
		err := r.refresh(ctx, &from, item, patience)
		if err != nil && (!usable || ctx.Err() != nil || !errors.Is(err, ErrUpstream)) {
			return nil, confirmed, err
		}
		if err != nil {
			g.cache, g.stale = telemetry.CacheStale, err
		}
		if now, err = r.store.Now(ctx); err != nil {
			return nil, confirmed, err
		}
		if content, age, err = r.latest(ctx, item, true); errors.Is(err, store.ErrNotFound) {
			return nil, confirmed, fmt.Errorf("%w: the document of %s was removed from it", store.ErrBucket, name)
		} else if err != nil {
			return nil, confirmed, err
		}
	}
	return content, now.Add(-age), nil
}

// latest opens what the tag item names points to, and says how long ago the
// registry confirmed that. The caller closes it. whole is as for store.Get.
func (r *Registry) latest(ctx context.Context, item store.Item, whole bool) (*store.Content, time.Duration, error) {
	history, age, err := r.store.Tag(ctx, item)
	if err != nil {
		return nil, 0, err
	}
	if len(history) == 0 {
		return nil, 0, store.ErrNotFound
	}
	content, err := r.store.Get(ctx, item.Key(history[0]), whole)
	return content, age, err
}

// downloadDocument stores the document of a package, unless it is the one the
// store has.
//
// ponytail: asks for all of it each time. Keep its ETag and send that along
// if the traffic ever matters.
func (r *Registry) downloadDocument(ctx context.Context, lease *store.Lease) error {
	name := lease.Item.Repository
	body, err := r.npm.client.Document(ctx, name)
	if err != nil {
		return upstreamError(err)
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, maxPackument+1))
	if err != nil {
		return upstreamError(err)
	}
	if len(raw) > maxPackument {
		return fmt.Errorf("%w: the package document is larger than %d bytes", ErrUpstream, maxPackument)
	}
	p, err := parsePackument(raw)
	if err != nil {
		return upstreamError(err)
	}
	if got := p.all.text("name"); got != name {
		return fmt.Errorf("%w: it sent the document of %q for %q", ErrUpstream, got, name)
	}
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	content, err := r.store.Get(ctx, lease.Item.Key(digest), false)
	if err == nil {
		_ = content.Close()
		return lease.Confirm(ctx, digest)
	}
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return r.save(ctx, lease, digest, "application/json", int64(len(raw)), bytes.NewReader(raw))
}

// tarball returns a tarball that may be served, by its checksum.
func (r *Registry) tarball(ctx context.Context, name, file, integrity string, whole bool) (*Answer, error) {
	item := store.Item{Upstream: config.NPMName, Repository: name, Kind: store.KindBlob, Reference: integrity}
	content, _, err := r.latest(ctx, item, whole)
	if err == nil {
		return &Answer{Content: content, Cache: telemetry.CacheHit}, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	from := r.npm.source
	from.present = func(ctx context.Context, item store.Item) (present, known bool, err error) {
		content, _, err := r.latest(ctx, item, false)
		if errors.Is(err, store.ErrNotFound) {
			return false, false, nil
		}
		if err != nil {
			return false, false, err
		}
		return true, false, content.Close()
	}
	from.download = func(ctx context.Context, lease *store.Lease, _ bool) error {
		hash, matches, err := checker(integrity)
		if err != nil {
			return err
		}
		resp, err := r.npm.client.Tarball(ctx, name, file)
		if err != nil {
			return upstreamError(err)
		}
		defer resp.Body.Close()
		return r.saved(ctx, integrity, lease.SaveTag(ctx, "application/octet-stream", resp.ContentLength, io.TeeReader(resp.Body, hash), func() error {
			if !matches() {
				return store.ErrDigestMismatch
			}
			return nil
		}))
	}
	if err := r.refresh(ctx, &from, item, fetchTimeout); err != nil {
		return nil, err
	}
	if content, _, err = r.latest(ctx, item, whole); errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s was removed from it", store.ErrBucket, file)
	} else if err != nil {
		return nil, err
	}
	return &Answer{Content: content, Cache: telemetry.CacheMiss}, nil
}

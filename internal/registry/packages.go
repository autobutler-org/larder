package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// ErrPrivate means the configuration keeps the name from every upstream.
var ErrPrivate = errors.New("the name is private and larder does not have it")

// documentTag is the store's tag for the document that lists the versions of a
// package. The tags next to it are checksums (sha512-...), which point to the
// digest of a file, and names of files, which point to a release.
const documentTag = "document"

// packages is what the registries of packages, npm and pub, have in common:
// documents that change, and files that do not. A document says when each
// version was published and what checksum its file has.
type packages struct {
	source
	protocol  string
	freshFor  time.Duration
	isPrivate func(name string) bool
	// document requests a document, by the store's tag for it, and checks that
	// it is one of that package.
	document func(ctx context.Context, name, tag string) ([]byte, error)
	// release finds the version a file belongs to in the package's document.
	// Its error is for a file that cannot be served whatever its age.
	release func(ctx context.Context, name, file string) (found release, d agegate.Decision, cache string, stale, err error)
	// file requests a file.
	file func(ctx context.Context, name, file string) (*http.Response, error)
}

func (r *Registry) newPackages(protocol, name string, cfg config.Packages) packages {
	return packages{
		source:   source{name: name, slots: newSlots(name, cfg.MaxFetches, r.tel)},
		protocol: protocol, freshFor: time.Duration(cfg.FreshFor), isPrivate: cfg.IsPrivate,
	}
}

func (p *packages) check(name string) error {
	if p.isPrivate(name) {
		return ErrPrivate
	}
	return nil
}

// readDocument reads what a registry sent and closes it.
func readDocument(body io.ReadCloser, limit int64) ([]byte, error) {
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err == nil && int64(len(raw)) > limit {
		err = fmt.Errorf("the package document is larger than %d bytes", limit)
	}
	return raw, err
}

// about returns an error unless a document says that it is about name.
func about(document fields, name string) error {
	if got := document.text("name"); got != name {
		return fmt.Errorf("it sent the document of %q for %q", got, name)
	}
	return nil
}

// heldBack logs that a document was served without some of its versions.
func (r *Registry) heldBack(ctx context.Context, protocol, name string, versions int, latest, serving string) {
	r.tel.Logger().InfoContext(ctx, "age gate held versions back", "protocol", protocol, "name", name, "versions", versions,
		"latest", latest, "serving", serving, "caller", telemetry.Describe(ctx).Caller)
}

// Document is a JSON answer about a package.
type Document struct {
	Body []byte
	// Cache and Stale are as in Answer.
	Cache string
	Stale error
}

// packageFile returns a file of a package. The caller closes it. whole is as
// for store.Get.
//
// Once a version has reached its age, the store remembers that under the name
// of its file. It is then served without the package document, also after the
// registry removed it.
func (r *Registry) packageFile(ctx context.Context, from *packages, name, file string, whole bool) (*Answer, error) {
	record := store.Item{Upstream: from.name, Repository: name, Kind: store.KindBlob, Reference: file}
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
		d := r.policy.Load().Decide(now, agegate.Item{Protocol: from.protocol, Name: name, Version: known.version, Released: known.published})
		if err := r.settle(ctx, name, known.version, d); err != nil {
			return nil, err
		}
		return r.checkedFile(ctx, from, name, file, known.integrity, whole)
	}

	found, decision, cache, stale, err := from.release(ctx, name, file)
	if err != nil {
		return nil, err
	}
	if err := r.settle(ctx, name, found.version, decision); err != nil {
		return nil, err
	}
	answer, err := r.checkedFile(ctx, from, name, file, found.integrity, whole)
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

// described is a document of a package as the registry sent it.
type described struct {
	*store.Content
	// confirmed is when the registry last did.
	confirmed time.Time
	// cache and stale are as in Answer.
	cache string
	stale error
}

// document opens a document of a package. An older one is good enough while
// the registry fails, as for the tag of an image.
func (r *Registry) document(ctx context.Context, p *packages, name, tag string) (*described, error) {
	d := &described{cache: telemetry.CacheHit}
	item := store.Item{Upstream: p.name, Repository: name, Kind: store.KindManifest, Reference: tag}
	from := p.source
	from.present = func(ctx context.Context, item store.Item) (present, known bool, err error) {
		content, age, err := r.latest(ctx, item, false)
		if errors.Is(err, store.ErrNotFound) {
			return false, false, nil
		}
		if err != nil {
			return false, false, err
		}
		return age < p.freshFor, true, content.Close()
	}
	from.download = func(ctx context.Context, lease *store.Lease, _ bool) error { return r.downloadDocument(ctx, p, lease) }

	// Before the document's age is asked for, so confirmed is never too late.
	now, err := r.store.Now(ctx)
	if err != nil {
		return nil, err
	}
	content, age, err := r.latest(ctx, item, true)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if content == nil || age >= p.freshFor {
		d.cache = telemetry.CacheMiss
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
			return nil, err
		}
		if err != nil {
			d.cache, d.stale = telemetry.CacheStale, err
		}
		if now, err = r.store.Now(ctx); err != nil {
			return nil, err
		}
		if content, age, err = r.latest(ctx, item, true); errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: the document of %s was removed from it", store.ErrBucket, name)
		} else if err != nil {
			return nil, err
		}
	}
	d.Content, d.confirmed = content, now.Add(-age)
	return d, nil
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
func (r *Registry) downloadDocument(ctx context.Context, p *packages, lease *store.Lease) error {
	raw, err := p.document(ctx, lease.Item.Repository, lease.Item.Reference)
	if err != nil {
		return upstreamError(err)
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

// checkedFile returns a file that may be served, by its checksum.
func (r *Registry) checkedFile(ctx context.Context, p *packages, name, file, integrity string, whole bool) (*Answer, error) {
	item := store.Item{Upstream: p.name, Repository: name, Kind: store.KindBlob, Reference: integrity}
	content, _, err := r.latest(ctx, item, whole)
	if err == nil {
		return &Answer{Content: content, Cache: telemetry.CacheHit}, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	from := p.source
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
		resp, err := p.file(ctx, name, file)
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

package registry

import (
	"context"
	"fmt"
	"io"
	"runtime"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/upstream"
)

const (
	// maxPackument is far more than the largest package documents, which have
	// tens of megabytes.
	maxPackument = 128 << 20
)

// npm is the npm registry.
type npm struct {
	packages
	client *upstream.NPM
	// parsing has room for the documents parsed at once, each of which can
	// take a few hundred megabytes.
	parsing chan struct{}
}

func (r *Registry) newNPM(cfg config.Packages) (*npm, error) {
	client, err := upstream.NewNPM(config.NPMName, cfg.URL, r.tel)
	if err != nil {
		return nil, err
	}
	n := &npm{
		packages: r.newPackages(agegate.NPM, config.NPMName, cfg),
		client:   client, parsing: make(chan struct{}, runtime.GOMAXPROCS(0)),
	}
	n.document = func(ctx context.Context, name, _ string) ([]byte, error) {
		body, err := client.Document(ctx, name)
		if err != nil {
			return nil, err
		}
		raw, err := readDocument(body, maxPackument)
		if err != nil {
			return nil, err
		}
		p, err := parsePackument(raw)
		if err != nil {
			return nil, err
		}
		return raw, about(p.all, name)
	}
	n.release, n.file = r.npmRelease, client.Tarball
	return n, nil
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
	if err := r.npmPackage(name); err != nil {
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
		r.heldBack(ctx, agegate.NPM, name, held, g.tags.text("latest"), kept.tags.text("latest"))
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
	if err := r.npmPackage(name); err != nil {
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

// npmRelease finds the version whose tarball is called file in the document.
func (r *Registry) npmRelease(ctx context.Context, name, file string) (found release, d agegate.Decision, cache string, stale, err error) {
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

// Tarball returns a file of a package. The caller closes it. whole is as for
// store.Get.
func (r *Registry) Tarball(ctx context.Context, name, file string, whole bool) (*Answer, error) {
	if err := r.npmPackage(name); err != nil {
		return nil, err
	}
	return r.packageFile(ctx, &r.npm.packages, name, file, whole)
}

// npmPackage must come before anything that could ask the registry.
func (r *Registry) npmPackage(name string) error {
	if r.npm == nil {
		return fmt.Errorf("%w: npm.url is not set", ErrUnknownUpstream)
	}
	return r.npm.check(name)
}

// gated returns the document of a package with the decisions about its
// versions. It waits until there is room for the document in memory; call
// leave once it is no longer needed.
func (r *Registry) gated(ctx context.Context, name string) (_ *gated, err error) {
	g := &gated{decisions: map[string]agegate.Decision{}}
	found, err := r.document(ctx, &r.npm.packages, name, documentTag)
	if err != nil {
		return nil, err
	}
	defer found.Close()
	g.cache, g.stale = found.cache, found.stale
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
	raw, err := io.ReadAll(found)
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
			Protocol: agegate.NPM, Name: name, Version: version, Released: g.published(version), Confirmed: found.confirmed,
		})
	}
	return g, nil
}

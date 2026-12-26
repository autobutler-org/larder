package registry

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/upstream"
	"golang.org/x/mod/semver"
)

const (
	// maxListing is far more than the largest listings on pub.dev, which have
	// less than a megabyte.
	maxListing = 16 << 20
	// advisoriesTag is the store's tag for the advisories of a package. No
	// version, which is what files go by, has such a name.
	advisoriesTag = "advisories"
)

// pub is pub.dev, or a registry like it.
type pub struct{ packages }

func (r *Registry) newPub(cfg config.Packages) (*pub, error) {
	client, err := upstream.NewPub(config.PubName, cfg.URL, r.tel)
	if err != nil {
		return nil, err
	}
	p := &pub{r.newPackages(agegate.Pub, config.PubName, cfg)}
	p.document = func(ctx context.Context, name, tag string) ([]byte, error) {
		request := client.Listing
		if tag == advisoriesTag {
			request = client.Advisories
		}
		body, err := request(ctx, name)
		if err != nil {
			return nil, err
		}
		raw, err := readDocument(body, maxListing)
		if err != nil {
			return nil, err
		}
		if tag == advisoriesTag {
			if !json.Valid(raw) {
				return nil, errors.New("the advisories are not JSON")
			}
			return raw, nil
		}
		l, err := parseListing(raw)
		if err != nil {
			return nil, err
		}
		return raw, about(l.all, name)
	}
	p.release, p.file = r.pubRelease, client.Archive
	return p, nil
}

// listing is what a registry says about a package: its versions, each with
// its pubspec, its checksum and when it was published.
type listing struct {
	all      fields
	versions []fields
	// decisions are what the age gate says of versions, in the same order.
	decisions []agegate.Decision
	*described
}

func parseListing(raw []byte) (*listing, error) {
	var l listing
	if err := json.Unmarshal(raw, &l.all); err != nil || l.all == nil {
		return nil, errors.New("the listing is not a JSON object")
	}
	if err := json.Unmarshal(l.all["versions"], &l.versions); err != nil {
		return nil, errors.New("versions in the listing is not a list of objects")
	}
	return &l, nil
}

// highest returns the best of some versions for latest: one that is not
// retracted before one that is, then a stable one before a preview, then the
// highest.
func highest(versions []fields) fields {
	return slices.MaxFunc(versions, func(a, b fields) int {
		rank := func(f fields) int {
			rank := 0
			if string(f["retracted"]) != "true" {
				rank += 2
			}
			if semver.Prerelease("v"+f.text("version")) == "" {
				rank++
			}
			return rank
		}
		return cmp.Or(cmp.Compare(rank(a), rank(b)), comparePub(a.text("version"), b.text("version")))
	})
}

// comparePub orders versions like semver.Compare, but 1.0.0+2 comes after
// 1.0.0+1 and that after 1.0.0.
func comparePub(a, b string) int {
	_, buildA, hasA := strings.Cut(a, "+")
	_, buildB, hasB := strings.Cut(b, "+")
	if order := semver.Compare("v"+a, "v"+b); order != 0 || !hasA && !hasB {
		return order
	}
	if hasA != hasB {
		return cmp.Compare(len(buildA), len(buildB))
	}
	// The parts of a build are ordered like those of a preview.
	return semver.Compare("v0.0.0-"+buildA, "v0.0.0-"+buildB)
}

// pubPackage must come before anything that could ask the registry.
func (r *Registry) pubPackage(name string) error {
	if r.pub == nil {
		return fmt.Errorf("%w: pub.url is not set", ErrUnknownUpstream)
	}
	return r.pub.check(name)
}

// listed returns the listing of a package with the decisions about its
// versions.
//
// ponytail: any number of listings is parsed at once. Limit that as npm does if
// memory gets tight; pub.dev's are a hundredth of the size of npm's.
func (r *Registry) listed(ctx context.Context, name string) (*listing, error) {
	found, err := r.document(ctx, &r.pub.packages, name, documentTag)
	if err != nil {
		return nil, err
	}
	defer found.Close()
	raw, err := io.ReadAll(found)
	if err != nil {
		return nil, fmt.Errorf("read the stored listing: %w", err)
	}
	l, err := parseListing(raw)
	if err != nil {
		return nil, err
	}
	if len(l.versions) == 0 {
		return nil, fmt.Errorf("%w: the package has no versions", ErrNotFound)
	}
	now, err := r.store.Now(ctx)
	if err != nil {
		return nil, err
	}
	policy := r.policy.Load()
	for _, version := range l.versions {
		// Zero if the listing does not say.
		published, _ := time.Parse(time.RFC3339, version.text("published"))
		l.decisions = append(l.decisions, policy.Decide(now, agegate.Item{
			Protocol: agegate.Pub, Name: name, Version: version.text("version"), Released: published, Confirmed: found.confirmed,
		}))
	}
	l.described = found
	return l, nil
}

// PubPackage returns the listing of a package without the versions the age
// gate refuses. Its archives are at addresses that start with archives and go
// on with the name of the file. The error is an *agegate.RefusedError if the age
// gate refuses all versions.
func (r *Registry) PubPackage(ctx context.Context, name, archives string) (*Document, error) {
	if err := r.pubPackage(name); err != nil {
		return nil, err
	}
	l, err := r.listed(ctx, name)
	if err != nil {
		return nil, err
	}
	var kept []fields
	for i, version := range l.versions {
		if l.decisions[i].Allowed() {
			version["archive_url"], _ = json.Marshal(archives + name + "-" + url.QueryEscape(version.text("version")) + ".tar.gz")
			kept = append(kept, version)
		}
	}
	if len(kept) == 0 {
		best := highest(l.versions).text("version")
		i := slices.IndexFunc(l.decisions, func(d agegate.Decision) bool { return d.Version == best })
		return nil, r.settle(ctx, name, best, l.decisions[i])
	}
	was := l.all.object("latest").text("version")
	latest := highest(kept)
	if i := slices.IndexFunc(kept, func(version fields) bool { return version.text("version") == was }); i >= 0 {
		latest = kept[i]
	}
	if held := len(l.versions) - len(kept); held > 0 {
		r.heldBack(ctx, agegate.Pub, name, held, was, latest.text("version"))
	}
	r.tel.AgeGateDecision(ctx, agegate.Pub, string(agegate.Accept), r.policy.Load().Mode)
	out := make(map[string]any, len(l.all))
	for key, value := range l.all {
		out[key] = value
	}
	out["versions"], out["latest"] = kept, latest
	body, err := encodeJSON(out)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUpstream, err)
	}
	return &Document{Body: body, Cache: l.cache, Stale: l.stale}, nil
}

// PubAdvisories returns the advisories about a package as the registry sent
// them.
func (r *Registry) PubAdvisories(ctx context.Context, name string) (*Document, error) {
	if err := r.pubPackage(name); err != nil {
		return nil, err
	}
	found, err := r.document(ctx, &r.pub.packages, name, advisoriesTag)
	if err != nil {
		return nil, err
	}
	defer found.Close()
	raw, err := io.ReadAll(found)
	if err != nil {
		return nil, fmt.Errorf("read the stored advisories: %w", err)
	}
	return &Document{Body: raw, Cache: found.cache, Stale: found.stale}, nil
}

// PubArchive returns the archive of a version. The caller closes it. whole is
// as for store.Get.
func (r *Registry) PubArchive(ctx context.Context, name, version string, whole bool) (*Answer, error) {
	if err := r.pubPackage(name); err != nil {
		return nil, err
	}
	return r.packageFile(ctx, &r.pub.packages, name, version, whole)
}

// pubRelease finds a version in the listing.
func (r *Registry) pubRelease(ctx context.Context, name, version string) (found release, d agegate.Decision, cache string, stale, err error) {
	l, err := r.listed(ctx, name)
	if err != nil {
		return found, d, telemetry.CacheNone, nil, err
	}
	i := slices.IndexFunc(l.versions, func(v fields) bool { return v.text("version") == version })
	if i < 0 {
		return found, d, telemetry.CacheNone, nil, fmt.Errorf("%w: the package has no version %s", ErrNotFound, version)
	}
	d = l.decisions[i]
	sum, err := hex.DecodeString(l.versions[i].text("archive_sha256"))
	if (err != nil || len(sum) != 32) && d.Allowed() {
		return found, d, telemetry.CacheNone, nil, fmt.Errorf("%w: version %s has no checksum larder can verify", ErrUpstream, version)
	}
	return release{version: version, integrity: "sha256-" + base64.StdEncoding.EncodeToString(sum), published: d.Released}, d, l.cache, l.stale, nil
}

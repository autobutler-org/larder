package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/upstream"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

const (
	// goFreshFor is how long a list of versions is served without asking the
	// mirror again.
	goFreshFor = 5 * time.Minute
	// maxGoText is the most bytes of an .info or .mod file, or of a list.
	maxGoText = 16 << 20
)

// The references under which the answers about a whole module are stored. No
// file of a version has such a name.
const (
	goList   = "list"
	goLatest = "latest"
)

// ErrIndexUnread means the Go index was not read to its end yet, so larder
// cannot tell how old a version is.
var ErrIndexUnread = errors.New("the Go index is still being read for the first time")

// golang is where Go modules come from.
//
// The files of a version are stored like tags, since nothing says beforehand
// what digest they have: item.Repository is the module and item.Reference the
// file's name. Go itself checks them against go.sum and the checksum database.
type golang struct {
	from     *source
	mirror   *upstream.Files
	sums     *upstream.Files
	sumsName string
	private  string
}

func (r *Registry) newGolang(cfg config.Go) (*golang, error) {
	mirror, err := upstream.NewFiles(config.GoMirror, cfg.URL, agegate.Go, r.tel)
	if err != nil {
		return nil, err
	}
	name, address := cfg.Checksums()
	sums, err := upstream.NewFiles(config.GoSumDB, address, agegate.Go, r.tel)
	if err != nil {
		return nil, err
	}
	return &golang{
		from: &source{
			name: config.GoMirror, slots: newSlots(config.GoMirror, 0, r.tel), freshFor: goFreshFor,
			present: r.presentGo, download: r.downloadGo,
		},
		mirror: mirror, sums: sums, sumsName: name,
		// Hosts such as GitHub ignore case, so a different one must not get
		// a private name out.
		private: strings.ToLower(strings.Join(cfg.Private, ",")),
	}, nil
}

func goItem(mod, reference string) store.Item {
	return store.Item{Upstream: config.GoMirror, Repository: mod, Kind: store.KindBlob, Reference: reference}
}

// checkPrivate keeps private names from everything that asks upstream.
func (g *golang) checkPrivate(mod string) error {
	if module.MatchPrefixPatterns(g.private, strings.ToLower(mod)) {
		return ErrPrivate
	}
	return nil
}

// goVersions is what is known of versions of a module, and the rules.
type goVersions struct {
	store.GoReleases
	module string
	policy *agegate.Policy
}

func (r *Registry) goVersions(ctx context.Context, mod string, versions ...string) (*goVersions, error) {
	if err := r.golang.checkPrivate(mod); err != nil {
		return nil, err
	}
	known, err := r.store.GoReleases(ctx, mod, versions...)
	if err != nil {
		return nil, err
	}
	g := &goVersions{known, mod, r.policy.Load()}
	// If the minimum age was raised, the older part has to be read first.
	if !g.Index.Ready || g.Now.Sub(g.Index.Since) < g.policy.MinAge {
		return nil, ErrIndexUnread
	}
	return g, nil
}

// decide applies the rules to a version. The release time is the later of the
// index's and the one in the .info file. What the index does not have is older
// than the part larder read, but only if the mirror had the version by then:
// the entry of a newer one may still come.
func (g *goVersions) decide(version string) agegate.Decision {
	v := g.ByVersion[version]
	var released time.Time
	switch {
	case v.Damaged:
	case !v.CachedAt.IsZero():
		released = v.CachedAt
	case !v.FirstSeen.IsZero() && g.Index.Settled(v.FirstSeen):
		released = g.Index.Since
	}
	if !released.IsZero() && v.CommittedAt.After(released) {
		released = v.CommittedAt
	}
	return g.policy.Decide(g.Now, agegate.Item{Protocol: agegate.Go, Name: g.module, Version: version, Released: released})
}

// unproven reports whether nothing is known of a version yet. That refuses it,
// but asking for it is what changes that.
func (g *goVersions) unproven(version string) bool {
	_, known := g.ByVersion[version]
	return !known && g.decide(version).Verdict == agegate.Refuse
}

// offered reports whether a list may name a version. An unproven one is named:
// a request for its files still decides.
func (g *goVersions) offered(version string) bool {
	return g.decide(version).Allowed() || g.unproven(version)
}

// admitGo returns an error unless a version may be served.
func (r *Registry) admitGo(ctx context.Context, mod, version string) error {
	g, err := r.goVersions(ctx, mod, version)
	if err != nil {
		return err
	}
	// The .info file proves that the mirror has the version, and since when
	// larder knows. One the index calls too new needs no proof, and the mirror
	// is not asked for it.
	v, d := g.ByVersion[version], g.decide(version)
	if v.FirstSeen.IsZero() && (g.unproven(version) || d.Verdict == agegate.Accept) {
		if err := r.refresh(ctx, r.golang.from, goItem(mod, version+".info"), fetchTimeout); err != nil {
			return err
		}
		if g, err = r.goVersions(ctx, mod, version); err != nil {
			return err
		}
		d = g.decide(version)
	}
	return r.settle(ctx, mod, version, d)
}

// GoFile returns a version's file, whose extension is .info, .mod or .zip. The
// caller closes it. The error is an *agegate.RefusedError if the age gate
// refuses it. An .info file can also be asked for by a branch or a commit. A
// .mod file is not gated: it only describes what a module needs. whole is as
// for store.Get.
func (r *Registry) GoFile(ctx context.Context, mod, version, extension string, whole bool) (*Answer, error) {
	if extension == ".info" && !isVersion(version) {
		return r.goQuery(ctx, mod, version+extension)
	}
	if extension == ".mod" {
		if _, err := r.goVersions(ctx, mod); err != nil {
			return nil, err
		}
	} else if err := r.admitGo(ctx, mod, version); err != nil {
		return nil, err
	}
	return r.openGo(ctx, goItem(mod, version+extension), whole)
}

// GoLatest returns the .info file of the newest version that is allowed.
func (r *Registry) GoLatest(ctx context.Context, mod string) (*Answer, error) {
	return r.goQuery(ctx, mod, goLatest)
}

// goQuery returns the .info file of the version a query stands for. For the
// latest one it can be an older version than the mirror's answer.
func (r *Registry) goQuery(ctx context.Context, mod, query string) (*Answer, error) {
	// Before the mirror is asked.
	if _, err := r.goVersions(ctx, mod); err != nil {
		return nil, err
	}
	raw, history, cache, stale, err := r.goCurrent(ctx, goItem(mod, query))
	if err != nil {
		return nil, err
	}
	info, err := parseGoInfo(mod, raw)
	if err != nil {
		return nil, err
	}
	version := info.Version
	if query == goLatest {
		if version, err = r.goNewest(ctx, mod, version, history[1:]); err != nil {
			return nil, err
		}
	}
	if err := r.admitGo(ctx, mod, version); err != nil {
		return nil, err
	}
	answer, err := r.openGo(ctx, goItem(mod, version+".info"), true)
	if err != nil {
		return nil, err
	}
	if cache == telemetry.CacheMiss {
		answer.Cache = cache
	}
	if stale != nil {
		answer.Cache, answer.Stale = telemetry.CacheStale, stale
	}
	return answer, nil
}

// goNewest returns latest, or if that is too new the newest version that is
// not: from the list, or for a module without tags from what the latest was
// before. It returns latest when there is none.
func (r *Registry) goNewest(ctx context.Context, mod, latest string, before []string) (string, error) {
	g, err := r.goVersions(ctx, mod, latest)
	if err != nil || g.offered(latest) {
		return latest, err
	}
	list, _, _, err := r.goListed(ctx, mod)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	// Go prefers a release to any prerelease.
	slices.SortFunc(list, func(a, b string) int {
		if a, b := semver.Prerelease(a) != "", semver.Prerelease(b) != ""; a != b {
			if a {
				return 1
			}
			return -1
		}
		return semver.Compare(b, a)
	})
	// ponytail: looks at no more than 20 former answers, each a read from the
	// bucket. Keep the versions in Postgres if a module needs more.
	for _, digest := range before[:min(len(before), 20)] {
		version, err := r.goResolved(ctx, mod, goLatest, digest)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return "", err
		}
		list = append(list, version)
	}
	if g, err = r.goVersions(ctx, mod, list...); err != nil {
		return "", err
	}
	if i := slices.IndexFunc(list, g.offered); i >= 0 {
		return list[i], nil
	}
	return latest, nil
}

// goResolved returns the version a stored answer to a query names.
func (r *Registry) goResolved(ctx context.Context, mod, query, digest string) (string, error) {
	raw, err := r.goText(ctx, goItem(mod, query), digest)
	if err != nil {
		return "", err
	}
	info, err := parseGoInfo(mod, raw)
	return info.Version, err
}

// GoList returns the versions of a module without those that are too new, and
// how the list was found, as in an Answer.
func (r *Registry) GoList(ctx context.Context, mod string) (versions []string, cache string, stale, err error) {
	// Before the mirror is asked.
	if _, err := r.goVersions(ctx, mod); err != nil {
		return nil, "", nil, err
	}
	all, cache, stale, err := r.goListed(ctx, mod)
	if err != nil {
		return nil, "", nil, err
	}
	g, err := r.goVersions(ctx, mod, all...)
	if err != nil {
		return nil, "", nil, err
	}
	for _, version := range all {
		if g.offered(version) {
			versions = append(versions, version)
		}
	}
	if left := len(all) - len(versions); left > 0 {
		r.tel.Logger().InfoContext(ctx, "age gate left versions out of a list", "name", mod, "left_out", left, "caller", telemetry.Describe(ctx).Caller)
	}
	return versions, cache, stale, nil
}

// goListed returns the versions the mirror lists.
func (r *Registry) goListed(ctx context.Context, mod string) (versions []string, cache string, stale, err error) {
	raw, _, cache, stale, err := r.goCurrent(ctx, goItem(mod, goList))
	if err != nil {
		return nil, "", nil, err
	}
	for line := range strings.Lines(string(raw)) {
		// Some proxies put a time after the version.
		if fields := strings.Fields(line); len(fields) > 0 && isVersion(fields[0]) {
			versions = append(versions, fields[0])
		}
	}
	return versions, cache, stale, nil
}

// goCurrent is current for an answer larder reads itself, which it returns too.
// Cleanup may have removed the copy, and then the mirror is asked again.
func (r *Registry) goCurrent(ctx context.Context, item store.Item) (raw []byte, history []string, cache string, stale, err error) {
	if history, cache, stale, err = r.current(ctx, r.golang.from, item); err != nil {
		return nil, nil, "", nil, err
	}
	raw, err = r.goText(ctx, item, history[0])
	if !errors.Is(err, store.ErrNotFound) {
		return raw, history, cache, stale, err
	}
	if err = r.refresh(ctx, r.golang.from, item, fetchTimeout); err != nil {
		return nil, nil, "", nil, err
	}
	if history, _, err = r.store.Tag(ctx, item); err != nil {
		return nil, nil, "", nil, err
	}
	if len(history) == 0 {
		return nil, nil, "", nil, fmt.Errorf("%w: the tag %s was removed from it", store.ErrDatabase, item.Reference)
	}
	raw, err = r.goText(ctx, item, history[0])
	return raw, history, telemetry.CacheMiss, nil, err
}

// goText reads a small file from the store.
func (r *Registry) goText(ctx context.Context, item store.Item, digest string) ([]byte, error) {
	content, err := r.store.Get(ctx, item.Key(digest), true)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	raw, err := io.ReadAll(content)
	if err != nil {
		return nil, fmt.Errorf("read the stored %s: %w", item.Reference, err)
	}
	return raw, nil
}

// openGo returns a file that may be served, and fetches it if the store has no
// copy.
func (r *Registry) openGo(ctx context.Context, item store.Item, whole bool) (*Answer, error) {
	content, err := r.storedGo(ctx, item, whole)
	cache := telemetry.CacheHit
	if errors.Is(err, store.ErrNotFound) {
		if err := r.refresh(ctx, r.golang.from, item, fetchTimeout); err != nil {
			return nil, err
		}
		cache = telemetry.CacheMiss
		if content, err = r.storedGo(ctx, item, whole); errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: %s of %s was removed from it", store.ErrBucket, item.Reference, item.Repository)
		}
	}
	if err != nil {
		return nil, err
	}
	return &Answer{Content: content, Cache: cache}, nil
}

func (r *Registry) storedGo(ctx context.Context, item store.Item, whole bool) (*store.Content, error) {
	history, _, err := r.store.Tag(ctx, item)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, store.ErrNotFound
	}
	return r.store.Get(ctx, item.Key(history[0]), whole)
}

// presentGo is source.present for the module mirror.
func (r *Registry) presentGo(ctx context.Context, item store.Item) (present, _ bool, err error) {
	if version, extension, ok := cutGoFile(item.Reference); !ok {
		history, age, err := r.store.Tag(ctx, item)
		if err != nil || len(history) == 0 || age >= goFreshFor {
			return false, false, err
		}
	} else if extension == ".info" {
		g, err := r.goVersions(ctx, item.Repository, version)
		if err != nil || g.ByVersion[version].FirstSeen.IsZero() {
			return false, false, err
		}
		if !g.decide(version).Allowed() {
			// Refused content is not stored.
			return true, false, nil
		}
	}
	content, err := r.storedGo(ctx, item, false)
	if errors.Is(err, store.ErrNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return true, false, content.Close()
}

// downloadGo is source.download for the module mirror.
func (r *Registry) downloadGo(ctx context.Context, lease *store.Lease, _ bool) error {
	item := lease.Item
	mod, err := module.EscapePath(item.Repository)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	}
	version, extension, exact := cutGoFile(item.Reference)
	file := "@v/" + item.Reference
	switch {
	case item.Reference == goLatest:
		file = "@latest"
	case item.Reference != goList:
		name, ending := version, extension
		if !exact {
			name, ending = strings.TrimSuffix(item.Reference, ".info"), ".info"
		}
		if name, err = module.EscapeVersion(name); err != nil {
			return fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		file = "@v/" + name + ending
	}
	resp, err := r.golang.mirror.Get(ctx, "/"+mod+"/"+file, nil)
	if err != nil {
		return upstreamError(err)
	}
	defer resp.Body.Close()
	if extension == ".zip" {
		// Go checks the contents, and nothing says beforehand what they are.
		return r.saved(ctx, "", lease.SaveTag(ctx, "application/zip", resp.ContentLength, resp.Body, func() error { return nil }))
	}

	raw, err := readGoText(resp.Body, item.Reference)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	digest, mediaType := "sha256:"+hex.EncodeToString(sum[:]), "text/plain; charset=utf-8"
	if item.Reference != goList && extension != ".mod" {
		mediaType = "application/json"
		info, err := parseGoInfo(item.Repository, raw)
		if err != nil {
			return err
		}
		if exact {
			if info.Version != version {
				return fmt.Errorf("%w: it sent the .info file of another version than %s", ErrUpstream, version)
			}
			// Only now is it sure that the mirror has the version.
			if err := r.store.RememberGoVersion(ctx, item.Repository, version, info.Time); err != nil {
				return err
			}
			g, err := r.goVersions(ctx, item.Repository, version)
			if err != nil {
				return err
			}
			if !g.decide(version).Allowed() {
				return lease.Confirm(ctx, digest)
			}
		}
	}
	if stored, err := r.store.Get(ctx, item.Key(digest), false); err == nil {
		// The answer did not change.
		return errors.Join(stored.Close(), lease.Confirm(ctx, digest))
	}
	return r.save(ctx, lease, digest, mediaType, int64(len(raw)), bytes.NewReader(raw))
}

// goInfo is what larder reads of an .info file.
type goInfo struct {
	Version string
	Time    time.Time
}

func parseGoInfo(mod string, raw []byte) (info goInfo, err error) {
	if err := json.Unmarshal(raw, &info); err != nil {
		return info, fmt.Errorf("%w: the .info file is not valid JSON", ErrUpstream)
	}
	if !isVersion(info.Version) || module.Check(mod, info.Version) != nil {
		return info, fmt.Errorf("%w: the .info file has no valid version", ErrUpstream)
	}
	return info, nil
}

// isVersion reports whether s is an exact version, not a branch, a commit or a
// shortened version.
func isVersion(s string) bool { return s != "" && module.CanonicalVersion(s) == s }

// cutGoFile splits the name of an exact version's file.
func cutGoFile(name string) (version, extension string, ok bool) {
	for _, extension := range []string{".info", ".mod", ".zip"} {
		if version, ok := strings.CutSuffix(name, extension); ok && isVersion(version) {
			return version, extension, true
		}
	}
	return "", "", false
}

// GoSumDB is the name of the checksum database larder passes on.
func (r *Registry) GoSumDB() string { return r.golang.sumsName }

// GoChecksums returns what the checksum database has at path, which starts
// with a slash. mod is the module it is about, or empty. Larder keeps no copy:
// the go command keeps its own, and asks only about modules not in go.sum.
func (r *Registry) GoChecksums(ctx context.Context, mod, path string) ([]byte, error) {
	if err := r.golang.checkPrivate(mod); err != nil {
		return nil, err
	}
	resp, err := r.golang.sums.Get(ctx, path, nil)
	if err != nil {
		return nil, upstreamError(err)
	}
	defer resp.Body.Close()
	return readGoText(resp.Body, path)
}

// readGoText reads a small file from an upstream.
func readGoText(body io.Reader, name string) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxGoText+1))
	if err != nil {
		return nil, upstreamError(err)
	}
	if len(raw) > maxGoText {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrUpstream, name, maxGoText)
	}
	return raw, nil
}

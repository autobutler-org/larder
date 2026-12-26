package registry

import (
	"bytes"
	"cmp"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"maps"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"golang.org/x/mod/semver"
)

// fields is a JSON object whose values stay as the registry sent them. Unlike
// a struct it tells "dist" from "Dist", which a publisher could add.
type fields map[string]json.RawMessage

func (f fields) text(key string) string {
	var s string
	if json.Unmarshal(f[key], &s) != nil {
		return ""
	}
	return s
}

// object returns the object under key, or nil if there is none.
func (f fields) object(key string) fields {
	var o fields
	if json.Unmarshal(f[key], &o) != nil {
		return nil
	}
	return o
}

// packument is a package document: every version of a package, the tags, and
// when each version was published.
type packument struct {
	all                   fields
	versions, tags, times fields
}

func parsePackument(raw []byte) (*packument, error) {
	var p packument
	if err := json.Unmarshal(raw, &p.all); err != nil || p.all == nil {
		return nil, errors.New("the package document is not a JSON object")
	}
	for key, to := range map[string]*fields{"versions": &p.versions, "dist-tags": &p.tags, "time": &p.times} {
		// A package that was removed as a whole has no versions.
		if part := p.all[key]; part != nil {
			if err := json.Unmarshal(part, to); err != nil {
				return nil, fmt.Errorf("%s in the package document is not an object", key)
			}
		}
	}
	return &p, nil
}

// published returns when a version was published, or zero if the document
// does not say.
func (p *packument) published(version string) time.Time {
	at, err := time.Parse(time.RFC3339, p.times.text(version))
	if err != nil {
		return time.Time{}
	}
	return at
}

func (p *packument) dist(version string) fields {
	var manifest fields
	if json.Unmarshal(p.versions[version], &manifest) != nil {
		return nil
	}
	return manifest.object("dist")
}

// versionOf returns the version whose tarball is called file, or "". If
// several claim it, one that is refused comes first.
func (p *packument) versionOf(file string, decisions map[string]agegate.Decision) string {
	found := ""
	for version := range p.versions {
		address, err := url.Parse(p.dist(version).text("tarball"))
		if err == nil && path.Base(address.Path) == file && (found == "" || !decisions[version].Allowed()) {
			found = version
		}
	}
	return found
}

// keep returns the document with only the versions that decisions allow.
// A tag that points at another one is dropped, except that latest moves to
// the highest stable version left, or the highest one if none is stable.
func (p *packument) keep(decisions map[string]agegate.Decision) *packument {
	kept := &packument{all: maps.Clone(p.all), versions: maps.Clone(p.versions), tags: maps.Clone(p.tags), times: maps.Clone(p.times)}
	for version := range p.versions {
		if !decisions[version].Allowed() {
			delete(kept.versions, version)
			delete(kept.times, version)
		}
	}
	for tag := range p.tags {
		if kept.versions[p.tags.text(tag)] != nil {
			continue
		}
		delete(kept.tags, tag)
		if tag == "latest" {
			if version := kept.highest(); version != "" {
				kept.tags[tag], _ = json.Marshal(version)
			}
		}
	}
	return kept
}

// highest returns the highest stable version, or the highest one if none is
// stable, or "".
func (p *packument) highest() string {
	rank := func(a, b string) int {
		stable := func(v string) int {
			if semver.IsValid("v"+v) && semver.Prerelease("v"+v) == "" {
				return 1
			}
			return 0
		}
		return cmp.Or(cmp.Compare(stable(a), stable(b)), semver.Compare("v"+a, "v"+b), cmp.Compare(a, b))
	}
	if len(p.versions) == 0 {
		return ""
	}
	return slices.MaxFunc(slices.Collect(maps.Keys(p.versions)), rank)
}

// short are the fields of a version that the registry leaves in the short
// format, which is all that an installation needs.
var short = []string{
	"name", "version", "deprecated", "dependencies", "optionalDependencies", "devDependencies", "bundleDependencies",
	"bundledDependencies", "acceptDependencies", "peerDependencies", "peerDependenciesMeta", "bin", "directories", "dist", "engines", "os", "cpu",
	"libc", "funding", "_hasShrinkwrap", "hasInstallScript",
}

// encode returns the document in the full or the short format.
func (p *packument) encode(abbreviated bool) ([]byte, error) {
	out := map[string]any{}
	for key, value := range p.all {
		out[key] = value
	}
	for key, part := range map[string]fields{"versions": p.versions, "dist-tags": p.tags, "time": p.times} {
		if part != nil {
			out[key] = part
		}
	}
	if abbreviated {
		versions := make(map[string]fields, len(p.versions))
		for version, raw := range p.versions {
			brief, err := abbreviate(raw)
			if err != nil {
				return nil, fmt.Errorf("version %s in the package document is not an object", version)
			}
			versions[version] = brief
		}
		out = map[string]any{"name": p.all["name"], "dist-tags": p.tags, "versions": versions}
		if modified := p.times["modified"]; modified != nil {
			out["modified"] = modified
		}
	}
	return encodeJSON(out)
}

func abbreviate(raw json.RawMessage) (fields, error) {
	var full fields
	if err := json.Unmarshal(raw, &full); err != nil {
		return nil, err
	}
	brief := fields{}
	for _, key := range short {
		if value, ok := full[key]; ok {
			brief[key] = value
		}
	}
	// The registry works this one out. npm warns about such packages, and
	// skips their scripts when told to.
	scripts := full.object("scripts")
	for _, name := range []string{"preinstall", "install", "postinstall"} {
		if scripts.text(name) != "" {
			brief["hasInstallScript"] = json.RawMessage("true")
		}
	}
	return brief, nil
}

// encodeJSON leaves <, > and & as they are.
func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("encode the package document: %w", err)
	}
	return b.Bytes(), nil
}

// algorithms are the checksums npm uses, the strongest first.
var algorithms = []struct {
	name string
	size int
	new  func() hash.Hash
}{
	{"sha512", sha512.Size, sha512.New},
	{"sha384", sha512.Size384, sha512.New384},
	{"sha256", sha256.Size, sha256.New},
	{"sha1", sha1.Size, sha1.New},
}

// integrity returns the strongest checksum of a version's tarball, in the
// form sha512-<base64>, or "" if the document has none larder can check. Very
// old versions have only a SHA-1.
func (p *packument) integrity(version string) string {
	dist := p.dist(version)
	listed := strings.Fields(dist.text("integrity"))
	if sum, err := hex.DecodeString(dist.text("shasum")); err == nil {
		listed = append(listed, "sha1-"+base64.StdEncoding.EncodeToString(sum))
	}
	for _, algorithm := range algorithms {
		for _, entry := range listed {
			entry, _, _ = strings.Cut(entry, "?")
			encoded, ok := strings.CutPrefix(entry, algorithm.name+"-")
			if sum, err := base64.StdEncoding.DecodeString(encoded); ok && err == nil && len(sum) == algorithm.size {
				return entry
			}
		}
	}
	return ""
}

// checker returns a hash to write a tarball to, and what then tells whether
// it matches a checksum that integrity returned.
func checker(integrity string) (hash.Hash, func() bool, error) {
	name, want, _ := strings.Cut(integrity, "-")
	for _, algorithm := range algorithms {
		if algorithm.name == name {
			h := algorithm.new()
			return h, func() bool { return base64.StdEncoding.EncodeToString(h.Sum(nil)) == want }, nil
		}
	}
	return nil, nil, fmt.Errorf("unknown checksum %q", integrity)
}

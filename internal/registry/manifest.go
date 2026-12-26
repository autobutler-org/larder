package registry

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/autobutler-org/larder/internal/store"
)

var (
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	// aboutPattern matches the tags under which clients look for what
	// describes an image: sha256-<hex> for a list of referrers, and
	// sha256-<hex>.sig and the like for cosign.
	aboutPattern = regexp.MustCompile(`^sha256-([a-f0-9]{64})(\.[a-z]+)?$`)
)

// descriptions are the layer types of signatures, attestations and SBOMs. No
// client unpacks one into a file system.
var descriptions = []string{
	"application/cose",
	"application/jose+json",
	"application/spdx+json",
	"application/vnd.cyclonedx+json",
	"application/vnd.cyclonedx+xml",
	"application/vnd.dev.cosign.simplesigning.v1+json",
	"application/vnd.dev.sigstore.bundle+json",
	"application/vnd.dev.sigstore.bundle.v0.3+json",
	"application/vnd.dsse.envelope.v1+json",
	"application/vnd.in-toto+json",
	"application/vnd.syft+json",
	"text/spdx",
	"text/spdx+json",
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
}

// describe returns what the age gate has to remember of a manifest. tag is
// the one it was found under, or empty.
//
// Anyone who can push a new image can claim that it describes an old one. So
// only a manifest made of nothing but signatures, attestations and SBOMs has a
// subject, and a list of referrers lends nothing to what it lists.
func describe(digest, tag string, raw []byte) (store.Manifest, error) {
	var body struct {
		Config    descriptor   `json:"config"`
		Layers    []descriptor `json:"layers"`
		Manifests []descriptor `json:"manifests"`
		Subject   descriptor   `json:"subject"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return store.Manifest{}, fmt.Errorf("%w: the manifest is not valid JSON", ErrUpstream)
	}
	m := store.Manifest{Digest: digest}
	about := aboutPattern.FindStringSubmatch(tag)
	if len(body.Manifests) > 0 && about != nil {
		m.Subject = "sha256:" + about[1]
		return m, nil
	}
	for _, d := range slices.Concat([]descriptor{body.Config}, body.Layers, body.Manifests) {
		// Larder serves no other kind of digest.
		if digestPattern.MatchString(d.Digest) {
			m.Children = append(m.Children, d.Digest)
		}
	}
	slices.Sort(m.Children)
	m.Children = slices.Compact(m.Children)
	if len(body.Manifests) > 0 || slices.ContainsFunc(body.Layers, func(d descriptor) bool {
		return !slices.Contains(descriptions, strings.ToLower(d.MediaType))
	}) {
		return m, nil
	}
	switch {
	case digestPattern.MatchString(body.Subject.Digest):
		m.Subject = body.Subject.Digest
	case about != nil:
		m.Subject = "sha256:" + about[1]
	}
	return m, nil
}

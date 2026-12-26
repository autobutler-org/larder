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
	"regexp"
	"slices"
	"strings"

	"github.com/autobutler-org/larder/internal/store"
)

// MaxManifest is the most bytes a manifest may have.
const MaxManifest = maxManifest

const (
	ociIndex   = "application/vnd.oci.image.index.v1+json"
	dockerList = "application/vnd.docker.distribution.manifest.list.v2+json"
)

var (
	// ErrInvalidManifest means a pushed manifest is not one larder takes.
	ErrInvalidManifest = errors.New("the manifest is not valid")

	hostedName = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$`)
)

// Hosted reports whether name is a hosted repository. Such a name is never
// looked up anywhere else, whether the repository has anything or not.
func (r *Registry) Hosted(name string) bool {
	return hostedName.MatchString(name) && slices.ContainsFunc(r.hosted, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
}

// Upstream reports whether an upstream has this name.
func (r *Registry) Upstream(name string) bool {
	_, ok := r.upstreams[name]
	return ok
}

// HostedManifest returns a manifest of a hosted repository by tag or digest,
// or ErrNotFound. The caller closes it. whole is as for store.Get.
func (r *Registry) HostedManifest(ctx context.Context, repository, reference string, whole bool) (*store.Content, error) {
	digest := reference
	if !strings.Contains(reference, ":") {
		var err error
		if digest, err = r.store.HostedTag(ctx, repository, reference); err != nil {
			return nil, missing(err)
		}
	}
	return r.hostedContent(ctx, repository, store.KindManifest, digest, whole)
}

// HostedBlob returns a blob of a hosted repository, or ErrNotFound. The caller
// closes it. whole is as for store.Get.
func (r *Registry) HostedBlob(ctx context.Context, repository, digest string, whole bool) (*store.Content, error) {
	return r.hostedContent(ctx, repository, store.KindBlob, digest, whole)
}

func (r *Registry) hostedContent(ctx context.Context, repository, kind, digest string, whole bool) (*store.Content, error) {
	content, err := r.store.Get(ctx, store.Key{Upstream: store.Hosted, Repository: repository, Kind: kind, Digest: digest}, whole)
	return content, missing(err)
}

func missing(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	}
	return err
}

// pushed is what larder reads of an image manifest or an index.
type pushed struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Config        *Descriptor       `json:"config"`
	Layers        []Descriptor      `json:"layers"`
	Manifests     []Descriptor      `json:"manifests"`
	Subject       *Descriptor       `json:"subject"`
	Annotations   map[string]string `json:"annotations"`
}

// Descriptor names content, as the OCI image specification defines it.
type Descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
	URLs         []string          `json:"urls,omitempty"`
}

func parseManifest(mediaType string, raw []byte) (m pushed, err error) {
	invalid := func(why string) (pushed, error) { return pushed{}, fmt.Errorf("%w: %s", ErrInvalidManifest, why) }
	if !slices.Contains(manifestTypes, mediaType) {
		return invalid("its Content-Type must be one of " + strings.Join(manifestTypes, ", "))
	}
	// The parser's own error can repeat what the client sent.
	if json.Unmarshal(raw, &m) != nil {
		return invalid("it is not JSON of the right shape")
	}
	isIndex := mediaType == ociIndex || mediaType == dockerList
	switch {
	case m.SchemaVersion != 2:
		return invalid("schemaVersion must be 2")
	case m.MediaType != "" && m.MediaType != mediaType:
		return invalid("its mediaType is not its Content-Type")
	// Clients could disagree on what such a manifest is.
	case isIndex && (m.Config != nil || m.Layers != nil):
		return invalid("an index has no config and no layers")
	case !isIndex && m.Manifests != nil:
		return invalid("an image manifest has no manifests")
	case !isIndex && m.Config == nil:
		return invalid("an image manifest needs a config")
	}
	named := slices.Concat(m.Layers, m.Manifests)
	for _, d := range []*Descriptor{m.Config, m.Subject} {
		if d != nil {
			named = append(named, *d)
		}
	}
	for _, d := range named {
		if !digestPattern.MatchString(d.Digest) {
			return invalid("everything it names needs a sha256 digest")
		}
	}
	return m, nil
}

// blobs are the digests of the config and all layers.
func (m pushed) blobs() []string {
	var named []string
	if m.Config != nil {
		named = append(named, m.Config.Digest)
	}
	for _, layer := range m.Layers {
		named = append(named, layer.Digest)
	}
	return named
}

// BlobsOf returns the digests of the blobs a stored manifest names.
func BlobsOf(mediaType string, raw []byte) ([]string, error) {
	m, err := parseManifest(mediaType, raw)
	return m.blobs(), err
}

// PushManifest checks a manifest and stores it in a hosted repository under
// reference, a tag or its digest. It returns ErrInvalidManifest,
// store.ErrDigestMismatch, or store.ErrMissingReference when the repository
// lacks something it names. subject is the digest of the manifest it is about,
// or empty.
func (r *Registry) PushManifest(ctx context.Context, repository, reference, mediaType string, raw []byte) (digest, subject string, err error) {
	parsed, err := parseManifest(mediaType, raw)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(raw)
	m := store.HostedManifest{Repository: repository, Digest: "sha256:" + hex.EncodeToString(sum[:]), MediaType: mediaType, Raw: raw}
	if !strings.Contains(reference, ":") {
		m.Tag = reference
	} else if reference != m.Digest {
		return "", "", store.ErrDigestMismatch
	}
	m.Named = parsed.blobs()
	if parsed.Config != nil {
		m.Blobs = append(m.Blobs, parsed.Config.Digest)
	}
	for _, layer := range parsed.Layers {
		// One with URLs is fetched from there, and clients do not push it.
		if len(layer.URLs) == 0 {
			m.Blobs = append(m.Blobs, layer.Digest)
		}
	}
	for _, child := range parsed.Manifests {
		m.Manifests = append(m.Manifests, child.Digest)
	}
	if parsed.Subject != nil {
		m.Subject = parsed.Subject.Digest
	}
	return m.Digest, m.Subject, r.store.PutManifest(ctx, m)
}

// Referrers describes the manifests of a hosted repository whose subject is
// digest. artifactType keeps only those of one type, unless it is empty.
//
// ponytail: reads each one from the bucket, because its annotations belong in
// no database column in clear. Read several at once if images ever have more
// than a few dozen.
func (r *Registry) Referrers(ctx context.Context, repository, digest, artifactType string) ([]Descriptor, error) {
	digests, err := r.store.Referrers(ctx, repository, digest)
	if err != nil {
		return nil, err
	}
	found := []Descriptor{}
	for _, referrer := range digests {
		d, subject, err := r.describe(ctx, repository, referrer)
		if errors.Is(err, ErrNotFound) {
			// Deleted since.
			continue
		}
		if err != nil {
			return nil, err
		}
		if subject == digest && (artifactType == "" || artifactType == d.ArtifactType) {
			found = append(found, d)
		}
	}
	return found, nil
}

// describe returns the descriptor of a manifest and the digest of its subject.
func (r *Registry) describe(ctx context.Context, repository, digest string) (d Descriptor, subject string, err error) {
	content, err := r.hostedContent(ctx, repository, store.KindManifest, digest, true)
	if err != nil {
		return d, "", err
	}
	defer content.Close()
	var raw bytes.Buffer
	if _, err := io.Copy(&raw, content); err != nil {
		return d, "", fmt.Errorf("read the manifest %s: %w", digest, err)
	}
	m, err := parseManifest(content.MediaType, raw.Bytes())
	if err != nil {
		return d, "", fmt.Errorf("the stored manifest %s: %w", digest, err)
	}
	d = Descriptor{MediaType: content.MediaType, Digest: digest, Size: content.Size, ArtifactType: m.ArtifactType, Annotations: m.Annotations}
	if d.ArtifactType == "" && m.Config != nil {
		d.ArtifactType = m.Config.MediaType
	}
	if m.Subject != nil {
		subject = m.Subject.Digest
	}
	return d, subject, nil
}

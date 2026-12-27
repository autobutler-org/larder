package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/minio/minio-go/v7"
)

// ErrMissingReference means a manifest names content its repository does not
// have.
var ErrMissingReference = errors.New("the repository does not have everything the manifest names")

// HostedManifest is a manifest to put in a hosted repository.
type HostedManifest struct {
	Repository, Digest, MediaType string
	Raw                           []byte
	// Tag is empty for a push by digest.
	Tag string
	// Blobs and Manifests are the digests it needs in the same repository.
	Blobs, Manifests []string
	// Named are all blobs it names, also ones that may be missing. Cleanup
	// keeps them.
	Named []string
	// Subject is the digest of the manifest it is about, or empty. That one
	// need not exist.
	Subject string
}

// PutManifest stores a manifest, and points its tag to it, if the repository
// has everything it needs. Otherwise it returns ErrMissingReference.
func (s *Store) PutManifest(ctx context.Context, m HostedManifest) error {
	key := Key{Upstream: Hosted, Repository: m.Repository, Kind: KindManifest, Digest: m.Digest}
	return s.save(ctx, key, m.MediaType, int64(len(m.Raw)), bytes.NewReader(m.Raw), nil, func(ctx context.Context, q *db.Queries, signer *keys.DataKey) error {
		held, err := q.HeldReferences(ctx, db.HeldReferencesParams{Repository: m.Repository, Blobs: m.Blobs, Manifests: m.Manifests})
		if err != nil {
			return err
		}
		for kind, digests := range map[string][]string{KindBlob: m.Blobs, KindManifest: m.Manifests} {
			for _, digest := range digests {
				if !slices.Contains(held, db.HeldReferencesRow{Kind: kind, Digest: digest}) {
					return fmt.Errorf("%w: %s %s", ErrMissingReference, kind, digest)
				}
			}
		}
		if err := setNeeds(ctx, q, m.Repository, m.Digest, m.Named); err != nil {
			return err
		}
		if m.Subject != "" {
			if err := q.InsertReferrer(ctx, db.InsertReferrerParams{Repository: m.Repository, Subject: m.Subject, Digest: m.Digest}); err != nil {
				return err
			}
		}
		if m.Tag == "" {
			return nil
		}
		return q.UpsertTag(ctx, db.UpsertTagParams{
			Repository: m.Repository, Tag: m.Tag, Digest: m.Digest, Mac: signer.Sign(hostedTagFields(m.Repository, m.Tag, m.Digest)...),
		})
	})
}

// hostedTagFields is what the row of a tag says, for its signature.
func hostedTagFields(repository, tag, digest string) []string {
	return []string{"hosted tag", repository, tag, digest}
}

// checkReady makes sure that a digest's ready object, if there is one, is in
// the bucket. A push or a fetch is about to rely on it and to drop its own copy.
// After a restore, rows name cached objects that the bucket may not have.
func (s *Store) checkReady(ctx context.Context, digest string) error {
	var name string
	err := s.query(ctx, "find", func(ctx context.Context, q *db.Queries) error {
		ready, err := q.ReadyObject(ctx, digest)
		name = ready.Name
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "check")
	_, err = s.client.StatObject(limited, s.bucket, name, minio.StatObjectOptions{})
	if minio.ToErrorResponse(err).Code == minio.NoSuchKey {
		done(nil)
		if err := s.gone(ctx, name, digest); !errors.Is(err, ErrNotFound) {
			return err
		}
		return nil
	}
	done(err)
	if err != nil {
		return fmt.Errorf("%w: check %s: %w", ErrBucket, name, err)
	}
	return nil
}

// Mount gives a hosted repository a blob another one has, without copying it.
// It returns ErrNotFound when from does not have it.
func (s *Store) Mount(ctx context.Context, from, to, digest string) error {
	source := Key{Upstream: Hosted, Repository: from, Kind: KindBlob, Digest: digest}
	target := source
	target.Repository = to
	forged := false
	err := s.tx(ctx, "mount", func(ctx context.Context, q *db.Queries) error {
		// Or the object could be replaced before the new row names it.
		if err := q.LockDigest(ctx, digest); err != nil {
			return err
		}
		row, err := q.FindContent(ctx, db.FindContentParams{Upstream: source.Upstream, Repository: source.Repository, Kind: source.Kind, Digest: source.Digest})
		if err != nil {
			return notFound(err)
		}
		dataKey, err := s.root.DataKey(keys.Wrapped{ID: row.KeyID, Sealed: row.Wrapped, MAC: row.KeyMac})
		if err != nil || !dataKey.Signed(row.ObjectMac, objectFields(row.Name, digest, row.Size, row.HeaderSha256)...) ||
			!dataKey.Signed(row.Mac, contentFields(source, row.Name, row.MediaType)...) {
			forged = true
			return nil
		}
		// Cleanup may have removed it since.
		if _, err := q.ShareObject(ctx, row.Name); err != nil {
			return notFound(err)
		}
		return record(ctx, q, target, row.Name, row.MediaType, dataKey)
	})
	if forged {
		return s.forged(ctx, source)
	}
	return err
}

// HostedTag returns the digest a tag of a hosted repository points to, or
// ErrNotFound.
func (s *Store) HostedTag(ctx context.Context, repository, tag string) (digest string, err error) {
	var row db.FindTagRow
	if err := s.query(ctx, "find", func(ctx context.Context, q *db.Queries) (err error) {
		row, err = q.FindTag(ctx, db.FindTagParams{Repository: repository, Tag: tag})
		return notFound(err)
	}); err != nil {
		return "", err
	}
	dataKey, err := s.root.DataKey(keys.Wrapped{ID: row.KeyID, Sealed: row.Wrapped, MAC: row.KeyMac})
	if err != nil {
		return "", err
	}
	if !dataKey.Signed(row.Mac, hostedTagFields(repository, tag, row.Digest)...) {
		return "", s.forged(ctx, Key{Upstream: Hosted, Repository: repository, Kind: KindManifest, Digest: row.Digest})
	}
	return row.Digest, nil
}

// Tags lists up to limit tags of a hosted repository in byte order, from the
// first one behind after. It returns ErrNotFound when the repository has
// nothing at all.
func (s *Store) Tags(ctx context.Context, repository, after string, limit int) (tags []string, err error) {
	err = s.query(ctx, "list", func(ctx context.Context, q *db.Queries) (err error) {
		if tags, err = q.ListTags(ctx, db.ListTagsParams{Repository: repository, After: after, Limit: int32(limit)}); err != nil || len(tags) > 0 {
			return err
		}
		found, err := q.HasRepository(ctx, repository)
		if err == nil && !found {
			return ErrNotFound
		}
		return err
	})
	return tags, err
}

// Referrers lists the digests of the manifests in a hosted repository that may
// have subject as their subject. The caller asks each one: the rows are not
// signed.
func (s *Store) Referrers(ctx context.Context, repository, subject string) (digests []string, err error) {
	err = s.query(ctx, "list", func(ctx context.Context, q *db.Queries) (err error) {
		digests, err = q.ListReferrers(ctx, db.ListReferrersParams{Repository: repository, Subject: subject})
		return err
	})
	return digests, err
}

// Delete removes content from a hosted repository, and with a manifest its
// tags, or returns ErrNotFound. Cleanup removes the object once no other
// repository uses it.
func (s *Store) Delete(ctx context.Context, repository, kind, digest string) error {
	return s.query(ctx, "remove", func(ctx context.Context, q *db.Queries) error {
		return one(q.DeleteContent(ctx, db.DeleteContentParams{Repository: repository, Kind: kind, Digest: digest}))
	})
}

// DeleteTag removes a tag from a hosted repository, and not the manifest it
// points to, or returns ErrNotFound.
func (s *Store) DeleteTag(ctx context.Context, repository, tag string) error {
	return s.query(ctx, "remove", func(ctx context.Context, q *db.Queries) error {
		return one(q.DeleteTag(ctx, db.DeleteTagParams{Repository: repository, Tag: tag}))
	})
}

// one returns ErrNotFound when no row was changed.
func one(rows int64, err error) error {
	if err == nil && rows == 0 {
		return ErrNotFound
	}
	return err
}

package store

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/jackc/pgx/v5"
)

// Manifest is what larder remembers of a manifest an upstream gave it, also
// when it stored no copy.
type Manifest struct {
	Digest string
	// FirstSeen is by the database's clock.
	FirstSeen time.Time
	// Children are the digests it names.
	Children []string
	// Subject is the digest of the image a signature or an attestation
	// describes, or empty.
	Subject string
}

func manifestFields(key Key, m Manifest) []string {
	return append([]string{"manifest", key.Upstream, key.Repository, m.Digest, strconv.FormatInt(m.FirstSeen.UnixMicro(), 10), m.Subject}, m.Children...)
}

func tagFields(key Key, tag, digest string, at time.Time) []string {
	return []string{"tag", key.Upstream, key.Repository, tag, digest, strconv.FormatInt(at.UnixMicro(), 10)}
}

// signers opens the data keys that signed rows, each once.
type signers struct {
	root   *keys.Root
	rows   []db.DataKeysRow
	opened map[int64]*keys.DataKey
}

func (s *Store) signers(ctx context.Context, q *db.Queries) (*signers, error) {
	rows, err := q.DataKeys(ctx)
	if err == nil && len(rows) == 0 {
		err = pgx.ErrNoRows
	}
	return &signers{s.root, rows, map[int64]*keys.DataKey{}}, err
}

// current returns the key that signs new rows.
func (k *signers) current() (int64, *keys.DataKey, error) {
	id := k.rows[len(k.rows)-1].ID
	key, err := k.open(id)
	return id, key, err
}

func (k *signers) open(id int64) (*keys.DataKey, error) {
	if key := k.opened[id]; key != nil {
		return key, nil
	}
	i := slices.IndexFunc(k.rows, func(row db.DataKeysRow) bool { return row.ID == id })
	if i < 0 {
		return nil, errors.New("a data key was removed while larder used it")
	}
	key, err := k.root.DataKey(keys.Wrapped{ID: id, Sealed: k.rows[i].Wrapped, MAC: k.rows[i].Mac})
	if err == nil {
		k.opened[id] = key
	}
	return key, err
}

// signing runs do with the data keys, and keeps a failure to open one apart
// from a failure of the database.
func (s *Store) signing(ctx context.Context, operation string, do func(context.Context, *db.Queries, *signers) (database, key error)) error {
	var keyErr error
	err := s.query(ctx, operation, func(ctx context.Context, q *db.Queries) error {
		k, err := s.signers(ctx, q)
		if err != nil {
			return err
		}
		err, keyErr = do(ctx, q, k)
		return err
	})
	return errors.Join(err, keyErr)
}

// Now returns the time by the database's clock, which all servers share.
func (s *Store) Now(ctx context.Context) (now time.Time, err error) {
	err = s.query(ctx, "now", func(ctx context.Context, q *db.Queries) (err error) {
		now, err = q.Now(ctx)
		return err
	})
	return now, err
}

// Remember records a manifest of key's repository, first seen now. It changes
// nothing when there is a record already.
func (s *Store) Remember(ctx context.Context, key Key, m Manifest) error {
	return s.signing(ctx, "remember", func(ctx context.Context, q *db.Queries, k *signers) (database, _ error) {
		id, signer, err := k.current()
		if err != nil {
			return nil, err
		}
		if m.FirstSeen, database = q.Now(ctx); database != nil {
			return database, nil
		}
		// Never nil, which the column refuses.
		m.Children = append([]string{}, m.Children...)
		return q.InsertManifest(ctx, db.InsertManifestParams{
			Upstream: key.Upstream, Repository: key.Repository, Digest: m.Digest, FirstSeen: m.FirstSeen, Children: m.Children, Subject: m.Subject,
			DataKey: id, Mac: signer.Sign(manifestFields(key, m)...),
		}), nil
	})
}

// Lineage returns the time, and what larder remembers of digests in key's
// repository, of every manifest that names them, directly or not, and of the
// images those describe. A record larder did not write is reported and left
// out.
//
// ponytail: reads every manifest of the repository that shares the layer.
// Look for one that is old enough first if a repository ever has thousands.
func (s *Store) Lineage(ctx context.Context, key Key, digests ...string) (now time.Time, seen []Manifest, err error) {
	var damaged []string
	err = s.signing(ctx, "lineage", func(ctx context.Context, q *db.Queries, k *signers) (database, _ error) {
		if now, database = q.Now(ctx); database != nil {
			return database, nil
		}
		rows, err := q.Lineage(ctx, db.LineageParams{Digests: digests, Upstream: key.Upstream, Repository: key.Repository})
		if err != nil {
			return err, nil
		}
		for _, row := range rows {
			signer, err := k.open(row.DataKey)
			if err != nil {
				return nil, err
			}
			m := Manifest{row.Digest, row.FirstSeen, row.Children, row.Subject}
			if signer.Signed(row.Mac, manifestFields(key, m)...) {
				seen = append(seen, m)
			} else {
				damaged = append(damaged, m.Digest)
			}
		}
		return nil, nil
	})
	for _, digest := range damaged {
		s.reportRow(ctx, key, "manifests", digest)
	}
	return now, seen, err
}

// PointTag records that tag points to digest, and returns every digest it was
// seen to point to, the latest first.
func (s *Store) PointTag(ctx context.Context, key Key, tag, digest string) (history []string, err error) {
	var damaged []string
	err = s.signing(ctx, "tag", func(ctx context.Context, q *db.Queries, k *signers) (database, _ error) {
		rows, err := q.TagHistory(ctx, db.TagHistoryParams{Upstream: key.Upstream, Repository: key.Repository, Tag: tag})
		if err != nil {
			return err, nil
		}
		for _, row := range rows {
			signer, err := k.open(row.DataKey)
			if err != nil {
				return nil, err
			}
			if signer.Signed(row.Mac, tagFields(key, tag, row.Digest, row.PointedAt)...) {
				history = append(history, row.Digest)
			} else {
				damaged = append(damaged, row.Digest)
			}
		}
		if len(history) > 0 && history[0] == digest {
			return nil, nil
		}
		history = append([]string{digest}, slices.DeleteFunc(history, func(old string) bool { return old == digest })...)
		id, signer, err := k.current()
		if err != nil {
			return nil, err
		}
		now, err := q.Now(ctx)
		if err != nil {
			return err, nil
		}
		return q.PointTag(ctx, db.PointTagParams{
			Upstream: key.Upstream, Repository: key.Repository, Tag: tag, Digest: digest, PointedAt: now,
			DataKey: id, Mac: signer.Sign(tagFields(key, tag, digest, now)...),
		}), nil
	})
	for _, digest := range damaged {
		s.reportRow(ctx, key, "tags", digest)
	}
	return history, err
}

// reportRow counts and logs a row larder did not write, which is not used.
func (s *Store) reportRow(ctx context.Context, key Key, table, digest string) {
	s.tel.IntegrityFailure(ctx, telemetry.SourceStorage)
	s.tel.Logger().ErrorContext(ctx, "a database row was changed by something else than larder, so it is ignored; find out how, then delete it",
		"table", table, "name", key.Upstream+"/"+key.Repository, "digest", digest)
}

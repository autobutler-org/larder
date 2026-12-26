package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Rewrap encrypts every key in the database to the first root key and to the
// recovery key. It happens in tx, so the keys change together or not at all.
// It changes no object and no row that a data key signed.
func Rewrap(ctx context.Context, tx pgx.Tx, root *keys.Root, recovery string) error {
	q := db.New(tx)
	if err := errors.Join(q.LockDataKeys(ctx), q.LockTokenKeys(ctx)); err != nil {
		return fmt.Errorf("lock the keys: %w", err)
	}
	dataKeys, err := q.DataKeys(ctx)
	if err != nil {
		return fmt.Errorf("read the data keys: %w", err)
	}
	for _, key := range dataKeys {
		wrapped, err := root.Rewrap(keys.Wrapped{ID: key.ID, Sealed: key.Wrapped, MAC: key.Mac})
		if err != nil {
			return fmt.Errorf("data key %d: %w", key.ID, err)
		}
		if err := q.RewrapDataKey(ctx, db.RewrapDataKeyParams{ID: key.ID, Wrapped: wrapped.Sealed, Mac: wrapped.MAC, RecoveryRecipient: recovery}); err != nil {
			return fmt.Errorf("store data key %d: %w", key.ID, err)
		}
	}
	tokenKeys, err := q.TokenKeys(ctx)
	if err != nil {
		return fmt.Errorf("read the token keys: %w", err)
	}
	for _, key := range tokenKeys {
		wrapped, err := root.RewrapTokenKey(keys.Wrapped{ID: key.ID, Sealed: key.Wrapped, MAC: key.Mac})
		if err != nil {
			return fmt.Errorf("token key %d: %w", key.ID, err)
		}
		if err := q.RewrapTokenKey(ctx, db.RewrapTokenKeyParams{ID: key.ID, Wrapped: wrapped.Sealed, Mac: wrapped.MAC, RecoveryRecipient: recovery}); err != nil {
			return fmt.Errorf("store token key %d: %w", key.ID, err)
		}
	}
	return nil
}

// RotateRoot moves every key in the database to the first root key. Servers
// that accept it go on without an interruption.
func RotateRoot(ctx context.Context, pool *pgxpool.Pool, root *keys.Root, recovery string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*opTimeout)
	defer cancel()
	// Read committed, so what follows the locks sees what their last holder did.
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error { return Rewrap(ctx, tx, root, recovery) })
	if err != nil {
		return fmt.Errorf("change the root key: %w\nNothing was changed", err)
	}
	return nil
}

// RotateData adds a data key, which every server uses for new objects from
// then on, and returns its ID. The older ones go on opening theirs.
func RotateData(ctx context.Context, pool *pgxpool.Pool, root *keys.Root, recovery string) (id int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.LockDataKeys(ctx); err != nil {
			return err
		}
		stored, err := q.DataKeys(ctx)
		if err != nil {
			return err
		}
		for _, key := range stored {
			// Or the new key could be to a root key that is not this database's.
			if _, err := root.DataKey(keys.Wrapped{ID: key.ID, Sealed: key.Wrapped, MAC: key.Mac}); err != nil {
				return fmt.Errorf("data key %d: %w", key.ID, err)
			}
			id = key.ID
		}
		id++
		wrapped, err := root.NewDataKey(id)
		if err != nil {
			return err
		}
		return q.InsertDataKey(ctx, db.InsertDataKeyParams{ID: id, Wrapped: wrapped.Sealed, Mac: wrapped.MAC, RecoveryRecipient: recovery})
	})
	if err != nil {
		return 0, fmt.Errorf("add a data key: %w", err)
	}
	return id, nil
}

// Reencrypted is what Reencrypt did.
type Reencrypted struct {
	// Moved counts the objects encrypted to the newest data key.
	Moved int
	// Failed counts those that are damaged or missing. They are logged.
	Failed int
	// Pending counts the writes in progress that began under an older key. A
	// push among them ends as one more object to move.
	Pending int64
}

// Reencrypt writes every hosted object that has an older data key again, to
// the newest one. It can be stopped at any time and started again, and servers
// serve and store everything meanwhile. The old objects are removed after 8
// days, by AbortAbandoned.
func (s *Store) Reencrypt(ctx context.Context) (done Reencrypted, err error) {
	for again := true; again; {
		again, done.Failed = false, 0
		for after := ""; ; {
			var row db.OldHostedObjectRow
			err := s.query(ctx, "reencrypt", func(ctx context.Context, q *db.Queries) (err error) {
				row, err = q.OldHostedObject(ctx, after)
				return err
			})
			if errors.Is(err, pgx.ErrNoRows) {
				break
			}
			if err != nil {
				return done, err
			}
			after = row.Name
			switch err := s.reencrypt(ctx, row); {
			case err == nil:
				done.Moved++
				// What was pushed meanwhile may be behind this one.
				again = true
			case errors.Is(err, ErrDamaged):
				done.Failed++
				s.tel.Logger().ErrorContext(ctx, "an object could not be encrypted again", "object", row.Name, "digest", row.Digest, "err", err)
			default:
				return done, err
			}
		}
	}
	return done, s.query(ctx, "reencrypt", func(ctx context.Context, q *db.Queries) (err error) {
		done.Pending, err = q.CountOldWrites(ctx)
		return err
	})
}

// reencrypt puts a new object in the place of old. It does nothing when
// another one did so, or the old one is gone, in the meantime.
func (s *Store) reencrypt(ctx context.Context, old db.OldHostedObjectRow) error {
	was, err := s.root.DataKey(keys.Wrapped{ID: old.KeyID, Sealed: old.Wrapped, MAC: old.KeyMac})
	if err != nil {
		return err
	}
	if !was.Signed(old.Mac, objectFields(old.Name, old.Digest, old.Size, old.HeaderSha256)...) {
		return s.forged(ctx, Key{Digest: old.Digest})
	}
	if err := s.acquireUpload(ctx); err != nil {
		return err
	}
	defer s.uploads.release()
	content, err := s.open(ctx, old.Name, old.Size, old.HeaderSha256, was, true)
	if errors.Is(err, errGone) {
		return s.gone(ctx, old.Name)
	}
	if err != nil {
		return err
	}
	defer content.Close()
	w, err := s.write(ctx, old.Digest, old.Size, content)
	if source, ok := errors.AsType[*SourceError](err); ok {
		// The source is the bucket, not a client.
		return source.Err
	}
	if errors.Is(err, ErrDigestMismatch) {
		return content.sealed.damaged(err)
	}
	if err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)
	err = s.query(ctx, "reencrypt", func(ctx context.Context, _ *db.Queries) error {
		// Read committed, so what follows the lock sees what its last holder did.
		return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			return s.replace(ctx, db.New(tx), old, was, w)
		})
	})
	if isAnswer(err) {
		// Undone, so the new object belongs to nothing.
		s.discard(ctx, w.name, "")
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return err
}

// replace makes w ready in place of old, and moves everything that points to
// it. It returns pgx.ErrNoRows when old is not ready any more.
func (s *Store) replace(ctx context.Context, q *db.Queries, old db.OldHostedObjectRow, was *keys.DataKey, w written) error {
	// Everything that records content of this digest takes the same lock.
	if err := q.LockDigest(ctx, old.Digest); err != nil {
		return err
	}
	n, err := q.ReplaceObject(ctx, old.Name)
	if err == nil && n == 0 {
		err = pgx.ErrNoRows
	}
	if err != nil {
		return err
	}
	if err := q.FinishObject(ctx, db.FinishObjectParams{Name: w.name, Digest: w.digest, State: w.state, Size: w.size, HeaderSha256: w.header, Mac: w.mac()}); err != nil {
		return err
	}
	contents, err := q.ObjectContents(ctx, old.Name)
	if err != nil {
		return err
	}
	forged := func(key Key) error {
		s.tel.IntegrityFailure(ctx, telemetry.SourceStorage)
		return fmt.Errorf("%w: the rows of %s in %s/%s were changed by something else than larder", ErrDamaged, key.Digest, key.Upstream, key.Repository)
	}
	for _, row := range contents {
		key := Key{row.Upstream, row.Repository, row.Kind, row.Digest}
		// Signing a row vouches for it, so it must have been larder's before.
		if row.Digest != old.Digest || !was.Signed(row.Mac, contentFields(key, old.Name, row.MediaType)...) {
			return forged(key)
		}
		if err := q.MoveContent(ctx, db.MoveContentParams{
			Upstream: key.Upstream, Repository: key.Repository, Kind: key.Kind, Digest: key.Digest, Object: w.name,
			Mac: w.key.Sign(contentFields(key, w.name, row.MediaType)...),
		}); err != nil {
			return err
		}
		if key.Upstream != Hosted || key.Kind != KindManifest {
			continue
		}
		tags, err := q.ManifestTags(ctx, db.ManifestTagsParams{Repository: key.Repository, Digest: key.Digest})
		if err != nil {
			return err
		}
		for _, tag := range tags {
			fields := hostedTagFields(key.Repository, tag.Tag, key.Digest)
			if !was.Signed(tag.Mac, fields...) {
				return forged(key)
			}
			if err := q.SignHostedTag(ctx, db.SignHostedTagParams{Repository: key.Repository, Tag: tag.Tag, Mac: w.key.Sign(fields...)}); err != nil {
				return err
			}
		}
	}
	return nil
}

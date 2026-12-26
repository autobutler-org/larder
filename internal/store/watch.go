package store

import (
	"context"
	"time"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/jackc/pgx/v5"
)

// KindTags is the Kind of the Item that stands for a repository's list of tags.
// It has no Reference, and nothing is stored for it.
const KindTags = "tags"

func sightingFields(key Key, at time.Time) []string {
	return []string{"sighting", key.Upstream, key.Repository, key.Digest, micros(at)}
}

// Sight records that key's manifest existed at a time, unless an earlier one is
// known. at must come from the database's clock or a source as trustworthy.
func (s *Store) Sight(ctx context.Context, key Key, at time.Time) error {
	return s.query(ctx, "sight", func(ctx context.Context, q *db.Queries) error { return s.sight(ctx, q, key, at) })
}

func (s *Store) sight(ctx context.Context, q *db.Queries, key Key, at time.Time) error {
	k, err := s.signers(ctx, q)
	if err != nil {
		return err
	}
	id, signer, err := k.current()
	if err != nil {
		return keyError{err}
	}
	return q.InsertSighting(ctx, db.InsertSightingParams{
		Upstream: key.Upstream, Repository: key.Repository, Digest: key.Digest, SeenAt: at, DataKey: id, Mac: signer.Sign(sightingFields(key, at)...),
	})
}

// Use records that a client uses item's repository, whose tags are watched from
// then on.
func (s *Store) Use(ctx context.Context, item Item) error {
	return s.query(ctx, "use", func(ctx context.Context, q *db.Queries) error {
		return q.UseRepository(ctx, db.UseRepositoryParams{Upstream: item.Upstream, Repository: item.Repository})
	})
}

// DueRepositories returns the repositories of upstreams that were used in the
// last 30 days and not watched in the last hour, as items to claim. It forgets
// those not used for longer.
func (s *Store) DueRepositories(ctx context.Context, upstreams []string) (due []Item, err error) {
	err = s.query(ctx, "watch_due", func(ctx context.Context, q *db.Queries) error {
		if err := q.DeleteUnusedRepositories(ctx); err != nil {
			return err
		}
		rows, err := q.DueRepositories(ctx, upstreams)
		for _, row := range rows {
			due = append(due, Item{Upstream: row.Upstream, Repository: row.Repository, Kind: KindTags})
		}
		return err
	})
	return due, err
}

// StillDue reports whether item's repository was not watched since
// DueRepositories returned it.
func (s *Store) StillDue(ctx context.Context, item Item) (due bool, err error) {
	err = s.query(ctx, "watch_due", func(ctx context.Context, q *db.Queries) (err error) {
		due, err = q.RepositoryDue(ctx, db.RepositoryDueParams{Upstream: item.Upstream, Repository: item.Repository})
		return err
	})
	return due, err
}

// NoteTags records which tags item's repository has now, and returns at most
// limit of them to check, the most important first.
func (s *Store) NoteTags(ctx context.Context, item Item, tags []string, limit int32) (check []string, err error) {
	// Never nil, which is no array to the database.
	tags = append([]string{}, tags...)
	err = s.query(ctx, "watch_tags", func(ctx context.Context, _ *db.Queries) error {
		return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := q.InsertWatchedTags(ctx, db.InsertWatchedTagsParams{Upstream: item.Upstream, Repository: item.Repository, Tags: tags}); err != nil {
				return err
			}
			if err := q.DeleteGoneTags(ctx, db.DeleteGoneTagsParams{Upstream: item.Upstream, Repository: item.Repository, Tags: tags}); err != nil {
				return err
			}
			check, err = q.TagsToCheck(ctx, db.TagsToCheckParams{Upstream: item.Upstream, Repository: item.Repository, Most: limit})
			return err
		})
	})
	return check, err
}

// Sight ends the lease on a tag and records that it points to digest now, which
// starts the digest's clock. An empty digest means that nobody knows. Unlike
// Confirm it does not make the tag fresh: larder has not read the manifest.
func (l *Lease) Sight(ctx context.Context, digest string) error {
	return l.store.query(ctx, "sight", func(ctx context.Context, _ *db.Queries) error {
		return pgx.BeginFunc(ctx, l.store.pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := held(q.EndFetch(ctx, l.fence)); err != nil {
				return err
			}
			if digest != "" {
				now, err := q.Now(ctx)
				if err != nil {
					return err
				}
				if err := l.store.sight(ctx, q, l.Item.Key(digest), now); err != nil {
					return err
				}
				if err := l.store.pointTag(ctx, q, l.Item.Key(digest), l.Item.Reference); err != nil {
					return err
				}
			}
			return q.TagChecked(ctx, db.TagCheckedParams{Upstream: l.Item.Upstream, Repository: l.Item.Repository, Tag: l.Item.Reference})
		})
	})
}

// Watched ends the lease on a repository's tags. The repository is due again in
// an hour, whether or not this time succeeded.
func (l *Lease) Watched(ctx context.Context, succeeded bool) error {
	return l.store.query(ctx, "watched", func(ctx context.Context, _ *db.Queries) error {
		return pgx.BeginFunc(ctx, l.store.pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := held(q.EndFetch(ctx, l.fence)); err != nil {
				return err
			}
			return q.RepositoryWatched(ctx, db.RepositoryWatchedParams{Upstream: l.Item.Upstream, Repository: l.Item.Repository, Succeeded: succeeded})
		})
	})
}

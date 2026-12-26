package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/jackc/pgx/v5"
)

const (
	// leaseTime is how long a claim lasts unless it is renewed. When a server
	// dies, others wait this long before one of them fetches the item.
	leaseTime = 30 * time.Second
	// RenewEvery is how often the holder of a lease has to renew it.
	RenewEvery = leaseTime / 3
)

// Failure is why a fetch failed, as all servers remember it.
type Failure string

// The failures the database accepts.
const (
	FailureNotFound Failure = "not_found"
	FailureDenied   Failure = "denied"
	FailureTimeout  Failure = "timeout"
	FailureOther    Failure = "failed"
)

func (f Failure) Error() string { return "the last fetch failed a moment ago: " + string(f) }

var (
	// ErrBusy means another claim on the item is running.
	ErrBusy = errors.New("the item is being fetched")
	// ErrLeaseLost means a claim ran out before its holder was done. Another
	// server may have the item by now.
	ErrLeaseLost = errors.New("the lease on the fetch ran out")
)

// Item is what clients ask for and larder fetches once: content of a
// repository by its digest, or a manifest by a tag.
type Item struct {
	Upstream, Repository, Kind, Reference string
}

// IsTag reports whether the item is named by a tag, which can move.
func (i Item) IsTag() bool { return !strings.Contains(i.Reference, ":") }

func (i Item) key(digest string) Key {
	return Key{Upstream: i.Upstream, Repository: i.Repository, Kind: i.Kind, Digest: digest}
}

// Lease is a claim on an item, held by one server.
type Lease struct {
	Item  Item
	store *Store
	fence int64
}

// Claim takes item for this server to fetch. It returns ErrBusy while another
// claim runs, and a Failure while one is remembered.
func (s *Store) Claim(ctx context.Context, item Item) (*Lease, error) {
	lease := &Lease{Item: item, store: s}
	failure := ""
	err := s.query(ctx, "claim", func(ctx context.Context, q *db.Queries) (err error) {
		lease.fence, err = q.ClaimFetch(ctx, db.ClaimFetchParams{
			Upstream: item.Upstream, Repository: item.Repository, Kind: item.Kind, Reference: item.Reference, Seconds: leaseTime.Seconds(),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			failure, err = q.FindFailure(ctx, db.FindFailureParams{Upstream: item.Upstream, Repository: item.Repository, Kind: item.Kind, Reference: item.Reference})
		}
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, ErrBusy
	case err != nil:
		return nil, err
	case failure != "":
		return nil, Failure(failure)
	}
	return lease, nil
}

// held turns the number of rows a statement changed into ErrLeaseLost.
func held(rows int64, err error) error {
	if err == nil && rows == 0 {
		return ErrLeaseLost
	}
	return err
}

// Renew makes the lease last for leaseTime from now. A lease that ran out
// cannot be renewed, whether or not someone else has the item.
func (l *Lease) Renew(ctx context.Context) error {
	return l.query(ctx, "renew", func(ctx context.Context, q *db.Queries) error {
		return held(q.RenewFetch(ctx, db.RenewFetchParams{Fence: l.fence, Seconds: leaseTime.Seconds()}))
	})
}

// Release gives the item up, so that anyone may claim it at once.
func (l *Lease) Release(ctx context.Context) error {
	return l.query(ctx, "release", func(ctx context.Context, q *db.Queries) error { return held(q.EndFetch(ctx, l.fence)) })
}

// Fail gives the item up and lets all servers remember why for a while. A tag
// the upstream no longer has is forgotten.
func (l *Lease) Fail(ctx context.Context, failure Failure, remember time.Duration) error {
	return l.query(ctx, "fail", func(ctx context.Context, _ *db.Queries) error {
		return pgx.BeginFunc(ctx, l.store.pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := held(q.FailFetch(ctx, db.FailFetchParams{Fence: l.fence, Failure: string(failure), Seconds: remember.Seconds()})); err != nil {
				return err
			}
			if failure == FailureNotFound && l.Item.IsTag() {
				if err := q.DeleteTag(ctx, db.DeleteTagParams{Upstream: l.Item.Upstream, Repository: l.Item.Repository, Tag: l.Item.Reference}); err != nil {
					return err
				}
			}
			// Clients choose the names, so old failures must not pile up.
			return q.DeleteOldFetches(ctx)
		})
	})
}

// Confirm records that the leased tag points to digest and ends the lease. It
// returns ErrNotFound, and keeps the lease, when that content is not stored.
func (l *Lease) Confirm(ctx context.Context, digest string) error {
	content, err := l.store.Get(ctx, l.Item.key(digest))
	if err != nil {
		return err
	}
	_ = content.Close()
	return l.query(ctx, "confirm", func(ctx context.Context, _ *db.Queries) error {
		return pgx.BeginFunc(ctx, l.store.pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := held(q.EndFetch(ctx, l.fence)); err != nil {
				return err
			}
			return l.tag(ctx, q, digest)
		})
	})
}

// tag records what the leased item points to, if it is a tag.
func (l *Lease) tag(ctx context.Context, q *db.Queries, digest string) error {
	if !l.Item.IsTag() {
		return nil
	}
	current, err := q.CurrentDataKey(ctx)
	if err != nil {
		return err
	}
	key, err := l.store.root.DataKey(keys.Wrapped{ID: current.ID, Sealed: current.Wrapped, MAC: current.Mac})
	if err != nil {
		return err
	}
	return q.UpsertTag(ctx, db.UpsertTagParams{
		Upstream: l.Item.Upstream, Repository: l.Item.Repository, Tag: l.Item.Reference, Digest: digest,
		DataKey: current.ID, Mac: key.Sign(tagFields(l.Item, digest)...),
	})
}

// tagFields is what the row of a tag says, for its signature.
func tagFields(item Item, digest string) []string {
	return []string{"tag", item.Upstream, item.Repository, item.Reference, digest}
}

// query is the store's, except that a lost lease is an answer of the database
// and not a failure of it.
func (l *Lease) query(ctx context.Context, operation string, do func(context.Context, *db.Queries) error) error {
	lost := false
	err := l.store.query(ctx, operation, func(ctx context.Context, q *db.Queries) error {
		err := do(ctx, q)
		if lost = errors.Is(err, ErrLeaseLost); lost {
			return nil
		}
		return err
	})
	if lost {
		return ErrLeaseLost
	}
	return err
}

// Find opens the stored copy of item, or returns ErrNotFound. For a tag, the
// content's Age says how long ago the upstream was asked about it.
func (s *Store) Find(ctx context.Context, item Item) (*Content, error) {
	if !item.IsTag() {
		return s.Get(ctx, item.key(item.Reference))
	}
	var row db.FindTagRow
	err := s.query(ctx, "find_tag", func(ctx context.Context, q *db.Queries) (err error) {
		row, err = q.FindTag(ctx, db.FindTagParams{Upstream: item.Upstream, Repository: item.Repository, Tag: item.Reference})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	key, err := s.root.DataKey(keys.Wrapped{ID: row.KeyID, Sealed: row.Wrapped, MAC: row.KeyMac})
	if err != nil {
		return nil, err
	}
	if !key.Signed(row.Mac, tagFields(item, row.Digest)...) {
		return nil, s.forged(ctx, "tag rows", item.key(row.Digest), "the row of the tag "+item.Reference+" in tags")
	}
	content, err := s.Get(ctx, item.key(row.Digest))
	if err != nil {
		return nil, err
	}
	content.Age = time.Duration(row.Age * float64(time.Second))
	return content, nil
}

// Pause keeps every server from asking upstream for a time. A longer pause
// that is already there stays.
func (s *Store) Pause(ctx context.Context, upstream string, wait time.Duration) error {
	return s.query(ctx, "pause", func(ctx context.Context, q *db.Queries) error {
		return q.PauseUpstream(ctx, db.PauseUpstreamParams{Upstream: upstream, Seconds: wait.Seconds()})
	})
}

// Paused returns how much of upstream's pause is left, or 0.
func (s *Store) Paused(ctx context.Context, upstream string) (time.Duration, error) {
	var seconds float64
	err := s.query(ctx, "find_pause", func(ctx context.Context, q *db.Queries) (err error) {
		seconds, err = q.FindPause(ctx, upstream)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return time.Duration(seconds * float64(time.Second)), err
}

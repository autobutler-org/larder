package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/db"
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

// Key names what the item is once its digest is known.
func (i Item) Key(digest string) Key {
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
// the upstream no longer has must be asked for again after that, also if the
// upstream is down then.
func (l *Lease) Fail(ctx context.Context, failure Failure, remember time.Duration) error {
	return l.query(ctx, "fail", func(ctx context.Context, _ *db.Queries) error {
		return pgx.BeginFunc(ctx, l.store.pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := held(q.FailFetch(ctx, db.FailFetchParams{Fence: l.fence, Failure: string(failure), Seconds: remember.Seconds()})); err != nil {
				return err
			}
			if failure == FailureNotFound && l.Item.IsTag() {
				if err := q.DeleteTagCheck(ctx, db.DeleteTagCheckParams{Upstream: l.Item.Upstream, Repository: l.Item.Repository, Tag: l.Item.Reference}); err != nil {
					return err
				}
			}
			// Clients choose the names, so old failures must not pile up.
			return q.DeleteOldFetches(ctx)
		})
	})
}

// Confirm ends the lease without storing anything. If the item is a tag, it
// records that the tag points to digest now.
func (l *Lease) Confirm(ctx context.Context, digest string) error {
	return l.query(ctx, "confirm", func(ctx context.Context, _ *db.Queries) error {
		return pgx.BeginFunc(ctx, l.store.pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := held(q.EndFetch(ctx, l.fence)); err != nil {
				return err
			}
			return l.point(ctx, q, digest)
		})
	})
}

// point records what the leased item points to, if it is a tag.
func (l *Lease) point(ctx context.Context, q *db.Queries, digest string) error {
	if !l.Item.IsTag() {
		return nil
	}
	if err := l.store.pointTag(ctx, q, l.Item.Key(digest), l.Item.Reference); err != nil {
		return err
	}
	return q.CheckTag(ctx, db.CheckTagParams{Upstream: l.Item.Upstream, Repository: l.Item.Repository, Tag: l.Item.Reference})
}

// keyError is a failure to open a data key, which is not the database's.
type keyError struct{ error }

func (e keyError) Unwrap() error { return e.error }

// query is the store's, except that a lost lease and a keyError are not
// reported as failures of the database.
func (l *Lease) query(ctx context.Context, operation string, do func(context.Context, *db.Queries) error) error {
	var apart error
	err := l.store.query(ctx, operation, func(ctx context.Context, q *db.Queries) error {
		err := do(ctx, q)
		if _, ok := errors.AsType[keyError](err); ok || errors.Is(err, ErrLeaseLost) {
			apart = err
			return nil
		}
		return err
	})
	if apart != nil {
		return apart
	}
	return err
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

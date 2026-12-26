package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/jackc/pgx/v5"
)

// GoSettle is how far past a moment the Go index must have been read to count
// as complete up to it. So much of it is read again each time. It covers
// entries that show up late, and a difference between the clocks of the index
// and of Postgres.
const GoSettle = time.Minute

// GoEntry is a line of the Go index: when the module mirror first had a
// version.
type GoEntry struct {
	Module, Version string
	CachedAt        time.Time
}

// GoIndexState says which part of the Go index larder holds.
type GoIndexState struct {
	// Since and Until are by the index's clock.
	Since, Until time.Time
	// Ready means the index was read to its end at least once.
	Ready bool
}

// Settled reports whether the index was read past at.
func (s GoIndexState) Settled(at time.Time) bool { return !at.Add(GoSettle).After(s.Until) }

// GoRelease is what larder knows of one version of a module.
type GoRelease struct {
	// CachedAt is when the mirror first had it, if the index says so.
	CachedAt time.Time
	// FirstSeen is when the mirror first gave larder its .info file, by the
	// database's clock, and CommittedAt is the time in that file.
	FirstSeen, CommittedAt time.Time
	// Damaged means something else than larder changed a row about it.
	Damaged bool
}

// GoReleases is what the store knows of versions of one module.
type GoReleases struct {
	Now   time.Time
	Index GoIndexState
	// ByVersion has no entry for a version that nothing is known of.
	ByVersion map[string]GoRelease
}

func micros(at time.Time) string { return strconv.FormatInt(at.UnixMicro(), 10) }

func goStateFields(s GoIndexState) []string {
	return []string{"go index state", micros(s.Since), micros(s.Until), strconv.FormatBool(s.Ready)}
}

func goEntryFields(e GoEntry) []string {
	return []string{"go index", e.Module, e.Version, micros(e.CachedAt)}
}

func goVersionFields(module, version string, firstSeen, committedAt time.Time) []string {
	return []string{"go version", module, version, micros(firstSeen), micros(committedAt)}
}

// goIndexState reads the state. A row larder did not write counts as nothing
// read, and is reported.
func (s *Store) goIndexState(ctx context.Context, q *db.Queries, k *signers) (state GoIndexState, database, keyErr error) {
	row, err := q.GoIndexState(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, nil, nil
	}
	if err != nil {
		return state, err, nil
	}
	signer, err := k.open(row.DataKey)
	if err != nil {
		return state, nil, err
	}
	read := GoIndexState{row.Since, row.Until, row.Ready}
	if !signer.Signed(row.Mac, goStateFields(read)...) {
		s.reportGoRow(ctx, "go_index_state", "", "")
		return state, nil, nil
	}
	return read, nil, nil
}

// ReadGoIndex reads the next page of the Go index and saves it together with
// the new position, in one transaction. page returns the entries from a time
// on, some of them later than until, and whether they reach the end of the
// index. more means there is more to read now. It is false also while another
// server reads. Entries older than minAge are dropped.
func (s *Store) ReadGoIndex(ctx context.Context, minAge time.Duration, page func(ctx context.Context, since, until time.Time) (entries []GoEntry, last bool, err error)) (more bool, err error) {
	// Apart from the page, so that the metric shows an index that never answers.
	err = s.signing(ctx, "go_index", func(ctx context.Context, q *db.Queries, k *signers) (database, _ error) {
		now, err := q.Now(ctx)
		if err != nil {
			return err, nil
		}
		id, signer, err := k.current()
		if err != nil {
			return nil, err
		}
		start := now.Add(-minAge)
		state := GoIndexState{Since: start, Until: start}
		return q.InitGoIndexState(ctx, db.InitGoIndexStateParams{Since: start, Until: start, DataKey: id, Mac: signer.Sign(goStateFields(state)...)}), nil
	})
	if err != nil {
		return false, err
	}

	// This connection stays in use while the index answers. The transaction is
	// what keeps other servers out, so one that dies or hangs holds up nobody.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, fmt.Errorf("%w: go_index: %w", ErrDatabase, err)
	}
	defer func() {
		limited, cancel := context.WithTimeout(context.WithoutCancel(ctx), opTimeout)
		defer cancel()
		_ = tx.Rollback(limited) // does nothing after the commit
	}()
	var keyErr error
	within := func(do func(context.Context, *db.Queries) error) error {
		err := s.query(ctx, "go_index", func(ctx context.Context, _ *db.Queries) error { return do(ctx, db.New(tx)) })
		return errors.Join(err, keyErr)
	}

	var (
		mine  bool
		now   time.Time
		state GoIndexState
		k     *signers
	)
	err = within(func(ctx context.Context, q *db.Queries) (err error) {
		if mine, err = q.LockGoIndex(ctx); err != nil || !mine {
			return err
		}
		if now, err = q.Now(ctx); err != nil {
			return err
		}
		if k, err = s.signers(ctx, q); err != nil {
			return err
		}
		state, err, keyErr = s.goIndexState(ctx, q, k)
		return err
	})
	if err != nil || !mine {
		return false, err
	}
	oldest := now.Add(-minAge)
	if state.Since.IsZero() || state.Since.After(oldest) {
		// The minimum age was raised, or the row is not larder's.
		state = GoIndexState{Since: oldest, Until: oldest}
	}

	since := state.Until.Add(-GoSettle)
	if since.Before(state.Since) {
		since = state.Since
	}
	entries, last, err := page(ctx, since, state.Until)
	if err != nil {
		return false, err
	}

	err = within(func(ctx context.Context, q *db.Queries) error {
		id, signer, err := k.current()
		if err != nil {
			keyErr = err
			return nil
		}
		add := db.AddGoIndexEntriesParams{DataKey: id}
		for _, e := range entries {
			// What Postgres keeps, and so what mac has to cover.
			e.CachedAt = e.CachedAt.Truncate(time.Microsecond)
			if e.CachedAt.After(state.Until) {
				state.Until = e.CachedAt
			}
			add.Modules, add.Versions, add.Times = append(add.Modules, e.Module), append(add.Versions, e.Version), append(add.Times, e.CachedAt)
			add.Macs = append(add.Macs, signer.Sign(goEntryFields(e)...))
		}
		if len(entries) > 0 {
			if err := q.AddGoIndexEntries(ctx, add); err != nil {
				return err
			}
		}
		if last {
			if err := q.PruneGoIndex(ctx, db.PruneGoIndexParams{Oldest: oldest, Settled: state.Until.Add(-GoSettle)}); err != nil {
				return err
			}
			state.Since, state.Ready = oldest, true
		}
		if err := q.SaveGoIndexState(ctx, db.SaveGoIndexStateParams{
			Since: state.Since, Until: state.Until, Ready: state.Ready, DataKey: id, Mac: signer.Sign(goStateFields(state)...), Succeeded: last,
		}); err != nil {
			return err
		}
		return tx.Commit(ctx)
	})
	return !last && err == nil, err
}

// GoIndexAge returns how many seconds ago the Go index was last read to its
// end.
func (s *Store) GoIndexAge(ctx context.Context) (float64, error) {
	return db.New(s.pool).GoIndexAge(ctx)
}

// GoReleases returns what is known of versions of a module.
func (s *Store) GoReleases(ctx context.Context, module string, versions ...string) (known GoReleases, err error) {
	known.ByVersion = map[string]GoRelease{}
	err = s.signing(ctx, "go_versions", func(ctx context.Context, q *db.Queries, k *signers) (database, keyErr error) {
		// The order matters while another server reads the index: the entries
		// must be at least as new as the state, and the time no newer.
		if known.Now, database = q.Now(ctx); database != nil {
			return database, nil
		}
		if known.Index, database, keyErr = s.goIndexState(ctx, q, k); database != nil || keyErr != nil {
			return database, keyErr
		}
		entries, err := q.GoIndexEntries(ctx, db.GoIndexEntriesParams{Module: module, Versions: versions})
		if err != nil {
			return err, nil
		}
		for _, row := range entries {
			signer, err := k.open(row.DataKey)
			if err != nil {
				return nil, err
			}
			release := GoRelease{CachedAt: row.CachedAt}
			if !signer.Signed(row.Mac, goEntryFields(GoEntry{module, row.Version, row.CachedAt})...) {
				s.reportGoRow(ctx, "go_index", module, row.Version)
				release.Damaged = true
			}
			known.ByVersion[row.Version] = release
		}
		seen, err := q.GoVersions(ctx, db.GoVersionsParams{Module: module, Versions: versions})
		if err != nil {
			return err, nil
		}
		for _, row := range seen {
			signer, err := k.open(row.DataKey)
			if err != nil {
				return nil, err
			}
			release := known.ByVersion[row.Version]
			release.FirstSeen, release.CommittedAt = row.FirstSeen, row.CommittedAt
			if !signer.Signed(row.Mac, goVersionFields(module, row.Version, row.FirstSeen, row.CommittedAt)...) {
				s.reportGoRow(ctx, "go_versions", module, row.Version)
				release.Damaged = true
			}
			known.ByVersion[row.Version] = release
		}
		return nil, nil
	})
	return known, err
}

// RememberGoVersion records that the module mirror has a version now. It
// changes nothing when there is a record already.
func (s *Store) RememberGoVersion(ctx context.Context, module, version string, committedAt time.Time) error {
	return s.signing(ctx, "go_remember", func(ctx context.Context, q *db.Queries, k *signers) (database, _ error) {
		id, signer, err := k.current()
		if err != nil {
			return nil, err
		}
		now, err := q.Now(ctx)
		if err != nil {
			return err, nil
		}
		committedAt = committedAt.Truncate(time.Microsecond)
		return q.InsertGoVersion(ctx, db.InsertGoVersionParams{
			Module: module, Version: version, FirstSeen: now, CommittedAt: committedAt,
			DataKey: id, Mac: signer.Sign(goVersionFields(module, version, now, committedAt)...),
		}), nil
	})
}

// reportGoRow counts and logs a row larder did not write.
func (s *Store) reportGoRow(ctx context.Context, table, module, version string) {
	s.tel.IntegrityFailure(ctx, telemetry.SourceStorage)
	s.tel.Logger().ErrorContext(ctx, "a database row was changed by something else than larder, so it is ignored; find out how, then delete it",
		"table", table, "name", module, "version", version)
}

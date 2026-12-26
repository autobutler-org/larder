package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/minio/minio-go/v7"
	"golang.org/x/sync/errgroup"
)

// Removing content takes several steps, and a server can be killed after each.
//
// An object that nothing needs moves from the table objects to removed_objects
// in one transaction, which waits for everyone about to refer to it. From then
// on it cannot be found, and content with the same digest is stored under a new
// name. The object itself is deleted hours later, when every download that
// began before has ended, and its row after that.
//
// Every step can run on several servers at once without harm. The rows in jobs
// only keep them from doing the same work twice.

const (
	// ReadLimit is the longest a download may take. A cached object stays in
	// the bucket for 6 hours after its removal (RemoveObject in cleanup.sql).
	ReadLimit = 5 * time.Hour
	// deletesAtOnce leaves most of maxRequests to clients.
	deletesAtOnce = 16
	// batch is how many objects cleanup looks at in one query. The queries in
	// cleanup.sql have it as their limit.
	batch = 1000
	// objectPrefix is what the name of every object starts with.
	objectPrefix = "o/"
	// turnObject says who used the bucket last.
	turnObject = "larder/turn"
	// retryJob is the most time until a job that failed is tried again.
	retryJob = 10 * time.Minute
)

// ErrTooSlow means a download took longer than larder allows.
var ErrTooSlow = errors.New("the download took longer than 5 hours, and its object may be deleted soon")

// tx runs one transaction as an operation. Read committed, so what follows a
// lock sees what its last holder did.
func (s *Store) tx(ctx context.Context, operation string, do func(context.Context, *db.Queries) error) error {
	return s.query(ctx, operation, func(ctx context.Context, _ *db.Queries) error {
		return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error { return do(ctx, db.New(tx)) })
	})
}

// Job is work that one server at a time does, every so often.
type Job struct {
	// Name is a row in the table jobs.
	Name string
	// Every is the time from the end of one run to the next one.
	Every time.Duration
	// Limit is how long a run may take, and how long a killed server keeps the
	// others from starting one.
	Limit time.Duration
	Do    func(context.Context) error
}

// Run does job if it is due and no server is doing it.
func (s *Store) Run(ctx context.Context, job Job) error {
	due := false
	if err := s.query(ctx, "job", func(ctx context.Context, q *db.Queries) error {
		n, err := q.ClaimJob(ctx, db.ClaimJobParams{Name: job.Name, Seconds: job.Limit.Seconds()})
		due = n > 0
		return err
	}); err != nil || !due {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, job.Limit)
	defer cancel()
	err := job.Do(limited)
	next := job.Every
	switch {
	case ctx.Err() != nil:
		// This server stops. Another one can go on at once.
		next = 0
	case err != nil:
		next = min(job.Every, retryJob)
	}
	return errors.Join(err, s.query(context.WithoutCancel(ctx), "job", func(ctx context.Context, q *db.Queries) error {
		return q.EndJob(ctx, db.EndJobParams{Name: job.Name, Seconds: next.Seconds(), Succeeded: err == nil})
	}))
}

// Cleanup keeps the cache within its limit and removes what killed servers and
// clients left behind.
func (s *Store) Cleanup(ctx context.Context) error {
	return errors.Join(
		s.takeTurn(ctx),
		s.removeAbandoned(ctx),
		s.removeUnused(ctx),
		s.evict(ctx),
		s.deleteRemoved(ctx),
	)
}

// Sweep forgets pushed blobs that no manifest names, and deletes objects of
// which the database knows nothing. named returns the blobs a manifest names;
// it is asked about those an older larder stored without looking.
func (s *Store) Sweep(ctx context.Context, named func(mediaType string, raw []byte) ([]string, error)) error {
	return errors.Join(
		s.readManifests(ctx, named),
		s.forgetUnreferenced(ctx),
		s.deleteUnknown(ctx),
	)
}

// removeAbandoned removes uploads that clients did not finish, and the objects
// of writes that ended without an answer.
func (s *Store) removeAbandoned(ctx context.Context) error {
	for {
		err := s.endUpload(ctx, func(ctx context.Context, q *db.Queries) (string, error) { return q.LockAbandonedUpload(ctx) })
		if errors.Is(err, ErrNotFound) {
			break
		}
		if err != nil {
			return fmt.Errorf("remove an abandoned upload: %w", err)
		}
	}
	n, err := s.removeWrites(ctx)
	if n > 0 {
		s.tel.Logger().InfoContext(ctx, "removed what unfinished writes left", "writes", n)
	}
	return err
}

// removeWrites removes the objects, whole or in parts, whose writer has not
// been heard of for an hour. It returns how many.
func (s *Store) removeWrites(ctx context.Context) (n int, err error) {
	for {
		found := false
		limited, cancel := context.WithTimeout(ctx, 3*opTimeout)
		// The row stays locked until its object is gone, so the writer, if it
		// is alive after all, cannot make the object ready in between.
		err := pgx.BeginFunc(limited, s.pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			row, err := q.AbandonedWrite(limited)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := s.remove(limited, row.Name, row.UploadID); err != nil {
				return err
			}
			found = true
			return q.DeleteObject(limited, row.Name)
		})
		cancel()
		if err != nil {
			return n, fmt.Errorf("remove an abandoned write: %w", err)
		}
		if !found {
			return n, nil
		}
		n++
	}
}

// removeUnused removes the objects that no repository has any more.
func (s *Store) removeUnused(ctx context.Context) error {
	for {
		var unused []db.UnusedObjectsRow
		if err := s.query(ctx, "clean", func(ctx context.Context, q *db.Queries) (err error) {
			unused, err = q.UnusedObjects(ctx)
			return err
		}); err != nil {
			return err
		}
		progress := false
		for _, object := range unused {
			removed, err := s.removeObject(ctx, object.Name, object.Digest, false)
			if err != nil {
				return err
			}
			progress = progress || removed
		}
		if len(unused) < batch || !progress {
			return nil
		}
	}
}

// evict removes cached objects, the least recently used first, until the rest
// is within the limit.
//
// ponytail: adds up and sorts all rows in each run. Keep a running total and an
// index by time if the tables grow past what that costs.
func (s *Store) evict(ctx context.Context) error {
	var over, evicted, freed int64
	defer func() {
		if evicted > 0 {
			s.tel.Logger().InfoContext(ctx, "evicted the least recently used objects from the cache", "objects", evicted, "bytes", freed)
		}
	}()
	for {
		var oldest []db.LeastRecentlyUsedRow
		if err := s.query(ctx, "clean", func(ctx context.Context, q *db.Queries) error {
			total, err := q.TotalSize(ctx)
			if over = total.Cached - s.cacheLimit; err != nil || over <= 0 {
				return err
			}
			oldest, err = q.LeastRecentlyUsed(ctx)
			return err
		}); err != nil {
			return err
		}
		progress := false
		for _, object := range oldest {
			if over <= 0 {
				return nil
			}
			removed, err := s.removeObject(ctx, object.Name, object.Digest, true)
			if err != nil {
				return err
			}
			if removed {
				progress = true
				over -= object.Size
				freed += object.Size
				evicted++
			}
		}
		if !progress {
			return nil
		}
	}
}

// removeObject takes a ready object out of use, unless someone needs it by
// now. With evict, repositories of an upstream do not count.
func (s *Store) removeObject(ctx context.Context, name, digest string, evict bool) (removed bool, err error) {
	err = s.tx(ctx, "clean", func(ctx context.Context, q *db.Queries) error {
		if err := hold(ctx, q, name, digest); err != nil {
			return err
		}
		n, err := q.RemoveObject(ctx, db.RemoveObjectParams{Name: name, Evict: evict})
		removed = n > 0
		return err
	})
	return removed, err
}

// hold keeps everyone from beginning to use an object, or from storing its
// digest, until the transaction ends. In this order, which commit has too.
func hold(ctx context.Context, q *db.Queries, name, digest string) error {
	if err := q.LockDigest(ctx, digest); err != nil {
		return err
	}
	return q.HoldObject(ctx, name)
}

// deleteRemoved deletes the objects whose time in removed_objects is over.
func (s *Store) deleteRemoved(ctx context.Context) error {
	for {
		var due []db.DueObjectsRow
		if err := s.query(ctx, "clean", func(ctx context.Context, q *db.Queries) (err error) {
			due, err = q.DueObjects(ctx)
			return err
		}); err != nil || len(due) == 0 {
			return err
		}
		names := make([]string, 0, len(due))
		for _, object := range due {
			names = append(names, object.Name)
		}
		if err := s.deleteAll(ctx, names, func(ctx context.Context, q *db.Queries, gone []string) error { return q.ForgetRemoved(ctx, gone) }, func(i int) {
			kind := telemetry.RemovedCache
			if due[i].Hosted {
				kind = telemetry.RemovedHosted
			}
			s.tel.StorageRemoved(ctx, kind, due[i].Size)
		}); err != nil {
			return err
		}
	}
}

// deleteAll deletes objects from the bucket and then forgets the rows of those
// that are gone. It calls count with the index of each.
func (s *Store) deleteAll(ctx context.Context, names []string, forget func(context.Context, *db.Queries, []string) error, count func(i int)) error {
	var (
		group  errgroup.Group
		mu     sync.Mutex
		gone   []string
		counts []int
		errs   []error
	)
	group.SetLimit(deletesAtOnce)
	for i, name := range names {
		group.Go(func() error {
			err := s.remove(ctx, name, "")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return nil
			}
			gone, counts = append(gone, name), append(counts, i)
			return nil
		})
	}
	_ = group.Wait()
	if len(gone) > 0 {
		if err := s.query(context.WithoutCancel(ctx), "clean", func(ctx context.Context, q *db.Queries) error { return forget(ctx, q, gone) }); err != nil {
			errs = append(errs, err)
		} else {
			for _, i := range counts {
				count(i)
			}
		}
	}
	if len(errs) > 0 {
		// The others most likely say the same.
		return fmt.Errorf("%d of %d objects were not deleted: %w", len(names)-len(gone), len(names), errs[0])
	}
	return nil
}

// readManifests records what the manifests name that an older larder stored.
// One that cannot be read is skipped, which keeps its repository's blobs.
func (s *Store) readManifests(ctx context.Context, named func(mediaType string, raw []byte) ([]string, error)) error {
	var last db.UnreadManifestsRow
	for {
		var unread []db.UnreadManifestsRow
		if err := s.query(ctx, "sweep", func(ctx context.Context, q *db.Queries) (err error) {
			unread, err = q.UnreadManifests(ctx, db.UnreadManifestsParams{AfterRepository: last.Repository, AfterDigest: last.Digest})
			return err
		}); err != nil || len(unread) == 0 {
			return err
		}
		for _, last = range unread {
			if err := s.readManifest(ctx, last.Repository, last.Digest, named); err != nil && !errors.Is(err, ErrNotFound) {
				if ctx.Err() != nil {
					return err
				}
				s.tel.Logger().WarnContext(ctx, "a hosted manifest cannot be read, so unused blobs of its repository are kept",
					"repository", last.Repository, "digest", last.Digest, "err", err)
			}
		}
	}
}

func (s *Store) readManifest(ctx context.Context, repository, digest string, named func(mediaType string, raw []byte) ([]string, error)) error {
	content, err := s.Get(ctx, Key{Upstream: Hosted, Repository: repository, Kind: KindManifest, Digest: digest}, true)
	if err != nil {
		return err
	}
	defer content.Close()
	raw, err := io.ReadAll(content)
	if err != nil {
		return err
	}
	blobs, err := named(content.MediaType, raw)
	if err != nil {
		return err
	}
	return s.query(ctx, "sweep", func(ctx context.Context, q *db.Queries) error { return setNeeds(ctx, q, repository, digest, blobs) })
}

// setNeeds records which blobs a hosted manifest names. None is not the same
// as not knowing.
func setNeeds(ctx context.Context, q *db.Queries, repository, digest string, blobs []string) error {
	return q.SetNeeds(ctx, db.SetNeedsParams{Repository: repository, Digest: digest, Needs: append([]string{}, blobs...)})
}

// forgetUnreferenced takes from hosted repositories the blobs that no manifest
// there names. Pushing or checking one keeps it for a day.
func (s *Store) forgetUnreferenced(ctx context.Context) error {
	for {
		var forgotten int64
		if err := s.tx(ctx, "sweep", func(ctx context.Context, q *db.Queries) error {
			locked, err := q.LockUnreferenced(ctx)
			if err != nil || len(locked) == 0 {
				return err
			}
			var which db.DeleteUnreferencedParams
			for _, blob := range locked {
				which.Repositories, which.Digests = append(which.Repositories, blob.Repository), append(which.Digests, blob.Digest)
			}
			forgotten, err = q.DeleteUnreferenced(ctx, which)
			return err
		}); err != nil {
			return err
		}
		if forgotten == 0 {
			return nil
		}
		s.tel.Logger().InfoContext(ctx, "forgot pushed blobs that no manifest names", "blobs", forgotten)
	}
}

// deleteUnknown lists the bucket and deletes objects that had no row for two
// days, which takes at least three runs a day apart. Such an object is left
// when a request to store it arrives after larder gave it up.
//
// After the database was replaced or restored, objects without a row may be
// ones a later restore brings back. takeTurn notices and holds this off.
func (s *Store) deleteUnknown(ctx context.Context) error {
	if err := s.takeTurn(ctx); err != nil {
		return err
	}
	begin, err := s.Now(ctx)
	if err != nil {
		return err
	}
	var listed db.NoticeUnknownParams
	notice := func() error {
		defer func() { listed = db.NoticeUnknownParams{} }()
		return s.query(ctx, "sweep", func(ctx context.Context, q *db.Queries) error { return q.NoticeUnknown(ctx, listed) })
	}
	for object, err := range s.List(ctx, objectPrefix) {
		if err != nil {
			return err
		}
		listed.Names, listed.Sizes = append(listed.Names, object.Name), append(listed.Sizes, object.Size)
		if len(listed.Names) == batch {
			if err := notice(); err != nil {
				return err
			}
		}
	}
	if err := notice(); err != nil {
		return err
	}
	if err := s.query(ctx, "sweep", func(ctx context.Context, q *db.Queries) error { return q.DeleteUnlisted(ctx, begin) }); err != nil {
		return err
	}
	for {
		var unknown []db.UnknownObjectsRow
		if err := s.query(ctx, "sweep", func(ctx context.Context, q *db.Queries) (err error) {
			unknown, err = q.UnknownObjects(ctx)
			return err
		}); err != nil || len(unknown) == 0 {
			return err
		}
		names := make([]string, 0, len(unknown))
		for _, object := range unknown {
			names = append(names, object.Name)
		}
		s.tel.Logger().WarnContext(ctx, "deleting objects from the bucket that no row names", "objects", len(names))
		if err := s.deleteAll(ctx, names, func(ctx context.Context, q *db.Queries, gone []string) error { return q.ForgetUnknown(ctx, gone) },
			func(i int) { s.tel.StorageRemoved(ctx, telemetry.RemovedUnknown, unknown[i].Size) }); err != nil {
			return err
		}
	}
}

// takeTurn leaves a new random name in the bucket, and checks that this
// database knows the one that was there. If it does not, the bucket was last
// used with another database or a later state of this one, and no unknown
// object is deleted for the time a snapshot may be restored.
func (s *Store) takeTurn(ctx context.Context) error {
	last, err := s.lastTurn(ctx)
	if err != nil {
		return err
	}
	next := rand.Text()
	known := false
	if err := s.tx(ctx, "turn", func(ctx context.Context, q *db.Queries) (err error) {
		if known, err = q.HasTurn(ctx, last); err != nil {
			return err
		}
		if !known {
			if err := q.HoldUnknown(ctx); err != nil {
				return err
			}
		}
		// Before the bucket has it, so that a server killed in between does not
		// look like a restored database.
		return q.BeginTurn(ctx, next)
	}); err != nil {
		return err
	}
	if !known && last != "" {
		s.tel.Logger().WarnContext(ctx, "the bucket was last used with another state of the database, so objects without a row are kept for 8 days; "+
			"this is right after a restore, and otherwise means that two databases share the bucket")
	}
	limited, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "turn")
	_, err = minio.Core{Client: s.client}.PutObject(limited, s.bucket, turnObject, strings.NewReader(next), int64(len(next)), "", "", minio.PutObjectOptions{ContentType: "text/plain"})
	done(err)
	if err != nil {
		return fmt.Errorf("%w: write %s: %w", ErrBucket, turnObject, err)
	}
	return s.query(ctx, "turn", func(ctx context.Context, q *db.Queries) error { return q.DeleteOldTurns(ctx) })
}

// lastTurn returns what takeTurn left in the bucket last, or "".
func (s *Store) lastTurn(ctx context.Context) (turn string, err error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "turn")
	var raw []byte
	body, _, _, err := minio.Core{Client: s.client}.GetObject(ctx, s.bucket, turnObject, minio.GetObjectOptions{})
	if err == nil {
		defer body.Close()
		raw, err = io.ReadAll(io.LimitReader(body, 100))
	}
	if minio.ToErrorResponse(err).Code == minio.NoSuchKey {
		err = nil
	}
	done(err)
	if err != nil {
		return "", fmt.Errorf("%w: read %s: %w", ErrBucket, turnObject, err)
	}
	// Postgres takes no other bytes, and larder wrote none.
	return strings.ToValidUTF8(strings.ReplaceAll(string(raw), "\x00", ""), ""), nil
}

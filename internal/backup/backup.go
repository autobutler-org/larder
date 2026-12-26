// Package backup copies the database and the hosted objects to a second
// bucket, and restores them into an empty database.
//
// Everything of one database goes into a folder of its own, a set. It holds
// the hosted objects as they are, encrypted already, and snapshots: the tables,
// encrypted to the root key and to the recovery key (snapshot.go). A snapshot is
// written after every object it names, and an object is deleted after every
// snapshot that names it, so each snapshot can be restored at any time. A
// restored database (restore.go) begins a new set, and never deletes from the
// one it came from.
//
// One server at a time takes the backup. The package does not decide when a
// server tries, does not report metrics, and has no cryptography of its own;
// internal/keys has it.
package backup

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
	"golang.org/x/sync/errgroup"
)

const (
	// interval is the time from the start of one backup to the next, and
	// retryAfter the time after one that failed.
	interval   = time.Hour
	retryAfter = 5 * time.Minute
	// keepFor is how long snapshots are kept. An object is kept for a day more
	// than the last snapshot that names it.
	keepFor     = 7 * 24 * time.Hour
	keepDropped = keepFor + 24*time.Hour
	// leaseTime is how long another server waits before it takes over from one
	// that died.
	leaseTime = 30 * time.Second

	// opTimeout bounds each small operation.
	opTimeout = 10 * time.Second
	// partSize is how much of an object is held in memory, and copies how many
	// objects are copied at once. docs/configuration.md has the sum.
	partSize = 16 << 20
	copies   = 2
	// partTimeout bounds copying one part.
	partTimeout = 5 * time.Minute
	// snapshotTimeout bounds writing or reading all tables.
	snapshotTimeout = time.Hour
	// maxRequests is the most requests to each bucket at once.
	maxRequests = 8

	// objects is what the names of objects start with in the live bucket.
	objects   = "o/"
	snapshots = "snapshots/"
)

var (
	// ErrNotDue means that another server has the job, or did it recently.
	ErrNotDue = errors.New("another server is taking a backup")
	// ErrOff means that the configuration names no backup bucket.
	ErrOff = errors.New("there is no backup bucket; name one in the backup section of the configuration, as docs/configuration.md describes")
	// ErrNewerSchema means that this larder does not know every table.
	ErrNewerSchema = errors.New("the database was migrated by a newer larder, which has to take the backup")

	errLeaseLost = errors.New("the lease on the backup ran out, so another server takes it")
)

// bucket is a folder of a bucket, or with an empty prefix all of it.
type bucket struct {
	client       *minio.Client
	name, prefix string
}

func (b bucket) in(folder string) bucket {
	b.prefix += folder
	return b
}

// list returns the size of every object whose name starts with prefix.
func (b bucket) list(ctx context.Context, prefix string) (map[string]int64, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	found := map[string]int64{}
	for object := range b.client.ListObjectsIter(ctx, b.name, minio.ListObjectsOptions{Prefix: b.prefix + prefix, Recursive: true}) {
		if object.Err != nil {
			return nil, fmt.Errorf("list the bucket %s: %w", b.name, object.Err)
		}
		found[object.Key[len(b.prefix):]] = object.Size
	}
	// The iterator of a canceled context ends without saying so.
	return found, ctx.Err()
}

func (b bucket) remove(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	if err := b.client.RemoveObject(ctx, b.name, b.prefix+name, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("delete %s from the bucket %s: %w", b.prefix+name, b.name, err)
	}
	return nil
}

// options are for every write. The checksum lets the bucket refuse bytes that
// were damaged on the way.
func options() minio.PutObjectOptions {
	return minio.PutObjectOptions{ContentType: "application/octet-stream", PartSize: partSize, SendContentMd5: true}
}

// Backup is one database, its bucket and the bucket for its backups.
type Backup struct {
	pool       *pgxpool.Pool
	root       *keys.Root
	live, kept bucket
}

// New returns a Backup, or ErrOff.
func New(cfg config.Config, pool *pgxpool.Pool, root *keys.Root) (*Backup, error) {
	if cfg.Backup == nil {
		return nil, ErrOff
	}
	live, err1 := store.NewClient("storage", cfg.Storage, maxRequests)
	kept, err2 := store.NewClient("backup", *cfg.Backup, maxRequests)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	return &Backup{pool, root, bucket{live, cfg.Storage.Bucket, ""}, bucket{kept, cfg.Backup.Bucket, ""}}, nil
}

// Prepare makes the job known, so that its age counts from now on.
func (b *Backup) Prepare(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	if err := db.New(b.pool).CreateJob(ctx, telemetry.JobBackup); err != nil {
		return fmt.Errorf("prepare the backup job: %w", err)
	}
	return nil
}

// Result is a backup that was taken.
type Result struct {
	// Snapshot is its name in the backup bucket.
	Snapshot string
	// Copied is how many hosted objects were new.
	Copied int
	// Cleanup is why old snapshots and objects were not all deleted, or nil.
	// The backup is complete either way.
	Cleanup error
}

// Run takes a backup if one is due, or in any case if force is set. It returns
// ErrNotDue if not, or if another server is taking one.
func (b *Backup) Run(ctx context.Context, force bool) (Result, error) {
	latest, err := db.Latest()
	if err != nil {
		return Result{}, err
	}
	version, err := db.Version(ctx, b.pool)
	if err != nil {
		return Result{}, err
	}
	if version > latest {
		return Result{}, ErrNewerSchema
	}
	if err := b.Prepare(ctx); err != nil {
		return Result{}, err
	}
	q := db.New(b.pool)
	claiming, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	fence, err := q.ClaimJob(claiming, db.ClaimJobParams{Name: telemetry.JobBackup, Force: force, Seconds: leaseTime.Seconds()})
	if errors.Is(err, pgx.ErrNoRows) {
		return Result{}, ErrNotDue
	}
	if err != nil {
		return Result{}, fmt.Errorf("claim the backup job: %w", err)
	}

	start := time.Now()
	result, err := b.hold(ctx, fence, version)
	wait := max(0, interval-time.Since(start))
	switch {
	case ctx.Err() != nil:
		// This server stops, so another one may start at once.
		wait = 0
	case err != nil:
		wait = retryAfter
	}
	ending, cancel := context.WithTimeout(context.WithoutCancel(ctx), opTimeout)
	defer cancel()
	n, ended := q.EndJob(ending, db.EndJobParams{Name: telemetry.JobBackup, Fence: fence, Seconds: wait.Seconds(), Succeeded: err == nil})
	if err != nil {
		return Result{}, err
	}
	if ended == nil && n == 0 {
		ended = errLeaseLost
	}
	if ended != nil {
		return Result{}, fmt.Errorf("record the backup %s: %w", result.Snapshot, ended)
	}
	return result, nil
}

// hold takes the backup and renews the claim meanwhile.
func (b *Backup) hold(ctx context.Context, fence int64, version int) (Result, error) {
	working, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var renewing sync.WaitGroup
	renewing.Go(func() {
		ticker := time.NewTicker(leaseTime / 3)
		defer ticker.Stop()
		for {
			select {
			case <-working.Done():
				return
			case <-ticker.C:
				limited, done := context.WithTimeout(working, opTimeout)
				n, err := db.New(b.pool).RenewJob(limited, db.RenewJobParams{Name: telemetry.JobBackup, Fence: fence, Seconds: leaseTime.Seconds()})
				done()
				// Any error may pass before the claim ends.
				if err == nil && n == 0 {
					cancel(errLeaseLost)
				}
			}
		}
	})
	result, err := b.take(working, version)
	if err != nil && errors.Is(context.Cause(working), errLeaseLost) {
		err = errLeaseLost
	}
	cancel(nil)
	renewing.Wait()
	return result, err
}

func (b *Backup) take(ctx context.Context, version int) (result Result, err error) {
	id, err := b.set(ctx)
	if err != nil {
		return result, err
	}
	set := b.kept.in(id + "/")
	have, err := set.list(ctx, objects)
	if err != nil {
		return result, err
	}
	bring := func(names []string) error {
		var missing []string
		for _, name := range names {
			if _, ok := have[name]; !ok {
				missing = append(missing, name)
			}
		}
		if err := copyAll(ctx, b.live, set, missing); err != nil {
			return err
		}
		for _, name := range missing {
			have[name] = 0
		}
		result.Copied += len(missing)
		return nil
	}
	// Most of them before the transaction, so that it stays short.
	hosted, err := db.New(b.pool).HostedObjects(ctx)
	if err != nil {
		return result, fmt.Errorf("list the hosted objects: %w", err)
	}
	if err := bring(hosted); err != nil {
		return result, err
	}
	err = pgx.BeginTxFunc(ctx, b.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := db.New(tx)
		if hosted, err = q.HostedObjects(ctx); err != nil {
			return fmt.Errorf("list the hosted objects: %w", err)
		}
		// What was pushed since. The tables below are as of the same moment.
		if err := bring(hosted); err != nil {
			return err
		}
		taken, err := q.Now(ctx)
		if err != nil {
			return fmt.Errorf("ask the database for the time: %w", err)
		}
		result.Snapshot = set.prefix + snapshotName(taken)
		return b.writeSnapshot(ctx, tx, header{Format: format, Schema: version, Taken: taken}, result.Snapshot)
	})
	if err != nil {
		return result, err
	}
	result.Cleanup = b.prune(ctx, set, have, hosted)
	return result, nil
}

// set returns the name of this database's folder, and makes one up the first
// time. Only the holder of the job calls it.
func (b *Backup) set(ctx context.Context) (string, error) {
	q := db.New(b.pool)
	id, err := q.BackupSet(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		id = rand.Text()
		err = q.InsertBackupSet(ctx, id)
	}
	if err != nil {
		return "", fmt.Errorf("find the name of the backup set: %w", err)
	}
	return id, nil
}

// prune deletes the snapshots that are too old, and then the objects that no
// snapshot left can name. have is what the set has, and hosted what the newest
// snapshot names.
func (b *Backup) prune(ctx context.Context, set bucket, have map[string]int64, hosted []string) error {
	q := db.New(b.pool)
	now, err := q.Now(ctx)
	if err != nil {
		return fmt.Errorf("ask the database for the time: %w", err)
	}
	taken, err := set.list(ctx, snapshots)
	if err != nil {
		return err
	}
	for name := range taken {
		if at, ok := snapshotTime(name); ok && now.Sub(at) > keepFor {
			if err := set.remove(ctx, name); err != nil {
				return err
			}
		}
	}
	named := make(map[string]bool, len(hosted))
	for _, name := range hosted {
		named[name] = true
	}
	// Never nil, which the database would take for unknown.
	dropped := []string{}
	for name := range have {
		if !named[name] {
			dropped = append(dropped, name)
		}
	}
	err = errors.Join(q.KeepBackups(ctx, dropped), q.DropBackups(ctx, dropped))
	if err != nil {
		return fmt.Errorf("record the objects no longer needed: %w", err)
	}
	old, err := q.OldBackupDrops(ctx, keepDropped.Seconds())
	if err != nil {
		return fmt.Errorf("list the objects no longer needed: %w", err)
	}
	for _, name := range old {
		if err := set.remove(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

// errMissing means a bucket does not have an object that a hosted repository
// needs.
var errMissing = errors.New("the bucket does not have it")

// copyAll copies objects from one bucket to another as they are.
func copyAll(ctx context.Context, from, to bucket, names []string) error {
	group, copying := errgroup.WithContext(ctx)
	group.SetLimit(copies)
	for _, name := range names {
		if copying.Err() != nil {
			break
		}
		group.Go(func() error {
			if err := copyOne(copying, from, to, name); err != nil {
				return fmt.Errorf("copy the hosted object %s from the bucket %s to %s: %w", name, from.name, to.name, err)
			}
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	return context.Cause(ctx)
}

func copyOne(ctx context.Context, from, to bucket, name string) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	timer := time.AfterFunc(partTimeout, func() { cancel(context.DeadlineExceeded) })
	defer timer.Stop()
	body, info, _, err := minio.Core{Client: from.client}.GetObject(ctx, from.name, from.prefix+name, minio.GetObjectOptions{})
	if minio.ToErrorResponse(err).Code == minio.NoSuchKey {
		return errMissing
	}
	if err != nil {
		return err
	}
	defer body.Close()
	timer.Reset(time.Duration(info.Size/partSize+1) * partTimeout)
	// Fails when the body has fewer bytes than it said.
	_, err = to.client.PutObject(ctx, to.name, to.prefix+name, body, info.Size, options())
	return err
}

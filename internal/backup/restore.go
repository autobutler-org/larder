package backup

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
)

// Snapshot is a snapshot in the backup bucket.
type Snapshot struct {
	// Name is the whole name, which starts with its set's.
	Name  string
	Taken time.Time
	Size  int64
}

func (s Snapshot) set() string {
	set, _, _ := strings.Cut(s.Name, "/")
	return set
}

// Snapshots lists the snapshots of every set, the oldest first.
func (b *Backup) Snapshots(ctx context.Context) ([]Snapshot, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var found []Snapshot
	// Not recursive, so this gives the sets and not their objects.
	for set := range b.kept.client.ListObjectsIter(ctx, b.kept.name, minio.ListObjectsOptions{}) {
		if set.Err != nil {
			return nil, fmt.Errorf("list the bucket %s: %w", b.kept.name, set.Err)
		}
		if !strings.HasSuffix(set.Key, "/") {
			continue
		}
		taken, err := b.kept.in(set.Key).list(ctx, snapshots)
		if err != nil {
			return nil, err
		}
		for name, size := range taken {
			if at, ok := snapshotTime(name); ok {
				found = append(found, Snapshot{set.Key + name, at, size})
			}
		}
	}
	slices.SortFunc(found, func(a, b Snapshot) int {
		if order := a.Taken.Compare(b.Taken); order != 0 {
			return order
		}
		return strings.Compare(a.Name, b.Name)
	})
	return found, ctx.Err()
}

// choose returns the snapshot with this name, or the latest one if name is
// empty and all are of one database.
func (b *Backup) choose(ctx context.Context, name string) (Snapshot, error) {
	found, err := b.Snapshots(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	const list = "larder restore --list shows them"
	if name != "" {
		i := slices.IndexFunc(found, func(s Snapshot) bool { return s.Name == name })
		if i < 0 {
			return Snapshot{}, fmt.Errorf("the backup bucket has no snapshot %s; %s", name, list)
		}
		return found[i], nil
	}
	if len(found) == 0 {
		return Snapshot{}, fmt.Errorf("the backup bucket %s has no snapshot; check the backup section of the configuration", b.kept.name)
	}
	latest := found[len(found)-1]
	if slices.ContainsFunc(found, func(s Snapshot) bool { return s.set() != latest.set() }) {
		return Snapshot{}, errors.New("the backup bucket has snapshots of more than one database, and the latest may be the wrong one; choose one with --snapshot, " + list)
	}
	return latest, nil
}

// Options say what to restore.
type Options struct {
	// Snapshot is a name from Snapshots, or empty for the latest.
	Snapshot string
	// AllowMissing goes on when neither bucket has a hosted object.
	AllowMissing bool
}

// Restored is what Restore did.
type Restored struct {
	Snapshot
	// Copied is how many hosted objects were brought back to the live bucket.
	Copied int
	// Missing are the hosted objects that neither bucket has.
	Missing []string
}

// Restore fills an empty database from a snapshot, and brings the hosted
// objects back that the live bucket lacks. The database stays empty until all
// of that has worked, so after a failure it can be started again. Every key in
// it is encrypted to the first root key again. Larder does not delete objects
// it does not know until AllowCleanup.
func Restore(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, root *keys.Root, opts Options) (done Restored, err error) {
	b, err := New(cfg, pool, root)
	if err != nil {
		return done, err
	}
	latest, err := db.Latest()
	if err != nil {
		return done, err
	}
	// Before looking at the buckets, since this is the likelier mistake.
	if err := checkEmpty(ctx, pool); err != nil {
		return done, err
	}
	if done.Snapshot, err = b.choose(ctx, opts.Snapshot); err != nil {
		return done, err
	}
	// Read committed, so what follows the lock sees what its last holder did.
	err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := db.LockSchema(ctx, tx); err != nil {
			return err
		}
		if err := checkEmpty(ctx, tx); err != nil {
			return err
		}
		if err := session(ctx, tx); err != nil {
			return err
		}
		if err := b.loadSnapshot(ctx, tx, done.Name, latest); err != nil {
			return fmt.Errorf("restore %s: %w", done.Name, err)
		}
		if err := store.Rewrap(ctx, tx, root, cfg.Encryption.RecoveryRecipient); err != nil {
			return err
		}
		q := db.New(tx)
		if err := q.HoldCleanup(ctx, "restored"); err != nil {
			return fmt.Errorf("hold the cleanup: %w", err)
		}
		hosted, err := q.HostedObjects(ctx)
		if err != nil {
			return fmt.Errorf("list the hosted objects: %w", err)
		}
		return b.bringBack(ctx, hosted, opts.AllowMissing, &done)
	})
	return done, err
}

// checkEmpty refuses a database that has any table.
func checkEmpty(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
},
) error {
	var count int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM pg_class JOIN pg_namespace ON pg_namespace.oid = relnamespace
		WHERE nspname = current_schema() AND relkind IN ('r', 'p')`).Scan(&count); err != nil {
		return fmt.Errorf("look at the database: %w", err)
	}
	if count > 0 {
		return fmt.Errorf("the database in database.url_file has %d tables already, and larder does not overwrite a database\n"+
			"Create an empty one, name it in database.url_file, and do not run larder migrate on it first", count)
	}
	return nil
}

func (b *Backup) loadSnapshot(ctx context.Context, tx pgx.Tx, name string, latest int) error {
	ctx, cancel := context.WithTimeout(ctx, snapshotTimeout)
	defer cancel()
	sealed, _, _, err := minio.Core{Client: b.kept.client}.GetObject(ctx, b.kept.name, name, minio.GetObjectOptions{})
	if err != nil {
		return fmt.Errorf("read it: %w", err)
	}
	defer sealed.Close()
	d, err := decode(b.root, sealed)
	if err != nil {
		return err
	}
	if d.Schema > latest {
		return fmt.Errorf("it has schema version %d, and this larder knows %d; use the larder that wrote it, or a newer one", d.Schema, latest)
	}
	// The tables as they were, so that later migrations see their rows.
	if _, _, err := db.MigrateTo(ctx, tx, d.Schema); err != nil {
		return err
	}
	if err := d.load(ctx, tx); err != nil {
		return err
	}
	_, _, err = db.MigrateTo(ctx, tx, latest)
	return err
}

// bringBack copies the hosted objects from the set of the snapshot that the
// live bucket does not have.
func (b *Backup) bringBack(ctx context.Context, hosted []string, allowMissing bool, done *Restored) error {
	live, err := b.live.list(ctx, objects)
	if err != nil {
		return err
	}
	set := b.kept.in(done.set() + "/")
	kept, err := set.list(ctx, objects)
	if err != nil {
		return err
	}
	var bring []string
	for _, name := range hosted {
		_, here := live[name]
		_, there := kept[name]
		switch {
		case here:
		case there:
			bring = append(bring, name)
		default:
			done.Missing = append(done.Missing, name)
		}
	}
	if len(done.Missing) > 0 && !allowMissing {
		return fmt.Errorf("neither bucket has %d hosted objects, such as %s\nTry another snapshot, or restore without them with --allow-missing", len(done.Missing), done.Missing[0])
	}
	done.Copied = len(bring)
	return copyAll(ctx, set, b.live, bring)
}

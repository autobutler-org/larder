package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/autobutler-org/larder/internal/backup"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/jackc/pgx/v5/pgxpool"
)

const recoveryUsage = "open the keys with the offline recovery key in `file`, because the root key is lost"

func backupCommand() command {
	return command{
		name:    "backup",
		summary: "Take a backup now.",
		about: `Copy the hosted objects that are new, and then the database, to the bucket in the
backup section of the configuration. Running servers do this every hour by
themselves. Take one by hand before an upgrade, and after larder key rotate-root.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				return withDatabase(ctx, *path, "", stderr, func(cfg config.Config, pool *pgxpool.Pool, root *keys.Root) error {
					b, err := backup.New(cfg, pool, root)
					if err != nil {
						return err
					}
					done, err := b.Run(ctx, true)
					if errors.Is(err, backup.ErrNotDue) {
						return fmt.Errorf("%w; try again when it is done", err)
					}
					if err != nil {
						return err
					}
					fmt.Fprintf(stdout, "wrote %s and copied %d hosted objects\n", done.Snapshot, done.Copied)
					if done.Cleanup != nil {
						fmt.Fprintf(stderr, "The backup is complete, but old ones were not deleted: %v\n", done.Cleanup)
					}
					return nil
				})
			}
		},
	}
}

func restoreCommand() command {
	return command{
		name:    "restore",
		summary: "Fill an empty database and the bucket from a backup.",
		about: `Restore the database from a snapshot in the backup bucket, and copy back every
hosted object that the bucket in storage lacks. Cached content is fetched again
when it is asked for.

The database must be empty, also of larder's own tables: do not run larder
migrate first. Without --snapshot the latest one is used. After a failure the
database is still empty, so run the command again.

Without the root key, create a new one with larder key generate, name it in
encryption.root_key_files, and add --recovery-key. Larder then cannot check who
wrote the snapshot, so use only a bucket nobody else could write to.

docs/recovery.md has the whole procedure.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			snapshot := fs.String("snapshot", "", "restore the snapshot with this `name`")
			list := fs.Bool("list", false, "only list the snapshots")
			recovery := fs.String("recovery-key", "", recoveryUsage)
			missing := fs.Bool("allow-missing", false, "go on when neither bucket has a hosted object")
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				return withKeys(ctx, *path, *recovery, stderr, func(cfg config.Config, pool *pgxpool.Pool, root *keys.Root) error {
					if *list {
						return listSnapshots(ctx, cfg, pool, root, stdout, stderr)
					}
					done, err := backup.Restore(ctx, cfg, pool, root, backup.Options{Snapshot: *snapshot, AllowMissing: *missing})
					if err != nil {
						return err
					}
					fmt.Fprintf(stdout, "restored %s, taken %s, and copied %d hosted objects back\n", done.Name, done.Taken.Format(time.RFC3339), done.Copied)
					for _, name := range done.Missing {
						fmt.Fprintf(stderr, "The object %s is lost. Push the images again that larder reports it for.\n", name)
					}
					fmt.Fprint(stderr, "Tokens revoked after the snapshot work again: check larder token list.\n"+
						"Start larder serve. Once everything is there, run larder cleanup allow.\n")
					return nil
				})
			}
		},
	}
}

func listSnapshots(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, root *keys.Root, stdout, stderr io.Writer) error {
	b, err := backup.New(cfg, pool, root)
	if err != nil {
		return err
	}
	all, err := b.Snapshots(ctx)
	if err != nil {
		return err
	}
	for _, s := range all {
		fmt.Fprintf(stdout, "%s  %s  %d bytes\n", s.Name, s.Taken.Format(time.RFC3339), s.Size)
	}
	if len(all) == 0 {
		fmt.Fprintln(stderr, "There are no snapshots. Running servers take one every hour, and larder backup takes one now.")
	}
	return nil
}

func cleanupAllowCommand() command {
	return command{
		name:    "cleanup allow",
		summary: "Let larder delete unknown objects again after a restore.",
		about: `A restored database can be older than the bucket, so larder deletes no object
only because the database does not know it. Run this once the restored larder
serves everything it should. Content pushed after the snapshot is then deleted
from the bucket for good.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				return withDatabase(ctx, *path, "", stderr, func(_ config.Config, pool *pgxpool.Pool, _ *keys.Root) error {
					n, err := db.New(pool).AllowCleanup(ctx)
					if err != nil {
						return fmt.Errorf("allow the cleanup: %w", err)
					}
					if n == 0 {
						fmt.Fprintln(stdout, "it was allowed already")
						return nil
					}
					fmt.Fprintln(stdout, "larder may delete unknown objects again")
					return nil
				})
			}
		},
	}
}

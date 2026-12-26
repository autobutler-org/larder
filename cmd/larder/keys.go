package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/replica"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/jackc/pgx/v5/pgxpool"
)

func keyRotateRootCommand() command {
	return command{
		name:    "key rotate-root",
		summary: "Move every key in the database to a new root key.",
		about: `Encrypt the keys in the database to the first key in encryption.root_key_files,
and to nothing else but the recovery key. No stored object changes. Servers go on
meanwhile.

  1. larder key generate --out new.key
  2. Restart every server with root_key_files: [old.key, new.key].
  3. Restart every server with root_key_files: [new.key, old.key].
  4. Run this command with the same configuration.
  5. Restart every server with root_key_files: [new.key], and run larder backup.
  6. Destroy the old key. It still opens the snapshots from before.

The command refuses to run while a server does not encrypt to the new key. It
changes everything at once or nothing, and can be repeated.

If the root key is lost, stop the servers, name only the new key in
encryption.root_key_files, and add --recovery-key.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			recovery := fs.String("recovery-key", "", recoveryUsage)
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				return withDatabase(ctx, *path, *recovery, stderr, func(cfg config.Config, pool *pgxpool.Pool, root *keys.Root) error {
					if err := replica.CheckRootKey(ctx, pool, root.Names()[0], true); err != nil {
						return err
					}
					if err := store.RotateRoot(ctx, pool, root, cfg.Encryption.RecoveryRecipient); err != nil {
						return err
					}
					fmt.Fprintf(stdout, "every key in the database is encrypted to %s\n"+
						"Remove the old key from encryption.root_key_files, restart the servers, and run larder backup.\n", cfg.Encryption.RootKeyFiles[0])
					return nil
				})
			}
		},
	}
}

func keyRotateDataCommand() command {
	return command{
		name:    "key rotate-data",
		summary: "Encrypt new objects to a new data key.",
		about: `Add a data key to the database. Every server encrypts new objects to it from
then on, without a restart. The older keys go on opening what they encrypted.
Run larder key reencrypt next to move the hosted objects too.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				return withDatabase(ctx, *path, "", stderr, func(cfg config.Config, pool *pgxpool.Pool, root *keys.Root) error {
					if err := replica.CheckRootKey(ctx, pool, root.Names()[0], false); err != nil {
						return err
					}
					id, err := store.RotateData(ctx, pool, root, cfg.Encryption.RecoveryRecipient)
					if err != nil {
						return err
					}
					fmt.Fprintf(stdout, "new objects are encrypted to data key %d\nMove the hosted objects to it with: larder key reencrypt\n", id)
					return nil
				})
			}
		},
	}
}

func keyReencryptCommand() command {
	return command{
		name:    "key reencrypt",
		summary: "Encrypt every hosted object to the newest data key.",
		about: `Read each hosted object that has an older data key and write it again, encrypted
to the newest one. Servers go on meanwhile. It can be stopped at any time; run it
again and it goes on where it was. The old objects are deleted 8 days later.

Cached content keeps its key until larder fetches it again.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				if err := reencrypt(ctx, *path, stdout, stderr); err != nil {
					fmt.Fprintf(stderr, "larder: %v\n", err)
					return 1
				}
				return 0
			}
		},
	}
}

func reencrypt(ctx context.Context, path string, stdout, stderr io.Writer) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	tel, err := telemetry.New(ctx, version, stderr)
	if err != nil {
		return err
	}
	defer func() {
		flush, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
		defer cancel()
		// A collector that is down is not a failure of the command.
		_ = tel.Shutdown(flush)
	}()
	st, err := store.Open(ctx, cfg, tel)
	if err != nil {
		return err
	}
	defer st.Close()
	done, err := st.Reencrypt(ctx)
	fmt.Fprintf(stdout, "encrypted %d hosted objects to the newest data key\n", done.Moved)
	if err != nil {
		return fmt.Errorf("%w\nIt stopped before the end; run it again to go on", err)
	}
	if done.Pending > 0 {
		fmt.Fprintf(stdout, "%d writes in progress began under an older key; run this again in an hour\n", done.Pending)
	}
	if done.Failed > 0 {
		return errors.New("some objects are damaged or missing, as the lines above say; restore them or push them again")
	}
	return nil
}

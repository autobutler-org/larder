package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// ErrSchemaOld is returned by CheckSchema when the database lacks a migration
// this binary needs.
var ErrSchemaOld = errors.New("database schema is older than this larder needs: run `larder migrate`")

// migrations lists the embedded migrations. File N, counting from 1, is
// migration N; TestMigrationsAreNumbered checks the names agree.
func migrations() ([]string, error) { return fs.Glob(migrationFiles, "migrations/*.sql") }

// Migrate applies every pending migration and returns how many it applied and
// the version the database is at.
//
// It all happens in one transaction under an advisory lock. Servers that start
// together take turns, the later ones find nothing to do, and a failure or a
// crash leaves the schema as it was, never half migrated.
func Migrate(ctx context.Context, pool *pgxpool.Pool) (applied, version int, err error) {
	files, err := migrations()
	if err != nil {
		return 0, 0, fmt.Errorf("read embedded migrations: %w", err)
	}
	// Read committed, so what follows the lock sees what its last holder did.
	err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// The key includes the schema: two larders in one database do not wait
		// for each other.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('larder migrate ' || current_schema(), 0))`); err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
			version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
			return fmt.Errorf("create schema_migrations: %w", err)
		}
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
			return fmt.Errorf("read version: %w", err)
		}
		for i := version; i < len(files); i++ {
			sql, err := migrationFiles.ReadFile(files[i])
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("%s: %w", files[i], err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, i+1); err != nil {
				return fmt.Errorf("record %s: %w", files[i], err)
			}
			applied++
		}
		version += applied
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("migrate: %w", err)
	}
	return applied, version, nil
}

// CheckSchema returns ErrSchemaOld when a migration in this binary has not
// been applied. A newer schema is accepted, so servers of the previous release
// can restart while a new one rolls out.
func CheckSchema(ctx context.Context, pool *pgxpool.Pool) error {
	files, err := migrations()
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}
	var version int
	err = pool.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&version)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42P01" { // undefined_table: never migrated
		err = nil
	}
	if err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version < len(files) {
		return fmt.Errorf("at version %d of %d: %w", version, len(files), ErrSchemaOld)
	}
	return nil
}

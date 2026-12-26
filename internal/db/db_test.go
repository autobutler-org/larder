package db_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/testenv"
	"github.com/jackc/pgx/v5/pgxpool"
)

func urlFile(t *testing.T, databaseURL string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "database-url")
	if err := os.WriteFile(path, []byte(databaseURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func open(t *testing.T, databaseURL string) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(t.Context(), urlFile(t, databaseURL))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func migrations(t *testing.T) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir("migrations")
	if err != nil || len(entries) == 0 {
		t.Fatalf("%d migrations, %v", len(entries), err)
	}
	return entries
}

func TestMigrationsAreNumbered(t *testing.T) {
	for i, e := range migrations(t) {
		if want := fmt.Sprintf("%03d_", i+1); !strings.HasPrefix(e.Name(), want) || !strings.HasSuffix(e.Name(), ".sql") {
			t.Errorf("migration %s: want %sname.sql, with no gap or repeat", e.Name(), want)
		}
	}
}

func TestConcurrentMigrateAppliesEachOnce(t *testing.T) {
	databaseURL := testenv.Postgres(t)
	const servers = 8
	applied, errs := make([]int, servers), make([]error, servers)
	var wg sync.WaitGroup
	for i := range servers {
		pool := open(t, databaseURL)
		wg.Go(func() { applied[i], _, errs[i] = db.Migrate(t.Context(), pool) })
	}
	wg.Wait()
	total := 0
	for i := range servers {
		if errs[i] != nil {
			t.Errorf("server %d: %v", i, errs[i])
		}
		total += applied[i]
	}
	if want := len(migrations(t)); total != want {
		t.Errorf("%d migrations applied in total, want each of %d once", total, want)
	}
}

func TestCheckSchema(t *testing.T) {
	ctx, pool := t.Context(), open(t, testenv.Postgres(t))
	if err := db.CheckSchema(ctx, pool); !errors.Is(err, db.ErrSchemaOld) || !strings.Contains(err.Error(), "larder migrate") {
		t.Fatalf("empty database: %v, want ErrSchemaOld naming larder migrate", err)
	}
	if _, _, err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckSchema(ctx, pool); err != nil {
		t.Fatalf("after migrate: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES (999)`); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckSchema(ctx, pool); err != nil {
		t.Errorf("newer schema: %v, want it accepted during a rollout", err)
	}
	if applied, version, err := db.Migrate(ctx, pool); applied != 0 || version != 999 || err != nil {
		t.Errorf("Migrate on a newer schema = %d, %d, %v; want nothing done", applied, version, err)
	}
}

func TestOpenKeepsThePasswordOutOfErrors(t *testing.T) {
	for _, text := range []string{"", "hunter2", "postgres://u:hunter2@h:port/d", "postgres://u:hunter2@127.0.0.1:1/d?connect_timeout=2"} {
		_, err := db.Open(t.Context(), urlFile(t, text))
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q gave %v, want an error without the password", text, err)
		}
	}
}

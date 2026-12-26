package backup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/testenv"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// unaccounted returns the tables that are neither in a snapshot nor left out
// for a reason.
func unaccounted(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	known := []string{}
	for _, table := range tables() {
		known = append(known, table.name)
	}
	for name := range leftOut() {
		known = append(known, name)
	}
	rows, err := pool.Query(t.Context(), `SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema() AND tablename <> ALL ($1) ORDER BY 1`, known)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return names
}

func migrated(t *testing.T) *pgxpool.Pool {
	t.Helper()
	path := filepath.Join(t.TempDir(), "database-url")
	if err := os.WriteFile(path, []byte(testenv.Postgres(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	pool, err := db.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, _, err := db.Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

// A new table must be added to tables or to leftOut in snapshot.go. What is
// not in a backup is lost after a restore.
func TestEveryTableIsInTheBackupOrLeftOut(t *testing.T) {
	pool := migrated(t)
	if names := unaccounted(t, pool); len(names) != 0 {
		t.Errorf("add %v to tables or leftOut", names)
	}
	for _, table := range tables() {
		if reason, ok := leftOut()[table.name]; ok {
			t.Errorf("%s is in the backup and left out: %s", table.name, reason)
		}
		var sequences int
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_attribute WHERE attrelid = to_regclass($1) AND attnum > 0
			AND (attidentity <> '' OR pg_get_serial_sequence($1, attname) IS NOT NULL)`, table.name).Scan(&sequences); err != nil {
			t.Errorf("%s: %v", table.name, err)
		}
		if sequences != 0 {
			t.Errorf("%s has a sequence, which a restore would not set", table.name)
		}
	}
	if _, err := pool.Exec(t.Context(), "CREATE TABLE forgotten (id int)"); err != nil {
		t.Fatal(err)
	}
	if names := unaccounted(t, pool); len(names) != 1 || names[0] != "forgotten" {
		t.Errorf("a new table gives %v, want it noticed", names)
	}
}

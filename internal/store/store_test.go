package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/testenv"
	"github.com/jackc/pgx/v5/pgxpool"
)

func write(t testing.TB, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newKey(t testing.TB) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root.key")
	if err := keys.Generate(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func newConfig(t testing.TB) (config.Config, testenv.Bucket) {
	t.Helper()
	bucket := testenv.NewBucket(t)
	return configFor(t, bucket), bucket
}

func configFor(t testing.TB, bucket testenv.Bucket) config.Config {
	t.Helper()
	return config.Config{
		Database: config.Database{URLFile: write(t, testenv.Postgres(t))},
		Storage: config.Storage{
			Endpoint: bucket.Endpoint, Region: "us-east-1", Bucket: bucket.Name,
			CredentialsFile: write(t, bucket.AccessKey+":"+bucket.SecretKey), MaxCacheBytes: config.DefaultMaxCacheBytes,
		},
		Encryption: config.Encryption{RootKeyFiles: []string{newKey(t)}},
	}
}

func migrate(t testing.TB, cfg config.Config) {
	t.Helper()
	pool, err := db.Open(t.Context(), cfg.Database.URLFile)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, _, err := db.Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}
}

func open(t testing.TB, cfg config.Config) (*Store, error) {
	t.Helper()
	tel, err := telemetry.New(t.Context(), "test", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(t.Context(), cfg, tel)
	if err == nil {
		t.Cleanup(s.Close)
	}
	return s, err
}

func newStore(t testing.TB) (*Store, testenv.Bucket) {
	t.Helper()
	bucket := testenv.NewBucket(t)
	return newStoreIn(t, bucket), bucket
}

func newStoreIn(t testing.TB, bucket testenv.Bucket) *Store {
	t.Helper()
	cfg := configFor(t, bucket)
	migrate(t, cfg)
	s, err := open(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keyFor(repository, content string) Key {
	return Key{Upstream: "a.io", Repository: repository, Kind: KindBlob, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(content)))}
}

// put claims key and saves r as its content.
func put(t testing.TB, ctx context.Context, s *Store, key Key, mediaType string, size int64, r io.Reader) error {
	t.Helper()
	lease, err := s.Claim(t.Context(), Item{Upstream: key.Upstream, Repository: key.Repository, Kind: key.Kind, Reference: key.Digest})
	if err != nil {
		return err
	}
	err = lease.Save(ctx, key.Digest, mediaType, size, r)
	if err != nil {
		_ = lease.Release(t.Context())
	}
	return err
}

func rows(t *testing.T, pool *pgxpool.Pool) (n int) {
	t.Helper()
	if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM objects").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSaveKeepsOneObjectPerDigest(t *testing.T) {
	s, bucket := newStore(t)
	text := strings.Repeat("a layer ", 1000)
	for i, repository := range []string{"one", "two", "one"} {
		size := int64(len(text))
		if i == 1 {
			size = -1 // the upstream did not say
		}
		if err := put(t, t.Context(), s, keyFor(repository, text), "text/x", size, strings.NewReader(text)); err != nil {
			t.Fatal(err)
		}
	}
	if stored := bucket.Objects(t); len(stored) != 1 || rows(t, s.pool) != 1 {
		t.Errorf("objects %v and %d rows for one content in two repositories, want 1", stored, rows(t, s.pool))
	}
	content, err := s.Get(t.Context(), keyFor("two", text), true)
	if err != nil {
		t.Fatal(err)
	}
	defer content.Close()
	if content.MediaType != "text/x" || content.Size != int64(len(text)) {
		t.Errorf("%s with %d bytes", content.MediaType, content.Size)
	}
	// Reads, seeks and reads again.
	if err := iotest.TestReader(content, []byte(text)); err != nil {
		t.Error(err)
	}
	if _, err := s.Get(t.Context(), keyFor("three", text), true); !errors.Is(err, ErrNotFound) {
		t.Errorf("a repository that never fetched it: %v, want ErrNotFound", err)
	}
}

func TestFailedSaveLeavesNothing(t *testing.T) {
	s, bucket := newStore(t)
	broken := errors.New("connection reset")
	err := put(t, t.Context(), s, keyFor("r", "x"), "", 2, io.MultiReader(strings.NewReader("x"), iotest.ErrReader(broken)))
	if se, ok := errors.AsType[*SourceError](err); !ok || !errors.Is(se, broken) {
		t.Errorf("a failing reader gave %v, want a SourceError", err)
	}
	if err := put(t, t.Context(), s, keyFor("r", "x"), "", 1, strings.NewReader("y")); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("wrong bytes gave %v, want ErrDigestMismatch", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := put(t, canceled, s, keyFor("r", "x"), "", 1, strings.NewReader("x")); !errors.Is(err, context.Canceled) {
		t.Errorf("a canceled save gave %v", err)
	}
	if stored := bucket.Objects(t); len(stored) != 0 || rows(t, s.pool) != 0 {
		t.Errorf("objects %v and %d rows left behind, want none", stored, rows(t, s.pool))
	}
}

func TestOpenSaysWhatIsWrong(t *testing.T) {
	cfg, bucket := newConfig(t)
	if _, err := open(t, cfg); !errors.Is(err, db.ErrSchemaOld) {
		t.Errorf("an empty database gave %v, want ErrSchemaOld", err)
	}
	migrate(t, cfg)
	missing := cfg
	missing.Storage.Bucket = bucket.Name + "-no"
	if _, err := open(t, missing); err == nil || !strings.Contains(err.Error(), "storage.bucket") {
		t.Errorf("a missing bucket gave %v", err)
	}
	refused := cfg
	refused.Storage.CredentialsFile = write(t, bucket.AccessKey+":hunter2")
	if _, err := open(t, refused); err == nil || !strings.Contains(err.Error(), "storage.credentials_file") || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a wrong key gave %v", err)
	}
}

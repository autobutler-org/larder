package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/testenv"
	"github.com/jackc/pgx/v5"
	"github.com/minio/minio-go/v7"
)

func exec(t *testing.T, s *Store, sql string, args ...any) {
	t.Helper()
	if _, err := s.pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, s *Store, from string) (n int) {
	t.Helper()
	if err := s.pool.QueryRow(t.Context(), "SELECT count(*) FROM "+from).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func cleanup(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func sweep(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Sweep(t.Context(), func(string, []byte) ([]string, error) { return nil, errors.New("not readable") }); err != nil {
		t.Fatal(err)
	}
}

func cache(t *testing.T, s *Store, repository, content string) Key {
	t.Helper()
	key := keyFor(repository, content)
	if err := put(t, t.Context(), s, key, "", int64(len(content)), strings.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	return key
}

func host(t *testing.T, s *Store, repository, content string) Key {
	t.Helper()
	key := keyFor(repository, content)
	key.Upstream = Hosted
	if err := s.PutBlob(t.Context(), repository, key.Digest, int64(len(content)), strings.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	return key
}

func manifest(t *testing.T, s *Store, repository, text string, blobs ...string) error {
	t.Helper()
	return s.PutManifest(t.Context(), HostedManifest{
		Repository: repository, Digest: keyFor("", text).Digest, MediaType: "m", Raw: []byte(text), Tag: "v1", Blobs: blobs, Named: blobs,
	})
}

func has(t *testing.T, s *Store, key Key) bool {
	t.Helper()
	content, err := s.Get(t.Context(), key, true)
	if errors.Is(err, ErrNotFound) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	defer content.Close()
	if _, err := io.Copy(io.Discard, content); err != nil {
		t.Fatal(err)
	}
	return true
}

func TestEvictionTakesTheLeastRecentlyUsed(t *testing.T) {
	s, bucket := newStore(t)
	var keys []Key
	for i := range 5 {
		keys = append(keys, cache(t, s, "r", strconv.Itoa(i)+strings.Repeat("x", 999)))
		exec(t, s, "UPDATE contents SET used_at = now() - make_interval(hours => $1) WHERE digest = $2", 10-i, keys[i].Digest)
	}
	both := strings.Repeat("in both", 1000)
	cache(t, s, "r", both)
	hosted := host(t, s, "ours/app", both)
	only := host(t, s, "ours/app", strings.Repeat("hosted", 1000))
	exec(t, s, "UPDATE contents SET used_at = now() - interval '1 year' WHERE digest = ANY ($1)", []string{hosted.Digest, only.Digest})

	cleanup(t, s)
	if n := count(t, s, "removed_objects"); n != 0 {
		t.Errorf("%d objects removed below the limit", n)
	}
	if !has(t, s, keys[0]) { // which makes it the last one used
		t.Fatal("the oldest object is gone")
	}
	s.cacheLimit = 2500
	cleanup(t, s)
	var left []int
	for i, key := range keys {
		if has(t, s, key) {
			left = append(left, i)
		}
	}
	if !slices.Equal(left, []int{0, 4}) {
		t.Errorf("%v are left, want 0 and 4", left)
	}
	s.cacheLimit = 1
	cleanup(t, s)
	if has(t, s, keys[0]) || !has(t, s, hosted) || !has(t, s, only) {
		t.Error("the cache is not empty, or hosted content was evicted")
	}

	size, err := usage(s.pool)(t.Context())
	if err != nil || size.Cached != 0 || size.Hosted != 13000 || size.Removed != 5000 {
		t.Errorf("usage %+v, %v", size, err)
	}
	exec(t, s, "UPDATE removed_objects SET delete_after = delete_after - interval '5 hours 50 minutes'")
	cleanup(t, s)
	if n := len(bucket.Objects(t)); n != 7 {
		t.Errorf("%d objects in the bucket before 6 hours, want all 7", n)
	}
	exec(t, s, "UPDATE removed_objects SET delete_after = delete_after - interval '10 minutes'")
	cleanup(t, s)
	if n := len(bucket.Objects(t)); n != 2 || count(t, s, "removed_objects") != 0 {
		t.Errorf("%d objects in the bucket after 6 hours, want the 2 hosted ones", n)
	}
	// The same content gets a new object.
	if key := cache(t, s, "r", "0"+strings.Repeat("x", 999)); !has(t, s, key) {
		t.Error("evicted content cannot be cached again")
	}
}

func TestDownloadsOutliveEviction(t *testing.T) {
	s, _ := newStore(t)
	other := *s
	other.cacheLimit = 1
	text := string(randomBytes(3 << 20))
	key := cache(t, s, "r", text)
	for _, whole := range []bool{true, false} {
		content, err := s.Get(t.Context(), key, whole)
		if whole && err != nil {
			t.Fatal(err)
		}
		if !whole {
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("evicted content: %v, want ErrNotFound", err)
			}
			key = cache(t, s, "again", text)
			if content, err = s.Get(t.Context(), key, false); err != nil {
				t.Fatal(err)
			}
		}
		cleanup(t, &other)
		if n := count(t, s, "objects"); n != 0 {
			t.Fatalf("%d objects were not evicted", n)
		}
		if got, err := io.ReadAll(content); err != nil || string(got) != text {
			t.Errorf("whole %v: read %d bytes, %v", whole, len(got), err)
		}
		_ = content.Close()
	}
}

func TestDownloadsEnd(t *testing.T) {
	s, _ := newStore(t)
	key := cache(t, s, "r", string(randomBytes(3<<20)))
	s.readLimit = 300 * time.Millisecond
	for _, whole := range []bool{true, false} {
		content, err := s.Get(t.Context(), key, whole)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(s.readLimit)
		// What the kernel has buffered may still be read.
		if _, err := io.Copy(io.Discard, content); !errors.Is(err, ErrTooSlow) {
			t.Errorf("whole %v: %v, want ErrTooSlow", whole, err)
		}
		_ = content.Close()
	}
	idle(t, s)
}

func TestUnreferencedBlobsAreForgotten(t *testing.T) {
	s, bucket := newStore(t)
	used, unused, checked := host(t, s, "ours/app", "used"), host(t, s, "ours/app", "unused"), host(t, s, "ours/app", "checked")
	elsewhere := host(t, s, "ours/old", "elsewhere")
	if err := manifest(t, s, "ours/app", "m1", used.Digest); err != nil {
		t.Fatal(err)
	}
	if err := manifest(t, s, "ours/old", "m2"); err != nil {
		t.Fatal(err)
	}
	sweep(t, s)
	if n := count(t, s, "contents"); n != 6 {
		t.Errorf("%d contents left within a day, want 6", n)
	}
	exec(t, s, "UPDATE contents SET used_at = now() - interval '25 hours'")
	// As an older larder leaves it.
	exec(t, s, "UPDATE contents SET needs = NULL WHERE repository = 'ours/old' AND kind = 'manifest'")
	has(t, s, checked)
	sweep(t, s)
	if has(t, s, unused) || !has(t, s, used) || !has(t, s, checked) {
		t.Error("want only the blob gone that nobody named or checked")
	}
	if !has(t, s, elsewhere) {
		t.Error("a blob was removed though a manifest of its repository was never read")
	}
	exec(t, s, "UPDATE contents SET used_at = now() - interval '25 hours'")
	if err := s.Sweep(t.Context(), func(mediaType string, raw []byte) ([]string, error) {
		if mediaType != "m" || string(raw) != "m2" {
			t.Errorf("asked about %s %s", mediaType, raw)
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if has(t, s, elsewhere) {
		t.Error("the blob stays though the manifest was read")
	}

	if err := manifest(t, s, "ours/app", "m3", used.Digest, unused.Digest); !errors.Is(err, ErrMissingReference) {
		t.Errorf("a manifest that names a removed blob: %v, want ErrMissingReference", err)
	}
	if err := s.Mount(t.Context(), "ours/app", "ours/b", unused.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("mounting a removed blob: %v, want ErrNotFound", err)
	}
	cleanup(t, s)
	exec(t, s, "UPDATE removed_objects SET delete_after = delete_after - interval '7 days 23 hours'")
	cleanup(t, s)
	if n := count(t, s, "removed_objects"); n != 3 {
		t.Errorf("%d objects wait to be deleted, want 3 for 8 days", n)
	}
	exec(t, s, "UPDATE removed_objects SET delete_after = delete_after - interval '1 hour'")
	cleanup(t, s)
	if stored := bucket.Objects(t); len(stored) != rows(t, s.pool) || len(stored) != 3 {
		t.Errorf("%d objects and %d rows, want 3", len(stored), rows(t, s.pool))
	}
}

// Everyone who is about to refer to an object holds a lock that removal waits
// for, and removal then sees what they did.
func TestRemovalWaitsForReferences(t *testing.T) {
	s, _ := newStore(t)
	key := cache(t, s, "r", "content")
	blob := host(t, s, "ours/app", "blob")
	exec(t, s, "UPDATE contents SET used_at = now() - interval '25 hours'")
	var name string
	if err := s.pool.QueryRow(t.Context(), "SELECT object FROM contents WHERE digest = $1", key.Digest).Scan(&name); err != nil {
		t.Fatal(err)
	}
	removed := make(chan bool)
	if err := pgx.BeginFunc(t.Context(), s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if _, err := q.ShareObject(t.Context(), name); err != nil {
			return err
		}
		held, err := q.HeldReferences(t.Context(), db.HeldReferencesParams{Repository: "ours/app", Blobs: []string{blob.Digest}, Manifests: []string{}})
		if err != nil || len(held) != 1 {
			return fmt.Errorf("%v, %w", held, err)
		}
		go func() {
			done, err := s.removeObject(t.Context(), name, key.Digest, true)
			if err != nil {
				t.Error(err)
			}
			removed <- done
		}()
		if err := s.forgetUnreferenced(t.Context()); err != nil {
			return err
		}
		select {
		case <-removed:
			return errors.New("removal did not wait")
		case <-time.After(300 * time.Millisecond):
		}
		_, err = tx.Exec(t.Context(), "INSERT INTO contents SELECT '', 'ours/app', kind, digest, object, media_type, created_at, mac FROM contents WHERE digest = $1", key.Digest)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if <-removed || !has(t, s, key) || !has(t, s, blob) {
		t.Error("removed what a repository had just begun to use")
	}
}

func TestAbandonedWritesAndUploads(t *testing.T) {
	s, bucket := newStore(t)
	id, err := s.BeginUpload(t.Context(), "ours/app")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(t.Context(), "ours/app", id, Chunk{Start: 0, Size: 5, Reader: strings.NewReader("chunk")}); err != nil {
		t.Fatal(err)
	}
	// A server that was killed between the object and the last transaction.
	left, err := s.write(t.Context(), "", 4, strings.NewReader("left"), nil)
	if err != nil {
		t.Fatal(err)
	}
	cleanup(t, s)
	if n := len(bucket.Objects(t)); n != 2 {
		t.Errorf("%d objects, want both recent ones", n)
	}
	exec(t, s, "UPDATE objects SET created_at = now() - interval '61 minutes'")
	exec(t, s, "UPDATE uploads SET updated_at = now() - interval '23 hours'")
	cleanup(t, s)
	if stored := bucket.Objects(t); len(stored) != 1 || stored[0] == left.name {
		t.Errorf("objects %v, want only the segment", stored)
	}
	exec(t, s, "UPDATE uploads SET updated_at = now() - interval '25 hours'")
	cleanup(t, s)
	if n := len(bucket.Objects(t)) + rows(t, s.pool) + count(t, s, "uploads"); n != 0 {
		t.Errorf("%d objects and rows are left", n)
	}
	if _, err := s.Append(t.Context(), "ours/app", id, Chunk{Start: 5, Size: 1, Reader: strings.NewReader("x")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an ended upload: %v, want ErrNotFound", err)
	}
}

// The writer was only slow, so its object arrives after cleanup gave it up.
func TestLateWriteLeavesNothing(t *testing.T) {
	s, bucket := newStore(t)
	late := func(text string) io.Reader {
		return io.MultiReader(strings.NewReader(text), readerFunc(func([]byte) (int, error) {
			exec(t, s, "UPDATE objects SET created_at = now() - interval '61 minutes'")
			cleanup(t, s)
			return 0, io.EOF
		}))
	}
	if err := put(t, t.Context(), s, keyFor("r", "x"), "", 1, late("x")); !errors.Is(err, ErrDatabase) {
		t.Errorf("a late fetch: %v", err)
	}
	id, err := s.BeginUpload(t.Context(), "ours/app")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(t.Context(), "ours/app", id, Chunk{Start: 0, Size: 1, Reader: late("x")}); !errors.Is(err, ErrDatabase) {
		t.Errorf("a late chunk: %v", err)
	}
	if n := len(bucket.Objects(t)) + rows(t, s.pool); n != 0 {
		t.Errorf("%d objects and rows are left", n)
	}
}

func plant(t *testing.T, bucket testenv.Bucket, name string) {
	t.Helper()
	if _, err := bucket.Client.PutObject(t.Context(), bucket.Name, name, strings.NewReader("lost"), 4, minio.PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownObjects(t *testing.T) {
	bucket := testenv.NewBucket(t)
	s := newStoreIn(t, bucket)
	key := cache(t, s, "r", "known")
	plant(t, bucket, "o/LOST")
	plant(t, bucket, "elsewhere")
	lost := func() bool { return slices.Contains(bucket.Objects(t), "o/LOST") }
	older := func(s *Store, interval string) {
		t.Helper()
		exec(t, s, "UPDATE unknown_objects SET noticed_at = noticed_at - $1::text::interval", interval)
		exec(t, s, "UPDATE jobs SET hold_until = hold_until - $1::text::interval", interval)
	}
	sweep(t, s)
	older(s, "47 hours")
	exec(t, s, "UPDATE jobs SET hold_until = now()")
	sweep(t, s)
	if !lost() {
		t.Error("an unknown object was deleted before 48 hours")
	}
	older(s, "1 hour")

	// An empty database, and one that was restored: this one, as it was
	// before the last turn.
	empty := newStoreIn(t, bucket)
	sweep(t, empty)
	older(empty, "30 days")
	sweep(t, empty)
	if !has(t, s, key) || !lost() {
		t.Error("an empty database deleted what it does not know")
	}
	sweep(t, s)
	if !lost() {
		t.Error("deleted an unknown object though another database used the bucket")
	}
	older(s, "9 days")
	exec(t, s, "CREATE TABLE saved AS SELECT * FROM bucket_turns")
	cleanup(t, s)
	exec(t, s, "DELETE FROM bucket_turns")
	exec(t, s, "INSERT INTO bucket_turns SELECT * FROM saved")
	sweep(t, s)
	if !lost() {
		t.Error("deleted an unknown object right after the database was restored")
	}
	older(s, "7 days")
	sweep(t, s)
	if !lost() {
		t.Error("deleted an unknown object while a snapshot may be restored")
	}
	older(s, "2 days")
	sweep(t, s)
	if lost() || !has(t, s, key) || !slices.Contains(bucket.Objects(t), "elsewhere") || count(t, s, "unknown_objects") != 0 {
		t.Errorf("objects %v, want only the lost one deleted", bucket.Objects(t))
	}
}

func TestJobRunsOnOneServer(t *testing.T) {
	s, _ := newStore(t)
	ran := 0
	var fail error
	job := Job{Name: "sweep", Every: time.Hour, Limit: time.Minute}
	job.Do = func(ctx context.Context) error {
		ran++
		if err := s.Run(ctx, job); err != nil { // another server, meanwhile
			t.Error(err)
		}
		return fail
	}
	for range 2 {
		if err := s.Run(t.Context(), job); err != nil {
			t.Fatal(err)
		}
	}
	if ran != 1 {
		t.Errorf("ran %d times, want 1", ran)
	}
	exec(t, s, "UPDATE jobs SET until = now(), succeeded_at = now() - interval '1 day'")
	fail = errors.New("broken")
	if err := s.Run(t.Context(), job); !errors.Is(err, fail) || ran != 2 {
		t.Errorf("%v after %d runs", err, ran)
	}
	ages, err := jobAges(s.pool)(t.Context())
	if err != nil || len(ages) != 2 || ages["sweep"] < 86000 {
		t.Errorf("ages %v, %v; a failure is no success", ages, err)
	}
	if n := count(t, s, "jobs WHERE name = 'sweep' AND until BETWEEN now() + interval '9 minutes' AND now() + interval '11 minutes'"); n != 1 {
		t.Error("a failed job is not tried again after 10 minutes")
	}
}

// One object that cannot be deleted does not keep the others, and is tried
// again.
func TestDeletingGoesOnAfterAFailure(t *testing.T) {
	real := testenv.NewBucket(t)
	stuck := ""
	s := newStoreIn(t, real.Through(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodDelete || !strings.HasSuffix(r.URL.Path, stuck) || stuck == "" {
			return false
		}
		testenv.Denies(w)
		return true
	}))
	for i := range 3 {
		cache(t, s, "r", strconv.Itoa(i))
	}
	stuck = real.Objects(t)[0]
	s.cacheLimit = 0
	cleanup(t, s)
	exec(t, s, "UPDATE removed_objects SET delete_after = now()")
	if err := s.Cleanup(t.Context()); !errors.Is(err, ErrBucket) {
		t.Errorf("a failed delete gave %v", err)
	}
	if left := real.Objects(t); !slices.Equal(left, []string{stuck}) || count(t, s, "removed_objects") != 1 {
		t.Errorf("objects %v and %d rows, want one", left, count(t, s, "removed_objects"))
	}
	stuck = ""
	cleanup(t, s)
	if n := len(real.Objects(t)); n != 0 {
		t.Errorf("%d objects are left", n)
	}
}

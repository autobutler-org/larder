package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/larder/internal/backup"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/testenv"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
)

func newBackups(t *testing.T) services {
	t.Helper()
	s := newServices(t)
	bucket := testenv.NewBucket(t)
	s.backups = &bucket
	return s
}

func newRootKey(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root.key")
	if err := keys.Generate(path); err != nil {
		t.Fatal(err)
	}
	return path
}

// opened returns the root keys of the services and a Backup.
func (s services) opened(t *testing.T) (*backup.Backup, *pgxpool.Pool, *keys.Root) {
	t.Helper()
	cfg := s.config(t, nil)
	root, err := keys.Load(cfg.Encryption.RootKeyFiles, s.recovery)
	if err != nil {
		t.Fatal(err)
	}
	pool := s.pool(t)
	b, err := backup.New(cfg, pool, root)
	if err != nil {
		t.Fatal(err)
	}
	return b, pool, root
}

func (s services) backUp(t *testing.T) string {
	t.Helper()
	b, _, _ := s.opened(t)
	done, err := b.Run(t.Context(), true)
	if err != nil || done.Cleanup != nil {
		t.Fatalf("back up: %v, %v", err, done.Cleanup)
	}
	return done.Snapshot
}

// elsewhere returns services with an empty database, and an empty bucket too
// unless live is set, but the same backup bucket and root key.
func (s services) elsewhere(t *testing.T, live bool) services {
	t.Helper()
	s.databaseURL = testenv.Postgres(t)
	if !live {
		s.bucket = testenv.NewBucket(t)
	}
	return s
}

func (s services) restore(t *testing.T, recoveryKey string, opts backup.Options) (backup.Restored, error) {
	t.Helper()
	_, pool, root := s.opened(t)
	if recoveryKey != "" {
		var err error
		if root, err = root.WithRecovery(recoveryKey); err != nil {
			t.Fatal(err)
		}
	}
	return backup.Restore(t.Context(), s.config(t, nil), pool, root, opts)
}

func (s services) number(t *testing.T, sql string, args ...any) (n int) {
	t.Helper()
	if err := s.pool(t).QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const hostedUnderOldKeys = `SELECT count(*) FROM objects WHERE state = 'ready' AND data_key < (SELECT max(id) FROM data_keys)
	AND EXISTS (SELECT 1 FROM contents WHERE object = objects.name AND upstream = '')`

// pushImage pushes an image of one small blob.
func (l *larder) pushImage(t *testing.T, repository, tag string) (blob string) {
	t.Helper()
	content := []byte("config of " + repository + ":" + tag)
	blob = l.pushBlob(t, repository, content)
	fields := map[string]any{"config": map[string]any{"mediaType": "application/x-config", "digest": blob, "size": len(content)}}
	if _, resp := l.pushManifest(t, repository, tag, blob, fields); resp.StatusCode != http.StatusCreated {
		t.Fatalf("push %s:%s: %d", repository, tag, resp.StatusCode)
	}
	return blob
}

func TestRestoreIntoNothing(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r0", img)
	up.push(t, "r1", img)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	recovery, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recoveryKey := filepath.Join(t.TempDir(), "recovery.key")
	if err := os.WriteFile(recoveryKey, []byte("# created: today\n"+recovery.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	from := newBackups(t)
	from.recovery = recovery.Recipient().String()
	old := from
	old.backups = nil // no server takes one by itself
	l := old.start(t, upstreams)
	l.pushImage(t, "ours/app", "v1")
	large := l.pushBlob(t, "ours/app", body(t, 20<<20)) // more than one part
	l.pull(t, "a.io/r0:latest")
	l.pull(t, "a.io/r1:latest")
	snapshot := from.backUp(t)
	hosted, stored := 3, len(from.bucket.Objects(t))
	if kept := from.backups.Objects(t); len(kept) != hosted+1 || stored <= hosted {
		t.Fatalf("the backup bucket has %v, want %d hosted objects and a snapshot, and not the cached ones of %d", kept, hosted, stored)
	}

	for name, recoveryKey := range map[string]string{"root key": "", "recovery key": recoveryKey} {
		t.Run(name, func(t *testing.T) {
			to := from.elsewhere(t, false)
			if recoveryKey != "" {
				to.rootKey = newRootKey(t)
				if _, err := to.restore(t, "", backup.Options{}); err == nil {
					t.Fatal("a new root key alone restored it")
				}
			}
			done, err := to.restore(t, recoveryKey, backup.Options{})
			if err != nil || done.Name != snapshot || done.Copied != hosted {
				t.Fatalf("restored %+v, %v", done, err)
			}
			if _, err := to.restore(t, recoveryKey, backup.Options{}); err == nil || !strings.Contains(err.Error(), "does not overwrite") {
				t.Errorf("a second restore gave %v, want it refused", err)
			}
			q := db.New(to.pool(t))
			const held = "SELECT count(*) FROM jobs WHERE name = 'sweep' AND hold_until > now() + interval '1 year'"
			// Noticing that the bucket has another past must not shorten it.
			if err := q.HoldUnknown(t.Context()); err != nil || to.number(t, held) != 1 {
				t.Errorf("unknown objects may be deleted after a restore: %v", err)
			}
			if n, err := q.AllowCleanup(t.Context()); err != nil || n != 1 || to.number(t, held) != 0 {
				t.Errorf("allow the cleanup: %d, %v", n, err)
			}
			serving := to
			serving.backups = nil
			l := serving.start(t, upstreams)
			l.pull(t, "ours/app:v1")
			l.expect(t, 200, "GET", "/v2/ours/app/blobs/"+large)
			before := len(up.requests("/blobs/"))
			l.pull(t, "a.io/r0:latest")
			l.pull(t, "a.io/r1:latest")
			if len(up.requests("/blobs/")) == before {
				t.Error("the cached layers were not fetched again")
			}
			l.pushImage(t, "ours/app", "v2")

			// It writes to a set of its own.
			if next := to.backUp(t); strings.HasPrefix(next, done.Name[:26]) {
				t.Errorf("the restored database went on in the set of %s: %s", done.Name, next)
			}
			third := to.elsewhere(t, false)
			if _, err := third.restore(t, "", backup.Options{}); err == nil || !strings.Contains(err.Error(), "--snapshot") {
				t.Errorf("with two databases in the bucket: %v, want a choice asked for", err)
			}
			// Leave one set for the other case.
			for _, object := range to.backups.Objects(t) {
				if !strings.HasPrefix(object, snapshot[:26]) {
					if err := to.backups.Client.RemoveObject(t.Context(), to.backups.Name, object, minio.RemoveObjectOptions{}); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func TestRestoreRefuses(t *testing.T) {
	clearOTEL(t)
	from := newBackups(t)
	quiet := from
	quiet.backups = nil
	l := quiet.start(t, nil)
	l.pushImage(t, "ours/app", "v1")
	snapshot := from.backUp(t)
	client, bucket := from.backups.Client, from.backups.Name

	if _, err := from.restore(t, "", backup.Options{}); err == nil || !strings.Contains(err.Error(), "does not overwrite") {
		t.Errorf("into the running database: %v, want it refused", err)
	}
	empty := func(s services) {
		t.Helper()
		if n := s.number(t, "SELECT count(*) FROM pg_class JOIN pg_namespace n ON n.oid = relnamespace WHERE nspname = current_schema()"); n != 0 {
			t.Errorf("a failed restore left %d tables", n)
		}
	}
	raw, err := client.GetObject(t.Context(), bucket, snapshot, minio.GetObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := io.ReadAll(raw)
	if err != nil {
		t.Fatal(err)
	}
	plant := func(content []byte) string {
		t.Helper()
		name := snapshot + "x"
		if _, err := client.PutObject(t.Context(), bucket, name, bytes.NewReader(content), int64(len(content)), minio.PutObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		return name
	}
	// Anyone can encrypt to the public key, so that is not enough.
	root, err := keys.Load([]string{from.rootKey}, "")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := root.Unseal(bytes.NewReader(sealed))
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(plain)
	if err != nil {
		t.Fatal(err)
	}
	content = bytes.Replace(content, []byte("tester"), []byte("Tester"), 1)
	var forged bytes.Buffer
	w, err := root.Seal(&forged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for name, planted := range map[string][]byte{"cut short": sealed[:len(sealed)/2], "forged": forged.Bytes()} {
		to := from.elsewhere(t, false)
		if _, err := to.restore(t, "", backup.Options{Snapshot: plant(planted)}); err == nil {
			t.Errorf("a snapshot that is %s was restored", name)
		}
		empty(to)
	}

	// A hosted object that neither bucket has.
	lost := from.backups.Objects(t)[0]
	if err := client.RemoveObject(t.Context(), bucket, lost, minio.RemoveObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	to := from.elsewhere(t, false)
	if _, err := to.restore(t, "", backup.Options{Snapshot: snapshot}); err == nil || !strings.Contains(err.Error(), "--allow-missing") {
		t.Errorf("without an object: %v, want it refused", err)
	}
	empty(to)
	if done, err := to.restore(t, "", backup.Options{Snapshot: snapshot, AllowMissing: true}); err != nil || len(done.Missing) != 1 {
		t.Errorf("allowed to miss one: %+v, %v", done, err)
	}
}

// load keeps pushing to, mounting on and pulling from the servers until the
// result is called, which reports how many images there are.
func load(t *testing.T, servers ...*larder) (stop func() []string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	var mu sync.Mutex
	var images []string
	try := func(l *larder, method, path string, content []byte, want int) bool {
		req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), method, l.URL+path, bytes.NewReader(content))
		if err != nil {
			t.Error(err)
			return false
		}
		req.Header.Set("Authorization", "Bearer "+l.token)
		if method == http.MethodPut {
			req.Header.Set("Content-Type", imageType)
		}
		resp, err := l.Client().Do(req)
		if err != nil {
			t.Errorf("%s %s: %v", method, path, err)
			return false
		}
		defer resp.Body.Close()
		answer, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Errorf("%s %s: %d %.200s %v, want %d", method, path, resp.StatusCode, answer, err, want)
			return false
		}
		return true
	}
	for i := range 2 * len(servers) {
		wg.Go(func() {
			l, other := servers[i%len(servers)], servers[(i+1)%len(servers)]
			repository := fmt.Sprintf("ours/app%d", i)
			for n := 0; ctx.Err() == nil; n++ {
				blob := fmt.Appendf(nil, "blob %d of %d", n, i)
				digest := shaOf(blob)
				manifest := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/x-config","digest":%q,"size":%d},"layers":[]}`, imageType, digest, len(blob))
				tag := fmt.Sprintf("v%d", n)
				// Every other image is of a mounted blob.
				source := repository
				if n%2 == 1 {
					source = "ours/base"
				}
				ok := try(l, "POST", "/v2/"+source+"/blobs/uploads/?digest="+digest, blob, 201) &&
					(source == repository || try(l, "POST", "/v2/"+repository+"/blobs/uploads/?mount="+digest+"&from="+source, nil, 201)) &&
					try(l, "PUT", "/v2/"+repository+"/manifests/"+tag, manifest, 201) &&
					try(other, "GET", "/v2/"+repository+"/manifests/"+tag, nil, 200) &&
					try(other, "GET", fmt.Sprintf("/v2/%s/manifests/v%d", repository, n/2), nil, 200) &&
					try(other, "GET", "/v2/"+repository+"/blobs/"+digest, nil, 200)
				if !ok {
					return
				}
				mu.Lock()
				images = append(images, repository+":"+tag)
				mu.Unlock()
				// Every one is pulled in the end, so not too many.
				time.Sleep(50 * time.Millisecond)
			}
		})
	}
	return func() []string {
		cancel()
		wg.Wait()
		return images
	}
}

func (l *larder) pullAll(t *testing.T, images []string) {
	t.Helper()
	for _, image := range images {
		l.pull(t, image)
	}
}

func TestSnapshotsDuringPushesAreComplete(t *testing.T) {
	clearOTEL(t)
	shared := newBackups(t)
	quiet := shared
	quiet.backups = nil
	stop := load(t, quiet.start(t, nil), quiet.start(t, nil))
	type taken struct {
		name string
		has  []string
	}
	var all []taken
	for range 4 {
		time.Sleep(200 * time.Millisecond)
		name := shared.backUp(t)
		all = append(all, taken{name, shared.backups.Objects(t)})
	}
	if images := stop(); len(images) == 0 {
		t.Fatal("nothing was pushed")
	}
	named := 0
	for _, snapshot := range all {
		// Fails if the bucket lacks one even now.
		to := shared.elsewhere(t, false)
		if _, err := to.restore(t, "", backup.Options{Snapshot: snapshot.name}); err != nil {
			t.Fatal(err)
		}
		hosted, err := db.New(to.pool(t)).HostedObjects(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, object := range hosted {
			if !slices.Contains(snapshot.has, snapshot.name[:27]+object) {
				t.Errorf("%s names %s, which the backup bucket did not have", snapshot.name, object)
			}
		}
		if len(hosted) <= named {
			t.Errorf("%s names %d objects, and the one before %d", snapshot.name, len(hosted), named)
		}
		named = len(hosted)
	}
}

func TestOldestSnapshotHasDeletedImages(t *testing.T) {
	clearOTEL(t)
	shared := newBackups(t)
	quiet := shared
	quiet.backups = nil
	l := quiet.start(t, nil)
	l.pushImage(t, "ours/app", "gone")
	first := shared.backUp(t)
	_, manifest := l.get(t, "/v2/ours/app/manifests/gone")
	l.expect(t, 202, "DELETE", "/v2/ours/app/manifests/"+shaOf(manifest))
	l.pushImage(t, "ours/other", "v1")
	shared.backUp(t)
	// Days pass, though fewer than a snapshot is kept.
	shared.exec(t, "UPDATE backup_drops SET since = since - interval '7 days'")
	shared.backUp(t)
	if n := shared.number(t, "SELECT count(*) FROM backup_drops"); n != 1 {
		t.Fatalf("%d dropped objects, want the manifest", n)
	}
	for _, live := range []bool{true, false} {
		to := shared.elsewhere(t, live)
		done, err := to.restore(t, "", backup.Options{Snapshot: first})
		if err != nil || live != (done.Copied == 0) {
			t.Fatalf("beside the live bucket %v: %+v, %v", live, done, err)
		}
		to.backups = nil
		to.start(t, nil).pull(t, "ours/app:gone")
	}
}

func TestOldBackupsAreDeleted(t *testing.T) {
	clearOTEL(t)
	shared := newBackups(t)
	quiet := shared
	quiet.backups = nil
	l := quiet.start(t, nil)
	l.pushImage(t, "ours/app", "v1")
	snapshot := shared.backUp(t)
	set := snapshot[:27]
	client, bucket := shared.backups.Client, shared.backups.Name
	at := func(age time.Duration) string {
		t.Helper()
		name := set + "snapshots/" + time.Now().Add(-age).UTC().Format("20060102T150405Z") + "-COPY"
		if _, err := client.CopyObject(t.Context(), minio.CopyDestOptions{Bucket: bucket, Object: name}, minio.CopySrcOptions{Bucket: bucket, Object: snapshot}); err != nil {
			t.Fatal(err)
		}
		return name
	}
	young, old := at(6*24*time.Hour), at(8*24*time.Hour)
	// Another database's backups are not this one's to delete.
	foreign := "OTHER/snapshots/20200101T000000Z-X"
	if _, err := client.PutObject(t.Context(), bucket, foreign, strings.NewReader("x"), 1, minio.PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	_, manifest := l.get(t, "/v2/ours/app/manifests/v1")
	object := set + shared.objectOf(t, shaOf(manifest))
	l.expect(t, 202, "DELETE", "/v2/ours/app/manifests/"+shaOf(manifest))
	shared.backUp(t)
	left := shared.backups.Objects(t)
	if !slices.Contains(left, young) || slices.Contains(left, old) || !slices.Contains(left, foreign) || !slices.Contains(left, object) {
		t.Errorf("left %v; want %s and %s kept, and %s deleted", left, young, foreign, old)
	}
	shared.exec(t, "UPDATE backup_drops SET since = since - interval '9 days'")
	shared.backUp(t)
	if left := shared.backups.Objects(t); slices.Contains(left, object) {
		t.Errorf("%s is kept longer than any snapshot that names it", object)
	}
}

func TestOneServerTakesTheBackup(t *testing.T) {
	c := newCollector(t)
	shared := newBackups(t)
	one, two := shared.start(t, nil), shared.start(t, nil)
	snapshots := func() (n int) {
		for _, name := range shared.backups.Objects(t) {
			if strings.Contains(name, "/snapshots/") {
				n++
			}
		}
		return n
	}
	for deadline := time.Now().Add(20 * time.Second); shared.number(t, "SELECT count(*) FROM jobs WHERE name = 'backup' AND due_at > now()") == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no server took a backup")
		}
	}
	b, _, _ := shared.opened(t)
	if _, err := b.Run(t.Context(), false); !errors.Is(err, backup.ErrNotDue) || snapshots() != 1 {
		t.Errorf("%v with %d snapshots, want one until the next is due", err, snapshots())
	}
	// A server that has the job and is alive.
	shared.exec(t, "UPDATE jobs SET due_at = now(), until = now() + interval '1 minute' WHERE name = 'backup'")
	if _, err := b.Run(t.Context(), true); !errors.Is(err, backup.ErrNotDue) {
		t.Errorf("while another server has the job: %v, want ErrNotDue", err)
	}
	// One that died.
	shared.exec(t, "UPDATE jobs SET until = now() WHERE name = 'backup'")
	if _, err := b.Run(t.Context(), false); err != nil || snapshots() != 2 {
		t.Errorf("after the other server died: %v, %d snapshots", err, snapshots())
	}

	// The age rises while backups fail.
	shared.exec(t, "UPDATE jobs SET due_at = now(), succeeded_at = now() - interval '3 hours' WHERE name = 'backup'")
	broken := shared
	bucket := shared.backups.Through(t, func(w http.ResponseWriter, _ *http.Request) bool { testenv.Denies(w); return true })
	broken.backups = &bucket
	failing := broken.start(t, nil)
	for deadline := time.Now().Add(20 * time.Second); !strings.Contains(failing.logs.String(), "the backup failed"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the failure was not logged")
		}
	}
	failing.flush(t)
	if age := c.sum("larder.job.last_success.age", "job", "backup"); age < 3*3600 {
		t.Errorf("the last backup is %v s old, want 3 hours", age)
	}
	if n := c.sum("larder.job.failures", "job", "backup"); n != 1 {
		t.Errorf("%v failures, want 1", n)
	}
	one.Close()
	two.Close()
}

func TestRotateRootKey(t *testing.T) {
	clearOTEL(t)
	shared := newBackups(t)
	oldKey, newKey := shared.rootKey, newRootKey(t)
	quiet := shared
	quiet.backups = nil
	// Creates the data key, encrypted to the old root key.
	quiet.start(t, nil)
	shared.rootKeys = []string{newKey, oldKey}
	quiet.rootKeys = shared.rootKeys
	one, two := quiet.start(t, nil), quiet.start(t, nil)
	one.pushImage(t, "ours/before", "v1")
	before := map[string][]byte{}
	for _, name := range shared.bucket.Objects(t) {
		before[name] = shared.object(t, name)
	}
	_, pool, root := shared.opened(t)
	alone := func(key string) error {
		one := shared
		one.rootKeys = []string{key}
		cfg := one.config(t, nil)
		s, err := store.Open(t.Context(), cfg, quietTelemetry(t))
		if err == nil {
			s.Close()
		}
		return err
	}

	// It stops after the data keys and before the token keys.
	shared.exec(t, `CREATE FUNCTION fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'stopped'; END $$`)
	shared.exec(t, `CREATE TRIGGER fail BEFORE UPDATE ON token_keys FOR EACH ROW EXECUTE FUNCTION fail()`)
	if err := store.RotateRoot(t.Context(), pool, root, ""); err == nil {
		t.Fatal("the rotation was not stopped")
	}
	if err := alone(oldKey); err != nil {
		t.Errorf("after a stopped rotation the old key gives %v", err)
	}
	shared.exec(t, `DROP TRIGGER fail ON token_keys`)

	stop := load(t, one, two)
	time.Sleep(300 * time.Millisecond)
	if err := store.RotateRoot(t.Context(), pool, root, ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	images := stop()
	if err := alone(oldKey); err == nil {
		t.Error("the old key still opens the database")
	}
	for name, want := range before {
		if !bytes.Equal(shared.object(t, name), want) {
			t.Errorf("the object %s changed", name)
		}
	}

	done := shared
	done.rootKeys = []string{newKey}
	done.backUp(t)
	done.backups = nil
	done.start(t, nil).pullAll(t, append(images, "ours/before:v1"))

	done.backups = shared.backups
	to := done.elsewhere(t, false)
	to.rootKeys = []string{oldKey}
	if _, err := to.restore(t, "", backup.Options{}); err == nil {
		t.Error("the old key opens the new backup")
	}
	to.rootKeys = []string{newKey}
	if _, err := to.restore(t, "", backup.Options{}); err != nil {
		t.Errorf("the new key does not: %v", err)
	}
}

func TestRotateDataKey(t *testing.T) {
	clearOTEL(t)
	shared := newServices(t)
	one, two := shared.start(t, nil), shared.start(t, nil)
	var images []string
	for i := range 6 {
		tag := fmt.Sprintf("v%d", i)
		one.pushImage(t, "ours/before", tag)
		images = append(images, "ours/before:"+tag)
	}
	big := one.pushBlob(t, "ours/before", body(t, 20<<20))
	_, pool, root := func() (*backup.Backup, *pgxpool.Pool, *keys.Root) {
		with := shared
		with.backups = &testenv.Bucket{Endpoint: "http://127.0.0.1:1", Name: "none"}
		return with.opened(t)
	}()

	stop := load(t, one, two)
	time.Sleep(300 * time.Millisecond)
	if id, err := store.RotateData(t.Context(), pool, root, ""); err != nil || id != 2 {
		t.Fatalf("data key %d, %v", id, err)
	}
	after := one.pushBlob(t, "ours/after", []byte("after the rotation"))
	if n := shared.number(t, "SELECT data_key FROM objects WHERE digest = $1", after); n != 2 {
		t.Errorf("a new object has the data key %d", n)
	}
	two.pull(t, images[0])

	// Stopped in the middle, by a command that ends.
	stopping, cancel := context.WithCancel(t.Context())
	linked, k := shared.linked(t)
	var written atomic.Int32
	k.bucket.hook(nil, func(r *http.Request) {
		if r.Method == http.MethodPut && written.Add(1) == 4 {
			cancel()
		}
	})
	worker := linked.start(t, nil)
	if _, err := worker.srv.store.Reencrypt(stopping); err == nil {
		t.Error("the stopped command reports no error")
	}
	left := shared.number(t, hostedUnderOldKeys)
	if left == 0 {
		t.Fatal("it was not stopped in the middle")
	}
	k.bucket.hook(nil, nil)
	if done, err := worker.srv.store.Reencrypt(t.Context()); err != nil || done.Moved < left || done.Failed != 0 {
		t.Errorf("resumed: %+v, %v, want at least %d moved", done, err, left)
	}
	images = append(images, stop()...)
	// For what was being pushed when the key changed.
	if done, err := worker.srv.store.Reencrypt(t.Context()); err != nil || done.Failed != 0 || done.Pending != 0 {
		t.Errorf("the last run: %+v, %v", done, err)
	}
	if n := shared.number(t, hostedUnderOldKeys); n != 0 {
		t.Errorf("%d hosted objects still have the old data key", n)
	}
	if n := shared.number(t, "SELECT count(*) FROM contents JOIN objects ON objects.name = contents.object WHERE state <> 'ready'"); n != 0 {
		t.Errorf("%d rows name an object that was replaced", n)
	}
	two.pullAll(t, images)
	two.expect(t, 200, "GET", "/v2/ours/before/blobs/"+big)

	// The old objects go once nobody can need them.
	inBucket := func() (n int) {
		for _, name := range shared.bucket.Objects(t) {
			if strings.HasPrefix(name, "o/") {
				n++
			}
		}
		return n
	}
	replaced, all := shared.number(t, "SELECT count(*) FROM removed_objects WHERE hosted AND delete_after > now() + interval '7 days'"), inBucket()
	if err := worker.srv.store.Cleanup(t.Context()); err != nil || replaced == 0 || inBucket() != all {
		t.Errorf("%d of %d objects are left, with %d replaced: %v", inBucket(), all, replaced, err)
	}
	shared.exec(t, "UPDATE removed_objects SET delete_after = now()")
	if err := worker.srv.store.Cleanup(t.Context()); err != nil || inBucket() != all-replaced {
		t.Errorf("%d of %d objects are left, with %d replaced: %v", inBucket(), all, replaced, err)
	}
	two.pullAll(t, images)
}

func TestReencryptVouchesForNoForgery(t *testing.T) {
	clearOTEL(t)
	shared := newServices(t)
	l := shared.start(t, nil)
	l.pushImage(t, "ours/app", "v1")
	secret := l.pushBlob(t, "ours/secret", []byte("a secret"))
	shared.exec(t, `INSERT INTO contents (upstream, repository, kind, digest, object, media_type, mac)
		SELECT upstream, 'ours/app', kind, digest, object, media_type, mac FROM contents WHERE repository = 'ours/secret'`)
	root, err := keys.Load([]string{shared.rootKey}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RotateData(t.Context(), shared.pool(t), root, ""); err != nil {
		t.Fatal(err)
	}
	if done, err := l.srv.store.Reencrypt(t.Context()); err != nil || done.Moved != 2 || done.Failed != 1 {
		t.Errorf("%+v, %v; want the forged one to fail", done, err)
	}
	l.expect(t, 500, "GET", "/v2/ours/app/blobs/"+secret)
	l.expect(t, 200, "GET", "/v2/ours/secret/blobs/"+secret)
}

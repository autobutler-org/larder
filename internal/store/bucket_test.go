package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/autobutler-org/larder/internal/testenv"
	"github.com/minio/minio-go/v7"
)

func uploads(t *testing.T, bucket testenv.Bucket) int {
	t.Helper()
	listed, err := minio.Core{Client: bucket.Client}.ListMultipartUploads(t.Context(), bucket.Name, "o/", "", "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(listed.Uploads)
}

// idle fails the test if something still holds a slot, which would be lost to
// the server for good.
func idle(t *testing.T, s *Store) {
	t.Helper()
	if up, down := len(s.uploads.all.slots), len(s.downloads.all.slots); up+down != 0 {
		t.Errorf("%d uploads and %d downloads still hold a slot", up, down)
	}
	if up, down := len(s.uploads.callers), len(s.downloads.callers); up+down != 0 {
		t.Errorf("%d uploading and %d downloading callers were not forgotten", up, down)
	}
}

func TestPartBoundaries(t *testing.T) {
	s, bucket := newStore(t)
	const header = 2000 // about what age adds
	for _, size := range []int{partSize - header - 256*tagSize, partSize, 2*partSize + 5} {
		for _, known := range []bool{true, false} {
			content := randomBytes(size)
			key := Key{Upstream: "a.io", Repository: "r", Kind: KindBlob, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(content))}
			length := int64(size)
			if !known {
				length = -1
			}
			if err := put(t, t.Context(), s, key, "", length, iotest.HalfReader(bytes.NewReader(content))); err != nil {
				t.Fatalf("%d bytes, known %v: %v", size, known, err)
			}
			opened, err := s.Get(t.Context(), key, true)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(opened); err != nil || !bytes.Equal(got, content) {
				t.Errorf("%d bytes, known %v: read %d, %v", size, known, len(got), err)
			}
			_ = opened.Close()
		}
	}
	if n := uploads(t, bucket); n != 0 {
		t.Errorf("%d uploads are unfinished", n)
	}
	idle(t, s)
}

func TestExactlyFullParts(t *testing.T) {
	s, bucket := newStore(t)
	for i, size := range []int{partSize - 1, partSize, partSize + 1, 2 * partSize} {
		content := randomBytes(size)
		name := fmt.Sprintf("o/%d", i)
		if _, err := s.pool.Exec(t.Context(), "INSERT INTO objects (name, digest, data_key) VALUES ($1, 'x', 1)", name); err != nil {
			t.Fatal(err)
		}
		if _, err := s.upload(t.Context(), name, bytes.NewReader(content), make([]byte, partSize), nil, func() error { return nil }); err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
		if info, err := bucket.Client.StatObject(t.Context(), bucket.Name, name, minio.StatObjectOptions{}); err != nil || info.Size != int64(size) {
			t.Errorf("stored %d of %d bytes, %v", info.Size, size, err)
		}
	}
}

func TestFailedUploadLeavesNothing(t *testing.T) {
	s, bucket := newStore(t)
	content := randomBytes(partSize + 1<<20)
	broken := errors.New("connection reset")
	tests := map[string]struct {
		r    io.Reader
		want error
	}{
		"the source fails":  {io.MultiReader(bytes.NewReader(content), iotest.ErrReader(broken)), broken},
		"the source is cut": {io.MultiReader(bytes.NewReader(content), iotest.ErrReader(io.ErrUnexpectedEOF)), io.ErrUnexpectedEOF},
		"other bytes":       {bytes.NewReader(content), ErrDigestMismatch},
		"the upload is gone": {io.MultiReader(bytes.NewReader(content), readerFunc(func([]byte) (int, error) {
			if _, err := s.pool.Exec(t.Context(), "DELETE FROM objects"); err != nil {
				return 0, err
			}
			return 0, io.EOF
		}), bytes.NewReader(content)), ErrDatabase},
	}
	for name, tt := range tests {
		err := put(t, t.Context(), s, keyFor("r", "x"), "", -1, tt.r)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
		if n, stored := uploads(t, bucket), bucket.Objects(t); n+len(stored)+rows(t, s.pool) != 0 {
			t.Errorf("%s: left %d uploads, the objects %v and %d rows", name, n, stored, rows(t, s.pool))
		}
	}
	idle(t, s)
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestList(t *testing.T) {
	s, bucket := newStore(t)
	save(t, s, []byte("one"))
	save(t, s, []byte("two"))
	if _, err := bucket.Client.PutObject(t.Context(), bucket.Name, "elsewhere", strings.NewReader("x"), 1, minio.PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	var names []string
	for object, err := range s.List(t.Context(), "o/") {
		if err != nil || object.Size < 100 || time.Since(object.Modified).Abs() > time.Hour {
			t.Errorf("%+v, %v", object, err)
		}
		names = append(names, object.Name)
	}
	want := slices.DeleteFunc(bucket.Objects(t), func(name string) bool { return name == "elsewhere" })
	if len(names) != 2 || !slices.Equal(names, want) {
		t.Errorf("listed %q, want %q", names, want)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	failed := false
	for _, err := range s.List(canceled, "o/") {
		failed = errors.Is(err, ErrBucket)
	}
	if !failed {
		t.Error("a list that was cut short looks complete")
	}
}

func TestLimiterMakesOthersWait(t *testing.T) {
	l := newLimiter(2)
	for range 2 {
		if err := l.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	entered := make(chan error)
	go func() { entered <- l.acquire(t.Context()) }()
	watch := l.watch()
	for watch.Waiting() != 1 {
		time.Sleep(time.Millisecond)
	}
	if watch.Active() != 2 || watch.Max != 2 {
		t.Errorf("%d of %d active", watch.Active(), watch.Max)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := l.acquire(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a full limiter gave %v", err)
	}
	l.release()
	if err := <-entered; err != nil || watch.Waiting() != 0 || watch.Active() != 2 {
		t.Errorf("%v, %d waiting, %d active", err, watch.Waiting(), watch.Active())
	}
}

func TestACallerHasAShare(t *testing.T) {
	s := newShares(4)
	alice, bob := WithCaller(t.Context(), "alice"), WithCaller(t.Context(), "bob")
	soon := func(ctx context.Context) context.Context {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	var held []func()
	take := func(ctx context.Context) {
		t.Helper()
		release, err := s.acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	take(alice)
	take(alice)
	if _, err := s.acquire(soon(alice)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("one more than the share gave %v", err)
	}
	take(bob)
	// Without a caller only the total counts.
	take(t.Context())
	if _, err := s.acquire(soon(bob)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("one more than the total gave %v", err)
	}
	held[0]()
	// Bob's failure gave his place back.
	take(bob)
	for _, release := range held[1:] {
		release()
	}
	if len(s.all.slots) != 0 || len(s.callers) != 0 {
		t.Errorf("%d slots and %d callers are left", len(s.all.slots), len(s.callers))
	}
}

func TestFullStoreSaysTheBucketIsBusy(t *testing.T) {
	s, _ := newStore(t)
	for range maxUploads {
		if _, err := s.uploads.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if err := put(t, ctx, s, keyFor("r", "x"), "", 1, strings.NewReader("x")); !errors.Is(err, ErrBucket) {
		t.Errorf("one upload too many gave %v, want ErrBucket", err)
	}
	manifest := keyFor("r", "x")
	manifest.Kind = KindManifest
	if err := put(t, t.Context(), s, manifest, "", 1, strings.NewReader("x")); err != nil {
		t.Errorf("a manifest had to wait for layers: %v", err)
	}
}

func TestCheckBucketNamesThePermission(t *testing.T) {
	object := func(r *http.Request) bool { return strings.Contains(r.URL.Path, "/doctor/") }
	tests := map[string]struct {
		denied func(*http.Request) bool
		want   string
	}{
		"list":   {func(r *http.Request) bool { return !object(r) }, "s3:ListBucket"},
		"write":  {func(r *http.Request) bool { return r.Method == http.MethodPut }, "s3:PutObject"},
		"read":   {func(r *http.Request) bool { return r.Method == http.MethodGet && object(r) }, "s3:GetObject"},
		"delete": {func(r *http.Request) bool { return r.Method == http.MethodDelete && r.URL.RawQuery == "" }, "s3:DeleteObject"},
		"abort":  {func(r *http.Request) bool { return r.Method == http.MethodDelete && r.URL.RawQuery != "" }, "s3:AbortMultipartUpload"},
	}
	real := testenv.NewBucket(t)
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			bucket := real.Through(t, func(w http.ResponseWriter, r *http.Request) bool {
				if tt.denied(r) {
					testenv.Denies(w)
					return true
				}
				return false
			})
			err := CheckBucket(t.Context(), "storage", configFor(t, bucket).Storage)
			if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Count(err.Error(), "s3:") != 1 {
				t.Errorf("got %v, want only %s named", err, tt.want)
			}
		})
	}
	cfg := configFor(t, real).Storage
	before := len(real.Objects(t))
	if err := CheckBucket(t.Context(), "storage", cfg); err != nil || len(real.Objects(t)) != before {
		t.Errorf("%v, and %d objects where %d were", err, len(real.Objects(t)), before)
	}
	wrong := cfg
	wrong.CredentialsFile = write(t, real.AccessKey+":hunter2")
	if err := CheckBucket(t.Context(), "storage", wrong); err == nil || !strings.Contains(err.Error(), "storage.credentials_file") || strings.Contains(err.Error(), "s3:") || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a wrong key gave %v", err)
	}
	missing := cfg
	missing.Bucket += "-no"
	if err := CheckBucket(t.Context(), "storage", missing); err == nil || !strings.Contains(err.Error(), "storage.bucket") {
		t.Errorf("a missing bucket gave %v", err)
	}
}

// memoryLimit is what docs/configuration.md tells operators to plan for.
const memoryLimit = 640 << 20

// Sixteen layers of 1 GiB are written at once. The bucket is real but for the
// parts, which a proxy in this process reads and drops: the test is about
// larder's memory, and no CI machine has room for them.
func TestSixteenLargeUploadsStayWithinMemory(t *testing.T) {
	var mu sync.Mutex
	var received int64
	stored := map[string]bool{}
	sink := testenv.NewBucket(t).Through(t, func(w http.ResponseWriter, r *http.Request) bool {
		query := r.URL.Query()
		switch {
		case query.Has("partNumber"):
			n, _ := io.Copy(io.Discard, r.Body)
			mu.Lock()
			received += n
			mu.Unlock()
			w.Header().Set("ETag", `"0"`)
			return true
		case r.Method == http.MethodPut && strings.Contains(path.Base(r.URL.Path), "."):
			// What other servers read meanwhile.
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("ETag", `"0"`)
			return true
		case r.Method == http.MethodPost && query.Has("uploadId"):
			mu.Lock()
			stored[r.URL.Path] = true
			mu.Unlock()
			_, _ = io.WriteString(w, `<CompleteMultipartUploadResult><Bucket>b</Bucket><ETag>"0"</ETag></CompleteMultipartUploadResult>`)
			return true
		case r.Method == http.MethodHead:
			// All have one digest, so each save looks for what another stored.
			mu.Lock()
			defer mu.Unlock()
			if stored[r.URL.Path] {
				w.Header().Set("ETag", `"0"`)
				w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			}
			return stored[r.URL.Path]
		}
		return false
	})
	s := newStoreIn(t, sink)
	hash := sha256.New()
	if _, err := io.CopyN(hash, zeros{}, gibibyte); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("sha256:%x", hash.Sum(nil))
	debug.FreeOSMemory()

	stop, peak := make(chan struct{}), make(chan uint64)
	go func() {
		samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
		var most uint64
		for {
			metrics.Read(samples)
			most = max(most, samples[0].Value.Uint64()-samples[1].Value.Uint64())
			select {
			case <-stop:
				peak <- most
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	var saves sync.WaitGroup
	for i := range 16 {
		saves.Go(func() {
			lease, err := s.Claim(t.Context(), Item{Upstream: "a.io", Repository: fmt.Sprintf("r%d", i), Kind: KindBlob, Reference: digest})
			if err != nil {
				t.Error(err)
				return
			}
			saved := make(chan error)
			go func() {
				saved <- lease.Save(t.Context(), digest, "", gibibyte, io.LimitReader(zeros{}, gibibyte))
			}()
			for {
				select {
				case err := <-saved:
					if err != nil {
						t.Error(err)
					}
					return
				case <-time.After(RenewEvery):
					// Fails harmlessly if the save has just ended the lease.
					_ = lease.Renew(t.Context())
				}
			}
		})
	}
	saves.Wait()
	close(stop)
	most := <-peak
	t.Logf("at most %d MiB for %d GiB", most>>20, received>>30)
	if received < 16*gibibyte {
		t.Errorf("the bucket got only %d bytes", received)
	}
	if most > memoryLimit {
		t.Errorf("it took %d MiB, the docs say %d", most>>20, memoryLimit>>20)
	}
	idle(t, s)
}

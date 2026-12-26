package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/registry"
)

// settle runs the background jobs after every wait they have, and checks that
// the bucket then holds what the database names and nothing else.
func (s services) settle(t *testing.T, l *larder) {
	t.Helper()
	for range 3 {
		for _, sql := range []string{
			"UPDATE objects SET created_at = now() - interval '2 hours', upload_seen_at = upload_seen_at - interval '2 hours'",
			"UPDATE uploads SET updated_at = now() - interval '25 hours'",
			"UPDATE removed_objects SET delete_after = now()",
			"UPDATE unknown_objects SET noticed_at = now() - interval '3 days'",
			"UPDATE jobs SET hold_until = now()",
		} {
			s.exec(t, sql)
		}
		if err := l.srv.store.Cleanup(t.Context()); err != nil {
			t.Error(err)
		}
		if err := l.srv.store.Sweep(t.Context(), registry.BlobsOf); err != nil {
			t.Error(err)
		}
	}
	ready, stored := s.names(t, "ready"), s.bucket.Objects(t)
	slices.Sort(ready)
	slices.Sort(stored)
	if !slices.Equal(ready, stored) {
		t.Errorf("the bucket holds %v, the database names %v", stored, ready)
	}
	for _, table := range []string{"objects WHERE state <> 'ready'", "removed_objects", "uploads", "unknown_objects"} {
		if n := s.count(t, table); n != 0 {
			t.Errorf("%d rows are left in %s", n, table)
		}
	}
}

// A server is killed before and after each request it makes to the bucket.
// Between two of them are its steps in the database.
func TestKilledServerIsCleanedUpAfter(t *testing.T) {
	clearOTEL(t)
	img, layer, _ := layerOf(t, 17<<20) // two parts
	up := newUpstream(t)
	up.push(t, "r", img)
	small := randomImage(t)
	up.push(t, "small", small)
	smallLayer, _ := firstLayer(t, small)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	first, second := body(t, 1000), body(t, 1000)
	joined := slices.Concat(first, second)
	try := func(t *testing.T, l *larder, method, path string, content []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, l.URL+path, bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+l.token)
		// Whatever it answers.
		if resp, err := l.Client().Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}
	scenarios := map[string]struct {
		prepare func(t *testing.T, healthy *larder) string
		run     func(t *testing.T, victim, healthy *larder, prepared string)
	}{
		"fetch": {
			func(*testing.T, *larder) string { return "" },
			func(t *testing.T, victim, _ *larder, _ string) { try(t, victim, "GET", "/v2/a.io/r/blobs/"+layer, nil) },
		},
		"upload": {
			func(t *testing.T, healthy *larder) string { return healthy.begin(t, "ours/app") },
			func(t *testing.T, victim, _ *larder, upload string) {
				try(t, victim, "PATCH", upload, first)
				try(t, victim, "PATCH", upload, second)
				try(t, victim, "PUT", upload+"?digest="+shaOf(joined), nil)
			},
		},
		"cleanup": {
			func(t *testing.T, healthy *larder) string {
				healthy.expect(t, 200, "GET", "/v2/a.io/small/blobs/"+smallLayer)
				healthy.pushBlob(t, "ours/app", first)
				healthy.send(t, "PATCH", healthy.begin(t, "ours/app"), bytes.NewReader(second))
				healthy.exec(t, "UPDATE contents SET used_at = now() - interval '25 hours'")
				healthy.exec(t, "UPDATE uploads SET updated_at = now() - interval '25 hours'")
				return ""
			},
			func(t *testing.T, victim, healthy *larder, _ string) {
				_ = victim.srv.store.Sweep(t.Context(), registry.BlobsOf)
				_ = victim.srv.store.Cleanup(t.Context())
				healthy.exec(t, "UPDATE removed_objects SET delete_after = now()")
				_ = victim.srv.store.Cleanup(t.Context())
			},
		},
	}
	// run counts the requests victim makes to the bucket, and kills it at step.
	run := func(t *testing.T, name, when string, step int64) (requests int64) {
		shared := newServices(t)
		shared.maxCache = 1
		healthy := shared.start(t, upstreams)
		prepared := scenarios[name].prepare(t, healthy)
		through, k := shared.linked(t)
		victim := through.start(t, upstreams)
		var made atomic.Int64
		kill := func(*http.Request) {
			if made.Add(1) == step {
				k.cut()
			}
		}
		if when == "before" {
			k.bucket.hook(kill, nil)
		} else {
			k.bucket.hook(nil, kill)
		}
		scenarios[name].run(t, victim, healthy, prepared)
		victim.Close()
		victim.srv.StopFetches()

		// Others can go on at once.
		shared.endLeases(t)
		healthy.expect(t, 200, "GET", "/v2/a.io/small/blobs/"+smallLayer)
		if name == "fetch" {
			healthy.expect(t, 200, "GET", "/v2/a.io/r/blobs/"+layer)
		}
		pushed := healthy.pushBlob(t, "ours/other", joined)
		if _, resp := healthy.pushManifest(t, "ours/other", "v1", pushed, nil); resp.StatusCode != http.StatusCreated {
			t.Errorf("push a manifest: %d", resp.StatusCode)
		}
		shared.settle(t, healthy)
		healthy.expect(t, 200, "GET", "/v2/ours/other/blobs/"+pushed)
		// A server killed after it began a multipart upload and before it
		// recorded that leaves it to the bucket's lifecycle rule. It is no object.
		if left := shared.uploads(t); len(left) != 0 && (name != "fetch" || when != "after" || step != 1) {
			t.Errorf("unfinished uploads %v", left)
		}
		return made.Load()
	}
	for name := range scenarios {
		steps := run(t, name, "before", 0)
		if steps < 4 {
			t.Errorf("%s made only %d requests", name, steps)
		}
		for step := range steps {
			for _, when := range []string{"before", "after"} {
				t.Run(fmt.Sprintf("%s, %s request %d", name, when, step+1), func(t *testing.T) {
					t.Parallel() // each spends its time waiting for a dead bucket
					run(t, name, when, step+1)
				})
			}
		}
	}
}

func TestRemovedBlobIsUnknownToAManifest(t *testing.T) {
	clearOTEL(t)
	shared := newServices(t)
	one, two := shared.start(t, nil), shared.start(t, nil)
	digest := one.pushBlob(t, "ours/app", []byte("{}"))
	shared.exec(t, "UPDATE contents SET used_at = now() - interval '25 hours'")
	// Asking for it renews the lease.
	one.expect(t, 200, "HEAD", "/v2/ours/app/blobs/"+digest)
	sweep := func() {
		if err := two.srv.store.Sweep(t.Context(), registry.BlobsOf); err != nil {
			t.Fatal(err)
		}
	}
	sweep()
	one.expect(t, 200, "HEAD", "/v2/ours/app/blobs/"+digest)
	shared.exec(t, "UPDATE contents SET used_at = now() - interval '25 hours'")
	sweep()
	manifest := fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":%q,"size":2},"layers":[]}`, digest)
	resp, answer := one.send(t, "PUT", "/v2/ours/app/manifests/v1", strings.NewReader(manifest), "Content-Type", imageType)
	if resp.StatusCode != http.StatusBadRequest || errorCode(answer) != "MANIFEST_BLOB_UNKNOWN" {
		t.Errorf("%d %s, want MANIFEST_BLOB_UNKNOWN", resp.StatusCode, answer)
	}
	one.pushBlob(t, "ours/app", []byte("{}"))
	if _, resp := one.pushManifest(t, "ours/app", "v1", digest, nil); resp.StatusCode != http.StatusCreated {
		t.Errorf("after pushing the blob again: %d", resp.StatusCode)
	}
}

func TestDownloadCompletesAfterEviction(t *testing.T) {
	clearOTEL(t)
	img, digest, content := layerOf(t, 16<<20) // more than the buffers on the way
	up := newUpstream(t)
	up.push(t, "r", img)
	shared := newServices(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	one := shared.start(t, upstreams)
	shared.maxCache = 1
	two := shared.start(t, upstreams)
	path := "/v2/a.io/r/blobs/" + digest
	one.expect(t, 200, "GET", path)
	for header, want := range map[string][]byte{"": content, "bytes=1000-": content[1000:]} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, one.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+one.token)
		if header != "" {
			req.Header.Set("Range", header)
		}
		resp, err := one.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := two.srv.store.Cleanup(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := shared.count(t, "contents"); n != 0 {
			t.Errorf("%d contents after the eviction", n)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("range %q: %d bytes, %v; want %d", header, len(got), err, len(want))
		}
		one.expect(t, 200, "GET", path) // cached again
	}
}

func TestStorageLimitIsVisible(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, content := firstLayer(t, img)
	shared := newServices(t)
	shared.maxCache = 5000
	l := shared.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.expect(t, 200, "GET", "/v2/a.io/r/blobs/"+digest)
	shared.exec(t, "UPDATE jobs SET succeeded_at = now() - interval '1 hour'")
	l.flush(t)
	if limit, used := c.sum("larder.storage.limit", "kind", "cache"), c.sum("larder.storage.usage", "kind", "cache"); limit != 5000 || used != float64(len(content)) {
		t.Errorf("%v of %v bytes used, want %d of 5000", used, limit, len(content))
	}
	if age := c.sum("larder.job.last_success.age", "job", "cleanup"); age < 3590 || age > 3700 {
		t.Errorf("the last cleanup was %v seconds ago, want an hour", age)
	}

	c = newCollector(t)
	shared.maxCache = 1
	l = shared.start(t, nil)
	if err := l.srv.store.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	shared.exec(t, "UPDATE removed_objects SET delete_after = now()")
	if err := l.srv.store.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.flush(t)
	if got := c.sum("larder.storage.removed", "kind", "cache"); got != float64(len(content)) {
		t.Errorf("%v bytes removed, want %d", got, len(content))
	}
}

// Pushes, mounts, pulls and cleanup run together on two servers that share a
// few blobs, while a day passes after every few pushes. The cache has room for
// nothing.
func TestCleanupRacesWithClients(t *testing.T) {
	clearOTEL(t)
	const (
		workers = 4
		length  = 12 * time.Second
	)
	up := newUpstream(t)
	contents := make([][]byte, 6)
	for i := range contents {
		contents[i] = body(t, 2000)
		// The same bytes are cached and hosted.
		rec := httptest.NewRecorder()
		up.backend.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v2/r%d/blobs/uploads/?digest=%s", i, shaOf(contents[i])), bytes.NewReader(contents[i])))
		if rec.Code != http.StatusCreated {
			t.Fatalf("the upstream answered %d %s", rec.Code, rec.Body)
		}
	}
	shared := newServices(t)
	shared.maxCache = 1
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	servers := []*larder{shared.start(t, upstreams), shared.start(t, upstreams)}
	ctx, cancel := context.WithTimeout(t.Context(), length)
	defer cancel()

	type image struct{ repository, manifest string }
	var (
		mu                      sync.Mutex
		committed               = map[image][]string{}
		refused, mounted, pulls atomic.Int64
		work                    sync.WaitGroup
	)
	pool := shared.pool(t)
	dayPasses := func() {
		for _, sql := range []string{
			"UPDATE contents SET used_at = used_at - interval '25 hours' WHERE (upstream, repository, kind, digest) IN (SELECT upstream, repository, kind, digest FROM contents FOR UPDATE SKIP LOCKED)",
			// No download here takes 5 seconds, as none takes 6 hours.
			"UPDATE removed_objects SET delete_after = now() WHERE delete_after - CASE WHEN hosted THEN interval '8 days' ELSE interval '6 hours' END < now() - interval '5 seconds'",
		} {
			if _, err := pool.Exec(t.Context(), sql); err != nil {
				t.Error(err)
			}
		}
	}
	for w := range workers {
		work.Go(func() {
			for n := 0; ctx.Err() == nil; n++ {
				if rand.IntN(8) == 0 {
					dayPasses()
				}
				l := servers[rand.IntN(2)]
				repository := fmt.Sprintf("ours/app%d", rand.IntN(3))
				var blobs []string
				for _, i := range rand.Perm(len(contents))[:3] {
					l := servers[rand.IntN(2)]
					digest := shaOf(contents[i])
					blobs = append(blobs, digest)
					if resp, _ := l.do(t, "HEAD", "/v2/"+repository+"/blobs/"+digest); resp.StatusCode == http.StatusOK {
						continue
					}
					resp, answer := l.do(t, "POST", fmt.Sprintf("/v2/%s/blobs/uploads/?mount=%s&from=ours/app%d", repository, digest, rand.IntN(3)))
					switch {
					case resp.StatusCode == http.StatusCreated:
						mounted.Add(1)
						continue
					case resp.StatusCode != http.StatusAccepted:
						t.Errorf("mount: %d %s", resp.StatusCode, answer)
						continue
					}
					if resp, answer := l.send(t, "PUT", resp.Header.Get("Location")+"?digest="+digest, bytes.NewReader(contents[i])); resp.StatusCode != http.StatusCreated {
						t.Errorf("upload: %d %s", resp.StatusCode, answer)
					}
				}
				// Here it takes the blobs of this image away, if a sweep comes first.
				if rand.IntN(8) == 0 {
					dayPasses()
				}
				manifest := fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":%q,"size":1},"layers":[{"digest":%q,"size":1},{"digest":%q,"size":1}],"annotations":{"n":"%d-%d"}}`,
					blobs[0], blobs[1], blobs[2], w, n)
				resp, answer := l.send(t, "PUT", "/v2/"+repository+"/manifests/v1", strings.NewReader(manifest), "Content-Type", imageType)
				switch {
				case resp.StatusCode == http.StatusCreated:
					mu.Lock()
					committed[image{repository, shaOf([]byte(manifest))}] = blobs
					mu.Unlock()
					// Half of the images go again, or no blob would ever be unused.
					if rand.IntN(2) > 0 {
						l.expect(t, http.StatusAccepted, "DELETE", "/v2/"+repository+"/manifests/"+shaOf([]byte(manifest)))
						mu.Lock()
						delete(committed, image{repository, shaOf([]byte(manifest))})
						mu.Unlock()
					}
				case errorCode(answer) == "MANIFEST_BLOB_UNKNOWN":
					refused.Add(1)
				default:
					t.Errorf("push a manifest: %d %s", resp.StatusCode, answer)
				}
			}
		})
		work.Go(func() {
			for ctx.Err() == nil {
				i := rand.IntN(len(contents))
				resp, got := servers[rand.IntN(2)].get(t, fmt.Sprintf("/v2/a.io/r%d/blobs/%s", i, shaOf(contents[i])))
				// Content can be evicted between the fetch and the answer,
				// which asks the client to come back.
				if resp.StatusCode == http.StatusOK && bytes.Equal(got, contents[i]) {
					pulls.Add(1)
				} else if resp.StatusCode != http.StatusServiceUnavailable {
					t.Errorf("pull: %d with %d bytes", resp.StatusCode, len(got))
				}
			}
		})
	}
	for _, l := range servers {
		work.Go(func() {
			for ctx.Err() == nil {
				if err := l.srv.store.Cleanup(t.Context()); err != nil {
					t.Error(err)
				}
				if err := l.srv.store.Sweep(t.Context(), registry.BlobsOf); err != nil {
					t.Error(err)
				}
			}
		})
	}
	work.Wait()
	t.Logf("%d images kept, %d manifests refused, %d mounts, %d pulls", len(committed), refused.Load(), mounted.Load(), pulls.Load())
	// Whether a manifest is refused is chance; TestRemovedBlobIsUnknownToAManifest
	// covers it.
	if len(committed) == 0 || mounted.Load() == 0 || pulls.Load() == 0 {
		t.Error("the race did not reach every case")
	}

	shared.settle(t, servers[0])
	for img, blobs := range committed {
		servers[1].expect(t, 200, "GET", "/v2/"+img.repository+"/manifests/"+img.manifest)
		for _, digest := range blobs {
			if resp, got := servers[1].get(t, "/v2/"+img.repository+"/blobs/"+digest); resp.StatusCode != http.StatusOK || shaOf(got) != digest {
				t.Errorf("%s of %s: %d with %d bytes", digest, img.manifest, resp.StatusCode, len(got))
			}
		}
	}
}

// Every kind of package is fetched again once its copy was evicted, also while
// what it points to counts as fresh.
func TestEvictedPackagesAreFetchedAgain(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	s.maxCache = 1
	n := newNPMRegistry(t)
	s.npm = config.Packages{URL: n.URL}
	n.publish("left-pad", "1.3.0", 30*day)
	p := newPubRegistry(t)
	s.pub = config.Packages{URL: p.URL}
	p.publish("path", "1.9.0", 30*day)
	f.release(t, "example.test/lib", "v1.0.0", time.Now().Add(-6*day))
	l := s.startGo(t, f)
	s.set(t, 25*time.Hour)
	const lib = "/go/example.test/lib/@"
	paths := []string{
		"/npm/left-pad", "/npm/left-pad/-/left-pad-1.3.0.tgz",
		"/pub/api/packages/path", "/pub/api/packages/path/advisories", "/pub/api/archives/path-1.9.0.tar.gz",
		lib + "v/list", lib + "latest", lib + "v/v1.0.0.info", lib + "v/v1.0.0.mod", lib + "v/v1.0.0.zip",
	}
	first := map[string][]byte{}
	for _, when := range []string{"at first", "after the eviction"} {
		for _, path := range paths {
			resp, body := l.get(t, path)
			if resp.StatusCode != http.StatusOK || first[path] != nil && !bytes.Equal(body, first[path]) {
				t.Errorf("%s: GET %s: %d %.300s", when, path, resp.StatusCode, body)
			}
			first[path] = body
		}
		if n := s.count(t, "contents"); n == 0 {
			t.Errorf("%s: nothing is stored", when)
		}
		if err := l.srv.store.Cleanup(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := s.count(t, "contents"); n != 0 {
			t.Errorf("%s: %d contents after the eviction", when, n)
		}
	}
}

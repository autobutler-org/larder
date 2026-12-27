package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/google/go-containerregistry/pkg/v1/random"
)

func TestServersShareWhatTheyCache(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	up.push(t, "library/alpine", randomImage(t))
	upstreams := map[string]config.Upstream{"docker.io": {URL: up.URL}}
	shared := newServices(t)
	one, two := shared.start(t, upstreams), shared.start(t, upstreams)
	one.pull(t, "docker.io/library/alpine:latest")
	before := len(up.requests("/blobs/"))
	two.pull(t, "docker.io/library/alpine:latest")
	if after := len(up.requests("/blobs/")); before == 0 || after != before {
		t.Errorf("%d blob requests upstream after the first server, %d after the second", before, after)
	}
}

// Two repositories with the same layer are two fetches.
func TestConcurrentFirstPullsKeepOneObject(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r0", img)
	up.push(t, "r1", img)
	digest, content := firstLayer(t, img)
	// Answers only once both servers have asked, so both must fetch.
	var both sync.WaitGroup
	both.Add(2)
	up.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/blobs/"+digest) {
			both.Done()
			both.Wait()
		}
		return false
	}
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	shared := newServices(t)
	var pulls sync.WaitGroup
	for i := range 2 {
		l := shared.start(t, upstreams)
		pulls.Go(func() {
			resp, body := l.get(t, fmt.Sprintf("/v2/a.io/r%d/blobs/%s", i, digest))
			if resp.StatusCode != http.StatusOK || !bytes.Equal(body, content) {
				t.Errorf("got %d with %d bytes, want the layer", resp.StatusCode, len(body))
			}
		})
	}
	pulls.Wait()
	ready := shared.names(t, "ready")
	if stored := shared.bucket.Objects(t); len(ready) != 1 || !slices.Equal(stored, ready) {
		t.Errorf("ready rows %v and stored objects %v, want the same single object", ready, stored)
	}
	if left := shared.names(t, "writing"); len(left) != 0 {
		t.Errorf("rows %v are still writing", left)
	}
}

// A server is killed at each step of a write. Another one must be able to pull
// the same blob, and whatever is left in the bucket must have a row.
func TestKilledServerLeavesNothingServed(t *testing.T) {
	clearOTEL(t)
	img, err := random.Image(20<<20, 1) // more than one part
	if err != nil {
		t.Fatal(err)
	}
	digest, content := firstLayer(t, img)
	path := "/v2/a.io/r/blobs/" + digest
	put := func(r *http.Request, part string) bool {
		return r.Method == http.MethodPut && r.URL.Query().Get("partNumber") == part
	}
	completes := func(r *http.Request) bool { return r.Method == http.MethodPost && r.URL.Query().Has("uploadId") }
	tests := map[string]struct {
		hook func(k links, kill func())
		// stored is how many objects the killed server leaves, without the
		// copies of parts that others could read.
		stored int
	}{
		"before the upload": {func(k links, kill func()) {
			k.bucket.hook(func(*http.Request) { kill() }, nil)
		}, 0},
		"between two parts": {func(k links, kill func()) {
			k.bucket.hook(nil, func(r *http.Request) {
				if put(r, "1") {
					kill()
				}
			})
		}, 0},
		"after the upload, before ready": {func(k links, kill func()) {
			k.bucket.hook(nil, func(r *http.Request) {
				if completes(r) {
					kill()
				}
			})
		}, 1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			up := newUpstream(t)
			up.push(t, "r", img)
			upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
			shared := newServices(t)
			survivor := shared.start(t, upstreams)
			reached, k := shared.linked(t)
			victim := reached.start(t, upstreams)
			var killed atomic.Bool
			tt.hook(k, func() {
				killed.Store(true)
				k.cut()
			})
			if resp, _ := victim.get(t, path); resp.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("the killed server answered %d", resp.StatusCode)
			}
			victim.Close()
			if !killed.Load() {
				t.Fatal("the write never reached the step")
			}
			writing := shared.names(t, "writing")
			var left []string
			for _, object := range shared.bucket.Objects(t) {
				if whole, _, part := strings.Cut(object, "."); !part {
					left = append(left, object)
				} else if !slices.Contains(writing, whole) {
					t.Errorf("no row names the object of the part %s", object)
				}
			}
			if len(left) != tt.stored || len(writing) != 1 || len(shared.names(t, "ready")) != 0 {
				t.Errorf("left objects %v, writing rows %v; want %d objects, 1 writing row and no ready one", left, writing, tt.stored)
			}
			for _, object := range left {
				if !slices.Contains(writing, object) {
					t.Errorf("no row names the object %s", object)
				}
			}

			shared.endLeases(t)
			before := len(up.requests("/blobs/"))
			for range 2 {
				if resp, body := survivor.get(t, path); resp.StatusCode != http.StatusOK || !bytes.Equal(body, content) {
					t.Errorf("the other server answered %d with %d bytes, want the layer", resp.StatusCode, len(body))
				}
			}
			if n := len(up.requests("/blobs/")) - before; n != 1 {
				t.Errorf("%d blob requests upstream, want 1: a write that did not finish is not cached, and does not block", n)
			}
		})
	}
}

func TestOutageIsServerErrorAndPasses(t *testing.T) {
	for name, pick := range map[string]func(links) *link{
		"database": func(k links) *link { return k.database },
		"bucket":   func(k links) *link { return k.bucket },
	} {
		t.Run(name, func(t *testing.T) {
			c := newCollector(t)
			up := newUpstream(t)
			img := randomImage(t)
			up.push(t, "r", img)
			reached, k := newServices(t).linked(t)
			l := reached.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
			digest, _ := firstLayer(t, img)
			cached := "/v2/a.io/r/blobs/" + digest
			if resp, _ := l.get(t, cached); resp.StatusCode != http.StatusOK {
				t.Fatalf("before the outage: %d", resp.StatusCode)
			}
			health := func() (int, map[string]string) {
				resp, body := l.get(t, "/v1/larder/health")
				var state map[string]string
				if err := json.Unmarshal(body, &state); err != nil {
					t.Fatalf("health answered %q: %v", body, err)
				}
				return resp.StatusCode, state
			}
			if status, state := health(); status != http.StatusOK || state["database"] != "ok" || state["bucket"] != "ok" {
				t.Errorf("health %d %v before the outage", status, state)
			}

			pick(k).set(true)
			for _, path := range []string{cached, "/v2/a.io/r/manifests/latest"} {
				begin := time.Now()
				resp, body := l.get(t, path)
				if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" || !strings.Contains(string(body), name) {
					t.Errorf("%s: %d %s, Retry-After %q; want 503 naming the %s", path, resp.StatusCode, body, resp.Header.Get("Retry-After"), name)
				}
				if took := time.Since(begin); took > 8*time.Second {
					t.Errorf("%s took %s to fail", path, took)
				}
			}
			if name == "bucket" {
				// Logins need only the database.
				if status := l.status(t, "/v2/", l.scoped(t, l.token, "repository:a.io/r:pull")); status != http.StatusOK {
					t.Errorf("a login got %d during the outage", status)
				}
				// The upstream has this layer, but larder could not store it.
				uncached := layerDigest(t, img, 1)
				if resp, body := l.get(t, "/v2/a.io/r/blobs/"+uncached); resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" || len(body) > 500 {
					t.Errorf("an uncached layer: %d with %d bytes, want 503", resp.StatusCode, len(body))
				}
			}
			for _, probe := range []string{"/healthz", "/readyz"} {
				if resp, _ := l.get(t, probe); resp.StatusCode != http.StatusOK {
					t.Errorf("%s: %d during the outage, want 200", probe, resp.StatusCode)
				}
			}
			if name == "database" {
				// Nobody can log in, so the answer says only that.
				if resp, body := l.get(t, "/v1/larder/health"); resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "database is unavailable") {
					t.Errorf("health %d %s during the outage", resp.StatusCode, body)
				}
			} else if status, state := health(); status != http.StatusServiceUnavailable || state[name] != "unavailable" || len(state) != 2 {
				t.Errorf("health %d %v during the outage", status, state)
			}

			pick(k).set(false)
			for _, path := range []string{cached, "/v2/a.io/r/manifests/latest"} {
				if resp, body := l.get(t, path); resp.StatusCode != http.StatusOK {
					t.Errorf("%s: %d %.200s after the outage, want 200", path, resp.StatusCode, body)
				}
			}
			l.flush(t)
			want := map[string]float64{"database": 2, "bucket": 3}[name]
			if got := c.sum("larder.requests", "outcome", telemetry.OutcomeServerError); got != want {
				t.Errorf("%v requests with server_error, want %v", got, want)
			}
			if got := c.sum("larder.requests", "outcome", telemetry.OutcomeUpstreamError); got != 0 {
				t.Errorf("%v requests blamed on the upstream, want 0", got)
			}
		})
	}
}

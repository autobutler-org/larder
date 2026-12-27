package server

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// stallAt answers requests for the layer with content, and stops after the
// first bytes until the result is called.
func (f *fakeUpstream) stallAt(t *testing.T, digest string, content []byte, first int, sized bool) (release func()) {
	t.Helper()
	gate := make(chan struct{})
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	f.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, digest) || !strings.Contains(r.URL.Path, "/blobs/") {
			return false
		}
		if sized {
			w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		}
		_, _ = w.Write(content[:first])
		_ = http.NewResponseController(w).Flush()
		<-gate
		_, _ = w.Write(content[first:])
		return true
	})
	return release
}

// open starts a download and returns once its headers are there.
func (l *larder) open(t *testing.T, method, path, byteRange string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, l.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+l.token)
	if byteRange != "" {
		req.Header.Set("Range", byteRange)
	}
	begin := time.Now()
	resp, err := l.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if took := time.Since(begin); took > 25*time.Second {
		t.Errorf("the headers took %s, and containerd waits 30 seconds", took)
	}
	return resp
}

const part = 16 << 20 // what one upload to the bucket holds

// Callers get a layer while it is fetched, on the server that fetches it and
// on another one, and all but the last part before the upstream has sent it.
func TestUncachedLayerIsStreamed(t *testing.T) {
	clearOTEL(t)
	img, digest, content := layerOf(t, 40<<20)
	up := newUpstream(t)
	up.push(t, "r", img)
	release := up.stallAt(t, digest, content, 36<<20, true)
	shared := newServices(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	one, two := shared.start(t, upstreams), shared.start(t, upstreams)
	path := "/v2/a.io/r/blobs/" + digest
	const start = 20_000_000
	var early, whole sync.WaitGroup
	for name, get := range map[string]struct {
		l         *larder
		byteRange string
		from      int
	}{
		"the server that fetches": {one, "", 0},
		"another server":          {two, "", 0},
		"a client that resumes":   {two, "bytes=" + strconv.Itoa(start) + "-", start},
	} {
		early.Add(1)
		whole.Go(func() {
			arrived := sync.OnceFunc(early.Done)
			defer arrived()
			resp := get.l.open(t, http.MethodGet, path, get.byteRange)
			want := content[get.from:]
			if resp.ContentLength != int64(len(want)) || resp.Header.Get("Docker-Content-Digest") != digest {
				t.Errorf("%s: %d with the headers %v", name, resp.StatusCode, resp.Header)
			}
			if partial := resp.StatusCode == http.StatusPartialContent; partial != (get.byteRange != "") {
				t.Errorf("%s: status %d", name, resp.StatusCode)
			}
			got := make([]byte, 2*part-1<<20-get.from)
			if _, err := io.ReadFull(resp.Body, got); err != nil {
				t.Errorf("%s: %v before the end of the fetch", name, err)
			}
			arrived()
			rest, err := io.ReadAll(resp.Body)
			if got = append(got, rest...); err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s: %d bytes, %v; want the %d of the layer", name, len(got), err, len(want))
			}
		})
	}
	if resp := two.open(t, http.MethodHead, path, ""); resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(content)) {
		t.Errorf("HEAD: %d with %d bytes", resp.StatusCode, resp.ContentLength)
	}
	early.Wait()
	if n := len(shared.names(t, "ready")); n != 0 {
		t.Errorf("%d objects are ready before the upstream sent everything", n)
	}
	release()
	whole.Wait()
	if n := len(up.requests("/blobs/")); n != 1 {
		t.Errorf("%d downloads, want 1", n)
	}
	if objects := shared.bucket.Objects(t); len(objects) != 1 || objects[0] != shared.objectOf(t, digest) {
		t.Errorf("the bucket has %v, want only the layer", objects)
	}
	if _, body := two.get(t, path); !bytes.Equal(body, content) {
		t.Errorf("the stored layer has %d other bytes", len(body))
	}
}

// Whoever got a part of a layer that turns out to be wrong must notice.
func TestMismatchedLayerIsCutShort(t *testing.T) {
	for name, tt := range map[string]struct {
		sized bool
		size  int
	}{
		"with a length":    {true, 40 << 20},
		"without a length": {false, 40 << 20},
		"in one part":      {true, 1 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCollector(t)
			img, digest, content := layerOf(t, tt.size)
			up := newUpstream(t)
			up.push(t, "r", img)
			bad := bytes.Clone(content)
			bad[len(bad)-1] ^= 1
			release := up.stallAt(t, digest, bad, tt.size-4096, tt.sized)
			l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
			path := "/v2/a.io/r/blobs/" + digest
			resp := l.open(t, http.MethodGet, path, "")
			release()
			body, err := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || err == nil || len(body) >= len(bad) {
				t.Errorf("%d with %d bytes of %d, %v; want an answer that is cut short", resp.StatusCode, len(body), len(bad), err)
			}
			if got, _ := l.get(t, path); got.StatusCode != http.StatusBadGateway {
				t.Errorf("the next request got %d, want 502", got.StatusCode)
			}
			if left, rows := l.bucket.Objects(t), l.count(t, "objects"); len(left)+rows != 0 {
				t.Errorf("objects %v and %d rows are left, want none", left, rows)
			}
			l.flush(t)
			if n := c.sum("larder.integrity.failures", "source", "upstream"); n != 1 {
				t.Errorf("%v integrity failures, want 1", n)
			}
			if n := c.sum("larder.requests", "outcome", telemetry.OutcomeUpstreamError, "upstream", "a.io"); n != 2 {
				t.Errorf("%v requests with upstream_error, want 2", n)
			}
		})
	}
}

// The upstream need not say how long a layer is.
func TestLayerWithoutLengthIsStreamed(t *testing.T) {
	c := newCollector(t)
	img, digest, content := layerOf(t, 20<<20)
	up := newUpstream(t)
	up.push(t, "r", img)
	release := up.stallAt(t, digest, content, 18<<20, false)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	path := "/v2/a.io/r/blobs/" + digest
	var leaves sync.WaitGroup
	leaves.Go(func() { _ = l.open(t, http.MethodGet, path, "").Body.Close() })
	resp := l.open(t, http.MethodGet, path, "")
	leaves.Wait()
	got := make([]byte, 15<<20)
	if _, err := io.ReadFull(resp.Body, got); err != nil {
		t.Errorf("%v before the end of the fetch", err)
	}
	release()
	rest, err := io.ReadAll(resp.Body)
	if got = append(got, rest...); err != nil || !bytes.Equal(got, content) {
		t.Errorf("%d bytes, %v; want the layer", len(got), err)
	}
	l.flush(t)
	for outcome, want := range map[string]float64{telemetry.OutcomeOK: 1, telemetry.OutcomeClientError: 1, telemetry.OutcomeServerError: 0} {
		if n := c.sum("larder.requests", "operation", "blob", "outcome", outcome); n != want {
			t.Errorf("%v requests with %s, want %v", n, outcome, want)
		}
	}
}

package server

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/minio/minio-go/v7"
)

// layerOf returns an image with one layer of size random bytes.
func layerOf(t *testing.T, size int) (img v1.Image, digest string, content []byte) {
	t.Helper()
	content = make([]byte, size)
	_, _ = rand.Read(content)
	img, err := mutate.AppendLayers(empty.Image, static.NewLayer(content, types.DockerLayer))
	if err != nil {
		t.Fatal(err)
	}
	return img, layerDigest(t, img, 0), content
}

// A whole download is one request to the bucket. A range asks for no more than
// it needs, and no client is ever sent to the bucket.
func TestDownloadsAskTheBucketForLittle(t *testing.T) {
	clearOTEL(t)
	img, digest, content := layerOf(t, 5<<20)
	up := newUpstream(t)
	up.push(t, "r", img)
	reached, k := newServices(t).linked(t)
	l := reached.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	path := "/v2/a.io/r/blobs/" + digest
	client := l.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	stays := func(resp *http.Response) {
		t.Helper()
		if resp.StatusCode >= 300 || resp.Header.Get("Location") != "" || strings.Contains(fmt.Sprint(resp.Header), strings.TrimPrefix(reached.bucket.Endpoint, "http://")) {
			t.Errorf("%d with the headers %v; want content from larder itself", resp.StatusCode, resp.Header)
		}
	}
	resp, _ := l.get(t, path)
	stays(resp)

	var mu sync.Mutex
	var ranges []string
	k.bucket.hook(func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		ranges = append(ranges, r.Method+" "+r.Header.Get("Range"))
	}, nil)
	take := func() []string {
		mu.Lock()
		defer mu.Unlock()
		taken := ranges
		ranges = nil
		return taken
	}
	resp, body := l.get(t, path)
	stays(resp)
	if asked := take(); len(asked) != 1 || asked[0] != "GET " || !bytes.Equal(body, content) {
		t.Errorf("a whole download of %d bytes made the requests %q, want one", len(body), asked)
	}

	const slack = 256<<10 + 4*(64<<10+16) // the head, and the chunks at both ends
	for header, want := range map[string][]byte{
		"bytes=0-0":             content[:1],
		"bytes=2000000-2099999": content[2_000_000:2_100_000],
		"bytes=3000000-":        content[3_000_000:],
		"bytes=-10":             content[len(content)-10:],
	} {
		resp, body := l.get(t, path, "Range", header)
		stays(resp)
		if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, want) {
			t.Errorf("%s: %d with %d bytes", header, resp.StatusCode, len(body))
		}
		total := 0
		for _, asked := range take() {
			var from, to int
			if _, err := fmt.Sscanf(asked, "GET bytes=%d-%d", &from, &to); err != nil {
				t.Errorf("%s: the request %q has no end", header, asked)
			}
			total += to - from + 1
		}
		if total > len(want)+slack {
			t.Errorf("%s: asked the bucket for %d bytes", header, total)
		}
	}
	resp, _ = l.do(t, http.MethodHead, path)
	stays(resp)
}

func slowDown(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, `<?xml version="1.0"?><Error><Code>SlowDown</Code><Message>Reduce your request rate.</Message></Error>`)
}

func TestThrottledBucket(t *testing.T) {
	c := newCollector(t)
	img, digest, content := layerOf(t, 20<<20) // more than one part
	up := newUpstream(t)
	up.push(t, "r", img)
	reached, k := newServices(t).linked(t)
	l := reached.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	path := "/v2/a.io/r/blobs/" + digest

	var mu sync.Mutex
	refused, always := map[string]bool{}, false
	count := 0
	k.bucket.answer(func(w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		kind := r.Method + r.URL.RawQuery
		if refused[kind] && !always {
			return false
		}
		refused[kind] = true
		count++
		slowDown(w)
		return true
	})
	for range 2 { // from the upstream, then from the bucket
		if resp, body := l.get(t, path); resp.StatusCode != http.StatusOK || !bytes.Equal(body, content) {
			t.Fatalf("%d with %d bytes while the bucket refuses each request once", resp.StatusCode, len(body))
		}
	}
	mu.Lock()
	always = true
	mu.Unlock()
	begin := time.Now()
	resp, _ := l.get(t, path)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Errorf("%d, Retry-After %q, while the bucket refuses everything", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if took := time.Since(begin); took > 8*time.Second {
		t.Errorf("it took %s to give up", took)
	}
	l.flush(t)
	if got := c.sum("larder.storage.throttled"); got != float64(count) || count < 6 {
		t.Errorf("larder.storage.throttled is %v after %d refusals", got, count)
	}
	if got := c.sum("larder.requests", "outcome", telemetry.OutcomeServerError); got != 1 {
		t.Errorf("%v requests with server_error, want 1", got)
	}
	for _, name := range []string{"larder.storage.requests.active", "larder.storage.requests.waiting", "larder.transfers.active"} {
		if got := c.sum(name); got != 0 {
			t.Errorf("%s is %v after the last request, want 0", name, got)
		}
	}
}

// uploads lists the unfinished multipart uploads in the bucket.
func (s services) uploads(t *testing.T) []string {
	t.Helper()
	listed, err := minio.Core{Client: s.bucket.Client}.ListMultipartUploads(t.Context(), s.bucket.Name, "o/", "", "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, upload := range listed.Uploads {
		ids = append(ids, upload.UploadID)
	}
	return ids
}

// A server dies between two parts. Another one, started later, aborts the
// upload once it is old enough, and not before.
func TestAnotherServerAbortsAnUpload(t *testing.T) {
	clearOTEL(t)
	img, digest, _ := layerOf(t, 20<<20)
	up := newUpstream(t)
	up.push(t, "r", img)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	shared := newServices(t)
	reached, k := shared.linked(t)
	victim := reached.start(t, upstreams)
	k.bucket.hook(nil, func(r *http.Request) {
		// The second part, so that others could read the first.
		if r.Method == http.MethodPut && r.URL.Query().Get("partNumber") == "2" {
			k.cut()
		}
	})
	if resp, _ := victim.get(t, "/v2/a.io/r/blobs/"+digest); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("the killed server answered %d", resp.StatusCode)
	}
	left := shared.uploads(t)
	var saved string
	if err := shared.pool(t).QueryRow(t.Context(), "SELECT upload_id FROM objects").Scan(&saved); err != nil || len(left) != 1 || left[0] != saved {
		t.Fatalf("uploads %q in the bucket and %q in the database, %v; want the same one", left, saved, err)
	}

	other := shared.start(t, upstreams)
	if err := other.srv.store.Cleanup(t.Context()); err != nil || len(shared.uploads(t)) != 1 || !slices.Contains(shared.bucket.Objects(t), shared.names(t, "writing")[0]+".1") {
		t.Errorf("%v, %d uploads, objects %v; want the recent ones left alone", err, len(shared.uploads(t)), shared.bucket.Objects(t))
	}
	shared.exec(t, "UPDATE objects SET upload_seen_at = now() - interval '61 minutes'")
	shared.exec(t, "UPDATE jobs SET until = now()")
	shared.start(t, upstreams)
	for deadline := time.Now().Add(20 * time.Second); len(shared.uploads(t))+len(shared.names(t, "writing")) > 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("uploads %q and rows %q are still there", shared.uploads(t), shared.names(t, "writing"))
		}
	}
	if left := shared.bucket.Objects(t); slices.ContainsFunc(left, func(name string) bool { return strings.HasPrefix(name, "o/") }) {
		t.Errorf("the objects %v are left", left)
	}
}

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/minio/minio-go/v7"
)

const (
	imageType = "application/vnd.oci.image.manifest.v1+json"
	indexType = "application/vnd.oci.image.index.v1+json"
)

func shaOf(content []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(content)) }

// body returns size bytes that no other call returns.
func body(t *testing.T, size int64) []byte {
	t.Helper()
	layer, err := random.Layer(size, types.OCILayer)
	if err != nil {
		t.Fatal(err)
	}
	r, err := layer.Compressed()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	content, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// begin opens an upload and returns its path.
func (l *larder) begin(t *testing.T, repository string) string {
	t.Helper()
	resp, answer := l.do(t, http.MethodPost, "/v2/"+repository+"/blobs/uploads/")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("begin an upload: %d %s", resp.StatusCode, answer)
	}
	return resp.Header.Get("Location")
}

// pushBlob pushes in one request.
func (l *larder) pushBlob(t *testing.T, repository string, content []byte) (digest string) {
	t.Helper()
	digest = shaOf(content)
	resp, answer := l.send(t, http.MethodPost, "/v2/"+repository+"/blobs/uploads/?digest="+digest, bytes.NewReader(content))
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Docker-Content-Digest") != digest {
		t.Fatalf("push a blob: %d %s", resp.StatusCode, answer)
	}
	return digest
}

// pushManifest pushes an image manifest of one config blob, with extra fields.
func (l *larder) pushManifest(t *testing.T, repository, reference, config string, extra map[string]any) (digest string, resp *http.Response) {
	t.Helper()
	fields := map[string]any{
		"schemaVersion": 2, "mediaType": imageType, "layers": []any{},
		"config": map[string]any{"mediaType": "application/x-config", "digest": config, "size": 2},
	}
	for key, value := range extra {
		fields[key] = value
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if reference == "" {
		reference = shaOf(raw)
	}
	resp, answer := l.send(t, http.MethodPut, "/v2/"+repository+"/manifests/"+reference, bytes.NewReader(raw), "Content-Type", imageType)
	if resp.StatusCode != http.StatusCreated {
		t.Logf("push a manifest: %d %s", resp.StatusCode, answer)
	}
	return shaOf(raw), resp
}

func (l *larder) expect(t *testing.T, status int, method, path string) {
	t.Helper()
	if resp, answer := l.do(t, method, path); resp.StatusCode != status {
		t.Errorf("%s %s: %d %s, want %d", method, path, resp.StatusCode, answer, status)
	}
}

func errorCode(answer []byte) string {
	var e struct{ Errors []struct{ Code string } }
	if json.Unmarshal(answer, &e) != nil || len(e.Errors) != 1 {
		return string(answer)
	}
	return e.Errors[0].Code
}

func (l *larder) reference(t *testing.T, image string) (name.Reference, remote.Option) {
	t.Helper()
	ref, err := name.ParseReference(strings.TrimPrefix(l.URL, "http://") + "/" + image)
	if err != nil {
		t.Fatal(err)
	}
	return ref, remote.WithAuth(&authn.Basic{Username: "anyone", Password: l.token})
}

func TestPushedImagesArePulled(t *testing.T) {
	clearOTEL(t)
	shared := newServices(t)
	// The age gate is for upstreams.
	shared.ageGate = config.AgeGate{Mode: config.Enforce, MinAge: week}
	one, two := shared.start(t, nil), shared.start(t, nil)
	index, err := random.Index(2048, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	ref, login := one.reference(t, "ours/team/app:v1")
	if err := remote.WriteIndex(ref, index, login); err != nil {
		t.Fatal(err)
	}
	manifest, err := index.IndexManifest()
	if err != nil {
		t.Fatal(err)
	}
	for _, child := range manifest.Manifests {
		two.pull(t, "ours/team/app@"+child.Digest.String())
	}
	want, _ := index.Digest()
	if resp, _ := two.do(t, http.MethodHead, "/v2/ours/team/app/manifests/v1"); resp.Header.Get("Docker-Content-Digest") != want.String() || resp.Header.Get("Content-Type") != string(types.OCIImageIndex) {
		t.Errorf("the tag gives %v, want the index %s", resp.Header, want)
	}
	// A tag moves at once, on every server.
	img := randomImage(t)
	if err := remote.Write(ref, img, login); err != nil {
		t.Fatal(err)
	}
	moved, _ := img.Digest()
	if got, _ := two.pull(t, "ours/team/app:v1").Digest(); got != moved {
		t.Errorf("the moved tag gives %s, want %s", got, moved)
	}
}

func TestHostedNamesStayHere(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	l := start(t, map[string]config.Upstream{"docker.io": {URL: up.URL}})
	l.expect(t, 404, "GET", "/v2/ours/app/manifests/latest")
	l.expect(t, 404, "GET", "/v2/ours/app/manifests/"+unknownDigest)
	l.expect(t, 404, "GET", "/v2/ours/app/blobs/"+unknownDigest)
	l.expect(t, 404, "GET", "/v2/ours/app/tags/list")

	content := []byte("not from docker hub")
	for _, request := range []struct{ method, path string }{
		{"POST", "/v2/docker.io/library/alpine/blobs/uploads/"},
		{"POST", "/v2/docker.io/library/alpine/blobs/uploads/?digest=" + shaOf(content)},
		{"PUT", "/v2/docker.io/library/alpine/manifests/latest"},
		{"DELETE", "/v2/docker.io/library/alpine/manifests/latest"},
		{"DELETE", "/v2/docker.io/library/alpine/blobs/" + unknownDigest},
	} {
		resp, answer := l.send(t, request.method, request.path, bytes.NewReader(content))
		if resp.StatusCode != http.StatusMethodNotAllowed || errorCode(answer) != "UNSUPPORTED" {
			t.Errorf("%s %s: %d %s, want 405", request.method, request.path, resp.StatusCode, answer)
		}
	}
	for path, code := range map[string]string{"/v2/other/app/blobs/uploads/": "NAME_UNKNOWN", "/v2/our/app/blobs/uploads/": "NAME_UNKNOWN"} {
		if resp, answer := l.do(t, "POST", path); resp.StatusCode != http.StatusNotFound || errorCode(answer) != code {
			t.Errorf("POST %s: %d %s, want 404 %s", path, resp.StatusCode, answer, code)
		}
	}
	if n := len(up.requests("")); n != 0 {
		t.Errorf("%d requests reached the upstream, want none", n)
	}
	if objects := l.bucket.Objects(t); len(objects) != 0 {
		t.Errorf("refused pushes left %v", objects)
	}
}

func TestPushNeedsAccess(t *testing.T) {
	clearOTEL(t)
	l := start(t, nil)
	content := body(t, 100)
	digest := l.pushBlob(t, "ours/app", content)
	reader, _ := l.create(t, "reader", auth.Access{Read: []string{"*"}}, time.Hour)
	pusher, _ := l.create(t, "pusher", auth.Access{Push: []string{"ours/app"}}, time.Hour)
	upload := l.begin(t, "ours/app")
	for _, request := range []struct{ method, path string }{
		{"POST", "/v2/ours/app/blobs/uploads/"},
		{"PATCH", upload},
		{"PUT", upload + "?digest=" + digest},
		{"GET", upload},
		{"DELETE", upload},
		{"PUT", "/v2/ours/app/manifests/latest"},
		{"DELETE", "/v2/ours/app/manifests/latest"},
		{"DELETE", "/v2/ours/app/blobs/" + digest},
	} {
		if resp, _ := l.do(t, request.method, request.path, "Authorization", "Bearer "+reader); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s by a reader: %d, want 403", request.method, request.path, resp.StatusCode)
		}
		// Not even whether the name is hosted, cached or neither.
		elsewhere := strings.Replace(request.path, "ours/app", "nowhere/app", 1)
		if resp, _ := l.do(t, request.method, elsewhere, "Authorization", "Bearer "+pusher); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s: %d, want 403", request.method, elsewhere, resp.StatusCode)
		}
	}
	// A client that has a token for pulling learns what to ask for.
	pulls := l.scoped(t, pusher, "repository:ours/app:pull")
	resp, _ := l.do(t, "POST", "/v2/ours/app/blobs/uploads/", "Authorization", "Bearer "+pulls)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `scope="repository:ours/app:pull,push"`) {
		t.Errorf("%d %q, want a challenge that names push", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	// So does one that has none yet.
	for method, want := range map[string]string{"PUT": "pull,push", "GET": "pull"} {
		resp, _ := l.do(t, method, "/v2/ours/app/manifests/v1", "Authorization", "")
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `scope="repository:ours/app:`+want+`"`) {
			t.Errorf("%s without a login: %d %q, want a challenge for %s", method, resp.StatusCode, resp.Header.Get("WWW-Authenticate"), want)
		}
	}
	for _, actions := range []string{"pull,push", "delete"} {
		scoped := l.scoped(t, pusher, "repository:ours/app:"+actions)
		if resp, _ := l.do(t, "POST", "/v2/ours/app/blobs/uploads/", "Authorization", "Bearer "+scoped); resp.StatusCode != http.StatusAccepted {
			t.Errorf("%s: %d, want 202", actions, resp.StatusCode)
		}
	}
	// An upload belongs to its repository.
	l.expect(t, 404, "GET", strings.Replace(upload, "ours/app", "ours/other", 1))
	l.expect(t, 404, "GET", "/v2/ours/app/blobs/uploads/%00")
}

func TestMount(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	content := body(t, 1000)
	digest := l.pushBlob(t, "ours/private", content)
	l.pushBlob(t, "ours/open", content)
	cached, _ := firstLayer(t, img)
	l.expect(t, 200, "GET", "/v2/a.io/r/blobs/"+cached)
	bob, _ := l.create(t, "bob", auth.Access{Read: []string{"ours/open", "a.io/"}, Push: []string{"ours/bob"}}, time.Hour)

	mount := func(digest, from string) (status int, answer string) {
		resp, raw := l.do(t, "POST", "/v2/ours/bob/blobs/uploads/?mount="+digest+"&from="+from, "Authorization", "Bearer "+bob)
		if location := resp.Header.Get("Location"); resp.StatusCode == http.StatusAccepted {
			l.expect(t, 204, "GET", location)
			resp.Header.Set("Location", location[:strings.LastIndex(location, "/")])
		}
		for _, header := range []string{"Date", "Docker-Upload-Uuid"} {
			resp.Header.Del(header)
		}
		return resp.StatusCode, fmt.Sprint(resp.Header) + string(raw)
	}
	status, refused := mount(digest, "ours/private")
	if status != http.StatusAccepted {
		t.Errorf("mounted from a repository the caller cannot read: %d", status)
	}
	l.expect(t, 404, "GET", "/v2/ours/bob/blobs/"+digest)
	for name, args := range map[string][2]string{
		"missing blob": {unknownDigest, "ours/private"}, "missing repository": {digest, "ours/none"}, "no repository": {digest, ""},
		"not a name": {digest, "../x"}, "missing, readable": {unknownDigest, "ours/open"}, "cached": {cached, "a.io/r"},
	} {
		if _, answer := mount(args[0], args[1]); answer != refused {
			t.Errorf("%s: %s\nwant the same as without access: %s", name, answer, refused)
		}
	}
	if status, answer := mount(digest, "ours/open"); status != http.StatusCreated {
		t.Errorf("mount from a readable repository: %d %s", status, answer)
	}
	if resp, got := l.get(t, "/v2/ours/bob/blobs/"+digest); resp.StatusCode != http.StatusOK || !bytes.Equal(got, content) {
		t.Errorf("the mounted blob: %d with %d bytes", resp.StatusCode, len(got))
	}
}

func chunkRange(start, size int) string { return fmt.Sprintf("%d-%d", start, start+size-1) }

func TestChunksOnTwoServers(t *testing.T) {
	clearOTEL(t)
	shared := newServices(t)
	servers := []*larder{shared.start(t, nil), shared.start(t, nil)}
	content := body(t, 500_000)
	digest, size := shaOf(content), len(content)/5+1
	upload := servers[0].begin(t, "ours/app")
	for i := range 5 {
		start := i * size
		chunk := content[start:min(start+size, len(content))]
		resp, answer := servers[i%2].send(t, "PATCH", upload, bytes.NewReader(chunk), "Content-Range", chunkRange(start, len(chunk)))
		if want := fmt.Sprintf("0-%d", start+len(chunk)-1); resp.StatusCode != http.StatusAccepted || resp.Header.Get("Range") != want {
			t.Fatalf("chunk %d: %d %s, range %q; want 202 and %s", i, resp.StatusCode, answer, resp.Header.Get("Range"), want)
		}
		if resp.Header.Get("Location") != upload {
			t.Fatalf("the upload moved to %q", resp.Header.Get("Location"))
		}
	}
	if resp, answer := servers[1].do(t, "PUT", upload+"?digest="+digest); resp.StatusCode != http.StatusCreated {
		t.Fatalf("finish: %d %s", resp.StatusCode, answer)
	}
	if resp, got := servers[0].get(t, "/v2/ours/app/blobs/"+digest); resp.StatusCode != http.StatusOK || !bytes.Equal(got, content) {
		t.Errorf("the blob: %d with %d bytes, want %d", resp.StatusCode, len(got), len(content))
	}
	if stored := shared.bucket.Objects(t); !slices.Equal(stored, []string{shared.objectOf(t, digest)}) {
		t.Errorf("objects %v, want only the blob's", stored)
	}
	servers[0].expect(t, 404, "GET", upload)
}

func TestChunkAtTheWrongOffset(t *testing.T) {
	clearOTEL(t)
	shared := newServices(t)
	// Both servers have stored the chunk before either records it.
	reached, k := shared.linked(t)
	one, two := reached.start(t, nil), reached.start(t, nil)
	content := body(t, 1000)
	upload := one.begin(t, "ours/app")
	refused := func(resp *http.Response, ranged string) {
		t.Helper()
		if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable || resp.Header.Get("Range") != ranged || resp.Header.Get("Location") != upload {
			t.Errorf("%d, range %q, location %q; want 416, %s and %s", resp.StatusCode, resp.Header.Get("Range"), resp.Header.Get("Location"), ranged, upload)
		}
	}
	resp, _ := one.send(t, "PATCH", upload, bytes.NewReader(content[:10]), "Content-Range", "5-14")
	refused(resp, "0-0")

	var both sync.WaitGroup
	both.Add(2)
	k.bucket.hook(nil, func(r *http.Request) {
		if r.Method == http.MethodPut {
			both.Done()
			both.Wait()
		}
	})
	statuses := make(chan *http.Response, 2)
	for _, l := range []*larder{one, two} {
		go func() {
			resp, _ := l.send(t, "PATCH", upload, bytes.NewReader(content[:600]), "Content-Range", "0-599")
			statuses <- resp
		}()
	}
	first, second := <-statuses, <-statuses
	k.bucket.hook(nil, nil)
	if first.StatusCode != http.StatusAccepted {
		first, second = second, first
	}
	if first.StatusCode != http.StatusAccepted {
		t.Errorf("neither chunk was accepted: %d and %d", first.StatusCode, second.StatusCode)
	}
	refused(second, "0-599")
	if stored := shared.bucket.Objects(t); len(stored) != 1 {
		t.Errorf("the chunk is stored as %v, want one object", stored)
	}
	rest := len(content) - 600
	for _, ranged := range []string{chunkRange(0, rest), chunkRange(601, rest), chunkRange(599, rest)} {
		resp, _ := two.send(t, "PUT", upload+"?digest="+shaOf(content), bytes.NewReader(content[600:]), "Content-Range", ranged)
		refused(resp, "0-599")
	}
	// A range that disagrees with the bytes is not an offset problem.
	for _, ranged := range []string{"600-601", "bytes 600-999/1000", "999-600", "x"} {
		if resp, _ := two.send(t, "PATCH", upload, bytes.NewReader(content[600:]), "Content-Range", ranged); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("Content-Range %q: %d, want 400", ranged, resp.StatusCode)
		}
	}
	if resp, answer := two.send(t, "PUT", upload+"?digest="+shaOf(content), bytes.NewReader(content[600:]), "Content-Range", chunkRange(600, rest)); resp.StatusCode != http.StatusCreated {
		t.Errorf("the last chunk with the finish: %d %s", resp.StatusCode, answer)
	}
}

func TestKilledServerLosesOneChunk(t *testing.T) {
	clearOTEL(t)
	shared := newServices(t)
	survivor := shared.start(t, nil)
	reached, k := shared.linked(t)
	victim := reached.start(t, nil)
	content := body(t, 1000)
	upload := survivor.begin(t, "ours/app")
	if resp, _ := victim.send(t, "PATCH", upload, bytes.NewReader(content[:500])); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("the first chunk: %d", resp.StatusCode)
	}
	k.bucket.hook(nil, func(r *http.Request) {
		if r.Method == http.MethodPut {
			k.cut()
		}
	})
	if resp, _ := victim.send(t, "PATCH", upload, bytes.NewReader(content[500:])); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("the killed server answered %d", resp.StatusCode)
	}
	if resp, _ := survivor.get(t, upload); resp.StatusCode != http.StatusNoContent || resp.Header.Get("Range") != "0-499" {
		t.Errorf("%d, range %q; want the first chunk alone", resp.StatusCode, resp.Header.Get("Range"))
	}
	if left, writing := shared.bucket.Objects(t), shared.names(t, "writing"); len(left) != 2 || len(writing) != 1 || !slices.Contains(left, writing[0]) {
		t.Errorf("objects %v and writing rows %v, want a row that names what was left", left, writing)
	}
	if resp, _ := survivor.send(t, "PATCH", upload, bytes.NewReader(content[500:])); resp.StatusCode != http.StatusAccepted {
		t.Errorf("the chunk again: %d", resp.StatusCode)
	}
	survivor.expect(t, 201, "PUT", upload+"?digest="+shaOf(content))
}

// flaky hands requests to a victim until it dies during a chunk, then to a
// survivor, as a load balancer would.
func flaky(t *testing.T, victim, survivor *larder, k links) *httptest.Server {
	t.Helper()
	var dead atomic.Bool
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dead.Load() {
			survivor.Config.Handler.ServeHTTP(w, r)
			return
		}
		chunk := r.ContentLength != 0 && strings.Contains(r.URL.Path, "/blobs/uploads/")
		if chunk && dead.CompareAndSwap(false, true) {
			_, _ = io.CopyN(io.Discard, r.Body, 100)
			k.cut()
			panic(http.ErrAbortHandler)
		}
		victim.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	t.Cleanup(func() {
		if !dead.Load() {
			t.Error("no chunk reached the server that was to be killed")
		}
	})
	return front
}

func TestClientRetriesAfterAKill(t *testing.T) {
	clearOTEL(t)
	shared := newServices(t)
	survivor := shared.start(t, nil)
	reached, k := shared.linked(t)
	front := flaky(t, reached.start(t, nil), survivor, k)
	ref, err := name.ParseReference(strings.TrimPrefix(front.URL, "http://") + "/ours/app:v1")
	if err != nil {
		t.Fatal(err)
	}
	_, login := survivor.reference(t, "ours/app:v1")
	img := randomImage(t)
	if err := remote.Write(ref, img, login); err != nil {
		t.Fatalf("the push did not survive: %v", err)
	}
	survivor.pull(t, "ours/app:v1")
}

func TestOneRequestWritesOnce(t *testing.T) {
	clearOTEL(t)
	shared := newServices(t)
	reached, k := shared.linked(t)
	l := reached.start(t, nil)
	var writes atomic.Int64
	k.bucket.hook(func(r *http.Request) {
		// Beginning and completing a multipart upload are POSTs with no data.
		if r.Method == http.MethodPut {
			writes.Add(1)
		}
	}, nil)
	unknownLength := func(content []byte) io.Reader { return iotest.OneByteReader(bytes.NewReader(content)) }
	for name, push := range map[string]func(content []byte) *http.Response{
		"POST": func(content []byte) *http.Response {
			resp, _ := l.send(t, "POST", "/v2/ours/app/blobs/uploads/?digest="+shaOf(content), bytes.NewReader(content))
			return resp
		},
		"POST, PUT": func(content []byte) *http.Response {
			resp, _ := l.send(t, "PUT", l.begin(t, "ours/app")+"?digest="+shaOf(content), bytes.NewReader(content))
			return resp
		},
		"POST, PATCH, PUT": func(content []byte) *http.Response { // what docker push does
			upload := l.begin(t, "ours/app")
			if resp, answer := l.send(t, "PATCH", upload, unknownLength(content)); resp.StatusCode != http.StatusAccepted {
				t.Errorf("PATCH: %d %s", resp.StatusCode, answer)
			}
			resp, _ := l.do(t, "PUT", upload+"?digest="+shaOf(content))
			return resp
		},
	} {
		content := body(t, 2000)
		writes.Store(0)
		if resp := push(content); resp.StatusCode != http.StatusCreated {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
		if n := writes.Load(); n != 1 {
			t.Errorf("%s: %d writes to the bucket, want 1", name, n)
		}
		if resp, got := l.get(t, "/v2/ours/app/blobs/"+shaOf(content)); resp.StatusCode != http.StatusOK || !bytes.Equal(got, content) {
			t.Errorf("%s: the blob reads as %d with %d bytes", name, resp.StatusCode, len(got))
		}
	}
	if stored := shared.bucket.Objects(t); len(stored) != 3 {
		t.Errorf("objects %v, want 3", stored)
	}
}

// The empty blob is a blob, and an upload can be canceled.
func TestUploadCorners(t *testing.T) {
	clearOTEL(t)
	l := start(t, nil)
	l.pushBlob(t, "ours/app", nil)
	empty := shaOf(nil)
	l.expect(t, 201, "PUT", l.begin(t, "ours/app")+"?digest="+empty)
	l.expect(t, 200, "GET", "/v2/ours/app/blobs/"+empty)

	upload := l.begin(t, "ours/app")
	for range 2 {
		if resp, answer := l.send(t, "PATCH", upload, strings.NewReader("chunk")); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("%d %s", resp.StatusCode, answer)
		}
	}
	l.expect(t, 202, "PATCH", upload) // nothing in it, so nothing to store
	l.expect(t, 400, "PUT", upload)
	l.expect(t, 400, "PUT", upload+"?digest=sha256:12")
	if n := len(l.bucket.Objects(t)); n != 3 {
		t.Errorf("%d objects, want the empty blob and two chunks", n)
	}
	l.expect(t, 204, "DELETE", upload)
	l.expect(t, 404, "DELETE", upload)
	l.expect(t, 404, "PATCH", upload)
	wrong := l.begin(t, "ours/app")
	l.send(t, "PATCH", wrong, strings.NewReader("chunk"))
	l.expect(t, 400, "PUT", wrong+"?digest="+unknownDigest)
	l.expect(t, 404, "GET", wrong)
	if n := len(l.bucket.Objects(t)); n != 1 {
		t.Errorf("%d objects after both uploads ended, want the empty blob", n)
	}
	if writing, segments := l.names(t, "writing"), l.names(t, "segment"); len(writing)+len(segments) != 0 {
		t.Errorf("rows left: %v, %v", writing, segments)
	}
}

func TestManifestRules(t *testing.T) {
	clearOTEL(t)
	l := start(t, nil)
	config := l.pushBlob(t, "ours/app", []byte("{}"))
	elsewhere := l.pushBlob(t, "ours/other", []byte("[]"))
	image, resp := l.pushManifest(t, "ours/app", "v1", config, nil)
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Docker-Content-Digest") != image || resp.Header.Get("Location") != "/v2/ours/app/manifests/"+image {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	descriptor := func(digest string) string {
		return `{"mediaType":"application/octet-stream","size":2,"digest":"` + digest + `"}`
	}
	manifest := func(config, layers string) string {
		return `{"schemaVersion":2,"config":` + descriptor(config) + `,"layers":[` + layers + `]}`
	}
	for _, tt := range []struct {
		name, reference, mediaType, text string
		status                           int
		code                             string
	}{
		{"unknown config", "x", imageType, manifest(unknownDigest, ""), 400, "MANIFEST_BLOB_UNKNOWN"},
		{"unknown layer", "x", imageType, manifest(config, descriptor(unknownDigest)), 400, "MANIFEST_BLOB_UNKNOWN"},
		{"another repository's blob", "x", imageType, manifest(elsewhere, ""), 400, "MANIFEST_BLOB_UNKNOWN"},
		{"a manifest as a layer", "x", imageType, manifest(config, descriptor(image)), 400, "MANIFEST_BLOB_UNKNOWN"},
		{"unknown child", "x", indexType, `{"schemaVersion":2,"manifests":[` + descriptor(unknownDigest) + `]}`, 400, "MANIFEST_BLOB_UNKNOWN"},
		{"layer kept elsewhere", "x", imageType, manifest(config, `{"digest":"`+unknownDigest+`","urls":["https://a.io/x"]}`), 201, ""},
		{"known child", "x", indexType, `{"schemaVersion":2,"manifests":[` + descriptor(image) + `]}`, 201, ""},
		{"another digest", unknownDigest, imageType, manifest(config, ""), 400, "DIGEST_INVALID"},
		{"not JSON", "x", imageType, `{`, 400, "MANIFEST_INVALID"},
		{"not an object", "x", imageType, `null`, 400, "MANIFEST_INVALID"},
		{"old schema", "x", imageType, `{"schemaVersion":1}`, 400, "MANIFEST_INVALID"},
		{"no config", "x", imageType, `{"schemaVersion":2,"layers":[]}`, 400, "MANIFEST_INVALID"},
		{"bad digest", "x", imageType, manifest("sha256:12", ""), 400, "MANIFEST_INVALID"},
		{"both kinds", "x", indexType, `{"schemaVersion":2,"manifests":[],"config":` + descriptor(config) + `}`, 400, "MANIFEST_INVALID"},
		{"two types", "x", indexType, `{"schemaVersion":2,"mediaType":"` + imageType + `","manifests":[]}`, 400, "MANIFEST_INVALID"},
		{"unknown type", "x", "text/plain", manifest(config, ""), 400, "MANIFEST_INVALID"},
		{"too large", "x", imageType, `{"schemaVersion":2,"x":"` + strings.Repeat("x", 4<<20) + `"}`, 413, "SIZE_INVALID"},
	} {
		resp, answer := l.send(t, "PUT", "/v2/ours/app/manifests/"+tt.reference, strings.NewReader(tt.text), "Content-Type", tt.mediaType)
		if resp.StatusCode != tt.status || tt.code != "" && errorCode(answer) != tt.code {
			t.Errorf("%s: %d %s, want %d %s", tt.name, resp.StatusCode, answer, tt.status, tt.code)
		}
	}
}

func TestTagsReferrersAndDeletes(t *testing.T) {
	clearOTEL(t)
	l := start(t, nil)
	const repository = "ours/app"
	config := l.pushBlob(t, repository, []byte("{}"))
	image, _ := l.pushManifest(t, repository, "b", config, nil)
	for _, tag := range []string{"a", "c", "B"} {
		l.pushManifest(t, repository, tag, config, nil)
	}
	list := func(query string) (tags []string, next string) {
		t.Helper()
		resp, answer := l.get(t, "/v2/"+repository+"/tags/list"+query)
		var got struct {
			Name string
			Tags []string
		}
		if err := json.Unmarshal(answer, &got); err != nil || resp.StatusCode != http.StatusOK || got.Name != repository || got.Tags == nil {
			t.Fatalf("tags%s: %d %s", query, resp.StatusCode, answer)
		}
		return got.Tags, resp.Header.Get("Link")
	}
	for query, want := range map[string]string{"": "[B a b c]", "?n=0": "[]", "?last=a": "[b c]", "?n=9": "[B a b c]"} {
		if got, next := list(query); fmt.Sprint(got) != want || next != "" {
			t.Errorf("tags%s: %v, link %q; want %s", query, got, next, want)
		}
	}
	if got, next := list("?n=2"); fmt.Sprint(got) != "[B a]" || next != `</v2/ours/app/tags/list?last=a&n=2>; rel="next"` {
		t.Errorf("a page: %v, link %q", got, next)
	}
	for _, query := range []string{"?n=x", "?n=-1", "?last=%00"} {
		l.expect(t, 400, "GET", "/v2/"+repository+"/tags/list"+query)
	}

	subject := map[string]any{"mediaType": imageType, "digest": image, "size": 2}
	signature, resp := l.pushManifest(t, repository, "", config, map[string]any{"subject": subject, "artifactType": "application/x-signature", "annotations": map[string]string{"by": "alice"}})
	if resp.Header.Get("Oci-Subject") != image {
		t.Errorf("Oci-Subject %q, want %s", resp.Header.Get("Oci-Subject"), image)
	}
	plain, _ := l.pushManifest(t, repository, "", config, map[string]any{"subject": subject})
	referrers := func(repository, query string) (found map[string]v1.Descriptor, resp *http.Response) {
		t.Helper()
		resp, answer := l.get(t, "/v2/"+repository+"/referrers/"+image+query)
		var index v1.IndexManifest
		if err := json.Unmarshal(answer, &index); err != nil || resp.Header.Get("Content-Type") != indexType || index.SchemaVersion != 2 || index.Manifests == nil {
			t.Fatalf("referrers: %d %s, %v", resp.StatusCode, answer, err)
		}
		found = map[string]v1.Descriptor{}
		for _, d := range index.Manifests {
			found[d.Digest.String()] = d
		}
		return found, resp
	}
	all, _ := referrers(repository, "")
	if len(all) != 2 || all[signature].ArtifactType != "application/x-signature" || all[signature].Annotations["by"] != "alice" ||
		all[signature].Size == 0 || all[plain].ArtifactType != "application/x-config" || string(all[plain].MediaType) != imageType {
		t.Errorf("referrers %+v", all)
	}
	if some, resp := referrers(repository, "?artifactType=application/x-signature"); len(some) != 1 || resp.Header.Get("Oci-Filters-Applied") != "artifactType" {
		t.Errorf("filtered: %v, %v", some, resp.Header)
	}
	if none, _ := referrers("ours/none", ""); len(none) != 0 {
		t.Errorf("another repository has referrers %v", none)
	}

	base := "/v2/" + repository
	l.expect(t, 202, "DELETE", base+"/manifests/"+signature)
	l.expect(t, 404, "GET", base+"/manifests/"+signature)
	if left, _ := referrers(repository, ""); len(left) != 1 {
		t.Errorf("referrers after a delete: %v", left)
	}
	l.expect(t, 202, "DELETE", base+"/manifests/a")
	l.expect(t, 404, "GET", base+"/manifests/a")
	l.expect(t, 404, "DELETE", base+"/manifests/a")
	l.expect(t, 200, "GET", base+"/manifests/"+image)
	l.expect(t, 202, "DELETE", base+"/manifests/"+image)
	l.expect(t, 404, "DELETE", base+"/manifests/"+image)
	l.expect(t, 404, "GET", base+"/manifests/b")
	if tags, _ := list(""); len(tags) != 0 {
		t.Errorf("tags %v outlived their manifest", tags)
	}
	l.expect(t, 202, "DELETE", base+"/blobs/"+config)
	l.expect(t, 404, "GET", base+"/blobs/"+config)
	l.expect(t, 404, "DELETE", base+"/blobs/"+config)
	// Deleting is not final: the same content can come back.
	l.pushBlob(t, repository, []byte("{}"))
	l.expect(t, 200, "GET", base+"/blobs/"+config)
}

// A bucket that lost a hosted object must not make larder forget what it hosts.
func TestLostHostedObjectIsServerError(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, content := firstLayer(t, img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	remove := func() {
		t.Helper()
		if err := l.bucket.Client.RemoveObject(t.Context(), l.bucket.Name, l.objectOf(t, digest), minio.RemoveObjectOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	// A push of something whose cached copy was removed stores it again.
	l.expect(t, 200, "GET", "/v2/a.io/r/blobs/"+digest)
	remove()
	l.pushBlob(t, "ours/app", content)
	l.expect(t, 200, "GET", "/v2/ours/app/blobs/"+digest)

	l.expect(t, 200, "GET", "/v2/a.io/r/blobs/"+digest)
	remove()
	for _, path := range []string{"/v2/ours/app/blobs/", "/v2/a.io/r/blobs/", "/v2/ours/app/blobs/"} {
		l.expect(t, 500, "GET", path+digest)
	}
	l.flush(t)
	if n := c.sum("larder.integrity.failures", "source", "storage"); n != 3 {
		t.Errorf("%v integrity failures, want 3", n)
	}
}

// Only a workflow on the main branch of one repository may push.
func TestPushFromGitHubActions(t *testing.T) {
	clearOTEL(t)
	issuer := newIssuer(t)
	backing := newServices(t)
	backing.auth = issuer.config(nil)
	backing.auth.Rules = []config.Rule{
		{Issuer: "cluster", Match: map[string]string{"repository_id": "123456", "ref": "refs/heads/main"}, Push: []string{"ours/quark/"}},
		{Issuer: "cluster", Match: map[string]string{"repository_id": "123456"}, Read: []string{"ours/"}},
	}
	l := backing.start(t, nil)
	for ref, want := range map[string]int{"refs/heads/main": 201, "refs/heads/feature": 403, "refs/pull/1/merge": 403} {
		claims := issuer.claims()
		claims["repository_id"], claims["ref"] = "123456", ref
		status, token := l.exchange(t, issuer.sign(t, claims))
		if status != http.StatusOK {
			t.Fatalf("%s: login %d", ref, status)
		}
		content := body(t, 100)
		for repository, want := range map[string]int{"ours/quark/runner": want, "ours/other": 403} {
			if resp, answer := l.send(t, "POST", "/v2/"+repository+"/blobs/uploads/?digest="+shaOf(content), bytes.NewReader(content), "Authorization", "Bearer "+token); resp.StatusCode != want {
				t.Errorf("%s to %s: %d %s, want %d", ref, repository, resp.StatusCode, answer, want)
			}
		}
	}
}

func TestUploadFailuresAreSplit(t *testing.T) {
	c := newCollector(t)
	shared, k := newServices(t).linked(t)
	l := shared.start(t, nil)
	content := body(t, 1000)
	upload := l.begin(t, "ours/app")

	// The client's fault.
	l.expect(t, 400, "PUT", l.begin(t, "ours/app")+"?digest="+unknownDigest)
	l.send(t, "PATCH", upload, bytes.NewReader(content), "Content-Range", "7-1006")
	for _, method := range []string{"PATCH", "PUT"} {
		ctx, leave := context.WithCancel(t.Context())
		req, err := http.NewRequestWithContext(ctx, method, l.URL+upload+"?digest="+shaOf(content), io.MultiReader(bytes.NewReader(content), readerFunc(func([]byte) (int, error) {
			leave()
			<-ctx.Done()
			return 0, ctx.Err()
		})))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+l.token)
		if resp, err := l.Client().Do(req); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v, %v; want a canceled request", method, resp, err)
		}
	}
	const clientErrors = 4
	// The client does not wait for the server to notice that it left.
	for end := time.Now().Add(time.Minute); strings.Count(l.logs.String(), `"outcome":"client_error"`) < clientErrors; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the canceled uploads never ended as the client's errors\n%s", l.logs)
		}
	}

	// Larder's.
	const serverErrors = 3
	k.bucket.set(true)
	for _, request := range [][2]string{{"PATCH", upload}, {"PUT", upload + "?digest=" + shaOf(content)}, {"POST", "/v2/ours/app/blobs/uploads/?digest=" + shaOf(content)}} {
		if resp, answer := l.send(t, request[0], request[1], bytes.NewReader(content)); resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
			t.Errorf("%s without a bucket: %d %s, want 503 with Retry-After", request[0], resp.StatusCode, answer)
		}
	}
	k.bucket.set(false)
	// The same server works again.
	l.expect(t, 201, "POST", "/v2/ours/app/blobs/uploads/?digest="+shaOf(nil))
	l.flush(t)
	for outcome, want := range map[string]float64{"client_error": clientErrors, "server_error": serverErrors, "ok": 3} {
		if got := c.sum("larder.requests", "operation", "upload", "outcome", outcome); got != want {
			t.Errorf("%v uploads with outcome %s, want %v\n%s", got, outcome, want, l.logs)
		}
	}
	if got := c.sum("larder.uploads.active"); got != 0 {
		t.Errorf("%v uploads are still active", got)
	}
	if got := c.sum("larder.transfer", "direction", "from_client"); got < float64(len(content)) {
		t.Errorf("%v bytes from clients, want at least %d", got, len(content))
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestStorageUsageByKind(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	cached, content := firstLayer(t, img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.expect(t, 200, "GET", "/v2/a.io/r/blobs/"+cached)
	l.pushBlob(t, "ours/app", make([]byte, 5000))
	l.send(t, "PATCH", l.begin(t, "ours/app"), strings.NewReader("unfinished"))
	l.flush(t)
	for kind, want := range map[string]float64{"cache": float64(len(content)), "hosted": 5010} {
		if got := c.sum("larder.storage.usage", "kind", kind); got != want {
			t.Errorf("%s uses %v bytes, want %v", kind, got, want)
		}
	}
}

// cmd/larder gives every body a short time to arrive. An upload may take
// longer, as long as bytes keep coming.
func TestSlowUploadIsNotCut(t *testing.T) {
	clearOTEL(t)
	const limit = 200 * time.Millisecond
	l := start(t, nil)
	inner := l.Config.Handler
	hurried := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(limit))
		inner.ServeHTTP(w, r)
	}))
	defer hurried.Close()
	slow, send := io.Pipe()
	go func() {
		for range 4 {
			_, _ = io.WriteString(send, "x")
			time.Sleep(limit)
		}
		_ = send.Close()
	}()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, hurried.URL+"/v2/ours/app/blobs/uploads/?digest="+shaOf([]byte("xxxx")), slow)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+l.token)
	resp, err := hurried.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		answer, _ := io.ReadAll(resp.Body)
		t.Errorf("%d %s, want 201", resp.StatusCode, answer)
	}
}

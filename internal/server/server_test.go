package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/minio/minio-go/v7"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
)

const unknownDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// clearOTEL unsets every variable that would turn export on.
func clearOTEL(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "OTEL_") {
			t.Setenv(name, "")
		}
	}
}

func TestPullThroughAndCache(t *testing.T) {
	clearOTEL(t)
	scratch := t.TempDir()
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "library/alpine", img)
	t.Setenv("TMPDIR", scratch)
	l := start(t, map[string]config.Upstream{"docker.io": {URL: up.URL}})

	want, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, reference := range []string{":latest", "@" + want.String()} {
		got, err := l.pull(t, "docker.io/library/alpine"+reference).Digest()
		if err != nil || got != want {
			t.Fatalf("pulled %v, %v; want %v", got, err, want)
		}
	}
	blobs := len(up.requests("/blobs/"))
	if blobs != 3 { // two layers and the config
		t.Errorf("%d blob requests upstream after two pulls, want 3", blobs)
	}
	manifests := len(up.requests("/manifests/"))
	if manifests != 1 {
		t.Errorf("%d manifest requests upstream, want 1: the pull by digest is cached", manifests)
	}

	digest, content := firstLayer(t, img)
	path := "/v2/docker.io/library/alpine/blobs/" + digest
	head, body := l.do(t, http.MethodHead, path)
	if head.StatusCode != http.StatusOK || head.ContentLength != int64(len(content)) || len(body) != 0 {
		t.Errorf("HEAD: %d with length %d, want 200 with %d", head.StatusCode, head.ContentLength, len(content))
	}
	if got := head.Header.Get("Docker-Content-Digest"); got != digest {
		t.Errorf("Docker-Content-Digest %q, want %q", got, digest)
	}
	part, body := l.get(t, path, "Range", "bytes=10-19")
	if part.StatusCode != http.StatusPartialContent || !bytes.Equal(body, content[10:20]) {
		t.Errorf("range: %d with %d bytes, want 206 with bytes 10 to 19", part.StatusCode, len(body))
	}
	if strings.Contains(strings.Join(l.bucket.Objects(t), " "), strings.TrimPrefix(digest, "sha256:")) {
		t.Error("a stored object is named after its digest")
	}
	if left, err := os.ReadDir(scratch); err != nil || len(left) != 0 {
		t.Errorf("larder left %d files on local disk, %v; want none", len(left), err)
	}
}

// A digest cached for one repository says nothing about another one.
func TestCacheIsPerRepository(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "team/private", img)
	up.push(t, "team/other", randomImage(t))
	// The fake registry shares blobs between repositories; real ones do not.
	digest, _ := firstLayer(t, img)
	up.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/team/other/blobs/"+digest) {
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		return false
	}
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	if resp, _ := l.get(t, "/v2/a.io/team/private/blobs/"+digest); resp.StatusCode != http.StatusOK {
		t.Fatalf("own repository: %d", resp.StatusCode)
	}
	if resp, _ := l.get(t, "/v2/a.io/team/other/blobs/"+digest); resp.StatusCode != http.StatusNotFound {
		t.Errorf("another repository got %d, want 404", resp.StatusCode)
	}
}

func TestRemovedObjectIsFetchedAgain(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := largeImage(t)
	up.push(t, "r", img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	digest, content := firstLayer(t, img)
	path := "/v2/a.io/r/blobs/" + digest
	l.get(t, path)
	for _, name := range l.bucket.Objects(t) {
		if err := l.bucket.Client.RemoveObject(t.Context(), l.bucket.Name, name, minio.RemoveObjectOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if resp, body := l.get(t, path); resp.StatusCode != http.StatusOK || !bytes.Equal(body, content) {
		t.Errorf("got %d with %d bytes, want the layer again", resp.StatusCode, len(body))
	}
}

func TestRequestErrors(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	up.push(t, "library/alpine", randomImage(t))
	l := start(t, map[string]config.Upstream{"docker.io": {URL: up.URL}})
	long := strings.Repeat("a", 256)
	tests := []struct {
		name, method, path string
		status             int
		code               string
	}{
		{"unknown upstream", "GET", "/v2/quay.io/x/manifests/latest", 404, "NAME_UNKNOWN"},
		{"no repository", "GET", "/v2/docker.io/manifests/latest", 400, "NAME_INVALID"},
		{"uppercase repository", "GET", "/v2/docker.io/Library/x/manifests/latest", 400, "NAME_INVALID"},
		{"encoded traversal", "GET", "/v2/docker.io/%2e%2e%2fsecret/manifests/latest", 400, "NAME_INVALID"},
		{"encoded query", "GET", "/v2/docker.io/x%3fy=z/manifests/latest", 400, "NAME_INVALID"},
		{"long name", "GET", "/v2/docker.io/" + long + "/manifests/latest", 400, "NAME_INVALID"},
		{"impossible tag", "GET", "/v2/docker.io/library/alpine/manifests/-x", 404, "MANIFEST_UNKNOWN"},
		{"push to an impossible tag", "PUT", "/v2/ours/alpine/manifests/-x", 400, "MANIFEST_INVALID"},
		{"bad digest", "GET", "/v2/docker.io/library/alpine/blobs/sha256:12", 400, "DIGEST_INVALID"},
		{"unknown tag", "GET", "/v2/docker.io/library/alpine/manifests/nope", 404, "MANIFEST_UNKNOWN"},
		{"unknown blob", "GET", "/v2/docker.io/library/alpine/blobs/" + unknownDigest, 404, "BLOB_UNKNOWN"},
		{"push", "POST", "/v2/docker.io/library/alpine/blobs/uploads/", 405, "UNSUPPORTED"},
		{"other path", "GET", "/v2/docker.io/library/alpine/tags/list", 404, "UNSUPPORTED"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := l.do(t, tt.method, tt.path)
			var answer struct {
				Errors []struct{ Code, Message string }
			}
			if err := json.Unmarshal(body, &answer); err != nil || len(answer.Errors) != 1 {
				t.Fatalf("%d %s is not one registry error: %v", resp.StatusCode, body, err)
			}
			if resp.StatusCode != tt.status || answer.Errors[0].Code != tt.code {
				t.Errorf("got %d %s, want %d %s", resp.StatusCode, answer.Errors[0].Code, tt.status, tt.code)
			}
		})
	}
	for _, path := range []string{"/v2/", "/healthz", "/readyz"} {
		if resp, _ := l.get(t, path); resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: %d, want 200", path, resp.StatusCode)
		}
	}
}

func TestMismatchedContentIsNeverServed(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, content := firstLayer(t, img)
	bad := bytes.Clone(content)
	bad[len(bad)-1] ^= 1
	manifest, err := img.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	up.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case strings.Contains(r.URL.Path, "/blobs/"):
			_, _ = w.Write(bad)
		case strings.Contains(r.URL.Path, "/manifests/"):
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			w.Header().Set("Docker-Content-Digest", manifestDigest.String())
			_, _ = w.Write(append(bytes.Clone(manifest), ' '))
		default:
			return false
		}
		return true
	}
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	for _, path := range []string{"/v2/a.io/r/blobs/" + digest, "/v2/a.io/r/manifests/latest", "/v2/a.io/r/manifests/" + manifestDigest.String()} {
		resp, body := l.get(t, path)
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("%s: %d, want 502", path, resp.StatusCode)
		}
		if bytes.Contains(body, bad[:64]) || bytes.Contains(body, manifest[:64]) {
			t.Errorf("%s: the answer holds unverified bytes", path)
		}
	}
	if left, rows := l.bucket.Objects(t), append(l.names(t, "writing"), l.names(t, "ready")...); len(left)+len(rows) != 0 {
		t.Errorf("objects %v and rows %v are left, want none", left, rows)
	}
	l.flush(t)
	if got := c.sum("larder.integrity.failures", "source", "upstream"); got != 3 {
		t.Errorf("%v integrity failures, want 3", got)
	}
	if got := c.sum("larder.requests", "outcome", telemetry.OutcomeUpstreamError); got != 3 {
		t.Errorf("%v requests with upstream_error, want 3", got)
	}
}

func TestDamagedObjectIsServerError(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := largeImage(t)
	up.push(t, "r", img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	digest, _ := firstLayer(t, img)
	path := "/v2/a.io/r/blobs/" + digest
	l.get(t, path)
	if _, err := l.bucket.Client.PutObject(t.Context(), l.bucket.Name, l.bucket.Objects(t)[0], strings.NewReader("short"), 5, minio.PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if resp, _ := l.get(t, path); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("got %d, want 500", resp.StatusCode)
	}
	l.flush(t)
	if got := c.sum("larder.requests", "outcome", telemetry.OutcomeServerError); got != 1 {
		t.Errorf("%v requests with server_error, want 1", got)
	}
	if got := c.sum("larder.integrity.failures", "source", "storage"); got != 1 {
		t.Errorf("%v storage integrity failures, want 1", got)
	}
}

func TestNoTelemetryWithoutSettings(t *testing.T) {
	clearOTEL(t)
	// The SDK's default destination. Anything that connects is a failure.
	var connected bool
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:4318")
	if err != nil {
		t.Skipf("the default OTLP port is taken: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, err := listener.Accept(); err == nil {
			connected = true
			_ = conn.Close()
		}
	}()
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.pull(t, "a.io/r:latest")
	l.flush(t)
	_ = listener.Close()
	<-done
	if connected {
		t.Error("larder connected to the default OTLP endpoint")
	}
	for line := range strings.Lines(l.logs.String()) {
		var record struct{ Level, Msg string }
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Errorf("a log line is not JSON: %s", line)
		}
		if record.Level != "INFO" {
			t.Errorf("unexpected log line: %s", line)
		}
	}
}

func TestOnePullIsOneTrace(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	digest, content := firstLayer(t, img)
	const caller = "4bf92f3577b34da6a3ce929d0e0e4736"
	l.get(t, "/v2/a.io/r/blobs/"+digest, "traceparent", "00-"+caller+"-00f067aa0ba902b7-01")
	l.flush(t)

	var server *tracepb.Span
	fetched := false
	for _, s := range c.spans {
		if hex.EncodeToString(s.GetTraceId()) != caller {
			t.Errorf("span %q is outside the caller's trace", s.GetName())
		}
		if s.GetKind() == tracepb.Span_SPAN_KIND_SERVER {
			server = s
		}
	}
	if server == nil {
		t.Fatal("no server span")
	}
	for _, s := range c.spans {
		if s.GetKind() == tracepb.Span_SPAN_KIND_CLIENT && bytes.Equal(s.GetParentSpanId(), server.GetSpanId()) {
			fetched = fetched || labels(s.GetAttributes())["url.full"] == up.URL+"/v2/r/blobs/"+digest
		}
	}
	steps := map[string]bool{}
	for _, s := range c.spans {
		if bytes.Equal(s.GetParentSpanId(), server.GetSpanId()) {
			steps[s.GetName()] = true
		}
	}
	for _, step := range []string{"postgres login", "postgres find", "bucket write"} {
		if !steps[step] {
			t.Errorf("no span %q under the server span, which has %v", step, steps)
		}
	}
	if !fetched {
		t.Error("no client span for the upstream blob under the server span")
	}
	if len(c.records) == 0 {
		t.Fatal("no log records")
	}
	last := c.records[len(c.records)-1]
	if hex.EncodeToString(last.GetTraceId()) != caller || !strings.Contains(l.logs.String(), `"trace_id":"`+caller+`"`) {
		t.Error("the request's log line does not carry the trace ID both over OTLP and in the JSON log")
	}

	size := float64(len(content))
	for _, check := range []struct {
		signal, metric string
		labels         []string
		atLeast        float64
	}{
		{"latency", "http.server.request.duration", []string{"http.route", "/v2/{name}/blobs/{digest}"}, 1},
		{"latency", "larder.request.time_to_first_byte", []string{"cache", "miss"}, 1},
		{"latency", "http.client.request.duration", []string{"upstream", "a.io"}, 2},
		{"traffic", "larder.requests", []string{"operation", "blob"}, 1},
		{"traffic", "larder.transfer", []string{"direction", "to_client"}, size},
		{"traffic", "larder.transfer", []string{"direction", "from_upstream"}, size},
		{"errors", "larder.requests", []string{"outcome", "ok"}, 1},
		{"saturation", "larder.storage.usage", []string{"kind", "cache"}, size},
		{"latency", "larder.storage.operation.duration", []string{"backend", "bucket", "operation", "write", "result", "ok"}, 1},
		{"latency", "larder.storage.operation.duration", []string{"backend", "postgres", "operation", "finish", "result", "ok"}, 1},
		{"saturation", "larder.storage.requests.limit", nil, 1},
		{"saturation", "db.client.connection.max", nil, 1},
	} {
		if got := c.sum(check.metric, check.labels...); got < check.atLeast {
			t.Errorf("%s: %s%v = %v, want at least %v", check.signal, check.metric, check.labels, got, check.atLeast)
		}
	}
	for _, idle := range []string{"http.server.active_requests", "larder.fetches.active", "larder.storage.requests.active"} {
		if _, ok := c.metrics[idle]; !ok || c.sum(idle) != 0 {
			t.Errorf("saturation: %s = %v after the pull, want it exported as 0", idle, c.sum(idle))
		}
	}
}

func TestDeadCollectorDoesNotSlowPulls(t *testing.T) {
	refused := httptest.NewServer(nil)
	refused.Close()
	block := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	defer silent.Close()
	defer close(block)
	for name, endpoint := range map[string]string{"refuses": refused.URL, "never answers": silent.URL} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
			t.Setenv("OTEL_BSP_SCHEDULE_DELAY", "1")
			t.Setenv("OTEL_BLRP_SCHEDULE_DELAY", "1")
			t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "1")
			up := newUpstream(t)
			l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
			begin := time.Now()
			for i := range 20 {
				repository := fmt.Sprintf("r%d", i)
				up.push(t, repository, randomImage(t))
				l.pull(t, "a.io/"+repository+":latest")
			}
			// An export times out after 10 s, so waiting for one would show.
			if took := time.Since(begin); took > 8*time.Second {
				t.Errorf("20 pulls took %s", took)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_ = l.tel.Shutdown(ctx)
		})
	}
}

func TestTraceContextStaysHome(t *testing.T) {
	newCollector(t)
	public, own := newUpstream(t), newUpstream(t)
	public.push(t, "r", randomImage(t))
	own.push(t, "r", randomImage(t))
	l := start(t, map[string]config.Upstream{"public.io": {URL: public.URL}, "own.io": {URL: own.URL, Trace: true}})
	for _, upstreamName := range []string{"public.io", "own.io"} {
		resp, _ := l.get(t, "/v2/"+upstreamName+"/r/manifests/latest",
			"traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "baggage", "user=dana")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", upstreamName, resp.StatusCode)
		}
	}
	for _, r := range public.requests("") {
		if r.Header.Get("Traceparent") != "" || r.Header.Get("Baggage") != "" {
			t.Errorf("the public upstream got trace headers on %s", r.URL.Path)
		}
	}
	for _, r := range own.requests("") {
		if !strings.Contains(r.Header.Get("Traceparent"), "4bf92f3577b34da6a3ce929d0e0e4736") {
			t.Errorf("our upstream got no traceparent on %s", r.URL.Path)
		}
		if r.Header.Get("Baggage") != "" {
			t.Error("baggage was forwarded")
		}
	}
}

var (
	catalogRow = regexp.MustCompile("(?m)^\\| `([a-z0-9_.]+)` \\| ([a-z]+) \\|([^|]*)\\|")
	backticked = regexp.MustCompile("`([a-z0-9_.]+)`")
)

// TestCatalog compares what is exported with the table in
// docs/observability.md, both ways.
func TestCatalog(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, _ := firstLayer(t, img)
	s, modules := newBackups(t), newGo(t)
	s.golang = modules.config()
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.pull(t, "a.io/r:latest")
	l.readTo(t, modules)
	l.get(t, "/go/example.test/x/@v/list")
	l.get(t, "/v2/a.io/r/manifests/nope")
	up.intercept = func(w http.ResponseWriter, _ *http.Request) bool {
		_, _ = io.WriteString(w, "not it")
		return true
	}
	l.get(t, "/v2/a.io/r/blobs/"+unknownDigest)
	l.get(t, "/v2/a.io/r/blobs/"+digest)
	l.get(t, "/v2/", "Authorization", "Bearer nonsense")
	l.pushBlob(t, "ours/app", []byte("pushed"))
	l.watch(t)
	l.flush(t)

	raw, err := os.ReadFile("../../docs/observability.md")
	if err != nil {
		t.Fatal(err)
	}
	catalog := map[string]bool{}
	for _, row := range catalogRow.FindAllStringSubmatch(string(raw), -1) {
		name, wantKind, listed := row[1], row[2], []string{}
		catalog[name] = true
		for _, l := range backticked.FindAllStringSubmatch(row[3], -1) {
			listed = append(listed, l[1])
		}
		m, ok := c.metrics[name]
		if !ok {
			t.Errorf("%s is in the catalog but not exported", name)
			continue
		}
		kind, series := points(m)
		if kind != wantKind {
			t.Errorf("%s is a %s, the catalog says %s", name, kind, wantKind)
		}
		used := map[string]bool{}
		for _, p := range series {
			for label := range p.labels {
				used[label] = true
				if !slices.Contains(listed, label) {
					t.Errorf("%s has the label %s, which the catalog does not list", name, label)
				}
			}
		}
		for _, label := range listed {
			if !used[label] {
				t.Errorf("%s never has the label %s the catalog lists", name, label)
			}
		}
	}
	for name := range c.metrics {
		if !catalog[name] {
			t.Errorf("%s is exported but not in the catalog", name)
		}
	}
}

func TestSeriesDoNotGrowWithImages(t *testing.T) {
	count := func(images int) int {
		c := newCollector(t)
		up := newUpstream(t)
		l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
		for i := range images {
			repository := fmt.Sprintf("team%d/image%d", i%7, i)
			up.push(t, repository, randomImage(t))
			l.pull(t, "a.io/"+repository+":latest")
			l.get(t, fmt.Sprintf("/v2/a.io/%s/manifests/missing%d", repository, i))
			l.get(t, fmt.Sprintf("/made/up/%d", i))
			l.do(t, fmt.Sprintf("METHOD%d", i), "/v2/")
		}
		l.flush(t)
		return c.series()
	}
	one, hundred := count(1), count(100)
	if one != hundred {
		t.Errorf("%d series after 1 image, %d after 100", one, hundred)
	}
}

func TestSecretsAreNotExported(t *testing.T) {
	c := newCollector(t)
	backing := newServices(t)
	secrets := map[string]string{
		"bucket key":       backing.bucket.SecretKey,
		"static token":     backing.token,
		"token secret":     backing.token[strings.LastIndex(backing.token, "_")+1:],
		"client cookie":    "canary-client-cookie",
		"client query":     "canary-client-query",
		"client header":    "canary-client-header",
		"baggage":          "canary-baggage",
		"tracestate":       "canary-tracestate",
		"pushed bytes":     "canary-pushed-bytes",
		"annotation":       "canary-annotation",
		"registry user":    "canary-registry-user",
		"registry pass":    "canary-registry-pass",
		"registry token":   "canary-registry-token",
		"signed url":       "canary-signed-url",
		"signed url, down": "canary-signed-down",
		"upstream error":   "canary-body-of-an-error",
		"signed list":      "canary-signed-list",
		"signed hub":       "canary-signed-hub",
		"root key":         strings.TrimSpace(backing.rootKeyText(t)),
		"any age key":      "AGE-SECRET-KEY-",
	}
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, content := firstLayer(t, img)

	down := httptest.NewServer(nil)
	down.Close()

	loggedIn := false
	up.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/token" {
			user, pass, _ := r.BasicAuth()
			loggedIn = user == secrets["registry user"] && pass == secrets["registry pass"]
			_ = json.NewEncoder(w).Encode(map[string]string{"token": secrets["registry token"]})
			return true
		}
		if r.Header.Get("Authorization") != "Bearer "+secrets["registry token"] {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+up.URL+`/token",service="fake"`)
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		switch {
		case r.URL.Path == "/layer":
			_, _ = w.Write(content)
			return true
		case strings.HasSuffix(r.URL.Path, "/tags/list"):
			http.Redirect(w, r, down.URL+"/list?sig="+secrets["signed list"], http.StatusTemporaryRedirect)
			return true
		case strings.HasSuffix(r.URL.Path, "/blobs/"+digest):
			http.Redirect(w, r, up.URL+"/layer?sig="+secrets["signed url"], http.StatusTemporaryRedirect)
			return true
		case strings.HasSuffix(r.URL.Path, "/blobs/"+unknownDigest):
			http.Redirect(w, r, down.URL+"/layer?sig="+secrets["signed url, down"], http.StatusTemporaryRedirect)
			return true
		}
		return false
	}
	credentials := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(credentials, []byte(secrets["registry user"]+":"+secrets["registry pass"]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	modules := newGo(t)
	modules.release(t, "example.test/lib", "v1.0.0", time.Now())
	modules.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, ".zip") {
			http.Redirect(w, r, down.URL+"/zip?sig="+secrets["signed url, down"], http.StatusFound)
			return true
		}
		return false
	}
	backing.golang = modules.config()
	packages := newNPMRegistry(t)
	packages.publish("r", "1.0.0", 30*day)
	backing.npm = config.Packages{URL: packages.URL}
	archives := newPubRegistry(t)
	archives.publish("r", "1.0.0", 30*day)
	backing.pub = config.Packages{URL: archives.URL}
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, down.URL+"/hub?sig="+secrets["signed hub"], http.StatusTemporaryRedirect)
	}))
	defer hub.Close()
	l := backing.start(t, map[string]config.Upstream{"a.io": {URL: up.URL, CredentialsFile: credentials, HubURL: hub.URL}})
	l.readTo(t, modules)
	header := []string{
		"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("dana:"+secrets["static token"])),
		"Cookie", "session=" + secrets["client cookie"], "X-Api-Key", secrets["client header"],
		"User-Agent", secrets["client header"], "Baggage", "user=" + secrets["baggage"],
		"Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"Tracestate", "vendor=" + secrets["tracestate"],
	}
	suffix := "?token=" + secrets["client query"]
	for path, status := range map[string]int{
		"/v2/a.io/r/manifests/latest":                      200,
		"/v2/a.io/r/blobs/" + digest:                       200,
		"/v2/a.io/r/blobs/" + unknownDigest:                502,
		"/v2/a.io/r/manifests/missing":                     404,
		"/v2/b.io/r/manifests/latest":                      404,
		"/go/example.test/lib/@v/list":                     200,
		"/go/example.test/lib/@latest":                     200,
		"/go/example.test/lib/@v/v1.0.0.mod":               200,
		"/go/example.test/lib/@v/v1.0.0.zip":               502,
		"/go/example.test/none/@v/list":                    404,
		"/go/sumdb/sums.test/lookup/example.test/x@v1.0.0": 404,
		"/npm/r":                               200,
		"/npm/r/1.0.0":                         200,
		"/npm/r/-/r-1.0.0.tgz":                 200,
		"/npm/-/package/r/dist-tags":           200,
		"/npm/missing":                         404,
		"/pub/api/packages/r":                  200,
		"/pub/api/packages/r/advisories":       200,
		"/pub/api/archives/r-1.0.0.tar.gz":     200,
		"/pub/api/packages/missing":            404,
		"/healthz":                             200,
		"/nowhere":                             404,
		"/v2/a.io/r/manifests/not%20a%20thing": 404,
	} {
		resp, body := l.get(t, path+suffix, header...)
		if resp.StatusCode != status {
			t.Errorf("%s: %d %s, want %d", path, resp.StatusCode, body, status)
		}
		for name, secret := range secrets {
			if bytes.Contains(body, []byte(secret)) {
				t.Errorf("%s: the answer holds the %s", path, name)
			}
		}
	}
	up.push(t, "team/app", img)
	l.get(t, "/v2/a.io/team/app/manifests/latest"+suffix, header...)
	l.watch(t)
	for _, line := range []string{"could not be watched", "Docker Hub did not say"} {
		if !strings.Contains(l.logs.String(), line) {
			t.Errorf("nothing was logged with %q", line)
		}
	}
	pushed := []byte(secrets["pushed bytes"])
	upload := "/v2/ours/app/blobs/uploads/"
	config, chunked := shaOf(pushed), l.begin(t, "ours/app")
	manifest := `{"schemaVersion":2,"annotations":{"a":"` + secrets["annotation"] + `"},"layers":[],"config":{"digest":"` + config + `"},"subject":{"digest":"` + unknownDigest + `"}}`
	for _, request := range []struct {
		method, path, body string
		status             int
	}{
		{"POST", upload + suffix, "", 202},
		{"POST", upload + suffix + "&digest=" + config, string(pushed), 201},
		{"POST", upload + suffix + "&digest=" + unknownDigest, string(pushed), 400},
		{"POST", upload + suffix + "&mount=" + config + "&from=ours/app", "", 201},
		{"PATCH", chunked + suffix, string(pushed), 202},
		{"GET", chunked + suffix, "", 204},
		{"PUT", chunked + suffix + "&digest=" + config, "", 201},
		{"DELETE", chunked + suffix, "", 404},
		{"PUT", "/v2/ours/app/manifests/v1" + suffix, manifest, 201},
		{"PUT", "/v2/ours/app/manifests/v2" + suffix, "{" + secrets["annotation"], 400},
		{"GET", "/v2/ours/app/tags/list" + suffix, "", 200},
		{"GET", "/v2/ours/app/tags/list" + suffix + "&last=" + "%22" + secrets["client query"], "", 400},
		{"HEAD", "/v2/ours/app/manifests/v1" + suffix, "", 200},
		{"HEAD", "/v2/ours/app/referrers/" + unknownDigest + suffix, "", 200},
		{"DELETE", "/v2/ours/app/manifests/v1" + suffix, "", 202},
		{"DELETE", "/v2/ours/app/blobs/" + config + suffix, "", 202},
	} {
		resp, body := l.send(t, request.method, request.path, strings.NewReader(request.body), append(header, "Content-Type", imageType)...)
		if resp.StatusCode != request.status {
			t.Errorf("%s %s: %d %s, want %d", request.method, request.path, resp.StatusCode, body, request.status)
		}
		for name, secret := range secrets {
			if bytes.Contains(body, []byte(secret)) || strings.Contains(fmt.Sprint(resp.Header), secret) {
				t.Errorf("%s %s: the answer holds the %s", request.method, request.path, name)
			}
		}
	}
	l.flush(t)
	if !loggedIn {
		t.Error("larder did not log in with the credentials file")
	}
	if len(c.spans) == 0 || len(c.metrics) == 0 || len(c.records) == 0 {
		t.Fatal("nothing was exported, so the search proves nothing")
	}
	for name, secret := range secrets {
		if found := c.find(secret); len(found) > 0 {
			t.Errorf("the %s was exported (%v)", name, found)
		}
		if strings.Contains(l.logs.String(), secret) {
			t.Errorf("the %s is in the JSON log", name)
		}
	}
}

// TestAvailabilityCountsOnlyServerErrors measures the objective as
// docs/observability.md defines it.
func TestAvailabilityCountsOnlyServerErrors(t *testing.T) {
	answer := func(outcome string) http.Handler {
		return http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			info := telemetry.Describe(r.Context())
			info.Protocol, info.Operation, info.Outcome = "oci", "manifest", outcome
		})
	}
	availability := func(counts map[string]int) float64 {
		c := newCollector(t)
		tel, err := telemetry.New(t.Context(), "test", io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		for outcome, n := range counts {
			for range n {
				tel.Middleware(answer(outcome)).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v2/", nil))
			}
		}
		if err := tel.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		valid := c.sum("larder.requests") - c.sum("larder.requests", "outcome", telemetry.OutcomeClientError)
		return 1 - c.sum("larder.requests", "outcome", telemetry.OutcomeServerError)/valid
	}
	if got := availability(map[string]int{
		telemetry.OutcomeOK: 5, telemetry.OutcomePolicyDenied: 20, telemetry.OutcomeUpstreamError: 20, telemetry.OutcomeClientError: 20,
	}); got != 1 {
		t.Errorf("availability %v without a server error, want 1", got)
	}
	if got := availability(map[string]int{telemetry.OutcomeOK: 9, telemetry.OutcomeServerError: 1}); got != 0.9 {
		t.Errorf("availability %v with 1 server error in 10, want 0.9", got)
	}
}

func TestPanicIsServerError(t *testing.T) {
	c := newCollector(t)
	tel, err := telemetry.New(t.Context(), "test", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	handler := tel.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		telemetry.Describe(r.Context()).Protocol = "oci"
		panic("boom")
	}))
	func() {
		defer func() {
			if p := recover(); !errors.Is(p.(error), http.ErrAbortHandler) {
				t.Errorf("panicked with %v, want http.ErrAbortHandler", p)
			}
		}()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v2/", nil))
	}()
	if err := tel.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := c.sum("larder.requests", "outcome", telemetry.OutcomeServerError); got != 1 {
		t.Errorf("%v server errors, want 1", got)
	}
}

// Several ranges in one request are answered with everything. net/http would
// read the content from a goroutine that outlives a canceled request.
func TestSeveralRangesAreIgnored(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, content := firstLayer(t, img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	resp, body := l.get(t, "/v2/a.io/r/blobs/"+digest, "Range", "bytes=0-1,5-9")
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, content) {
		t.Errorf("%d with %d bytes, want 200 with all %d", resp.StatusCode, len(body), len(content))
	}
	if resp, body := l.get(t, "/v2/a.io/r/blobs/"+digest, "Range", "bytes=5-9"); resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, content[5:10]) {
		t.Errorf("one range: %d with %d bytes", resp.StatusCode, len(body))
	}
}

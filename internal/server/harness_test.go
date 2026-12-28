package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	collectorlogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	collectortrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

// fakeUpstream is an in-process registry that records the requests it gets.
type fakeUpstream struct {
	*httptest.Server
	backend http.Handler
	mu      sync.Mutex
	seen    []*http.Request
	// intercept answers a request instead of the registry when it returns true.
	intercept func(http.ResponseWriter, *http.Request) bool
}

func newUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{backend: registry.New(registry.Logger(log.New(io.Discard, "", 0)))}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.seen = append(f.seen, r.Clone(context.Background()))
		intercept := f.intercept
		f.mu.Unlock()
		if intercept != nil && intercept(w, r) {
			return
		}
		f.backend.ServeHTTP(w, r)
	}))
	t.Cleanup(f.Close)
	return f
}

// push stores an image under repository:latest without going through the
// recorded side.
func (f *fakeUpstream) push(t *testing.T, repository string, img v1.Image) {
	t.Helper()
	f.pushTag(t, repository, "latest", img)
}

func (f *fakeUpstream) pushTag(t *testing.T, repository, tag string, img v1.Image) {
	t.Helper()
	direct := httptest.NewServer(f.backend)
	defer direct.Close()
	ref, err := name.ParseReference(strings.TrimPrefix(direct.URL, "http://") + "/" + repository + ":" + tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
}

// pushIndex stores an index and what it lists under repository:tag.
func pushIndex(t *testing.T, f *fakeUpstream, repository, tag string, index v1.ImageIndex) {
	t.Helper()
	direct := httptest.NewServer(f.backend)
	defer direct.Close()
	ref, err := name.ParseReference(strings.TrimPrefix(direct.URL, "http://") + "/" + repository + ":" + tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, index); err != nil {
		t.Fatal(err)
	}
}

// putManifest stores an image manifest as it is and returns its digest.
func putManifest(t *testing.T, f *fakeUpstream, repository, tag, manifest string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/v2/"+repository+"/manifests/"+tag, strings.NewReader(manifest))
	req.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	rec := httptest.NewRecorder()
	f.backend.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("put %s: %d %s", tag, rec.Code, rec.Body)
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(manifest)))
}

// requests returns the recorded requests whose path contains part.
func (f *fakeUpstream) requests(part string) []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*http.Request
	for _, r := range f.seen {
		if strings.Contains(r.URL.Path, part) {
			out = append(out, r)
		}
	}
	return out
}

func randomImage(t *testing.T) v1.Image {
	t.Helper()
	return imageOf(t, 2048)
}

// largeImage has layers larder does not keep in memory, so each request for one
// goes to the bucket.
func largeImage(t *testing.T) v1.Image {
	t.Helper()
	return imageOf(t, 100<<10)
}

func imageOf(t *testing.T, layer int64) v1.Image {
	t.Helper()
	img, err := random.Image(layer, 2)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// firstLayer returns the digest and the bytes of img's first layer.
func firstLayer(t *testing.T, img v1.Image) (digest string, content []byte) {
	t.Helper()
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := layers[0].Digest()
	if err != nil {
		t.Fatal(err)
	}
	r, err := layers[0].Compressed()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if content, err = io.ReadAll(r); err != nil {
		t.Fatal(err)
	}
	return hash.String(), content
}

// larder is a running server under test.
type larder struct {
	*httptest.Server
	services
	srv  *Server
	tel  *telemetry.Telemetry
	logs *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// start serves the upstreams through a larder with a database and a bucket of
// its own.
func start(t *testing.T, upstreams map[string]config.Upstream) *larder {
	t.Helper()
	return newServices(t).start(t, upstreams)
}

// start runs one more server on the same database and bucket, with telemetry
// set up from the environment as it is now.
func (s services) start(t *testing.T, upstreams map[string]config.Upstream) *larder {
	t.Helper()
	return s.startWith(t, s.config(t, upstreams))
}

// startWith runs a server with exactly this configuration.
func (s services) startWith(t *testing.T, cfg config.Config) *larder {
	t.Helper()
	l := &larder{services: s, logs: new(syncBuffer)}
	tel, err := telemetry.New(t.Context(), "test", l.logs)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(t.Context(), cfg, tel)
	if err != nil {
		t.Fatal(err)
	}
	l.srv, l.tel, l.Server = srv, tel, httptest.NewServer(srv)
	t.Cleanup(func() {
		l.Close()
		srv.StopFetches()
		srv.Close()
	})
	return l
}

func quietTelemetry(t *testing.T) *telemetry.Telemetry {
	t.Helper()
	tel, err := telemetry.New(t.Context(), "test", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return tel
}

func (l *larder) get(t *testing.T, path string, header ...string) (*http.Response, []byte) {
	t.Helper()
	return l.do(t, http.MethodGet, path, header...)
}

func (l *larder) do(t *testing.T, method, path string, header ...string) (*http.Response, []byte) {
	t.Helper()
	return l.send(t, method, path, nil, header...)
}

// send makes a request with a body.
func (l *larder) send(t *testing.T, method, path string, content io.Reader, header ...string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, l.URL+path, content)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+l.token)
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := l.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return resp, body
}

// pull pulls an image through larder with a real registry client, reading
// every layer.
func (l *larder) pull(t *testing.T, image string) v1.Image {
	t.Helper()
	ref, err := name.ParseReference(strings.TrimPrefix(l.URL, "http://") + "/" + image)
	if err != nil {
		t.Fatal(err)
	}
	img, err := remote.Image(ref, remote.WithAuth(&authn.Basic{Username: "anyone", Password: l.token}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := img.RawConfigFile(); err != nil {
		t.Fatal(err)
	}
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	for _, layer := range layers {
		r, err := layer.Compressed()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, r); err != nil {
			t.Fatal(err)
		}
		_ = r.Close()
	}
	return img
}

// collector is an in-process OTLP receiver.
type collector struct {
	*httptest.Server
	mu      sync.Mutex
	raw     bytes.Buffer
	spans   []*tracepb.Span
	metrics map[string]*metricspb.Metric
	records []*logspb.LogRecord
}

// newCollector starts a receiver and points the OTEL_* variables at it.
func newCollector(t *testing.T) *collector {
	t.Helper()
	c := &collector{metrics: map[string]*metricspb.Metric{}}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.raw.Write(body)
		switch r.URL.Path {
		case "/v1/traces":
			var req collectortrace.ExportTraceServiceRequest
			err = proto.Unmarshal(body, &req)
			for _, rs := range req.GetResourceSpans() {
				for _, ss := range rs.GetScopeSpans() {
					c.spans = append(c.spans, ss.GetSpans()...)
				}
			}
		case "/v1/metrics":
			var req collectormetrics.ExportMetricsServiceRequest
			err = proto.Unmarshal(body, &req)
			for _, rm := range req.GetResourceMetrics() {
				for _, sm := range rm.GetScopeMetrics() {
					for _, m := range sm.GetMetrics() {
						c.metrics[m.GetName()] = m
					}
				}
			}
		case "/v1/logs":
			var req collectorlogs.ExportLogsServiceRequest
			err = proto.Unmarshal(body, &req)
			for _, rl := range req.GetResourceLogs() {
				for _, sl := range rl.GetScopeLogs() {
					c.records = append(c.records, sl.GetLogRecords()...)
				}
			}
		}
		if err != nil {
			t.Errorf("decode %s: %v", r.URL.Path, err)
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(c.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", c.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	return c
}

// flush sends everything larder has buffered. Nothing is recorded after it.
func (l *larder) flush(t *testing.T) {
	t.Helper()
	// Waits for the handlers, whose telemetry comes after the last byte.
	l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := l.tel.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

// point is one metric series.
type point struct {
	labels map[string]string
	// value is a sum's or gauge's value, or a histogram's count.
	value float64
}

func points(m *metricspb.Metric) (kind string, out []point) {
	numbers := func(ps []*metricspb.NumberDataPoint) {
		for _, p := range ps {
			v := p.GetAsDouble()
			if _, ok := p.GetValue().(*metricspb.NumberDataPoint_AsInt); ok {
				v = float64(p.GetAsInt())
			}
			out = append(out, point{labels(p.GetAttributes()), v})
		}
	}
	switch data := m.GetData().(type) {
	case *metricspb.Metric_Sum:
		kind = "updowncounter"
		if data.Sum.GetIsMonotonic() {
			kind = "counter"
		}
		numbers(data.Sum.GetDataPoints())
	case *metricspb.Metric_Gauge:
		kind = "gauge"
		numbers(data.Gauge.GetDataPoints())
	case *metricspb.Metric_Histogram:
		kind = "histogram"
		for _, p := range data.Histogram.GetDataPoints() {
			out = append(out, point{labels(p.GetAttributes()), float64(p.GetCount())})
		}
	}
	return kind, out
}

func labels(attrs []*commonpb.KeyValue) map[string]string {
	out := map[string]string{}
	for _, a := range attrs {
		out[a.GetKey()] = a.GetValue().GetStringValue()
		if out[a.GetKey()] == "" {
			out[a.GetKey()] = a.GetValue().String()
		}
	}
	return out
}

// sum adds up the series of name that carry every label in want, given as
// key, value pairs.
func (c *collector) sum(metricName string, want ...string) float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0.0
	_, ps := points(c.metrics[metricName])
	for _, p := range ps {
		match := true
		for i := 0; i < len(want); i += 2 {
			match = match && p.labels[want[i]] == want[i+1]
		}
		if match {
			total += p.value
		}
	}
	return total
}

// series counts every series of every metric.
func (c *collector) series() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, m := range c.metrics {
		_, ps := points(m)
		n += len(ps)
	}
	return n
}

// find reports where secret appears in the exported telemetry, in any of the
// forms an encoder might give it.
func (c *collector) find(secret string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	forms := map[string]string{
		"plain":  secret,
		"base64": strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(secret)), "="),
		"hex":    hex.EncodeToString([]byte(secret)),
	}
	var found []string
	for _, form := range slices.Sorted(maps.Keys(forms)) {
		if bytes.Contains(c.raw.Bytes(), []byte(forms[form])) {
			found = append(found, form)
		}
	}
	return found
}

// raw returns the bytes of an answer that may be cut short.
func (l *larder) raw(t *testing.T, path, byteRange string) (status int, body []byte, err error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, l.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+l.token)
	if byteRange != "" {
		req.Header.Set("Range", byteRange)
	}
	resp, err := l.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

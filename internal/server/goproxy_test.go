package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
	modzip "golang.org/x/mod/zip"
)

// fakeGo is a module mirror, its index and a checksum database on one address.
type fakeGo struct {
	*httptest.Server
	// verifier is what GOSUMDB needs to trust the checksum database.
	verifier string
	checksum http.Handler
	mu       sync.Mutex
	files    map[string][]byte
	entries  []indexEntry
	seen     []string
	// intercept answers a request instead when it returns true.
	intercept func(http.ResponseWriter, *http.Request) bool
}

type indexEntry struct {
	Path, Version string
	Timestamp     time.Time
}

func newGo(t *testing.T) *fakeGo {
	t.Helper()
	f := &fakeGo{files: map[string][]byte{}}
	signer, verifier, err := note.GenerateKey(rand.Reader, "sums.test")
	if err != nil {
		t.Fatal(err)
	}
	f.verifier = verifier
	f.checksum = sumdb.NewServer(sumdb.NewTestServer(signer, f.sum))
	f.Server = httptest.NewServer(f)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeGo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.seen = append(f.seen, r.URL.Path)
	content, ok := f.files[r.URL.Path]
	intercept := f.intercept
	f.mu.Unlock()
	switch {
	case intercept != nil && intercept(w, r):
	case r.URL.Path == "/index":
		since, err := time.Parse(time.RFC3339, r.FormValue("since"))
		limit, _ := strconv.Atoi(r.FormValue("limit"))
		if err != nil || limit == 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		lines := json.NewEncoder(w)
		for _, e := range f.index() {
			if !e.Timestamp.Before(since) && limit > 0 {
				_ = lines.Encode(e)
				limit--
			}
		}
	case strings.HasPrefix(r.URL.Path, "/lookup/"), strings.HasPrefix(r.URL.Path, "/tile/"), r.URL.Path == "/latest":
		f.checksum.ServeHTTP(w, r)
	case ok:
		_, _ = w.Write(content)
	default:
		http.Error(w, "not found: canary-body-of-an-error", http.StatusNotFound)
	}
}

func (f *fakeGo) index() []indexEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.SortedFunc(slices.Values(f.entries), func(a, b indexEntry) int { return a.Timestamp.Compare(b.Timestamp) })
}

func (f *fakeGo) set(do func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	do()
}

// requests returns the paths asked for that contain part.
func (f *fakeGo) requests(part string) (paths []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, path := range f.seen {
		if strings.Contains(path, part) {
			paths = append(paths, path)
		}
	}
	return paths
}

// sum returns the lines the checksum database has for a version.
func (f *fakeGo) sum(path, version string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	base, err := mirrored(path)
	if err != nil {
		return nil, err
	}
	base += "/@v/" + version
	archive, ok := f.files[base+".zip"]
	if !ok {
		return nil, os.ErrNotExist
	}
	dir, err := os.MkdirTemp("", "larder")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "zip"), archive, 0o600); err != nil {
		return nil, err
	}
	whole, err := dirhash.HashZip(filepath.Join(dir, "zip"), dirhash.Hash1)
	if err != nil {
		return nil, err
	}
	gomod, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(f.files[base+".mod"])), nil
	})
	return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", path, version, whole, path, version, gomod), err
}

// mirrored is the path of a module on the mirror, where capitals are escaped.
func mirrored(path string) (string, error) {
	escaped, err := module.EscapePath(path)
	return "/" + escaped, err
}

type memoryFile struct{ name, text string }

func (m memoryFile) Path() string                { return m.name }
func (m memoryFile) Lstat() (os.FileInfo, error) { return memoryInfo{m}, nil }
func (m memoryFile) Open() (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(m.text)), nil
}

type memoryInfo struct{ memoryFile }

func (m memoryInfo) Name() string       { return m.name }
func (m memoryInfo) Size() int64        { return int64(len(m.text)) }
func (m memoryInfo) Mode() os.FileMode  { return 0o644 }
func (m memoryInfo) ModTime() time.Time { return time.Time{} }
func (m memoryInfo) IsDir() bool        { return false }
func (m memoryInfo) Sys() any           { return nil }

// release adds a version whose commit claims a date a year ago. The index has
// it from indexed on, or not at all if that is zero.
func (f *fakeGo) release(t *testing.T, path, version string, indexed time.Time) {
	t.Helper()
	gomod := "module " + path + "\n\ngo 1.21\n"
	var archive bytes.Buffer
	if err := modzip.Create(&archive, module.Version{Path: path, Version: version}, []modzip.File{
		memoryFile{"go.mod", gomod}, memoryFile{"x.go", "package x\n\nconst Version = \"" + version + "\"\n"},
	}); err != nil {
		t.Fatal(err)
	}
	info, err := json.Marshal(map[string]any{"Version": version, "Time": time.Now().Add(-365 * day).UTC().Truncate(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	root, err := mirrored(path)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func() {
		base := root + "/@v/"
		f.files[base+version+".info"], f.files[base+version+".mod"], f.files[base+version+".zip"] = info, []byte(gomod), archive.Bytes()
		if module.IsPseudoVersion(version) {
			f.files[base+"list"] = []byte{}
		} else {
			f.files[base+"list"] = append(f.files[base+"list"], version+"\n"...)
		}
		f.files[root+"/@latest"] = info
		if !indexed.IsZero() {
			f.entries = append(f.entries, indexEntry{path, version, indexed})
		}
	})
}

// tick adds an entry of no interest, so the index reaches at.
func (f *fakeGo) tick(at time.Time) {
	f.set(func() {
		f.entries = append(f.entries, indexEntry{"filler.test/x", fmt.Sprintf("v0.0.%d", len(f.entries)), at})
	})
}

func (f *fakeGo) config() *config.Go {
	return &config.Go{URL: f.URL, Index: f.URL, SumDB: "sums.test " + f.URL, Private: []string{"private.test/ours-*"}}
}

// gatedGo returns services that serve modules from a fake mirror and enforce a
// minimum age of a week.
func gatedGo(t *testing.T) (services, *fakeGo) {
	t.Helper()
	s, f := gated(t), newGo(t)
	s.golang = f.config()
	return s, f
}

var noUpstreams = map[string]config.Upstream{"a.io": {URL: "https://a.io"}}

// startGo runs a server and waits until it has read the index.
func (s services) startGo(t *testing.T, f *fakeGo) *larder {
	t.Helper()
	l := s.start(t, noUpstreams)
	l.readTo(t, f)
	return l
}

// readTo waits until larder has all there is in the index.
func (l *larder) readTo(t *testing.T, f *fakeGo) {
	t.Helper()
	entries := f.index()
	eventually(t, "the index is read", func() bool {
		if err := l.srv.index.Read(t.Context()); err != nil {
			t.Fatal(err)
		}
		until, ready := l.position(t)
		return ready && (len(entries) == 0 || !until.Before(entries[len(entries)-1].Timestamp.Truncate(time.Microsecond)))
	})
}

func (s services) position(t *testing.T) (until time.Time, ready bool) {
	t.Helper()
	if err := s.pool(t).QueryRow(t.Context(), "SELECT until, ready FROM go_index_state").Scan(&until, &ready); err != nil {
		t.Fatal(err)
	}
	return until, ready
}

// prove asks for versions, which are refused, and lets the index pass.
func (l *larder) prove(t *testing.T, f *fakeGo, files ...string) {
	t.Helper()
	for _, file := range files {
		l.wantGo(t, "never seen before", file, http.StatusForbidden)
	}
	f.tick(time.Now().Add(2 * time.Minute))
	l.readTo(t, f)
}

// wantGo checks the status of a path under /go/ and returns the answer.
func (l *larder) wantGo(t *testing.T, when, path string, status int) string {
	t.Helper()
	resp, body := l.get(t, "/go/"+path)
	head, _ := l.do(t, http.MethodHead, "/go/"+path)
	if resp.StatusCode != status || head.StatusCode != status {
		t.Errorf("%s: GET %s: %d %.300s, HEAD: %d; want %d\n%s", when, path, resp.StatusCode, body, head.StatusCode, status, l.logs)
	}
	return string(body)
}

// goCommand runs the go command in a new module, with larder as its proxy and
// nothing cached. It sends no login over plain http, so something in between
// adds it.
func (l *larder) goCommand(t *testing.T, f *fakeGo, fallback string) (run func(args ...string) (string, error), dir string) {
	t.Helper()
	target, err := url.Parse(l.URL)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Header.Set("Authorization", "Bearer "+l.token)
	}})
	t.Cleanup(front.Close)
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module main.test\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "GOPROXY="+front.URL+"/go"+fallback, "GOSUMDB="+f.verifier, "GOPATH="+filepath.Join(dir, "gopath"), "GOMODCACHE="+filepath.Join(dir, "cache"),
		"GOFLAGS=-modcacherw", "GONOSUMDB=", "GONOPROXY=", "GOPRIVATE=", "GOTOOLCHAIN=local", "GOWORK=off", "GOENV=off", "GO111MODULE=on")
	return func(args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), "go", args...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}, dir
}

func TestGoCommandDownloadsWithChecksums(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	f.release(t, "example.test/Upper/lib", "v1.0.0", time.Now().Add(-6*day))
	f.release(t, "example.test/Upper/lib", "v1.1.0", time.Now())
	l := s.startGo(t, f)
	// A day later the first version is old enough and the second is not.
	s.set(t, 25*time.Hour)
	run, dir := l.goCommand(t, f, "")
	if out, err := run("get", "example.test/Upper/lib@latest"); err != nil || !strings.Contains(out, "v1.0.0") {
		t.Fatalf("go get @latest: %v\n%s\n%s", err, out, l.logs)
	}
	if out, err := run("mod", "download", "-json", "all"); err != nil || !strings.Contains(out, `"Sum": "h1:`) {
		t.Errorf("go mod download: %v\n%s", err, out)
	}
	if sums, err := os.ReadFile(filepath.Join(dir, "go.sum")); err != nil || !strings.Contains(string(sums), "example.test/Upper/lib v1.0.0 h1:") {
		t.Errorf("go.sum is %q, %v", sums, err)
	}
	if len(f.requests("/lookup/")) == 0 || len(f.requests("/tile/")) == 0 {
		t.Error("the checksum database was not asked through larder")
	}

	// What is cached needs no mirror, also on another server.
	f.set(func() {
		f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.Contains(r.URL.Path, "/@v/") {
				w.WriteHeader(http.StatusInternalServerError)
				return true
			}
			return false
		}
	})
	run, _ = s.start(t, noUpstreams).goCommand(t, f, "")
	if out, err := run("mod", "download", "-json", "example.test/Upper/lib@v1.0.0"); err != nil {
		t.Errorf("with the mirror down: %v\n%s", err, out)
	}
}

func TestBackdatedCommitIsRefused(t *testing.T) {
	c := newCollector(t)
	s, f := gatedGo(t)
	f.release(t, "example.test/lib", "v1.0.0", time.Now())
	l := s.startGo(t, f)
	for _, file := range []string{"example.test/lib/@v/v1.0.0.info", "example.test/lib/@v/v1.0.0.zip", "example.test/lib/@latest"} {
		if message := l.wantGo(t, "indexed today", file, http.StatusForbidden); !strings.Contains(message, "was published") || !strings.Contains(message, "minimum age 7d") {
			t.Errorf("%s: %q does not say why", file, message)
		}
	}
	if asked := slices.Concat(f.requests(".info"), f.requests(".zip")); len(asked) != 0 {
		t.Errorf("the mirror was asked for %v", asked)
	}
	l.wantGo(t, "the module's requirements", "example.test/lib/@v/v1.0.0.mod", http.StatusOK)
	if list := l.wantGo(t, "the list", "example.test/lib/@v/list", http.StatusOK); list != "" {
		t.Errorf("the list has %q", list)
	}
	run, _ := l.goCommand(t, f, ",direct")
	for _, args := range [][]string{{"mod", "download", "example.test/lib@v1.0.0"}, {"get", "example.test/lib@latest"}, {"get", "example.test/lib"}} {
		// Going on to direct would end in a failed lookup of example.test.
		if out, err := run(args...); err == nil || !strings.Contains(out, "403 Forbidden") || !strings.Contains(out, "was published") || strings.Contains(out, "unrecognized import path") {
			t.Errorf("go %v with a fallback to direct: %v\n%s", args, err, out)
		}
	}
	s.set(t, 7*day+time.Hour)
	l.wantGo(t, "a week later", "example.test/lib/@v/v1.0.0.zip", http.StatusOK)
	l.flush(t)
	if n := c.sum("larder.requests", "protocol", "go", "outcome", "policy_denied"); n == 0 {
		t.Error("no refusal was counted")
	}
	if n := c.sum("larder.age_gate.decisions", "protocol", "go", "decision", "refuse"); n == 0 {
		t.Error("no decision was counted")
	}
}

func TestUnseenVersionWaitsForTheIndex(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	f.release(t, "example.test/lib", "v1.0.0", time.Time{})
	f.tick(time.Now().Add(-time.Second))
	l := s.startGo(t, f)
	// Listed, but nobody ever asked the mirror for it. When larder does, that
	// makes the entry, which must not be missed.
	l.wantGo(t, "before", "example.test/lib/@v/list", http.StatusOK)
	f.tick(time.Now().Add(10 * time.Minute))
	l.readTo(t, f)
	s.set(t, 10*time.Minute)
	for _, file := range []string{"example.test/lib/@v/v1.0.0.zip", "example.test/lib/@v/v1.0.0.info"} {
		message := l.wantGo(t, "the first time", file, http.StatusForbidden)
		if !strings.Contains(message, "new to larder") {
			t.Errorf("%q does not say why", message)
		}
	}
	if len(f.requests(".zip")) != 0 || len(l.names(t, "ready")) != 1 {
		t.Errorf("%v was asked for and %v stored for a refused version", f.requests(".zip"), l.names(t, "ready"))
	}
	if list := l.wantGo(t, "while it waits", "example.test/lib/@v/list", http.StatusOK); list != "" {
		t.Errorf("the list has %q", list)
	}
	f.tick(time.Now().Add(20 * time.Minute))
	l.readTo(t, f)
	l.wantGo(t, "once the index is past it", "example.test/lib/@v/v1.0.0.zip", http.StatusOK)

	// This one shows up in the index in time.
	f.release(t, "example.test/lib", "v1.1.0", time.Time{})
	s.set(t, time.Hour)
	l.wantGo(t, "the first time", "example.test/lib/@v/v1.1.0.info", http.StatusForbidden)
	f.set(func() {
		f.entries = append(f.entries, indexEntry{"example.test/lib", "v1.1.0", time.Now().Add(time.Hour)})
	})
	f.tick(time.Now().Add(2 * time.Hour))
	l.readTo(t, f)
	if message := l.wantGo(t, "once the index has it", "example.test/lib/@v/v1.1.0.info", http.StatusForbidden); !strings.Contains(message, "was published") {
		t.Errorf("%q does not say when", message)
	}
}

func TestGoRequestsWaitForTheFirstRead(t *testing.T) {
	c := newCollector(t)
	s, f := gatedGo(t)
	f.release(t, "example.test/lib", "v1.0.0", time.Now().Add(-6*day))
	gate := make(chan struct{})
	f.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/index" {
			<-gate
		}
		return false
	}
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	l := s.start(t, noUpstreams)
	for _, file := range []string{"list", "v1.0.0.info", "v1.0.0.mod", "v1.0.0.zip"} {
		resp, _ := l.get(t, "/go/example.test/lib/@v/"+file)
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
			t.Errorf("%s: %d with Retry-After %q", file, resp.StatusCode, resp.Header.Get("Retry-After"))
		}
	}
	if asked := f.requests("example.test"); len(asked) != 0 {
		t.Errorf("the mirror was asked for %v", asked)
	}
	release()
	l.readTo(t, f)
	l.wantGo(t, "after the first read", "example.test/lib/@v/v1.0.0.mod", http.StatusOK)

	// A longer minimum age needs entries larder never read.
	s.ageGate.MinAge = config.Duration(20 * day)
	f.release(t, "example.test/lib", "v0.9.0", time.Now().Add(-10*day))
	longer := s.startGo(t, f)
	if message := longer.wantGo(t, "with a longer minimum age", "example.test/lib/@v/v0.9.0.zip", http.StatusForbidden); !strings.Contains(message, "was published") {
		t.Errorf("%q does not say when", message)
	}
	l.flush(t)
	if n := c.sum("larder.requests", "outcome", "upstream_error", "upstream", "go-index"); n != 4 {
		t.Errorf("%v requests were counted for the index, want 4", n)
	}
}

func TestKilledIndexReaderIsReplacedWithoutAGap(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	const total = 4500 // three pages
	for i := range total {
		f.tick(time.Now().Add(-6 * day).Add(time.Duration(i) * time.Minute))
	}
	third, gate := make(chan struct{}), make(chan struct{})
	t.Cleanup(sync.OnceFunc(func() { close(gate) }))
	pages := 0
	f.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/index" {
			return false
		}
		f.mu.Lock()
		pages++
		n := pages
		f.mu.Unlock()
		if n == 3 {
			close(third)
			<-gate
		}
		return false
	}
	near, link := s.linked(t)
	near.start(t, noUpstreams)
	<-third
	saved, ready := s.position(t)
	if ready || s.count(t, "go_index") < 3900 {
		t.Fatalf("after two pages: %d entries, ready: %v", s.count(t, "go_index"), ready)
	}
	second := s.start(t, noUpstreams)
	if err := second.srv.index.Read(t.Context()); err != nil {
		t.Fatal(err)
	}
	if now, _ := s.position(t); !now.Equal(saved) {
		t.Error("two servers read the index at once")
	}
	link.cut()
	before := len(f.requests("/index"))
	second.readTo(t, f)
	if n := s.count(t, "go_index"); n != total {
		t.Errorf("%d entries, want %d", n, total)
	}
	if n := len(f.requests("/index")) - before; n > 4 {
		t.Errorf("%d more pages were read, so the second server did not go on from the saved position", n)
	}
}

func TestStoppedIndex(t *testing.T) {
	c := newCollector(t)
	s, f := gatedGo(t)
	for _, version := range []string{"v1.0.0", "v1.1.0"} {
		f.release(t, "example.test/lib", version, time.Time{})
	}
	l := s.startGo(t, f)
	const cached, unseen = "example.test/lib/@v/v1.0.0.zip", "example.test/lib/@v/v1.1.0.zip"
	l.prove(t, f, cached)
	l.wantGo(t, "proven", cached, http.StatusOK)

	f.set(func() {
		f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/index" {
				w.WriteHeader(http.StatusInternalServerError)
				return true
			}
			return false
		}
	})
	s.set(t, 3*time.Hour)
	if err := l.srv.index.Read(t.Context()); err == nil {
		t.Error("reading a broken index worked")
	}
	l.wantGo(t, "with the index stopped", cached, http.StatusOK)
	l.wantGo(t, "with the index stopped", unseen, http.StatusForbidden)
	s.set(t, 30*day)
	l.wantGo(t, "a month later", cached, http.StatusOK)
	l.wantGo(t, "a month later", unseen, http.StatusForbidden)
	l.flush(t)
	if age := c.sum("larder.job.last_success.age", "job", "go_index"); age < (29*day).Seconds() || age > (31*day).Seconds() {
		t.Errorf("the job's last success was %v seconds ago, want a month", age)
	}
}

func TestLatestIsTheNewestAllowedVersion(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	old, today := time.Now().Add(-6*day), time.Now()
	for _, r := range []struct {
		path, version string
		indexed       time.Time
	}{
		{"example.test/lib", "v1.2.0", old},
		{"example.test/lib", "v1.10.0", old},
		{"example.test/lib", "v1.11.0-rc.1", old},
		{"example.test/lib", "v1.11.0", today},
		{"example.test/untagged", "v0.0.0-20250101000000-111111111111", old},
	} {
		f.release(t, r.path, r.version, r.indexed)
	}
	l := s.startGo(t, f)
	s.set(t, 25*time.Hour)
	latest := func(when, mod string) string {
		t.Helper()
		var info struct{ Version string }
		if body := l.wantGo(t, when, mod+"/@latest", http.StatusOK); json.Unmarshal([]byte(body), &info) != nil {
			t.Errorf("%s: %q is not an .info file", when, body)
		}
		return info.Version
	}
	if got := latest("tagged", "example.test/lib"); got != "v1.10.0" {
		t.Errorf("latest is %s, want v1.10.0", got)
	}
	if got := l.wantGo(t, "tagged", "example.test/lib/@v/list", http.StatusOK); got != "v1.2.0\nv1.10.0\nv1.11.0-rc.1\n" {
		t.Errorf("the list is %q", got)
	}

	// A module without tags has no list to fall back to.
	const first, next = "v0.0.0-20250101000000-111111111111", "v0.0.0-20250202000000-222222222222"
	if got := latest("untagged", "example.test/untagged"); got != first {
		t.Errorf("latest is %s, want %s", got, first)
	}
	f.release(t, "example.test/untagged", next, today)
	l.readTo(t, f)
	s.exec(t, "UPDATE tag_checks SET checked_at = checked_at - interval '1 hour'")
	if got := latest("after a new commit", "example.test/untagged"); got != first {
		t.Errorf("latest is %s, want still %s", got, first)
	}

	// A branch is what it is.
	f.set(func() {
		f.files["/example.test/untagged/@v/master.info"] = f.files["/example.test/untagged/@v/"+next+".info"]
	})
	l.wantGo(t, "a branch", "example.test/untagged/@v/master.info", http.StatusForbidden)
	s.set(t, 8*day)
	l.wantGo(t, "a week later", "example.test/untagged/@v/master.info", http.StatusOK)

	// When the mirror is down, the last answers still count.
	f.set(func() {
		f.intercept = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
	})
	s.exec(t, "UPDATE tag_checks SET checked_at = checked_at - interval '1 hour'")
	if resp, body := l.get(t, "/go/example.test/lib/@v/list"); resp.StatusCode != http.StatusOK || resp.Header.Get("Warning") == "" || !strings.Contains(string(body), "v1.11.0\n") {
		t.Errorf("with the mirror down: %d %q, Warning %q", resp.StatusCode, body, resp.Header.Get("Warning"))
	}
}

func TestPrivateModulesStayPrivate(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	s.ageGate.Mode = config.Observe
	l := s.startGo(t, f)
	for _, mod := range []string{"private.test/ours-one", "private.test/ours-one/sub/v2", "private.test/!ours-one"} {
		for _, file := range []string{"@v/list", "@latest", "@v/v2.0.0.info", "@v/master.info", "@v/v2.0.0.mod", "@v/v2.0.0.zip"} {
			if message := l.wantGo(t, "private", mod+"/"+file, http.StatusForbidden); !strings.Contains(message, "GOPRIVATE") {
				t.Errorf("%q does not say what to do", message)
			}
		}
		l.wantGo(t, "private", "sumdb/sums.test/lookup/"+mod+"@v2.0.0", http.StatusForbidden)
	}
	if asked := f.requests("ours"); len(asked) != 0 {
		t.Errorf("private names left larder: %v", asked)
	}
	l.wantGo(t, "public", "private.test/other/@v/list", http.StatusNotFound)
}

func TestGoExceptions(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	const toolchain, version = "golang.org/toolchain", "v0.0.1-go1.27.9.linux-amd64"
	f.release(t, toolchain, version, time.Now())
	f.release(t, "example.test/bad", "v1.0.0", time.Now().Add(-6*day))
	f.release(t, "example.test/bad", "v1.0.1", time.Now().Add(-6*day))
	s.except(t, fmt.Sprintf(`
allow:
  - {protocol: go, name: %s, version: %s, reason: CVE-2026-0000, approved_by: alice, expires: %s}
deny:
  - {protocol: go, name: example.test/bad, version: v1.0.1, reason: malware report}
`, toolchain, version, time.Now().Add(2*day).UTC().Format(time.RFC3339)))
	l := s.startGo(t, f)
	l.wantGo(t, "an urgent toolchain", toolchain+"/@v/"+version+".zip", http.StatusOK)
	if list := l.wantGo(t, "an urgent toolchain", toolchain+"/@v/list", http.StatusOK); list != version+"\n" {
		t.Errorf("the list is %q", list)
	}
	s.set(t, 3*day)
	l.wantGo(t, "once the exception expired", toolchain+"/@v/"+version+".zip", http.StatusForbidden)
	if message := l.wantGo(t, "denied", "example.test/bad/@v/v1.0.1.zip", http.StatusForbidden); !strings.Contains(message, "malware report") {
		t.Errorf("%q does not say why", message)
	}
	if list := l.wantGo(t, "denied", "example.test/bad/@v/list", http.StatusOK); list != "v1.0.0\n" {
		t.Errorf("the list is %q", list)
	}
}

func TestChangedGoRowsRefuse(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	f.release(t, "example.test/new", "v1.0.0", time.Now())
	f.release(t, "example.test/unseen", "v1.0.0", time.Time{})
	l := s.startGo(t, f)
	s.exec(t, "UPDATE go_index SET cached_at = cached_at - interval '30 days' WHERE module = 'example.test/new'")
	l.wantGo(t, "with an older entry", "example.test/new/@v/v1.0.0.zip", http.StatusForbidden)
	l.wantGo(t, "at first", "example.test/unseen/@v/v1.0.0.zip", http.StatusForbidden)
	s.exec(t, "UPDATE go_versions SET first_seen = first_seen - interval '30 days'")
	l.wantGo(t, "with an older record", "example.test/unseen/@v/v1.0.0.zip", http.StatusForbidden)
	s.exec(t, "UPDATE go_index_state SET until = until + interval '30 days'")
	l.wantGo(t, "with a later position", "example.test/unseen/@v/v1.0.0.zip", http.StatusServiceUnavailable)
	f.tick(time.Now().Add(time.Second))
	l.readTo(t, f)
	l.wantGo(t, "after reading again", "example.test/unseen/@v/v1.0.0.zip", http.StatusForbidden)
	if !strings.Contains(l.logs.String(), "changed by something else than larder") {
		t.Error("nothing was logged")
	}
}

func TestGoAccessAndPaths(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	s.ageGate.Mode = config.Observe
	f.release(t, "example.test/Ours/lib", "v1.0.0", time.Now())
	f.release(t, "example.test/other", "v1.0.0", time.Now())
	l := s.startGo(t, f)
	limited, _ := s.create(t, "limited", auth.Access{Read: []string{"go/example.test/Ours/"}}, time.Hour)
	for path, status := range map[string]int{
		"example.test/!ours/lib/@v/v1.0.0.zip":                  200,
		"example.test/other/@v/v1.0.0.zip":                      403,
		"example.test/none/@v/v1.0.0.zip":                       403,
		"example.test/other/@v/list":                            403,
		"example.test/other/@latest":                            403,
		"sumdb/sums.test/lookup/example.test/other@v1.0.0":      403,
		"sumdb/sums.test/lookup/example.test/!ours/lib@v1.0.0":  200,
		"sumdb/sums.test/supported":                             200,
		"sumdb/sums.test/latest":                                200,
		"sumdb/other.test/supported":                            404,
		"sumdb/sums.test/index":                                 404,
		"sumdb/sums.test/lookup/example.test/x?y@v1.0.0/../../": 404,
	} {
		if got := l.status(t, "/go/"+path, limited); got != status {
			t.Errorf("%s: %d, want %d", path, got, status)
		}
	}
	for path, status := range map[string]int{
		"example.test/Ours/lib/@v/v1.0.0.zip": 400,
		"example.test/other/@v/v1.0.zip":      400,
		"example.test/other/@v/v1.0.0.tar":    404,
		"example.test/other/@v/v9.0.0.info":   404,
		"example.test/other":                  404,
		"example.test/other/@v/v1.0.0.zip":    200,
	} {
		l.wantGo(t, "observe mode", path, status)
	}
	if got := l.status(t, "/go/example.test/other/@v/list", ""); got != http.StatusUnauthorized {
		t.Errorf("without a login: %d", got)
	}
	if resp, _ := l.do(t, http.MethodPut, "/go/example.test/other/@v/v1.0.0.zip"); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d", resp.StatusCode)
	}
}

// TestGoProject downloads what a real project needs from the public servers,
// with the checksum database on and no go.sum to spare it a question. It needs
// the network and some minutes: make test/go PROJECT=<directory>. At the end it
// times larder's copies against the public mirror.
func TestGoProject(t *testing.T) {
	project := os.Getenv("LARDER_TEST_GO_PROJECT")
	if project == "" {
		t.Skip("run make test/go PROJECT=<directory with a go.mod>")
	}
	clearOTEL(t)
	s := newServices(t)
	// So that the index is read within seconds.
	s.ageGate = config.AgeGate{Mode: config.Enforce, MinAge: config.Duration(time.Hour)}
	s.golang = &config.Go{URL: "https://proxy.golang.org", Index: "https://index.golang.org", SumDB: "sum.golang.org"}
	l := s.start(t, noUpstreams)
	run, dir := l.goCommand(t, &fakeGo{verifier: "sum.golang.org"}, "")
	raw, err := os.ReadFile(filepath.Join(project, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	for start := time.Now(); ; {
		out, err := run("mod", "download")
		t.Logf("after %s: %v, %d refused\n%.2000s", time.Since(start).Round(time.Second), err, strings.Count(out, "403 Forbidden"), out)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("the modules were never allowed")
		case <-time.After(20 * time.Second):
		}
	}
	sums, err := os.ReadFile(filepath.Join(dir, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := run("env", "GOPROXY")
	if err != nil {
		t.Fatal(err)
	}
	timed := func(proxy string) time.Duration {
		t.Helper()
		fresh := t.TempDir()
		for name, content := range map[string][]byte{"go.mod": raw, "go.sum": sums} {
			if err := os.WriteFile(filepath.Join(fresh, name), content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.CommandContext(t.Context(), "go", "mod", "download")
		cmd.Dir = fresh
		cmd.Env = append(os.Environ(), "GOPROXY="+proxy, "GOPATH="+filepath.Join(fresh, "gopath"), "GOMODCACHE="+filepath.Join(fresh, "cache"),
			"GOFLAGS=-modcacherw", "GOPRIVATE=", "GOTOOLCHAIN=local", "GOWORK=off", "GOENV=off")
		begin := time.Now()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%.2000s", proxy, err, out)
		}
		return time.Since(begin).Round(time.Millisecond)
	}
	for range 3 {
		t.Logf("with an empty local cache: %s from larder, %s from the public mirror", timed(strings.TrimSpace(proxy)), timed(s.golang.URL))
	}
	t.Logf("%d lines in go.sum, all checked with the checksum database; %d objects stored", bytes.Count(sums, []byte("\n")), len(s.names(t, "ready")))
}

// The go command asks for hundreds of small files one after the other, so each
// trip to a service counts.
func TestCachedGoFilesTakeFewRoundTrips(t *testing.T) {
	clearOTEL(t)
	s, f := gatedGo(t)
	f.release(t, "example.test/lib", "v1.0.0", time.Now().Add(-6*day))
	near, k := s.linked(t)
	l := near.startGo(t, f)
	s.set(t, 25*time.Hour)
	var fetched atomic.Int64
	k.bucket.hook(func(*http.Request) { fetched.Add(1) }, nil)
	for extension, most := range map[string]int64{
		".mod":  4, // the login, the index's state, the file's digest, the object
		".info": 4,
		".zip":  4,
	} {
		path := "example.test/lib/@v/v1.0.0" + extension
		l.wantGo(t, "the first time", path, http.StatusOK)
		l.wantGo(t, "the second time", path, http.StatusOK)
		inBucket, least := fetched.Load(), int64(math.MaxInt64)
		// Background work may add some to one of them.
		for range 5 {
			before := k.database.sent.Load()
			if resp, _ := l.get(t, "/go/"+path); resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: %d", path, resp.StatusCode)
			}
			least = min(least, k.database.sent.Load()-before)
		}
		if least > most {
			t.Errorf("%s took %d round trips to the database, want at most %d", path, least, most)
		}
		if n := fetched.Load() - inBucket; n != 0 {
			t.Errorf("%s was read from the bucket %d times, want it from memory", path, n)
		}
	}
}

package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// pubRegistry is an in-process pub.dev. Like the real one it names archives at
// pub.dev, whatever address it was asked at.
type pubRegistry struct {
	*httptest.Server
	mu       sync.Mutex
	packages map[string]map[string]any
	archives map[string][]byte
	paths    []string
	down     bool
}

func newPubRegistry(t *testing.T) *pubRegistry {
	t.Helper()
	p := &pubRegistry{packages: map[string]map[string]any{}, archives: map[string][]byte{}}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.paths = append(p.paths, r.URL.Path)
		name, isPackage := strings.CutPrefix(r.URL.Path, "/api/packages/")
		file, _ := strings.CutPrefix(r.URL.Path, "/api/archives/")
		name, advisories := strings.CutSuffix(name, "/advisories")
		switch {
		case p.down:
			w.WriteHeader(http.StatusInternalServerError)
		case p.archives[file] != nil:
			_, _ = w.Write(p.archives[file])
		case isPackage && p.packages[name] != nil && advisories:
			_, _ = w.Write([]byte(pubAdvisories))
		case isPackage && p.packages[name] != nil:
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_ = json.NewEncoder(z).Encode(p.packages[name])
			_ = z.Close()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(p.Close)
	return p
}

const pubAdvisories = `{"advisories":[],"advisoriesUpdated":"2026-01-01T00:00:00.000Z"}`

// publish adds a version, published some time ago, and points latest at it.
// dependencies go into its pubspec.
func (p *pubRegistry) publish(name, version string, ago time.Duration, dependencies ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	needs := map[string]any{}
	for i := 0; i < len(dependencies); i += 2 {
		needs[dependencies[i]] = dependencies[i+1]
	}
	pubspec := map[string]any{"name": name, "version": version, "description": "a <b>", "environment": map[string]any{"sdk": "^3.0.0"}, "dependencies": needs}
	// YAML includes JSON.
	packed, _ := json.Marshal(pubspec)
	var tgz bytes.Buffer
	z := gzip.NewWriter(&tgz)
	files := tar.NewWriter(z)
	_ = files.WriteHeader(&tar.Header{Name: "pubspec.yaml", Mode: 0o644, Size: int64(len(packed))})
	_, _ = files.Write(packed)
	_, _ = files.Close(), z.Close()
	file := name + "-" + version + ".tar.gz"
	entry := map[string]any{
		"version": version, "pubspec": pubspec, "archive_url": "https://pub.dev/api/archives/" + url.QueryEscape(file),
		"archive_sha256": fmt.Sprintf("%x", sha256.Sum256(tgz.Bytes())),
		"published":      time.Now().Add(-ago).UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
	if p.packages[name] == nil {
		p.packages[name] = map[string]any{"name": name, "advisoriesUpdated": "2026-01-01T00:00:00.000Z", "versions": []any{}}
	}
	p.packages[name]["versions"] = append(p.packages[name]["versions"].([]any), entry)
	p.packages[name]["latest"] = entry
	p.archives[file] = tgz.Bytes()
}

// change runs do on the entry of a version while nobody reads it.
func (p *pubRegistry) change(name, version string, do func(entry map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, entry := range p.packages[name]["versions"].([]any) {
		if entry := entry.(map[string]any); entry["version"] == version {
			do(entry)
		}
	}
}

// withdraw removes a version and its archive.
func (p *pubRegistry) withdraw(name, version string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.packages[name]["versions"] = slices.DeleteFunc(p.packages[name]["versions"].([]any), func(entry any) bool {
		return entry.(map[string]any)["version"] == version
	})
	delete(p.archives, name+"-"+version+".tar.gz")
}

func (p *pubRegistry) set(down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = down
}

// asked returns the paths requested so far that contain part.
func (p *pubRegistry) asked(part string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(p.paths), func(path string) bool { return !strings.Contains(path, part) })
}

// pubGated returns services that serve pub packages with a minimum age of a
// week.
func pubGated(t *testing.T) (*pubRegistry, services) {
	t.Helper()
	p := newPubRegistry(t)
	s := gated(t)
	s.pub = config.Packages{URL: p.URL, Private: []string{"ours_*"}}
	return p, s
}

type pubListing struct {
	Name              string
	AdvisoriesUpdated string
	Latest            pubVersion
	Versions          []pubVersion
}

type pubVersion struct {
	Version       string
	Pubspec       map[string]any
	ArchiveURL    string `json:"archive_url"`
	ArchiveSHA256 string `json:"archive_sha256"`
	Published     time.Time
}

func (d pubListing) numbers() string {
	var out []string
	for _, v := range d.Versions {
		out = append(out, v.Version)
	}
	return strings.Join(out, " ")
}

func (l *larder) listing(t *testing.T, name string) pubListing {
	t.Helper()
	resp, body := l.get(t, "/pub/api/packages/"+name)
	var d pubListing
	if err := json.Unmarshal(body, &d); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d %.300s, %v", name, resp.StatusCode, body, err)
	}
	return d
}

func TestPubVersionsAreHeldBack(t *testing.T) {
	c := newCollector(t)
	p, s := pubGated(t)
	const pkg = "held_pkg"
	p.publish(pkg, "1.9.0", 40*day)
	p.publish(pkg, "1.10.0+9", 30*day)
	p.publish(pkg, "1.10.0+10", 30*day)
	p.publish(pkg, "1.11.0", 30*day)
	p.publish(pkg, "2.0.0-dev.1", 20*day)
	p.publish(pkg, "3.0.0", 40*day)
	p.publish(pkg, "2.0.0", day)
	p.change(pkg, "1.11.0", func(entry map[string]any) { entry["retracted"] = true })
	p.change(pkg, "3.0.0", func(entry map[string]any) { delete(entry, "published") })
	l := s.start(t, nil)

	d := l.listing(t, pkg)
	if got, want := d.numbers(), "1.9.0 1.10.0+9 1.10.0+10 1.11.0 2.0.0-dev.1"; got != want {
		t.Errorf("versions %s, want %s", got, want)
	}
	if d.Latest.Version != "1.10.0+10" {
		t.Errorf("latest is %s, want the highest that is stable and not retracted", d.Latest.Version)
	}
	if d.Name != pkg || d.AdvisoriesUpdated == "" || d.Versions[0].Pubspec["description"] != "a <b>" {
		t.Errorf("not as the registry sent it: %+v", d)
	}
	for _, v := range append(d.Versions, d.Latest) {
		sent := p.archives[pkg+"-"+v.Version+".tar.gz"]
		path, ok := strings.CutPrefix(v.ArchiveURL, l.URL+"/pub/")
		if !ok {
			t.Fatalf("%s: the archive is at %s, want it at larder", v.Version, v.ArchiveURL)
		}
		resp, body := l.get(t, "/pub/"+path)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, sent) || v.ArchiveSHA256 != fmt.Sprintf("%x", sha256.Sum256(sent)) {
			t.Errorf("%s: %d with %d bytes, checksum %s; want the archive as the registry has it", v.Version, resp.StatusCode, len(body), v.ArchiveSHA256)
		}
	}
	resp, _ := l.get(t, "/pub/api/packages/"+pkg)
	if got := resp.Header.Get("Content-Type"); got != "application/vnd.pub.v2+json" {
		t.Errorf("content type %s", got)
	}
	if again, _ := l.get(t, "/pub/api/packages/"+pkg, "If-None-Match", resp.Header.Get("ETag")); again.StatusCode != http.StatusNotModified {
		t.Errorf("the same listing again: %d, want 304", again.StatusCode)
	}
	if resp, body := l.get(t, "/pub/api/packages/"+pkg+"/advisories"); resp.StatusCode != http.StatusOK || string(body) != pubAdvisories {
		t.Errorf("advisories: %d %s", resp.StatusCode, body)
	}

	var published time.Time
	p.change(pkg, "2.0.0", func(entry map[string]any) { published, _ = time.Parse(time.RFC3339, entry["published"].(string)) })
	const tooNew = "/pub/api/archives/" + pkg + "-2.0.0.tar.gz"
	message := l.want(t, "too new", tooNew, http.StatusForbidden)
	for _, want := range []string{"pub " + pkg + " 2.0.0 was published " + published.Format(time.RFC3339), published.Add(7 * day).Format(time.RFC3339), "exceptions file"} {
		if !strings.Contains(message, want) {
			t.Errorf("%q does not say %q", message, want)
		}
	}
	// The only part of a refusal that dart shows.
	if resp, _ := l.get(t, tooNew); resp.Header.Get("WWW-Authenticate") != `Bearer realm="pub", message="`+message+`"` {
		t.Errorf("WWW-Authenticate: %s", resp.Header.Get("WWW-Authenticate"))
	}
	if message := l.want(t, "no publish time", "/pub/api/archives/"+pkg+"-3.0.0.tar.gz", http.StatusForbidden); !strings.Contains(message, "no time it was published") {
		t.Errorf("message %q", message)
	}
	l.want(t, "unknown version", "/pub/api/archives/"+pkg+"-9.9.9.tar.gz", http.StatusNotFound)
	l.want(t, "unknown package", "/pub/api/packages/nope", http.StatusNotFound)
	for _, version := range []string{"2.0.0", "3.0.0", "9.9.9"} {
		if got := p.asked(pkg + "-" + version + ".tar.gz"); len(got) != 0 {
			t.Errorf("%v was asked for upstream", got)
		}
	}
	p.publish("fresh", "1.0.0", time.Hour)
	if message := l.want(t, "nothing old enough", "/pub/api/packages/fresh", http.StatusForbidden); !strings.Contains(message, "fresh 1.0.0 was published") {
		t.Errorf("message %q", message)
	}

	s.except(t, "allow: [{protocol: pub, name: "+pkg+", version: 2.0.0, reason: CVE, approved_by: alice, expires: "+time.Now().Add(2*day).UTC().Format(time.RFC3339)+"}]\n"+
		"deny: [{protocol: pub, name: "+pkg+", version: 1.9.0, reason: 'a \"malware\" report\\'}]\n")
	l.srv.Reload(t.Context())
	if d := l.listing(t, pkg); d.Latest.Version != "2.0.0" || strings.Contains(d.numbers(), "1.9.0") {
		t.Errorf("with exceptions: latest %s, versions %s", d.Latest.Version, d.numbers())
	}
	l.want(t, "excepted", tooNew, http.StatusOK)
	// It was served and remembered before.
	l.want(t, "denied", "/pub/api/archives/"+pkg+"-1.9.0.tar.gz", http.StatusForbidden)
	if resp, _ := l.get(t, "/pub/api/archives/"+pkg+"-1.9.0.tar.gz"); !strings.HasSuffix(resp.Header.Get("WWW-Authenticate"), `a \"malware\" report\\"`) {
		t.Errorf("WWW-Authenticate: %s", resp.Header.Get("WWW-Authenticate"))
	}

	l.flush(t)
	for _, check := range []struct {
		metric string
		labels []string
	}{
		{"larder.requests", []string{"protocol", "pub", "operation", "package", "outcome", telemetry.OutcomeOK}},
		{"larder.requests", []string{"protocol", "pub", "operation", "advisories", "outcome", telemetry.OutcomeOK}},
		{"larder.requests", []string{"protocol", "pub", "operation", "archive", "outcome", telemetry.OutcomePolicyDenied}},
		{"larder.requests", []string{"protocol", "pub", "operation", "archive", "outcome", telemetry.OutcomeClientError}},
		{"larder.request.time_to_first_byte", []string{"protocol", "pub", "cache", "miss"}},
		{"larder.request.time_to_first_byte", []string{"protocol", "pub", "cache", "hit"}},
		{"larder.transfer", []string{"protocol", "pub", "direction", "from_upstream"}},
		{"larder.transfer", []string{"protocol", "pub", "direction", "to_client"}},
		{"larder.age_gate.decisions", []string{"protocol", "pub", "decision", "refuse"}},
		{"larder.age_gate.decisions", []string{"protocol", "pub", "decision", "exception"}},
		{"http.client.request.duration", []string{"upstream", "pub"}},
		{"http.server.request.duration", []string{"http.route", "/pub/api/archives/{name}-{version}.tar.gz"}},
	} {
		if c.sum(check.metric, check.labels...) == 0 {
			t.Errorf("no %s%v", check.metric, check.labels)
		}
	}
	for name, m := range c.metrics {
		if strings.Contains(m.String(), "held_pkg") {
			t.Errorf("%s has a package name: %s", name, m)
		}
	}
}

func TestPubArchiveIsCached(t *testing.T) {
	clearOTEL(t)
	p, s := pubGated(t)
	p.publish("path", "1.9.0", 30*day)
	const path = "/pub/api/archives/path-1.9.0.tar.gz"
	one, two := s.start(t, nil), s.start(t, nil)
	var pulls sync.WaitGroup
	for _, l := range []*larder{one, two, one, two} {
		pulls.Go(func() {
			if resp, body := l.get(t, path); resp.StatusCode != http.StatusOK || !bytes.Equal(body, p.archives["path-1.9.0.tar.gz"]) {
				t.Errorf("%d with %d bytes, want the archive", resp.StatusCode, len(body))
			}
		})
	}
	pulls.Wait()
	if got := p.asked(".tar.gz"); len(got) != 1 {
		t.Errorf("%d requests upstream for one archive", len(got))
	}
	// It has reached its age, so nothing upstream takes it away again.
	p.withdraw("path", "1.9.0")
	two.want(t, "withdrawn when old", path, http.StatusOK)
	p.set(true)
	two.want(t, "registry down", path, http.StatusOK)
}

// A version that is withdrawn before it is old enough is never served, also
// when larder observed only, or cannot ask the registry.
func TestPubWithdrawnVersionIsNeverServed(t *testing.T) {
	clearOTEL(t)
	p, s := pubGated(t)
	p.publish("p", "1.0.0", 30*day)
	p.publish("p", "1.0.1", 5*day)
	observing := s
	observing.ageGate.Mode = config.Observe
	const path = "/pub/api/archives/p-1.0.1.tar.gz"
	observing.start(t, nil).want(t, "observing", path, http.StatusOK)
	l := s.start(t, nil)
	l.want(t, "stored but too new", path, http.StatusForbidden)

	// The registry was last asked three days ago, and is down since.
	p.set(true)
	s.set(t, 3*day)
	if _, err := s.pool(t).Exec(t.Context(), "UPDATE tag_checks SET checked_at = checked_at - interval '3 days'"); err != nil {
		t.Fatal(err)
	}
	if message := l.want(t, "not confirmed", path, http.StatusForbidden); !strings.Contains(message, "has not confirmed it") {
		t.Errorf("message %q", message)
	}
	if resp, _ := l.get(t, "/pub/api/packages/p"); resp.Header.Get("Warning") == "" {
		t.Error("a listing the registry did not confirm has no Warning header")
	}
	if d := l.listing(t, "p"); d.numbers() != "1.0.0" || d.Latest.Version != "1.0.0" {
		t.Errorf("stale listing: versions %s, latest %s", d.numbers(), d.Latest.Version)
	}

	p.withdraw("p", "1.0.1")
	p.set(false)
	s.endLeases(t)
	l.want(t, "withdrawn", path, http.StatusNotFound)
}

func TestPubNamesAndAccess(t *testing.T) {
	clearOTEL(t)
	p, s := pubGated(t)
	p.publish("ours_app", "1.0.0", 30*day)
	p.publish("path", "1.9.0", 30*day)
	l := s.start(t, nil)
	for _, path := range []string{"packages/ours_app", "packages/OURS_app", "packages/ours_nothing", "packages/ours_app/advisories", "archives/ours_app-1.0.0.tar.gz"} {
		l.want(t, "private", "/pub/api/"+path, http.StatusNotFound)
	}
	secret, _ := s.create(t, "narrow", auth.Access{Read: []string{"pub/path"}}, time.Hour)
	for path, status := range map[string]int{
		"packages/path": 200, "packages/path/advisories": 200, "archives/path-1.9.0.tar.gz": 200,
		"packages/other": 403, "packages/other/advisories": 403, "archives/other-1.0.0.tar.gz": 403,
	} {
		resp, _ := l.get(t, "/pub/api/"+path, "Authorization", "Bearer "+secret)
		if resp.StatusCode != status {
			t.Errorf("%s with access to one name: %d, want %d", path, resp.StatusCode, status)
		}
		if got := resp.Header.Get("WWW-Authenticate"); (status == 403) != strings.Contains(got, "does not give access") {
			t.Errorf("%s: WWW-Authenticate: %s", path, got)
		}
		// dart deletes a token that gets this answer.
		resp, _ = l.get(t, "/pub/api/"+path, "Authorization", "")
		if want := `Bearer realm="pub", message="log in with a larder token: dart pub token add ` + l.URL + `/pub"`; resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != want {
			t.Errorf("%s without a login: %d, %s", path, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}
	for _, tt := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/pub/api/packages/versions/new", 404},
		{"POST", "/pub/api/packages/versions/newUpload", 405},
		{"GET", "/pub/api/packages/a%2f%2e%2e%2fb", 404},
		{"GET", "/pub/api/packages/a%3fx=1", 404},
		{"GET", "/pub/api/archives/path.tar.gz", 404},
		{"GET", "/pub/api/archives/path-latest.tar.gz", 404},
		{"GET", "/pub/api/packages/" + strings.Repeat("a", 65), 404},
		{"GET", "/pub/", 404},
	} {
		if resp, body := l.do(t, tt.method, tt.path); resp.StatusCode != tt.status {
			t.Errorf("%s %s: %d %s, want %d", tt.method, tt.path, resp.StatusCode, body, tt.status)
		}
	}
	if got := slices.DeleteFunc(p.asked(""), func(path string) bool { return strings.Contains(path, "path") }); len(got) != 0 {
		t.Errorf("the registry was asked for %v", got)
	}
	s.pub = config.Packages{}
	if resp, body := s.start(t, nil).get(t, "/pub/api/packages/path"); resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "pub.url") {
		t.Errorf("without pub.url: %d %s", resp.StatusCode, body)
	}
}

func TestPubBadUpstreamContentIsNotServed(t *testing.T) {
	c := newCollector(t)
	p, s := pubGated(t)
	for _, name := range []string{"changed", "bare", "other", "empty", "broken"} {
		p.publish(name, "1.0.0", 30*day)
	}
	p.withdraw("empty", "1.0.0")
	p.change("bare", "1.0.0", func(entry map[string]any) { delete(entry, "archive_sha256") })
	p.mu.Lock()
	p.archives["changed-1.0.0.tar.gz"] = []byte("something else")
	p.packages["swapped"] = p.packages["other"]
	p.packages["broken"]["versions"] = "none"
	p.mu.Unlock()
	l := s.start(t, nil)
	for path, status := range map[string]int{
		"archives/changed-1.0.0.tar.gz": 502, "archives/bare-1.0.0.tar.gz": 502, "packages/swapped": 502, "packages/broken": 502, "packages/empty": 404,
	} {
		if resp, body := l.get(t, "/pub/api/"+path); resp.StatusCode != status {
			t.Errorf("%s: %d %s, want %d", path, resp.StatusCode, body, status)
		}
	}
	l.flush(t)
	if got := c.sum("larder.integrity.failures", "source", "upstream"); got != 1 {
		t.Errorf("%v integrity failures, want 1", got)
	}
	if c.sum("larder.requests", "protocol", "pub", "outcome", telemetry.OutcomeUpstreamError, "upstream", "pub") == 0 {
		t.Error("no upstream error was counted")
	}
}

// dart is the real client with a home of its own.
type dart struct {
	t       *testing.T
	project string
	env     []string
	// command starts dart.
	command []string
}

// newDart returns a client that has a token for l, given the way
// docs/configuration.md says.
func newDart(t *testing.T, l *larder, certificate string) *dart {
	t.Helper()
	d := &dart{t: t, project: t.TempDir(), command: []string{"dart"}}
	home := t.TempDir()
	d.env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "PUB_CACHE=" + filepath.Join(home, "cache"), "PUB_HOSTED_URL=" + l.URL + "/pub", "LARDER_TOKEN=" + l.token,
		"DART_SUPPRESS_ANALYTICS=true", "FLUTTER_SUPPRESS_ANALYTICS=true", "PUB_MAX_HTTP_RETRIES=1", "CI=true",
	}
	if certificate != "" {
		d.command = trusting(t, certificate)
	}
	d.pub("token", "add", l.URL+"/pub", "--env-var", "LARDER_TOKEN")
	return d
}

// trusting returns a command that is dart with one more certificate authority.
// dart itself has no such option.
func trusting(t *testing.T, certificate string) []string {
	t.Helper()
	path, err := exec.LookPath("dart")
	if err == nil {
		path, err = filepath.EvalSymlinks(path)
	}
	if err != nil {
		t.Fatal(err)
	}
	// Flutter has a script in front of its SDK.
	for _, bin := range []string{filepath.Dir(path), filepath.Join(filepath.Dir(path), "cache", "dart-sdk", "bin")} {
		runtime, program := filepath.Join(bin, "dartaotruntime"), filepath.Join(bin, "snapshots", "dartdev_aot.dart.snapshot")
		if _, err := os.Stat(program); err == nil {
			return []string{runtime, "--root-certs-file=" + certificate, program}
		}
	}
	t.Fatalf("no Dart SDK next to %s", path)
	return nil
}

// pub runs dart pub.
func (d *dart) pub(args ...string) string {
	d.t.Helper()
	return d.ok(d.command[0], slices.Concat(d.command[1:], []string{"pub"}, args)...)
}

// fails runs a dart pub command that must fail and say something. It cannot
// use the exit code, which is lost with the command of trusting.
func (d *dart) fails(says string, args ...string) {
	d.t.Helper()
	pubspec := d.read("pubspec.yaml")
	if out := d.pub(args...); !strings.Contains(out, says) || d.read("pubspec.yaml") != pubspec {
		d.t.Errorf("dart pub %v:\n%s\nwant it to fail and say %q", args, out, says)
	}
}

func (d *dart) run(name string, args ...string) (string, error) {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(d.t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env = d.project, d.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (d *dart) ok(name string, args ...string) string {
	d.t.Helper()
	out, err := d.run(name, args...)
	if err != nil {
		d.t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return out
}

func (d *dart) write(file, text string) {
	d.t.Helper()
	if err := os.WriteFile(filepath.Join(d.project, file), []byte(text), 0o600); err != nil {
		d.t.Fatal(err)
	}
}

func (d *dart) read(file string) string {
	d.t.Helper()
	raw, err := os.ReadFile(filepath.Join(d.project, file))
	if err != nil {
		d.t.Fatal(err)
	}
	return string(raw)
}

// useLarder is the step docs/configuration.md gives for CI jobs.
func (d *dart) useLarder() {
	d.t.Helper()
	d.ok("sh", "-c", `sed -i.orig "s|\"https://pub.dev\"|\"$PUB_HOSTED_URL\"|" pubspec.lock`)
}

func needDart(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("dart"); err != nil {
		if os.Getenv("LARDER_TEST_DART") != "" {
			t.Fatal("dart is not on PATH")
		}
		t.Skip("dart is not on PATH; install the Dart SDK to run this test")
	}
}

func TestDartUsesLarder(t *testing.T) {
	needDart(t)
	clearOTEL(t)
	p, s := pubGated(t)
	p.publish("left", "1.2.0", 40*day)
	p.publish("left", "1.3.0", 30*day)
	p.publish("left", "1.4.0", day)
	p.publish("right", "1.0.0+2", 30*day, "left", "^1.0.0")
	p.publish("fresh", "1.0.0", day)

	// Over TLS, as dart sends no token without it.
	plain := s.start(t, nil)
	l := &larder{services: s, srv: plain.srv, logs: plain.logs, Server: httptest.NewTLSServer(plain.srv)}
	t.Cleanup(l.Close)
	certificate := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	d := newDart(t, l, certificate)
	const pubspec = "name: app\nenvironment: {sdk: ^3.0.0}\n"
	d.write("pubspec.yaml", pubspec)
	d.pub("add", "right", "left")
	lock := d.read("pubspec.lock")
	for _, want := range []string{`version: "1.3.0"`, `version: "1.0.0+2"`, l.URL + "/pub"} {
		if !strings.Contains(lock, want) {
			t.Errorf("the lockfile has no %s:\n%s", want, lock)
		}
	}

	// A lockfile made without larder, as it is committed.
	committed := strings.ReplaceAll(lock, l.URL+"/pub/", "https://pub.dev")
	d.write("pubspec.lock", committed)
	d.useLarder()
	fresh := newDart(t, l, certificate)
	fresh.write("pubspec.yaml", d.read("pubspec.yaml"))
	fresh.write("pubspec.lock", d.read("pubspec.lock"))
	before := strings.Count(l.logs.String(), `"route":"/pub/api/archives/{name}-{version}.tar.gz","status":200`)
	if out := fresh.pub("get", "--enforce-lockfile"); !strings.Contains(out, "Got dependencies") {
		t.Errorf("pub get --enforce-lockfile:\n%s", out)
	}
	if got := strings.Count(l.logs.String(), `"route":"/pub/api/archives/{name}-{version}.tar.gz","status":200`) - before; got != 2 {
		t.Errorf("the lockfile's %d archives came through larder, want 2", got)
	}
	// Its installed files name where they are from.
	if got := fresh.read(".dart_tool/package_config.json"); !strings.Contains(got, "left-1.3.0") {
		t.Errorf("installed: %s", got)
	}
	if got := d.read("pubspec.lock.orig"); got != committed {
		t.Errorf("the step did not keep the lockfile:\n%s", got)
	}

	// dart decides from the listing, which does not have the version.
	d.fails("doesn't match any versions", "add", "left:1.4.0")
	d.fails("larder: pub fresh 1.0.0 was published", "add", "fresh")
	if t.Failed() {
		t.Log(l.logs)
	}
}

// TestPubProject installs what a real project's lockfile names from pub.dev
// through larder. make test/pub PROJECT=<directory> runs it.
func TestPubProject(t *testing.T) {
	project := os.Getenv("LARDER_TEST_PUB_PROJECT")
	if project == "" {
		t.Skip("set LARDER_TEST_PUB_PROJECT to a directory with a pubspec.lock")
	}
	clearOTEL(t)
	s := gated(t)
	s.pub = config.Packages{URL: "https://pub.dev"}
	l := s.start(t, nil)
	d := newDart(t, l, "")
	d.project = project
	committed := d.read("pubspec.lock")
	if !strings.Contains(committed, `"https://pub.dev"`) {
		t.Fatal("the lockfile does not name pub.dev")
	}
	t.Cleanup(func() {
		d.write("pubspec.lock", committed)
		_ = os.Remove(filepath.Join(project, "pubspec.lock.orig"))
	})
	d.useLarder()
	tool := "dart"
	if strings.Contains(committed, "sdk: flutter") || strings.Contains(committed, "\n  flutter:") {
		tool = "flutter"
	}
	out, err := d.run(tool, "pub", "get", "--enforce-lockfile")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	served := map[string]bool{}
	for line := range strings.SplitSeq(l.logs.String(), "\n") {
		var entry struct{ Route, Outcome, Name, Reference string }
		if json.Unmarshal([]byte(line), &entry) == nil && strings.Contains(entry.Route, "archives") && entry.Outcome == telemetry.OutcomeOK {
			served[entry.Name+" "+entry.Reference] = true
		}
	}
	want := strings.Count(committed, "source: hosted")
	t.Logf("%d of %d archives came through larder\n%s", len(slices.Collect(maps.Keys(served))), want, out)
	if len(served) < want {
		t.Errorf("%d archives came through larder, want %d", len(served), want)
	}
}

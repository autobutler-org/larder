package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
)

const shortFormat = "application/vnd.npm.install-v1+json"

// npmRegistry is an in-process npm registry. Like the real one it names
// tarballs at registry.npmjs.org, whatever address it was asked at.
type npmRegistry struct {
	*httptest.Server
	mu       sync.Mutex
	packages map[string]map[string]any
	tarballs map[string][]byte
	paths    []string
	down     bool
}

func newNPMRegistry(t *testing.T) *npmRegistry {
	t.Helper()
	n := &npmRegistry{packages: map[string]map[string]any{}, tarballs: map[string][]byte{}}
	n.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.paths = append(n.paths, r.URL.Path)
		path := strings.TrimPrefix(r.URL.Path, "/")
		switch {
		case n.down:
			w.WriteHeader(http.StatusInternalServerError)
		case n.tarballs[path] != nil:
			_, _ = w.Write(n.tarballs[path])
		case n.packages[path] != nil && r.Header.Get("Accept-Encoding") == "gzip":
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_ = json.NewEncoder(z).Encode(n.packages[path])
			_ = z.Close()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(n.Close)
	return n
}

// publish adds a version, published some time ago, and points latest at it.
// extra goes into its manifest.
func (n *npmRegistry) publish(name, version string, ago time.Duration, extra ...any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	manifest := map[string]any{"name": name, "version": version, "_npmUser": map[string]any{"name": "a <b>"}}
	for i := 0; i < len(extra); i += 2 {
		manifest[extra[i].(string)] = extra[i+1]
	}
	packed, _ := json.Marshal(manifest)
	var tgz bytes.Buffer
	z := gzip.NewWriter(&tgz)
	files := tar.NewWriter(z)
	_ = files.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(packed))})
	_, _ = files.Write(packed)
	_, _ = files.Close(), z.Close()
	sum := sha512.Sum512(tgz.Bytes())
	path := name + "/-/" + name[strings.Index(name, "/")+1:] + "-" + version + ".tgz"
	manifest["dist"] = map[string]any{
		"tarball": "https://registry.npmjs.org/" + path, "integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]),
		"signatures": []any{map[string]any{"keyid": "SHA256:x", "sig": "MEYC+/&<" + version}},
	}
	if n.packages[name] == nil {
		n.packages[name] = map[string]any{
			"name": name, "readme": "hello", "versions": map[string]any{}, "dist-tags": map[string]any{},
			"time": map[string]any{"modified": "2026-01-01T00:00:00.000Z"},
		}
	}
	p := n.packages[name]
	p["versions"].(map[string]any)[version] = manifest
	p["dist-tags"].(map[string]any)["latest"] = version
	p["time"].(map[string]any)[version] = time.Now().Add(-ago).UTC().Format("2006-01-02T15:04:05.000Z")
	n.tarballs[path] = tgz.Bytes()
}

// change runs do on a package while nobody reads it.
func (n *npmRegistry) change(name string, do func(versions, tags, times map[string]any)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.packages[name]
	do(p["versions"].(map[string]any), p["dist-tags"].(map[string]any), p["time"].(map[string]any))
}

// withdraw removes a version and its tarball.
func (n *npmRegistry) withdraw(name, version string) {
	n.change(name, func(versions, _, times map[string]any) {
		delete(versions, version)
		delete(times, version)
	})
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.tarballs, name+"/-/"+name+"-"+version+".tgz")
}

func (n *npmRegistry) set(down bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.down = down
}

// asked returns the paths requested so far that contain part.
func (n *npmRegistry) asked(part string) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(n.paths), func(path string) bool { return !strings.Contains(path, part) })
}

// npmGated returns services that serve packages with a minimum age of a week.
func npmGated(t *testing.T) (*npmRegistry, services) {
	t.Helper()
	n := newNPMRegistry(t)
	s := gated(t)
	s.npm = config.Packages{URL: n.URL, Private: []string{"@ours/*"}}
	return n, s
}

type packageDocument struct {
	Name     string                    `json:"name"`
	Readme   string                    `json:"readme"`
	Versions map[string]map[string]any `json:"versions"`
	Tags     map[string]string         `json:"dist-tags"`
	Time     map[string]string         `json:"time"`
}

func (l *larder) document(t *testing.T, name, accept string) packageDocument {
	t.Helper()
	resp, body := l.get(t, "/npm/"+name, "Accept", accept)
	var d packageDocument
	if err := json.Unmarshal(body, &d); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d %.300s, %v", name, resp.StatusCode, body, err)
	}
	return d
}

func TestNPMVersionsAreHeldBack(t *testing.T) {
	c := newCollector(t)
	n, s := npmGated(t)
	const pkg = "@scope/pkg"
	n.publish(pkg, "1.9.0", 40*day)
	n.publish(pkg, "1.10.0", 30*day, "scripts", map[string]any{"postinstall": "x"})
	n.publish(pkg, "2.0.0-rc.1", 20*day)
	n.publish(pkg, "3.0.0", 40*day)
	n.publish(pkg, "2.0.0", day)
	n.change(pkg, func(_, tags, times map[string]any) {
		tags["next"], tags["rc"] = "2.0.0", "2.0.0-rc.1"
		delete(times, "3.0.0") // the registry does not say when
	})
	l := s.start(t, nil)

	for _, accept := range []string{"application/json", shortFormat + "; q=1.0, application/json; q=0.8, */*"} {
		d := l.document(t, "@scope%2fpkg", accept)
		if len(d.Versions) != 3 || d.Versions["2.0.0"] != nil || d.Versions["3.0.0"] != nil {
			t.Errorf("%s: versions %v", accept, d.Versions)
		}
		if want := map[string]string{"latest": "1.10.0", "rc": "2.0.0-rc.1"}; !reflect.DeepEqual(d.Tags, want) {
			t.Errorf("%s: tags %v, want %v", accept, d.Tags, want)
		}
		if d.Time["2.0.0"] != "" {
			t.Errorf("%s: a refused version is still in time", accept)
		}
		n.change(pkg, func(versions, _, _ map[string]any) {
			for version, got := range d.Versions {
				if want := versions[version].(map[string]any)["dist"]; !reflect.DeepEqual(got["dist"], want) {
					t.Errorf("%s %s: dist %v, want %v", accept, version, got["dist"], want)
				}
			}
		})
		short := strings.HasPrefix(accept, shortFormat)
		if got := d.Versions["1.10.0"]; (got["_npmUser"] == nil) != short || (d.Readme == "") != short || short && got["hasInstallScript"] != true {
			t.Errorf("%s: not that format: %v", accept, got)
		}
	}
	resp, _ := l.get(t, "/npm/"+pkg, "Accept", shortFormat)
	if resp.Header.Get("Content-Type") != shortFormat || resp.Header.Get("Vary") != "Accept" {
		t.Errorf("headers %v", resp.Header)
	}
	if again, _ := l.get(t, "/npm/"+pkg, "Accept", shortFormat, "If-None-Match", resp.Header.Get("ETag")); again.StatusCode != http.StatusNotModified {
		t.Errorf("the same document again: %d, want 304", again.StatusCode)
	}

	if _, body := l.get(t, "/npm/-/package/@scope%2fpkg/dist-tags"); string(body) != `{"latest":"1.10.0","rc":"2.0.0-rc.1"}`+"\n" {
		t.Errorf("tags %s", body)
	}
	for path, version := range map[string]string{"/latest": "1.10.0", "/rc": "2.0.0-rc.1", "/1.9.0": "1.9.0"} {
		var got struct{ Version string }
		if _, body := l.get(t, "/npm/"+pkg+path); json.Unmarshal(body, &got) != nil || got.Version != version {
			t.Errorf("%s is %s, want %s", path, body, version)
		}
	}
	n.mu.Lock()
	published, _ := time.Parse(time.RFC3339, n.packages[pkg]["time"].(map[string]any)["2.0.0"].(string))
	n.mu.Unlock()
	for _, path := range []string{"/2.0.0", "/next", "/-/pkg-2.0.0.tgz"} {
		message := l.want(t, "too new", "/npm/"+pkg+path, http.StatusForbidden)
		for _, want := range []string{"npm " + pkg + " 2.0.0 was published " + published.Format(time.RFC3339), published.Add(7 * day).Format(time.RFC3339), "exceptions file"} {
			if !strings.Contains(message, want) {
				t.Errorf("%s: %q does not say %q", path, message, want)
			}
		}
	}
	for _, path := range []string{"/3.0.0", "/-/pkg-3.0.0.tgz"} {
		if message := l.want(t, "no publish time", "/npm/"+pkg+path, http.StatusForbidden); !strings.Contains(message, "no time it was published") {
			t.Errorf("%s: %q", path, message)
		}
	}
	l.want(t, "allowed", "/npm/"+pkg+"/-/pkg-1.10.0.tgz", http.StatusOK)
	l.want(t, "unknown version", "/npm/"+pkg+"/9.9.9", http.StatusNotFound)
	l.want(t, "unknown file", "/npm/"+pkg+"/-/pkg-9.9.9.tgz", http.StatusNotFound)
	l.want(t, "unknown package", "/npm/nope", http.StatusNotFound)
	if got := n.asked("/-/"); len(got) != 1 {
		t.Errorf("tarballs %v were asked for upstream, want only the allowed one", got)
	}

	n.publish("fresh", "1.0.0", time.Hour)
	if message := l.want(t, "nothing old enough", "/npm/fresh", http.StatusForbidden); !strings.Contains(message, "fresh 1.0.0 was published") {
		t.Errorf("message %q", message)
	}

	s.except(t, "allow: [{protocol: npm, name: '"+pkg+"', version: 2.0.0, reason: CVE, approved_by: alice, expires: "+time.Now().Add(2*day).UTC().Format(time.RFC3339)+"}]\n"+
		"deny: [{protocol: npm, name: '"+pkg+"', version: 1.10.0, reason: malware report}]\n")
	l.srv.Reload(t.Context())
	if d := l.document(t, pkg, shortFormat); d.Tags["latest"] != "2.0.0" || d.Versions["1.10.0"] != nil {
		t.Errorf("with exceptions: tags %v, versions %v", d.Tags, d.Versions)
	}
	l.want(t, "excepted", "/npm/"+pkg+"/-/pkg-2.0.0.tgz", http.StatusOK)
	// It was served and remembered before.
	if message := l.want(t, "denied", "/npm/"+pkg+"/-/pkg-1.10.0.tgz", http.StatusForbidden); !strings.Contains(message, "malware report") {
		t.Errorf("message %q", message)
	}
	s.set(t, 3*day)
	l.want(t, "exception over", "/npm/"+pkg+"/-/pkg-2.0.0.tgz", http.StatusForbidden)

	l.flush(t)
	for _, check := range []struct {
		metric string
		labels []string
	}{
		{"larder.requests", []string{"protocol", "npm", "operation", "package", "outcome", telemetry.OutcomeOK}},
		{"larder.requests", []string{"protocol", "npm", "operation", "tarball", "outcome", telemetry.OutcomePolicyDenied}},
		{"larder.requests", []string{"protocol", "npm", "operation", "version", "outcome", telemetry.OutcomeClientError}},
		{"larder.request.time_to_first_byte", []string{"protocol", "npm", "cache", "miss"}},
		{"larder.transfer", []string{"protocol", "npm", "direction", "from_upstream"}},
		{"larder.transfer", []string{"protocol", "npm", "direction", "to_client"}},
		{"larder.age_gate.decisions", []string{"protocol", "npm", "decision", "refuse"}},
		{"larder.age_gate.decisions", []string{"protocol", "npm", "decision", "exception"}},
		{"http.server.request.duration", []string{"http.route", "/npm/{name}"}},
	} {
		if c.sum(check.metric, check.labels...) == 0 {
			t.Errorf("no %s%v", check.metric, check.labels)
		}
	}
	for name, m := range c.metrics {
		if text := m.String(); strings.Contains(text, "scope") && strings.Contains(text, "pkg") || strings.Contains(text, "fresh") {
			t.Errorf("%s has a package name: %s", name, text)
		}
	}
}

func TestNPMTarballIsCached(t *testing.T) {
	clearOTEL(t)
	n, s := npmGated(t)
	n.publish("left-pad", "1.3.0", 30*day)
	const path = "/npm/left-pad/-/left-pad-1.3.0.tgz"
	one, two := s.start(t, nil), s.start(t, nil)
	var pulls sync.WaitGroup
	for _, l := range []*larder{one, two, one, two} {
		pulls.Go(func() {
			if resp, body := l.get(t, path); resp.StatusCode != http.StatusOK || !bytes.Equal(body, n.tarballs["left-pad/-/left-pad-1.3.0.tgz"]) {
				t.Errorf("%d with %d bytes, want the tarball", resp.StatusCode, len(body))
			}
		})
	}
	pulls.Wait()
	if got := n.asked(".tgz"); len(got) != 1 {
		t.Errorf("%d requests upstream for one tarball", len(got))
	}
	// Some npm commands ask at the root, which serves nothing else.
	one.want(t, "at the root", strings.TrimPrefix(path, "/npm"), http.StatusOK)
	one.want(t, "document at the root", "/left-pad", http.StatusNotFound)

	// It has reached its age, so nothing upstream takes it away again.
	n.withdraw("left-pad", "1.3.0")
	two.want(t, "withdrawn when old", path, http.StatusOK)
	n.set(true)
	two.want(t, "registry down", path, http.StatusOK)
}

// A version that is withdrawn before it is old enough is never served, also
// when larder allowed it early, observed only, or cannot ask the registry.
func TestNPMWithdrawnVersionIsNeverServed(t *testing.T) {
	clearOTEL(t)
	n, s := npmGated(t)
	n.publish("p", "1.0.0", 30*day)
	n.publish("p", "1.0.1", 5*day)
	observing := s
	observing.ageGate.Mode = config.Observe
	const path = "/npm/p/-/p-1.0.1.tgz"
	observing.start(t, nil).want(t, "observing", path, http.StatusOK)
	l := s.start(t, nil)
	l.want(t, "stored but too new", path, http.StatusForbidden)

	// The registry was last asked three days ago, and is down since.
	n.set(true)
	s.set(t, 3*day)
	if _, err := s.pool(t).Exec(t.Context(), "UPDATE tag_checks SET checked_at = checked_at - interval '3 days'"); err != nil {
		t.Fatal(err)
	}
	if message := l.want(t, "not confirmed", path, http.StatusForbidden); !strings.Contains(message, "has not confirmed it") {
		t.Errorf("message %q", message)
	}
	if resp, _ := l.get(t, "/npm/p"); resp.Header.Get("Warning") == "" {
		t.Error("a document the registry did not confirm has no Warning header")
	}
	if d := l.document(t, "p", shortFormat); len(d.Versions) != 1 || d.Tags["latest"] != "1.0.0" {
		t.Errorf("stale document: versions %v, tags %v", d.Versions, d.Tags)
	}

	n.withdraw("p", "1.0.1")
	n.set(false)
	s.endLeases(t)
	l.want(t, "withdrawn", path, http.StatusNotFound)
	l.want(t, "withdrawn", "/npm/p/1.0.1", http.StatusNotFound)
}

func TestNPMPrivateNamesStayHere(t *testing.T) {
	clearOTEL(t)
	n, s := npmGated(t)
	n.publish("@ours/app", "1.0.0", 30*day)
	l := s.start(t, nil)
	for _, path := range []string{"@ours%2fapp", "@ours/app", "@OURS/app", "@ours/app/1.0.0", "@ours/nothing", "@ours/app/-/app-1.0.0.tgz", "-/package/@ours%2fapp/dist-tags"} {
		l.want(t, "private", "/npm/"+path, http.StatusNotFound)
	}
	l.want(t, "private, at the root", "/@ours/app/-/app-1.0.0.tgz", http.StatusNotFound)

	secret, _ := s.create(t, "narrow", auth.Access{Read: []string{"npm/@scope/", "npm/left-pad"}}, time.Hour)
	n.publish("left-pad", "1.3.0", 30*day)
	for path, status := range map[string]int{"/npm/left-pad": 200, "/npm/other": 403, "/npm/other/-/other-1.0.0.tgz": 403, "/npm/@scope/x": 404, "/v2/a.io/r/manifests/latest": 403} {
		if resp, _ := l.get(t, path, "Authorization", "Bearer "+secret); resp.StatusCode != status {
			t.Errorf("%s with access to other names: %d, want %d", path, resp.StatusCode, status)
		}
	}
	for _, path := range []string{"/npm/left-pad", "/left-pad/-/left-pad-1.3.0.tgz"} {
		if resp, _ := l.get(t, path, "Authorization", ""); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s without a login: %d", path, resp.StatusCode)
		}
	}
	if got := slices.Concat(n.asked("ours"), n.asked("OURS"), n.asked("other")); len(got) != 0 {
		t.Errorf("the registry was asked for %v", got)
	}
}

func TestNPMRequestErrors(t *testing.T) {
	clearOTEL(t)
	n, s := npmGated(t)
	l := s.start(t, nil)
	for _, tt := range []struct {
		name, method, path string
		status             int
		says               string
	}{
		{"publish", "PUT", "/npm/left-pad", 405, "does not accept npm packages"},
		{"unpublish", "DELETE", "/npm/left-pad/-rev/1", 405, "does not accept npm packages"},
		{"login", "PUT", "/npm/-/user/org.couchdb.user:x", 405, "larder token create"},
		{"web login", "POST", "/npm/-/v1/login", 405, "larder token create"},
		{"audit", "POST", "/npm/-/npm/v1/security/advisories/bulk", 404, "no audit data"},
		{"search", "GET", "/npm/-/v1/search", 404, "does not serve this path"},
		{"traversal", "GET", "/npm/a%2f%2e%2e%2fb", 404, ""},
		{"encoded query", "GET", "/npm/a%3fwrite=true", 404, "does not serve this path"},
		{"long name", "GET", "/npm/" + strings.Repeat("a", 215), 400, "214"},
		{"ping", "GET", "/npm/-/ping", 200, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := l.do(t, tt.method, tt.path)
			var answer struct{ Error string }
			_ = json.Unmarshal(body, &answer)
			if resp.StatusCode != tt.status || !strings.Contains(answer.Error, tt.says) {
				t.Errorf("%d %s, want %d saying %q", resp.StatusCode, body, tt.status, tt.says)
			}
		})
	}
	if got := n.asked(""); len(got) > 1 {
		t.Errorf("the registry was asked for %v", got)
	}
	s.npm = config.Packages{}
	if resp, body := s.start(t, nil).get(t, "/npm/left-pad"); resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "npm.url") {
		t.Errorf("without npm.url: %d %s", resp.StatusCode, body)
	}
}

func TestNPMBadUpstreamContentIsNotServed(t *testing.T) {
	c := newCollector(t)
	n, s := npmGated(t)
	n.publish("p", "1.0.0", 30*day)
	n.publish("other", "1.0.0", 30*day)
	n.publish("bare", "1.0.0", 30*day)
	n.publish("old", "1.0.0", 30*day)
	n.publish("gone", "1.0.0", 30*day)
	n.mu.Lock()
	n.tarballs["p/-/p-1.0.0.tgz"] = []byte("something else")
	n.packages["swapped"] = n.packages["other"]
	delete(n.packages["gone"], "versions")
	n.packages["gone"]["time"] = map[string]any{"unpublished": map[string]any{"time": "2026-01-01T00:00:00Z"}}
	n.mu.Unlock()
	n.change("bare", func(versions, _, _ map[string]any) {
		dist := versions["1.0.0"].(map[string]any)["dist"].(map[string]any)
		delete(dist, "integrity")
		// Not what the registry says, only what a publisher can add.
		versions["1.0.0"].(map[string]any)["Dist"] = map[string]any{"integrity": "sha512-x"}
	})
	n.change("old", func(versions, _, _ map[string]any) {
		dist := versions["1.0.0"].(map[string]any)["dist"].(map[string]any)
		delete(dist, "integrity")
		dist["shasum"] = "da39a3ee5e6b4b0d3255bfef95601890afd80709" // of nothing
	})
	l := s.start(t, nil)
	for path, status := range map[string]int{"p/-/p-1.0.0.tgz": 502, "swapped": 502, "bare/-/bare-1.0.0.tgz": 502, "old/-/old-1.0.0.tgz": 502, "gone": 404} {
		l.want(t, "bad content", "/npm/"+path, status)
	}
	if left := l.names(t, "writing"); len(left) != 0 {
		t.Errorf("rows %v are left", left)
	}
	l.flush(t)
	if got := c.sum("larder.integrity.failures", "source", "upstream"); got != 2 {
		t.Errorf("%v integrity failures, want 2", got)
	}
}

// TestNPMClient installs packages through larder with the npm CLI.
func TestNPMClient(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm is not on PATH; install Node.js to run this test")
	}
	clearOTEL(t)
	n, s := npmGated(t)
	n.publish("left-pad", "1.2.0", 40*day)
	n.publish("left-pad", "1.3.0", 30*day)
	n.publish("left-pad", "1.4.0", day)
	n.publish("@scope/pkg", "1.0.0", 30*day, "dependencies", map[string]any{"left-pad": "^1.0.0"})
	l := s.start(t, nil)
	project, home := t.TempDir(), t.TempDir()
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		// Every run starts with an empty cache of its own.
		cmd := exec.CommandContext(ctx, npm, append(args, "--cache="+t.TempDir(), "--fetch-retries=0")...)
		cmd.Dir = project
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "NPM_CONFIG_USERCONFIG=" + filepath.Join(home, ".npmrc")}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	ok := func(args ...string) string {
		t.Helper()
		out, err := run(args...)
		if err != nil {
			t.Fatalf("npm %v: %v\n%s\n%s", args, err, out, l.logs)
		}
		return out
	}
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".npmrc"), fmt.Sprintf("registry=%s/npm/\n//%s/npm/:_authToken=%s\n", l.URL, strings.TrimPrefix(l.URL, "http://"), l.token))
	write(filepath.Join(project, "package.json"), `{"name":"app","version":"1.0.0"}`)

	ok("install", "@scope/pkg", "left-pad")
	lockfile := filepath.Join(project, "package-lock.json")
	raw, err := os.ReadFile(lockfile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"`, `"https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the lockfile does not name %s:\n%s", want, raw)
		}
	}
	if strings.Contains(string(raw), strings.TrimPrefix(l.URL, "http://")) {
		t.Errorf("the lockfile names larder:\n%s", raw)
	}

	before := strings.Count(l.logs.String(), `"route":"/npm/{name}/-/{file}","status":200`)
	ok("ci")
	if got := strings.Count(l.logs.String(), `"route":"/npm/{name}/-/{file}","status":200`) - before; got != 2 {
		t.Errorf("npm ci fetched %d tarballs through larder, want 2", got)
	}
	ok("pack", "left-pad@1.3.0")

	if out, err := run("install", "left-pad@1.4.0"); err == nil {
		t.Errorf("npm installed a version that is too new:\n%s", out)
	}
	// A lockfile someone made without larder.
	n.mu.Lock()
	integrity := func(version string) string {
		return n.packages["left-pad"]["versions"].(map[string]any)[version].(map[string]any)["dist"].(map[string]any)["integrity"].(string)
	}
	pinned := strings.NewReplacer("left-pad-1.3.0.tgz", "left-pad-1.4.0.tgz", integrity("1.3.0"), integrity("1.4.0")).Replace(string(raw))
	n.mu.Unlock()
	at := strings.Index(pinned, `"node_modules/left-pad"`)
	write(lockfile, pinned[:at]+strings.Replace(pinned[at:], `"version": "1.3.0"`, `"version": "1.4.0"`, 1))
	out, err := run("ci")
	if err == nil || !strings.Contains(out, "403") || !strings.Contains(out, "npm left-pad 1.4.0 was published") || !strings.Contains(out, "add it to the exceptions file") {
		t.Errorf("npm ci with a version that is too new: %v\n%s", err, out)
	}
}

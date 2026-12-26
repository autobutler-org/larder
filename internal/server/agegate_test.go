package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/replica"
	"github.com/autobutler-org/larder/internal/telemetry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
)

const (
	day  = 24 * time.Hour
	week = config.Duration(7 * day)
)

// gated returns services whose servers enforce a minimum age of a week, and
// whose database has a clock that set moves.
func gated(t *testing.T) services {
	t.Helper()
	s := newServices(t)
	s.ageGate = config.AgeGate{Mode: config.Enforce, MinAge: week, ExceptionsFile: filepath.Join(t.TempDir(), "exceptions.yaml")}
	s.except(t, "")
	u, err := url.Parse(s.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	// Named before pg_catalog, the test's schema decides what now() is.
	query := u.Query()
	query.Set("search_path", query.Get("search_path")+",pg_catalog")
	u.RawQuery = query.Encode()
	s.databaseURL = u.String()
	s.set(t, 0)
	return s
}

// set moves the database's clock to offset from the real time.
func (s services) set(t *testing.T, offset time.Duration) {
	t.Helper()
	if _, err := s.pool(t).Exec(t.Context(), fmt.Sprintf(
		`CREATE OR REPLACE FUNCTION now() RETURNS timestamptz LANGUAGE sql STABLE AS 'SELECT pg_catalog.now() + interval ''%d seconds'''`, int(offset.Seconds()))); err != nil {
		t.Fatal(err)
	}
}

func (s services) except(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(s.ageGate.ExceptionsFile, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func allow(name, digest string, expires time.Time) string {
	return fmt.Sprintf("allow: [{protocol: oci, name: %s, digest: '%s', reason: CVE-2026-0000, approved_by: alice, expires: %s}]\n",
		name, digest, expires.UTC().Format(time.RFC3339))
}

func deny(name, digest string) string {
	return fmt.Sprintf("deny: [{protocol: oci, name: %s, digest: '%s', reason: malware report}]\n", name, digest)
}

func digestOf(t *testing.T, of interface{ Digest() (v1.Hash, error) }) string {
	t.Helper()
	digest, err := of.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest.String()
}

// want checks the status of GET and HEAD and returns the message of a refusal.
func (l *larder) want(t *testing.T, when, path string, status int) (message string) {
	t.Helper()
	head, _ := l.do(t, http.MethodHead, path)
	resp, body := l.get(t, path)
	if resp.StatusCode != status || head.StatusCode != status {
		t.Errorf("%s: GET %s: %d %.300s, HEAD: %d; want %d", when, path, resp.StatusCode, body, head.StatusCode, status)
	}
	if status != http.StatusForbidden {
		return ""
	}
	var answer struct {
		Errors []struct{ Code, Message string }
	}
	if err := json.Unmarshal(body, &answer); err != nil || len(answer.Errors) != 1 || answer.Errors[0].Code != "DENIED" {
		t.Fatalf("%s: %s is not a DENIED error: %v", when, body, err)
	}
	return answer.Errors[0].Message
}

// tagged returns the digest a tag resolves to.
func (l *larder) tagged(t *testing.T, path string) string {
	t.Helper()
	resp, body := l.get(t, path)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("%s: %d %.300s", path, resp.StatusCode, body)
	}
	return resp.Header.Get("Docker-Content-Digest")
}

func TestNewImageIsRefusedUntilOldEnough(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	s := gated(t)
	l := s.start(t, upstreams)
	layer, _ := firstLayer(t, img)
	digest := digestOf(t, img)
	paths := []string{"/v2/a.io/r/manifests/latest", "/v2/a.io/r/manifests/" + digest, "/v2/a.io/r/blobs/" + layer}

	before := time.Now().Add(-time.Second)
	for _, path := range paths {
		message := l.want(t, "at once", path, http.StatusForbidden)
		var first, available time.Time
		for word := range strings.FieldsSeq(message) {
			if at, err := time.Parse(time.RFC3339, word); err == nil {
				first, available = available, at
			}
		}
		if first.Before(before) || first.After(time.Now()) || available.Sub(first) != 7*day {
			t.Errorf("%s: %q does not say when it was seen and when it is available", path, message)
		}
	}
	if n := len(up.requests("/blobs/")); n != 0 || len(l.bucket.Objects(t)) != 0 {
		t.Errorf("%d blob requests upstream and %v stored for a refused image", n, l.bucket.Objects(t))
	}
	l.flush(t)
	if got := c.sum("larder.requests", "outcome", telemetry.OutcomePolicyDenied); got != 6 {
		t.Errorf("%v requests with policy_denied, want 6", got)
	}
	if got := c.sum("larder.requests"); got != 6 {
		t.Errorf("%v requests in total, want 6: refusals must not count as anything else", got)
	}
	if got := c.sum("larder.age_gate.decisions", "protocol", "oci", "decision", "refuse", "mode", "enforce"); got != 6 {
		t.Errorf("%v refusals, want 6", got)
	}
	lines := 0
	for line := range strings.Lines(l.logs.String()) {
		if strings.Contains(line, `"msg":"age gate"`) {
			lines++
			if !strings.Contains(line, `"name":"a.io/r"`) || !strings.Contains(line, `"caller":"tester"`) || !strings.Contains(line, digest) {
				t.Errorf("a refusal was logged without its name, digest or caller: %s", line)
			}
		}
	}
	if lines != 6 {
		t.Errorf("%d log lines for 6 refusals", lines)
	}

	clearOTEL(t)
	l = s.start(t, upstreams)
	s.set(t, 7*day-time.Minute)
	for _, path := range paths {
		l.want(t, "a minute early", path, http.StatusForbidden)
	}
	s.set(t, 7*day+time.Second)
	for _, path := range paths {
		l.want(t, "after a week", path, http.StatusOK)
	}
	l.pull(t, "a.io/r:latest")
}

// What an observing server cached is refused by one that enforces.
func TestCachedFilesAreGated(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	s := gated(t)
	observing := s
	observing.ageGate.Mode = config.Observe
	l := observing.start(t, upstreams)
	l.pull(t, "a.io/r:latest")
	l.flush(t)
	if got := c.sum("larder.age_gate.decisions", "decision", "refuse", "mode", "observe"); got != 4 {
		t.Errorf("%v would-be refusals, want 4: a manifest, a config and two layers", got)
	}
	if ok, all := c.sum("larder.requests", "outcome", telemetry.OutcomeOK, "cache", telemetry.CacheMiss), c.sum("larder.requests", "outcome", telemetry.OutcomePolicyDenied); ok != 4 || all != 0 {
		t.Errorf("%v pulls served and %v refused while observing", ok, all)
	}

	clearOTEL(t)
	l = s.start(t, upstreams)
	layer, _ := firstLayer(t, img)
	for _, path := range []string{"/v2/a.io/r/manifests/" + digestOf(t, img), "/v2/a.io/r/blobs/" + layer} {
		l.want(t, "cached", path, http.StatusForbidden)
	}
}

func TestTagStaysOnTheAllowedDigest(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	const tag = "/v2/a.io/r/manifests/latest"
	one, two, three := randomImage(t), randomImage(t), randomImage(t)
	up.push(t, "r", one)
	l.want(t, "first image", tag, http.StatusForbidden)
	s.set(t, 8*day)
	l.want(t, "first image, old", tag, http.StatusOK)

	up.push(t, "r", two)
	if got := l.tagged(t, tag); got != digestOf(t, one) {
		t.Errorf("the tag moved to %s at once", got)
	}
	l.want(t, "second image by digest", "/v2/a.io/r/manifests/"+digestOf(t, two), http.StatusForbidden)
	l.pull(t, "a.io/r:latest")
	s.set(t, 12*day)
	up.push(t, "r", three)
	if got := l.tagged(t, tag); got != digestOf(t, one) {
		t.Errorf("the tag is on %s, want the first image", got)
	}
	s.set(t, 16*day)
	if got := l.tagged(t, tag); got != digestOf(t, two) {
		t.Errorf("the tag is on %s, want the second image: the newest that is old enough", got)
	}
	s.set(t, 20*day)
	if got := l.tagged(t, tag); got != digestOf(t, three) {
		t.Errorf("the tag is on %s, want the third image", got)
	}
	// Back to an image that is old already.
	up.push(t, "r", one)
	if got := l.tagged(t, tag); got != digestOf(t, one) {
		t.Errorf("the tag is on %s after it moved back", got)
	}
	s.except(t, deny("a.io/r", digestOf(t, one)))
	l.srv.Reload(t.Context())
	if got := l.tagged(t, tag); got != digestOf(t, three) {
		t.Errorf("the tag is on %s, want the last one that is not denied", got)
	}
}

// A release that is withdrawn while it is too young is never served.
func TestWithdrawnReleaseIsNeverServed(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	good, bad := randomImage(t), randomImage(t)
	up.push(t, "r", good)
	l.get(t, "/v2/a.io/r/manifests/latest")
	s.set(t, 8*day)
	up.push(t, "r", bad)
	l.get(t, "/v2/a.io/r/manifests/latest")
	l.get(t, "/v2/a.io/r/manifests/"+digestOf(t, bad))
	up.push(t, "r", randomImage(t))
	up.mu.Lock()
	up.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, digestOf(t, bad)) {
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		return false
	}
	up.mu.Unlock()
	l.get(t, "/v2/a.io/r/manifests/latest")
	s.set(t, 15*day+time.Hour)
	up.push(t, "r", randomImage(t))
	l.want(t, "withdrawn", "/v2/a.io/r/manifests/"+digestOf(t, bad), http.StatusNotFound)
	if got := l.tagged(t, "/v2/a.io/r/manifests/latest"); got == digestOf(t, bad) {
		t.Error("the tag resolved to the withdrawn image")
	}
}

func TestLayerNeedsAnAllowedManifest(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	old, fresh := randomImage(t), randomImage(t)
	up.push(t, "r", old)
	s := gated(t)
	s.trusted = []string{"a.io/ours/"}
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	layer, _ := firstLayer(t, old)
	l.want(t, "before any manifest", "/v2/a.io/r/blobs/"+layer, http.StatusForbidden)
	if n := len(up.requests("")); n != 0 {
		t.Errorf("%d requests upstream for a layer no manifest names", n)
	}
	l.get(t, "/v2/a.io/r/manifests/latest")
	s.set(t, 8*day)
	l.want(t, "with an old manifest", "/v2/a.io/r/blobs/"+layer, http.StatusOK)

	// A new image on the old one's layers.
	added, err := fresh.Layers()
	if err != nil {
		t.Fatal(err)
	}
	next, err := mutate.AppendLayers(old, added[0])
	if err != nil {
		t.Fatal(err)
	}
	up.push(t, "r", next)
	l.want(t, "new image", "/v2/a.io/r/manifests/"+digestOf(t, next), http.StatusForbidden)
	l.want(t, "shared layer", "/v2/a.io/r/blobs/"+layer, http.StatusOK)
	l.want(t, "added layer", "/v2/a.io/r/blobs/"+layerDigest(t, next, 2), http.StatusForbidden)
	l.want(t, "another repository", "/v2/a.io/other/blobs/"+layer, http.StatusForbidden)

	s.except(t, deny("a.io/r", digestOf(t, old)))
	l.srv.Reload(t.Context())
	l.want(t, "layer of a denied image", "/v2/a.io/r/blobs/"+layer, http.StatusForbidden)

	up.push(t, "ours/app", fresh)
	l.pull(t, "a.io/ours/app:latest")
}

func TestPartsOfAnIndexFollowIt(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	child := randomImage(t)
	index := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: child})
	up.push(t, "r", child)
	pushIndex(t, up, "r", "multi", index)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	manifest, layer := "/v2/a.io/r/manifests/"+digestOf(t, child), "/v2/a.io/r/blobs/"+layerDigest(t, child, 0)
	l.want(t, "at once", "/v2/a.io/r/manifests/multi", http.StatusForbidden)
	s.set(t, 8*day)
	// Nobody has asked for the child before, so by itself it would be new.
	l.want(t, "index", "/v2/a.io/r/manifests/multi", http.StatusOK)
	l.want(t, "child", manifest, http.StatusOK)
	l.want(t, "layer", layer, http.StatusOK)
	s.set(t, 30*day)
	s.except(t, deny("a.io/r", digestOf(t, index)))
	l.srv.Reload(t.Context())
	l.want(t, "child of a denied index", manifest, http.StatusForbidden)
	l.want(t, "layer of a denied index", layer, http.StatusForbidden)
}

func TestSignaturesFollowTheImage(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	subject := digestOf(t, img)
	about := strings.Replace(subject, ":", "-", 1)
	signed, _ := firstLayer(t, img)
	artifact := func(kind, subject string) string {
		return `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"` + unknownDigest +
			`","size":2},"layers":[{"mediaType":"` + kind + `","digest":"` + signed + `","size":1}]` + subject + `}`
	}
	claim := `,"subject":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"` + subject + `","size":1}`
	const signature, tar = "application/vnd.dev.cosign.simplesigning.v1+json", "application/vnd.oci.image.layer.v1.tar+gzip"
	l.get(t, "/v2/a.io/r/manifests/latest")

	putManifest(t, up, "r", about+".sig", artifact(signature, ""))
	l.want(t, "signature of a new image", "/v2/a.io/r/manifests/"+about+".sig", http.StatusForbidden)
	s.set(t, 8*day)
	l.want(t, "signature of an old image", "/v2/a.io/r/manifests/"+about+".sig", http.StatusOK)
	bundle := putManifest(t, up, "r", "bundle", artifact("application/vnd.dev.sigstore.bundle.v0.3+json", claim))
	l.want(t, "attestation by digest", "/v2/a.io/r/manifests/"+bundle, http.StatusOK)

	// A new image that claims to describe an old one is still a new image.
	disguised := putManifest(t, up, "r", "app", artifact(tar, claim))
	l.want(t, "disguised image", "/v2/a.io/r/manifests/app", http.StatusForbidden)
	l.want(t, "disguised image by digest", "/v2/a.io/r/manifests/"+disguised, http.StatusForbidden)
	putManifest(t, up, "r", about+".att", artifact(tar, ""))
	l.want(t, "image under a signature's tag", "/v2/a.io/r/manifests/"+about+".att", http.StatusForbidden)
	putManifest(t, up, "r", "latest2", artifact(signature, claim+`,"annotations":{"a":"b"}`))
	l.want(t, "signature under an image's tag", "/v2/a.io/r/manifests/latest2", http.StatusForbidden)

	// The list of referrers can be read, and lends nothing to what it lists.
	bad := randomImage(t)
	up.push(t, "r", bad)
	pushIndex(t, up, "r", about, mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: bad}))
	l.want(t, "referrers", "/v2/a.io/r/manifests/"+about, http.StatusOK)
	l.want(t, "image among the referrers", "/v2/a.io/r/manifests/"+digestOf(t, bad), http.StatusForbidden)
}

func TestExceptions(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	digest := digestOf(t, img)
	manifest := "/v2/a.io/r/manifests/" + digest
	l.want(t, "without an exception", manifest, http.StatusForbidden)
	s.except(t, allow("a.io/r", digest, time.Now().Add(2*day)))
	l.want(t, "before the reload", manifest, http.StatusForbidden)
	l.srv.Reload(t.Context())
	l.want(t, "with an exception", manifest, http.StatusOK)
	l.pull(t, "a.io/r:latest")

	for _, broken := range []string{"allow: [", allow("a.io/r", digest, time.Now().Add(31*day)), deny("a.io/r", "sha256:1")} {
		s.except(t, broken)
		l.srv.Reload(t.Context())
		l.want(t, "after an invalid reload", manifest, http.StatusOK)
	}
	if got := strings.Count(l.logs.String(), `"level":"ERROR","msg":"the exceptions were not reloaded`); got != 3 {
		t.Errorf("%d errors logged for 3 invalid files", got)
	}

	s.set(t, 2*day+time.Minute)
	l.want(t, "expired", manifest, http.StatusForbidden)
	l.want(t, "expired, layer", "/v2/a.io/r/blobs/"+layerDigest(t, img, 0), http.StatusForbidden)
	l.flush(t)
	if got := c.sum("larder.age_gate.decisions", "decision", "exception"); got == 0 {
		t.Error("no use of the exception was counted")
	}
	if !strings.Contains(l.logs.String(), `"decision":"exception","mode":"enforce","served":true,"name":"a.io/r","digest":"`+digest+`","caller":"tester","reason":"CVE-2026-0000","approved_by":"alice"`) {
		t.Error("the use of the exception was not logged with its name, digest and caller")
	}
}

// The servers run on this machine's clock. The database is an hour off it,
// either way, and only its clock counts.
func TestOnlyTheDatabasesClockCounts(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	s := gated(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	one, two := s.start(t, upstreams), s.start(t, upstreams)
	const path = "/v2/a.io/r/manifests/latest"
	s.set(t, -time.Hour)
	one.want(t, "first seen an hour ago by this machine", path, http.StatusForbidden)
	for _, step := range []struct {
		offset time.Duration
		status int
	}{{7*day - time.Hour - time.Minute, http.StatusForbidden}, {7*day - time.Hour + time.Second, http.StatusOK}} {
		s.set(t, step.offset)
		for _, l := range []*larder{one, two} {
			l.want(t, step.offset.String(), path, step.status)
		}
	}
	// By this machine's clock the entry has ended; by the database's it has not.
	fresh := randomImage(t)
	up.push(t, "r", fresh)
	s.set(t, -time.Hour)
	s.except(t, allow("a.io/r", digestOf(t, fresh), time.Now().Add(-30*time.Minute)))
	for _, l := range []*larder{one, two} {
		l.srv.Reload(t.Context())
		l.want(t, "exception", "/v2/a.io/r/manifests/"+digestOf(t, fresh), http.StatusOK)
	}
}

func TestLostOrChangedRecordRefuses(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	paths := []string{"/v2/a.io/r/manifests/latest", "/v2/a.io/r/manifests/" + digestOf(t, img), "/v2/a.io/r/blobs/" + layerDigest(t, img, 0)}
	l.get(t, paths[0])
	exec := func(sql string) {
		t.Helper()
		if tag, err := s.pool(t).Exec(t.Context(), sql); err != nil || tag.RowsAffected() == 0 {
			t.Fatalf("%v, %v", tag, err)
		}
	}
	// Someone who can write to the database makes the image look old.
	exec(`UPDATE manifests SET first_seen = first_seen - interval '30 days'`)
	for _, path := range paths {
		l.want(t, "made older", path, http.StatusForbidden)
	}
	exec(`DELETE FROM manifests`)
	l.get(t, paths[0])
	s.set(t, 8*day)
	for _, path := range paths {
		l.want(t, "old", path, http.StatusOK)
	}
	exec(`UPDATE manifests SET children = children || 'x'::text`)
	l.want(t, "changed", paths[1], http.StatusForbidden)
	exec(`DELETE FROM manifests`)
	l.want(t, "lost, layer", paths[2], http.StatusForbidden)
	l.want(t, "lost, manifest", paths[1], http.StatusForbidden)
	s.set(t, 16*day)
	l.want(t, "seen again a week ago", paths[1], http.StatusOK)
	l.flush(t)
	if got := c.sum("larder.integrity.failures", "source", "storage"); got == 0 {
		t.Error("changed records were not counted")
	}
	if got := c.sum("larder.requests", "outcome", telemetry.OutcomeServerError); got != 0 {
		t.Errorf("%v requests with server_error, want 0", got)
	}
}

func TestServersReportTheirConfiguration(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	s := gated(t)
	cfg := s.config(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	one, two := s.startWith(t, cfg), s.startWith(t, cfg)
	path := "/v2/a.io/r/manifests/" + digestOf(t, img)
	pool := s.pool(t)
	configs := func() int64 {
		t.Helper()
		n, err := db.New(pool).CountConfigs(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := configs(); n != 1 {
		t.Errorf("%d configurations with the same files, want 1", n)
	}
	s.except(t, allow("a.io/r", digestOf(t, img), time.Now().Add(day)))
	one.srv.Reload(t.Context())
	one.want(t, "reloaded", path, http.StatusOK)
	two.want(t, "not reloaded", path, http.StatusForbidden)

	_, hash, err := loadRules(t.Context(), cfg, one.srv.store)
	if err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	statuses := make(chan replica.Status, 10)
	go func() {
		waited <- replica.Wait(t.Context(), pool, hash, 20*time.Millisecond, func(s replica.Status) { statuses <- s })
	}()
	if got := <-statuses; got != (replica.Status{Running: 2, Matching: 1}) {
		t.Errorf("status %v while the servers differ", got)
	}
	select {
	case err := <-waited:
		t.Errorf("stopped waiting while the servers differ: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	one.flush(t)
	if got := c.sum("larder.replica.configs"); got != 2 {
		t.Errorf("larder.replica.configs is %v while the servers differ, want 2", got)
	}
	two.srv.Reload(t.Context())
	if err := <-waited; err != nil {
		t.Errorf("waiting ended with %v", err)
	}
	two.want(t, "both reloaded", path, http.StatusOK)
	if n := configs(); n != 1 {
		t.Errorf("%d configurations after both reloaded, want 1", n)
	}
}

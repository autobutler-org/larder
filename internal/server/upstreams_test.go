package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// eventually waits for something that happens in the background.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
	}
}

func (f *fakeUpstream) setIntercept(do func(http.ResponseWriter, *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.intercept = do
}

// hold makes every request whose path contains part wait until the result is
// called.
func (f *fakeUpstream) hold(t *testing.T, part string) (release func()) {
	t.Helper()
	gate := make(chan struct{})
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	f.setIntercept(func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, part) {
			<-gate
		}
		return false
	})
	return release
}

func (s services) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := s.pool(t).Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (s services) count(t *testing.T, table string) (n int) {
	t.Helper()
	if err := s.pool(t).QueryRow(t.Context(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOneDownloadForAllServers(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, content := firstLayer(t, img)
	release := up.hold(t, "/blobs/")
	shared := newServices(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	servers := []*larder{shared.start(t, upstreams), shared.start(t, upstreams)}
	var pulls sync.WaitGroup
	for i := range 50 {
		pulls.Go(func() {
			status, body, err := servers[i%2].raw(t, "/v2/a.io/r/blobs/"+digest, "")
			if err != nil || status != http.StatusOK || !bytes.Equal(body, content) {
				t.Errorf("got %d with %.200q, %v; want the layer\n%s", status, body, err, servers[i%2].logs)
			}
		})
	}
	eventually(t, "the download starts", func() bool { return len(up.requests("/blobs/")) > 0 })
	time.Sleep(time.Second) // for the other server to try as well
	release()
	pulls.Wait()
	if n := len(up.requests("/blobs/")); n != 1 {
		t.Errorf("%d downloads, want 1", n)
	}
	if n := shared.count(t, "fetches"); n != 0 {
		t.Errorf("%d claims are left, want none", n)
	}
}

func TestFirstCallerLeavingDoesNotStopTheFetch(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, content := firstLayer(t, img)
	release := up.hold(t, "/blobs/")
	shared := newServices(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	one, two := shared.start(t, upstreams), shared.start(t, upstreams)
	path := "/v2/a.io/r/blobs/" + digest

	ctx, leave := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, one.URL+path, nil)
		if err != nil {
			first <- err
			return
		}
		req.Header.Set("Authorization", "Bearer "+one.token)
		resp, err := one.Client().Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		first <- err
	}()
	eventually(t, "the download starts", func() bool { return len(up.requests("/blobs/")) == 1 })
	var others sync.WaitGroup
	for _, l := range []*larder{one, two} {
		others.Go(func() {
			if resp, body := l.get(t, path); resp.StatusCode != http.StatusOK || !bytes.Equal(body, content) {
				t.Errorf("got %d with %d bytes, want the layer", resp.StatusCode, len(body))
			}
		})
	}
	leave()
	if err := <-first; err == nil {
		t.Fatal("the first caller got an answer before it left")
	}
	eventually(t, "larder notices", func() bool { return strings.Contains(one.logs.String(), `"status":499`) })
	release()
	others.Wait()
	if n := len(up.requests("/blobs/")); n != 1 {
		t.Errorf("%d downloads, want 1", n)
	}
}

func TestKilledDownloadIsFinishedByAnotherServer(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, content := firstLayer(t, img)
	release := up.hold(t, "/blobs/")
	shared := newServices(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	reached, k := shared.linked(t)
	victim, survivor := reached.start(t, upstreams), shared.start(t, upstreams)
	path := "/v2/a.io/r/blobs/" + digest
	var victims, others sync.WaitGroup
	victims.Go(func() { _, _, _ = victim.raw(t, path, "") })
	eventually(t, "the download starts", func() bool { return len(up.requests("/blobs/")) == 1 })
	for range 5 {
		others.Go(func() {
			if resp, body := survivor.get(t, path); resp.StatusCode != http.StatusOK || !bytes.Equal(body, content) {
				t.Errorf("got %d with %d bytes, want the layer", resp.StatusCode, len(body))
			}
		})
	}
	k.cut()
	time.Sleep(time.Second)
	if n := len(up.requests("/blobs/")); n != 1 {
		t.Errorf("%d downloads before the lease ended, want 1", n)
	}
	shared.endLeases(t)
	eventually(t, "the other server takes over", func() bool { return len(up.requests("/blobs/")) == 2 })
	release()
	others.Wait()
	victims.Wait()
}

func TestPausedServerCannotFinish(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, content := firstLayer(t, img)
	release := up.hold(t, "/blobs/")
	shared := newServices(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	paused, other := shared.start(t, upstreams), shared.start(t, upstreams)
	path := "/v2/a.io/r/blobs/" + digest
	var late sync.WaitGroup
	late.Go(func() {
		if resp, body := paused.get(t, path); resp.StatusCode != http.StatusOK || !bytes.Equal(body, content) {
			t.Errorf("the paused server's caller got %d with %d bytes, want the layer", resp.StatusCode, len(body))
		}
	})
	eventually(t, "the download starts", func() bool { return len(up.requests("/blobs/")) == 1 })
	shared.endLeases(t)
	up.setIntercept(nil) // only the first request stays held
	if resp, _ := other.get(t, path); resp.StatusCode != http.StatusOK {
		t.Fatalf("the other server answered %d", resp.StatusCode)
	}
	kept := shared.objectOf(t, digest)
	release()
	late.Wait()
	if ready, stored := shared.names(t, "ready"), shared.bucket.Objects(t); !slices.Equal(ready, []string{kept}) || !slices.Equal(stored, ready) {
		t.Errorf("ready rows %v and objects %v, want only %s", ready, stored, kept)
	}
	if left := shared.names(t, "writing"); len(left) != 0 {
		t.Errorf("rows %v are still writing", left)
	}
	paused.flush(t)
	if n := c.sum("larder.lease.lost", "upstream", "a.io"); n != 1 {
		t.Errorf("%v leases lost, want 1", n)
	}
}

func TestStoppedUpstream(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	const tag = "/v2/a.io/r/manifests/latest"
	first, want := l.get(t, tag)
	if first.StatusCode != http.StatusOK || first.Header.Get("Warning") != "" {
		t.Fatalf("%d with Warning %q while the upstream works", first.StatusCode, first.Header.Get("Warning"))
	}
	up.Close()
	resp, body := l.get(t, tag)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) || !strings.HasPrefix(resp.Header.Get("Warning"), "110 larder ") {
		t.Errorf("a cached tag: %d with Warning %q, want the old manifest with a warning", resp.StatusCode, resp.Header.Get("Warning"))
	}
	if resp, _ := l.get(t, "/v2/a.io/r/manifests/other"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("an uncached tag: %d, want 502", resp.StatusCode)
	}
	l.exec(t, "UPDATE tag_checks SET checked_at = checked_at - interval '7 days'")
	if resp, _ := l.get(t, tag); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("a tag not confirmed for 7 days: %d, want 502", resp.StatusCode)
	}
	l.flush(t)
	if n := c.sum("larder.requests", "cache", telemetry.CacheStale, "outcome", telemetry.OutcomeOK); n != 1 {
		t.Errorf("%v stale answers that count as ok, want 1", n)
	}
	if n := c.sum("larder.requests", "outcome", telemetry.OutcomeUpstreamError, "upstream", "a.io"); n != 2 {
		t.Errorf("%v upstream errors of a.io, want 2", n)
	}
	if !strings.Contains(l.logs.String(), `"cache":"stale"`) {
		t.Error("no log line about the stale answer")
	}
}

func TestSlowUpstreamDoesNotHoldUpACachedTag(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.get(t, "/v2/a.io/r/manifests/latest")
	release := up.hold(t, "/manifests/")
	defer release()
	begin := time.Now()
	resp, _ := l.get(t, "/v2/a.io/r/manifests/latest")
	if took := time.Since(begin); resp.StatusCode != http.StatusOK || resp.Header.Get("Warning") == "" || took > 10*time.Second {
		t.Errorf("%d with Warning %q after %s, want a stale copy soon", resp.StatusCode, resp.Header.Get("Warning"), took)
	}
}

func TestTagFreshness(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	shared := newServices(t)
	shared.freshFor = time.Hour
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	one, two := shared.start(t, upstreams), shared.start(t, upstreams)
	// asked pulls the tag and returns what the upstream was asked for it.
	asked := func(l *larder) (methods, digest string) {
		t.Helper()
		before := len(up.requests("/manifests/"))
		resp, body := l.get(t, "/v2/a.io/r/manifests/latest")
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Warning") != "" {
			t.Errorf("got %d %s", resp.StatusCode, body)
		}
		var sent []string
		for _, r := range up.requests("/manifests/")[before:] {
			sent = append(sent, r.Method)
		}
		return strings.Join(sent, " "), resp.Header.Get("Docker-Content-Digest")
	}
	age := func() { shared.exec(t, "UPDATE tag_checks SET checked_at = checked_at - interval '61 minutes'") }

	_, old := asked(one)
	if methods, _ := asked(two); methods != "" {
		t.Errorf("a fresh tag was asked for: %s", methods)
	}
	age()
	if methods, digest := asked(two); methods != "HEAD" || digest != old {
		t.Errorf("an unchanged tag took %s and gave %s, want one HEAD and %s", methods, digest, old)
	}
	if methods, _ := asked(one); methods != "" {
		t.Errorf("a confirmed tag was asked for: %s", methods)
	}
	moved := randomImage(t)
	up.push(t, "r", moved)
	age()
	want, err := moved.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if methods, digest := asked(one); methods != "HEAD GET" || digest != want.String() {
		t.Errorf("a moved tag took %s and gave %s, want %s", methods, digest, want)
	}

	// A tag that is gone is not a failure to cover up, now or later.
	age()
	up.setIntercept(func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusNotFound)
		return true
	})
	if resp, _ := one.get(t, "/v2/a.io/r/manifests/latest"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a removed tag: %d, want 404", resp.StatusCode)
	}
	up.Close()
	shared.endLeases(t)
	if resp, _ := one.get(t, "/v2/a.io/r/manifests/latest"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("a removed tag while the upstream is down: %d, want 502", resp.StatusCode)
	}
}

func TestFailuresAreRememberedByAllServers(t *testing.T) {
	clearOTEL(t)
	for status, want := range map[int]int{http.StatusNotFound: 404, http.StatusForbidden: 502, http.StatusInternalServerError: 502} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			up := newUpstream(t)
			up.push(t, "r", randomImage(t))
			up.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
				if strings.Contains(r.URL.Path, "/manifests/") {
					w.WriteHeader(status)
					return true
				}
				return false
			})
			shared := newServices(t)
			upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
			for range 2 {
				if resp, body := shared.start(t, upstreams).get(t, "/v2/a.io/r/manifests/latest"); resp.StatusCode != want {
					t.Errorf("%d %s, want %d", resp.StatusCode, body, want)
				}
			}
			if n := len(up.requests("/manifests/")); n != 1 {
				t.Errorf("%d requests upstream, want 1", n)
			}
			up.setIntercept(nil)
			shared.endLeases(t)
			if resp, _ := shared.start(t, upstreams).get(t, "/v2/a.io/r/manifests/latest"); resp.StatusCode != http.StatusOK {
				t.Errorf("%d once the failure is forgotten, want 200", resp.StatusCode)
			}
		})
	}
}

func TestRetryAfterHoldsForAllServers(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, _ := firstLayer(t, img)
	shared := newServices(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	one, two := shared.start(t, upstreams), shared.start(t, upstreams)
	const tag = "/v2/a.io/r/manifests/latest"
	one.get(t, tag)
	up.setIntercept(func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	})
	before := len(up.requests(""))
	refused := func(l *larder, path string) {
		t.Helper()
		resp, body := l.get(t, path)
		wait, err := strconv.Atoi(resp.Header.Get("Retry-After"))
		if resp.StatusCode != http.StatusServiceUnavailable || err != nil || wait < 100 || wait > 120 {
			t.Errorf("%s: %d %s with Retry-After %q, want 503 with about 120", path, resp.StatusCode, body, resp.Header.Get("Retry-After"))
		}
	}
	refused(one, "/v2/a.io/r/blobs/"+digest)
	refused(two, "/v2/a.io/r/blobs/"+digest)
	refused(two, "/v2/a.io/other/manifests/latest")
	if resp, _ := two.get(t, tag); resp.StatusCode != http.StatusOK || resp.Header.Get("Warning") == "" {
		t.Errorf("a cached tag: %d with Warning %q", resp.StatusCode, resp.Header.Get("Warning"))
	}
	if n := len(up.requests("")) - before; n != 1 {
		t.Errorf("%d requests upstream, want only the one that got 429", n)
	}
	up.setIntercept(nil)
	shared.exec(t, "UPDATE pauses SET until = clock_timestamp()")
	if resp, _ := two.get(t, "/v2/a.io/r/blobs/"+digest); resp.StatusCode != http.StatusOK {
		t.Errorf("after the pause: %d, want 200", resp.StatusCode)
	}
	two.flush(t)
	if n := c.sum("larder.requests", "outcome", telemetry.OutcomeUpstreamError, "upstream", "a.io"); n != 2 {
		t.Errorf("%v upstream errors, want 2", n)
	}
}

func TestSaturation(t *testing.T) {
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "50")
	c := newCollector(t)
	up := newUpstream(t)
	const limit, extra = 2, 3
	var paths []string
	for i := range limit + extra {
		repository := "r" + strconv.Itoa(i)
		img := randomImage(t)
		up.push(t, repository, img)
		digest, _ := firstLayer(t, img)
		paths = append(paths, "/v2/a.io/"+repository+"/blobs/"+digest)
	}
	release := up.hold(t, "/blobs/")
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL, MaxFetches: limit}})
	var pulls sync.WaitGroup
	for _, path := range paths {
		pulls.Go(func() {
			if resp, _ := l.get(t, path); resp.StatusCode != http.StatusOK {
				t.Errorf("%s: %d", path, resp.StatusCode)
			}
		})
	}
	gauges := func(active, waiting float64) bool {
		return c.sum("larder.fetches.active", "upstream", "a.io") == active && c.sum("larder.fetches.waiting", "upstream", "a.io") == waiting &&
			c.sum("larder.fetches.limit", "upstream", "a.io") == limit
	}
	eventually(t, "active reaches the limit and the rest wait", func() bool { return gauges(limit, extra) })
	if n := len(up.requests("/blobs/")); n != limit {
		t.Errorf("%d downloads at once, want %d", n, limit)
	}
	release()
	pulls.Wait()
	eventually(t, "the gauges go back to 0", func() bool { return gauges(0, 0) })
}

func TestShutdownGivesUpFetches(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	digest, _ := firstLayer(t, img)
	// Sends the headers and one byte, then nothing.
	up.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "/blobs/") {
			return false
		}
		w.Header().Set("Content-Length", "1000")
		_, _ = io.WriteString(w, "x")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
		return true
	})
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL+"/v2/a.io/r/blobs/"+digest, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+l.token)
	left := make(chan struct{})
	go func() {
		defer close(left)
		if resp, err := l.Client().Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	eventually(t, "the write starts", func() bool { return len(l.names(t, "writing")) == 1 })
	leave()
	<-left
	l.srv.StopFetches()
	if claims, rows, objects := l.count(t, "fetches"), l.count(t, "objects"), l.bucket.Objects(t); claims+rows+len(objects) != 0 {
		t.Errorf("%d claims, %d rows and objects %v are left, want none", claims, rows, objects)
	}
}

func TestRedirectIntoThePrivateNetworkIsRefused(t *testing.T) {
	clearOTEL(t)
	inside, up := newUpstream(t), newUpstream(t)
	up.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/blobs/") {
			http.Redirect(w, r, inside.URL+"/secret", http.StatusTemporaryRedirect)
			return true
		}
		return false
	})
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	if resp, _ := l.get(t, "/v2/a.io/r/blobs/"+unknownDigest); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("%d, want 502", resp.StatusCode)
	}
	if n := len(inside.requests("")); n != 0 {
		t.Errorf("%d requests reached the private address", n)
	}
	if !strings.Contains(l.logs.String(), "refused to connect to 127.0.0.1") {
		t.Error("the log does not say why")
	}
}

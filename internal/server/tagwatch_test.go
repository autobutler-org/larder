package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
)

// watch runs one round of the tag watch, which the server does every minute.
func (l *larder) watch(t *testing.T) {
	t.Helper()
	if err := l.srv.reg.WatchRound(t.Context()); err != nil {
		t.Errorf("watch: %v", err)
	}
}

// listed counts the times repository's tags were listed.
func (f *fakeUpstream) listed(repository string) int {
	return len(f.requests("/v2/" + repository + "/tags/list"))
}

func TestWatchStartsTheClockAtRelease(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	one, two, three, released := randomImage(t), randomImage(t), randomImage(t), randomImage(t)
	up.push(t, "r", one)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.watch(t)
	if n := len(up.requests("")); n != 0 {
		t.Errorf("%d requests upstream before any repository is used", n)
	}
	l.want(t, "first use", "/v2/a.io/r/manifests/latest", http.StatusForbidden)
	up.pushTag(t, "r", "old", released)
	l.watch(t)
	// The baseline grants no age, not even to a tag nobody asked for.
	l.want(t, "in the baseline", "/v2/a.io/r/manifests/old", http.StatusForbidden)

	next := randomImage(t)
	up.pushTag(t, "r", "v2", next)
	up.push(t, "r", two)
	s.set(t, 2*time.Hour)
	l.watch(t)
	up.push(t, "r", three)
	s.set(t, 5*day)
	l.watch(t)
	// Nobody has asked for v2, or for the second image, until now.
	s.set(t, 7*day+2*time.Hour-time.Minute)
	l.want(t, "a minute early", "/v2/a.io/r/manifests/v2", http.StatusForbidden)
	l.want(t, "a minute early, by digest", "/v2/a.io/r/manifests/"+digestOf(t, next), http.StatusForbidden)
	s.set(t, 7*day+2*time.Hour+time.Second)
	l.want(t, "a week after its release", "/v2/a.io/r/manifests/v2", http.StatusOK)
	l.want(t, "a week after its release, by digest", "/v2/a.io/r/manifests/"+digestOf(t, next), http.StatusOK)
	l.pull(t, "a.io/r:v2")
	if got := l.tagged(t, "/v2/a.io/r/manifests/latest"); got != digestOf(t, two) {
		t.Errorf("latest is on %s, want the second image, which only the watch saw", got)
	}
	s.set(t, 12*day+time.Second)
	l.want(t, "the third image", "/v2/a.io/r/manifests/"+digestOf(t, three), http.StatusOK)
}

func TestWatchEndsForUnusedRepositories(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.get(t, "/v2/a.io/r/manifests/latest")
	l.get(t, "/v2/a.io/missing/manifests/latest")
	s.set(t, 29*day)
	l.watch(t)
	s.set(t, 31*day)
	l.watch(t)
	if n := up.listed("r"); n != 1 {
		t.Errorf("listed %d times, want once: it was last used 31 days ago", n)
	}
	if n := up.listed("missing"); n != 0 {
		t.Errorf("a repository that does not exist was listed %d times", n)
	}
	if n := s.count(t, "repositories") + s.count(t, "watched_tags"); n != 0 {
		t.Errorf("%d rows are left of an unused repository", n)
	}
}

// hub is a fake of the part of Docker Hub's API larder uses.
type hub struct {
	*httptest.Server
	digest, pushed atomic.Value
	status         atomic.Int64
	asked          atomic.Int64
}

func newHub(t *testing.T, digest string, pushed time.Time) *hub {
	t.Helper()
	h := &hub{}
	h.digest.Store(digest)
	h.pushed.Store(pushed)
	h.status.Store(http.StatusOK)
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.asked.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("Docker Hub's API got credentials")
		}
		if r.URL.Path != "/v2/namespaces/library/repositories/app/tags/latest" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(int(h.status.Load()))
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "latest", "digest": h.digest.Load(), "tag_last_pushed": h.pushed.Load()})
	}))
	t.Cleanup(h.Close)
	return h
}

func TestDockerHubPushTime(t *testing.T) {
	clearOTEL(t)
	const path = "/v2/docker.io/library/app/manifests/latest"
	for name, tt := range map[string]struct {
		pushed time.Duration
		status int
		other  bool
		// first is the answer at the first use, and then the one six days and
		// a minute later.
		first, then int
	}{
		"30 days ago":             {-30 * day, 200, false, 200, 200},
		"a day ago":               {-day, 200, false, 403, 200},
		"in the future":           {day, 200, false, 403, 403},
		"of another digest":       {-30 * day, 200, true, 403, 403},
		"while the API fails":     {-30 * day, 500, false, 403, 403},
		"while the API is a 429":  {-30 * day, 429, false, 403, 403},
		"while the API has no it": {-30 * day, 404, false, 403, 403},
	} {
		t.Run(name, func(t *testing.T) {
			up := newUpstream(t)
			img := randomImage(t)
			up.push(t, "library/app", img)
			digest := digestOf(t, img)
			if tt.other {
				digest = unknownDigest
			}
			h := newHub(t, digest, time.Now().Add(tt.pushed))
			h.status.Store(int64(tt.status))
			s := gated(t)
			l := s.start(t, map[string]config.Upstream{"docker.io": {URL: up.URL, HubURL: h.URL}})
			l.want(t, "first use", path, tt.first)
			if tt.first == http.StatusOK {
				l.pull(t, "docker.io/library/app:latest")
			}
			s.set(t, 6*day+time.Minute)
			l.want(t, "six days later", path, tt.then)
			if h.asked.Load() == 0 {
				t.Error("Docker Hub was not asked")
			}
		})
	}
}

// The time also counts for an image larder knew before it could ask.
func TestDockerHubIsAskedAgain(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "library/app", img)
	h := newHub(t, digestOf(t, img), time.Now().Add(-30*day))
	h.status.Store(http.StatusInternalServerError)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"docker.io": {URL: up.URL, HubURL: h.URL}})
	const path = "/v2/docker.io/library/app/manifests/latest"
	l.want(t, "while the API fails", path, http.StatusForbidden)
	h.status.Store(http.StatusOK)
	l.want(t, "once it works", path, http.StatusOK)
	before := h.asked.Load()
	l.want(t, "old enough", path, http.StatusOK)
	if n := h.asked.Load() - before; n != 0 {
		t.Errorf("asked %d times about an image that is old enough", n)
	}
}

// The fake counts pulls as Docker Hub does: each GET of a manifest is one.
func TestWatchUsesNoPulls(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	var remaining, last atomic.Int64
	remaining.Store(100)
	up.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/manifests/") {
			if r.Method == http.MethodGet {
				remaining.Add(-1)
			}
			last.Store(remaining.Load())
			w.Header().Set("Ratelimit-Remaining", strconv.FormatInt(remaining.Load(), 10)+";w=21600")
		}
		return false
	})
	up.push(t, "r", randomImage(t))
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.get(t, "/v2/a.io/r/manifests/latest")
	before, asked := last.Load(), len(up.requests("/manifests/"))
	for i := range 3 {
		up.pushTag(t, "r", "v"+strconv.Itoa(i), randomImage(t))
		s.set(t, time.Duration(i+1)*2*time.Hour)
		l.watch(t)
	}
	if n := len(up.requests("/manifests/")) - asked; n != 2+3+4 {
		t.Errorf("%d tags checked, want 9", n)
	}
	if after := last.Load(); before != 99 || after != before {
		t.Errorf("ratelimit-remaining went from %d to %d, want 99 both times", before, after)
	}
}

func TestEachRepositoryIsListedOnceAnHour(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	s := gated(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	servers := []*larder{s.start(t, upstreams), s.start(t, upstreams)}
	repositories := []string{"r0", "r1", "r2", "r3"}
	for _, repository := range repositories {
		up.push(t, repository, randomImage(t))
		servers[0].get(t, "/v2/a.io/"+repository+"/manifests/latest")
	}
	for i, at := range []time.Duration{0, 30 * time.Minute, 61 * time.Minute, 90 * time.Minute, 125 * time.Minute} {
		s.set(t, at)
		var rounds sync.WaitGroup
		for _, l := range servers {
			rounds.Go(func() { l.watch(t) })
		}
		rounds.Wait()
		for _, repository := range repositories {
			if n, want := up.listed(repository), i/2+1; n != want {
				t.Errorf("after %s %s was listed %d times, want %d", at, repository, n, want)
			}
		}
	}
}

// A server that is slow with one repository must not repeat what another one
// did meanwhile.
func TestSlowWatchRepeatsNothing(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	s := gated(t)
	upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
	slow, other := s.start(t, upstreams), s.start(t, upstreams)
	for _, repository := range []string{"r0", "r1"} {
		up.push(t, repository, randomImage(t))
		slow.get(t, "/v2/a.io/"+repository+"/manifests/latest")
	}
	release := up.hold(t, "/r0/tags/list")
	var watching sync.WaitGroup
	watching.Go(func() { slow.watch(t) })
	eventually(t, "the slow server starts", func() bool { return up.listed("r0") == 1 })
	other.watch(t)
	release()
	watching.Wait()
	if first, second := up.listed("r0"), up.listed("r1"); first != 1 || second != 1 {
		t.Errorf("listed %d and %d times, want once each", first, second)
	}
}

func TestKilledWatchIsFinishedByAnotherServer(t *testing.T) {
	clearOTEL(t)
	for _, step := range []string{"/tags/list", "/manifests/"} {
		t.Run(step, func(t *testing.T) {
			up := newUpstream(t)
			img := randomImage(t)
			up.push(t, "r", randomImage(t))
			s := gated(t)
			upstreams := map[string]config.Upstream{"a.io": {URL: up.URL}}
			reached, k := s.linked(t)
			victim, survivor := reached.start(t, upstreams), s.start(t, upstreams)
			survivor.get(t, "/v2/a.io/r/manifests/latest")
			up.pushTag(t, "r", "v2", img)
			before := len(up.requests(step))
			release := up.hold(t, step)
			var watching sync.WaitGroup
			watching.Go(func() { _ = victim.srv.reg.WatchRound(t.Context()) })
			eventually(t, "the watch starts", func() bool { return len(up.requests(step)) > before })
			listed := up.listed("r")
			survivor.watch(t)
			if n := up.listed("r"); n != listed {
				t.Error("two servers listed the same repository at once")
			}
			k.cut()
			s.endLeases(t)
			up.setIntercept(nil) // only the victim's request stays held
			survivor.watch(t)
			release()
			watching.Wait()
			s.set(t, 7*day+time.Minute)
			survivor.want(t, "seen by the other server", "/v2/a.io/r/manifests/v2", http.StatusOK)
		})
	}
}

func TestWatchSurvivesAFailingUpstream(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	img := randomImage(t)
	for _, repository := range []string{"bad", "good"} {
		up.push(t, repository, randomImage(t))
		l.get(t, "/v2/a.io/"+repository+"/manifests/latest")
		up.pushTag(t, repository, "v2", img)
	}
	fail := func(part string) {
		up.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasPrefix(r.URL.Path, "/v2/bad/"+part) {
				w.WriteHeader(http.StatusBadGateway)
				return true
			}
			return false
		})
	}
	const failure = "could not be watched"
	fail("tags/")
	l.watch(t)
	if !strings.Contains(l.logs.String(), failure) || !strings.Contains(l.logs.String(), `"name":"a.io/bad"`) {
		t.Error("the failure was not logged with the repository's name")
	}
	listed := up.listed("bad")
	l.watch(t)
	if n := up.listed("bad"); n != listed {
		t.Error("the failed repository was listed again within the hour")
	}
	s.set(t, 2*time.Hour)
	fail("manifests/")
	l.watch(t)
	s.set(t, 4*time.Hour)
	up.setIntercept(nil)
	l.watch(t)

	s.set(t, 7*day+time.Minute)
	l.want(t, "seen at once", "/v2/a.io/good/manifests/v2", http.StatusOK)
	s.set(t, 7*day+4*time.Hour-time.Minute)
	l.want(t, "not seen while its upstream failed", "/v2/a.io/bad/manifests/v2", http.StatusForbidden)
	s.set(t, 7*day+4*time.Hour+time.Minute)
	l.want(t, "seen at the third try", "/v2/a.io/bad/manifests/v2", http.StatusOK)
	l.flush(t)
	if age, want := c.sum("larder.job.last_success.age", "job", "tag_watch"), (7*day + time.Minute).Seconds(); age < want-60 || age > want+60 {
		t.Errorf("the last success was %v seconds ago, want about %v", age, want)
	}
	if n := c.sum("larder.job.failures", "job", "tag_watch"); n < 1 {
		t.Errorf("the failed watch was counted %v times", n)
	}
	if n := c.sum("http.client.request.duration", "job", "tag_watch", "upstream", "a.io", "error.type", "502"); n < 2 {
		t.Errorf("%v failed requests of the watch were measured, want 2 or more", n)
	}
}

// A repository with more tags than one run checks: new ones go first.
func TestWatchChecksNewTagsFirst(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	for i := range 149 {
		up.pushTag(t, "r", fmt.Sprintf("old%03d", i), img)
	}
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.get(t, "/v2/a.io/r/manifests/latest")
	heads := func(tag string) (n int) {
		for _, r := range up.requests("/manifests/" + tag) {
			if r.Method == http.MethodHead {
				n++
			}
		}
		return n
	}
	l.watch(t)
	if n := heads(""); n != 100 {
		t.Errorf("%d tags checked in the first run, want 100", n)
	}
	up.pushTag(t, "r", "new", randomImage(t))
	about := strings.Replace(digestOf(t, img), ":", "-", 1) + ".sig"
	up.pushTag(t, "r", about, randomImage(t))
	s.set(t, 2*time.Hour)
	before := len(up.requests("/manifests/"))
	l.watch(t)
	second := up.requests("/manifests/")[before:]
	for i, tag := range []string{"new", "latest"} {
		if !strings.HasSuffix(second[i].URL.Path, "/"+tag) {
			t.Errorf("request %d of the second run is for %s, want %s", i, second[i].URL.Path, tag)
		}
	}
	if n := heads(""); n != 200 {
		t.Errorf("%d tags checked in two runs, want 200", n)
	}
	if heads("new") != 1 || heads("latest") != 2 || heads(about) != 0 {
		t.Errorf("new checked %d times, the tag in use %d and the signature %d; want 1, 2 and 0", heads("new"), heads("latest"), heads(about))
	}
	for i := range 149 {
		if tag := fmt.Sprintf("old%03d", i); heads(tag) == 0 {
			t.Errorf("%s was not checked in two runs", tag)
		}
	}
}

func TestChangedSightingIsIgnored(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	up.push(t, "r", randomImage(t))
	s := gated(t)
	l := s.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.get(t, "/v2/a.io/r/manifests/latest")
	up.pushTag(t, "r", "v2", randomImage(t))
	l.watch(t)
	s.exec(t, "UPDATE sightings SET seen_at = seen_at - interval '30 days'")
	l.want(t, "made older", "/v2/a.io/r/manifests/v2", http.StatusForbidden)
	if !strings.Contains(l.logs.String(), `"table":"sightings"`) {
		t.Error("the changed row was not reported")
	}
}

package upstream

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
)

func TestTagsFollowsPagesOnTheSameRegistryOnly(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			return
		}
		asked = append(asked, r.URL.String())
		if r.URL.Query().Get("last") == "" {
			w.Header().Set("Link", `<https://elsewhere.example/v2/other/tags/list?last=b&n=2>; rel="next"`)
			_, _ = io.WriteString(w, `{"name":"r","tags":["a","b"]}`)
			return
		}
		_, _ = io.WriteString(w, `{"name":"r","tags":["c"]}`)
	}))
	defer srv.Close()
	c := newClient(t, srv.URL)
	var all []string
	for next := FirstPage; next != ""; {
		tags, following, err := c.Tags(t.Context(), "r", next)
		if err != nil {
			t.Fatal(err)
		}
		all, next = append(all, tags...), following
	}
	if want := []string{"a", "b", "c"}; !slices.Equal(all, want) {
		t.Errorf("tags %v, want %v", all, want)
	}
	if want := []string{"/v2/r/tags/list?n=1000", "/v2/r/tags/list?last=b&n=2"}; !slices.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}
}

func TestNextPage(t *testing.T) {
	for link, want := range map[string]string{
		"": "",
		`</v2/r/tags/list?last=b&n=2>; rel="next"`: "last=b&n=2",
		`</v2/r/tags/list?last=b>; rel="prev"`:     "",
		`</v2/r/tags/list>; rel="next"`:            "",
		`nonsense; rel="next"`:                     "",
		"<:/\x7f>; rel=next":                       "",
	} {
		if got := nextPage(link); got != want {
			t.Errorf("nextPage(%q) = %q, want %q", link, got, want)
		}
	}
}

// What the tag watch does must cost no pulls, by Docker Hub's own count.
func TestDockerHubCountsNoPulls(t *testing.T) {
	if os.Getenv("LARDER_TEST_DOCKER_HUB") == "" {
		t.Skip("asks Docker Hub; run it with: make test/docker-hub")
	}
	tel, err := telemetry.New(t.Context(), "test", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New("docker.io", config.Upstream{URL: "https://registry-1.docker.io"}, tel)
	if err != nil {
		t.Fatal(err)
	}
	const repository = "library/alpine"
	accept := []string{"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"}
	remaining := func() string {
		t.Helper()
		resp, err := c.do(t.Context(), http.MethodHead, repository, "manifests/latest", accept)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.Header.Get("Ratelimit-Remaining")
	}
	before := remaining()
	tags, _, err := c.Tags(t.Context(), repository, "n=10")
	if err != nil || len(tags) != 10 {
		t.Fatalf("tags %v, %v; want 10", tags, err)
	}
	for _, tag := range append(tags, "3.20") {
		digest, err := c.Digest(t.Context(), repository, tag, accept)
		if err != nil || digest == "" {
			t.Errorf("%s: digest %q, %v", tag, digest, err)
		}
		if tag != "3.20" {
			continue
		}
		pushed, err := c.Pushed(t.Context(), repository, tag, digest)
		if err != nil || pushed.IsZero() || time.Since(pushed) < 30*24*time.Hour {
			t.Errorf("%s was pushed %s, %v; want long ago", tag, pushed, err)
		}
	}
	if after := remaining(); before == "" || after != before {
		t.Errorf("ratelimit-remaining went from %q to %q, want no change", before, after)
	}
}

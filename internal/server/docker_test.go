package server

import (
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/autobutler-org/larder/internal/config"
)

// TestDockerPull pulls a real image from Docker Hub with the Docker CLI. It
// needs the network and a Docker daemon on this machine, so it runs only when
// asked: make test/docker. Docker Desktop's daemon runs in a virtual machine
// and cannot reach a loopback address here.
func TestDockerPull(t *testing.T) {
	if os.Getenv("LARDER_TEST_DOCKER") == "" {
		t.Skip("set LARDER_TEST_DOCKER=1, or run make test/docker")
	}
	clearOTEL(t)
	// Counts what reaches Docker Hub without standing in its way.
	c := newCollector(t)
	issuer := newIssuer(t)
	backing := newServices(t)
	backing.auth = issuer.config([]string{"docker.io/library/"})
	l := backing.start(t, map[string]config.Upstream{"docker.io": {URL: "https://registry-1.docker.io"}})
	_, exchanged := l.exchange(t, issuer.sign(t, issuer.claims()))
	// Keeps the logins out of this machine's own configuration.
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	base, err := url.Parse(l.URL)
	if err != nil {
		t.Fatal(err)
	}
	image := "localhost:" + base.Port() + "/docker.io/library/alpine:3.22"
	docker := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), "docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("docker %v: %v\n%s\n%s", args, err, out, l.logs)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "docker", "pull", image).CombinedOutput(); err == nil {
		t.Errorf("docker pulled without a login: %s", out)
	}
	for _, token := range []string{l.token, exchanged} {
		login := exec.CommandContext(t.Context(), "docker", "login", "--username", "anyone", "--password-stdin", "localhost:"+base.Port())
		login.Stdin = strings.NewReader(token)
		if out, err := login.CombinedOutput(); err != nil {
			t.Fatalf("docker login: %v\n%s\n%s", err, out, l.logs)
		}
		docker("pull", image)
		docker("image", "rm", image)
		docker("logout", "localhost:"+base.Port())
	}
	l.flush(t)
	if n := c.sum("larder.requests", "operation", "blob", "outcome", "ok"); n == 0 {
		t.Error("docker requested no blob from larder")
	}
	misses := c.sum("larder.requests", "operation", "blob", "cache", "miss")
	if objects := float64(len(l.bucket.Objects(t))); misses >= objects {
		t.Errorf("%v blob misses for %v stored objects: the second pull fetched blobs again", misses, objects)
	}
}

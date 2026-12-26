package server

import (
	"crypto/rand"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/autobutler-org/larder/internal/config"
)

func needDocker(t *testing.T) {
	t.Helper()
	if os.Getenv("LARDER_TEST_DOCKER") == "" {
		t.Skip("set LARDER_TEST_DOCKER=1, or run make test/docker")
	}
}

// TestDockerPull pulls a real image from Docker Hub with the Docker CLI. It
// needs the network and a Docker daemon on this machine, so it runs only when
// asked: make test/docker. Docker Desktop's daemon runs in a virtual machine
// and cannot reach a loopback address here.
func TestDockerPull(t *testing.T) {
	needDocker(t)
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

// client runs the programs people push with, in a directory of its own.
type client struct {
	dir, host string
	l         *larder
}

// newClient keeps the logins out of this machine's own configuration. front is
// the address of l, or of something before it.
func newClient(t *testing.T, l *larder, front string) client {
	t.Helper()
	base, err := url.Parse(front)
	if err != nil {
		t.Fatal(err)
	}
	c := client{dir: t.TempDir(), host: "localhost:" + base.Port(), l: l}
	t.Setenv("DOCKER_CONFIG", filepath.Join(c.dir, "docker"))
	t.Setenv("HELM_REGISTRY_CONFIG", filepath.Join(c.dir, "helm.json"))
	t.Setenv("COSIGN_PASSWORD", "")
	return c
}

func (c client) try(t *testing.T, stdin, command string, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), command, args...)
	cmd.Dir, cmd.Stdin = c.dir, strings.NewReader(stdin)
	return cmd.CombinedOutput()
}

func (c client) run(t *testing.T, stdin, command string, args ...string) string {
	t.Helper()
	out, err := c.try(t, stdin, command, args...)
	if err != nil {
		t.Fatalf("%s %v: %v\n%s\n%s", command, args, err, out, c.l.logs)
	}
	return string(out)
}

// TestDockerPush pushes with docker, whose server is killed during the first
// upload, and an image for two platforms with docker buildx.
func TestDockerPush(t *testing.T) {
	needDocker(t)
	clearOTEL(t)
	shared := newServices(t)
	survivor := shared.start(t, nil)
	reached, k := shared.linked(t)
	c := newClient(t, survivor, flaky(t, reached.start(t, nil), survivor, k).URL)
	for name, text := range map[string]string{"Dockerfile": "FROM scratch\nCOPY content /content\n", "content": rand.Text()} {
		if err := os.WriteFile(filepath.Join(c.dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c.run(t, survivor.token, "docker", "login", "--username", "anyone", "--password-stdin", c.host)
	image := c.host + "/ours/app:v1"
	c.run(t, "", "docker", "build", "--tag", image, ".")
	if out, err := c.try(t, "", "docker", "push", image); err != nil {
		// Docker's classic image store sends a lost upload again by itself. The
		// containerd one gives up, and its user runs the command again.
		if !strings.Contains(c.run(t, "", "docker", "info", "--format", "{{.DriverStatus}}"), "io.containerd.snapshotter") {
			t.Fatalf("the push did not survive: %v\n%s\n%s", err, out, c.l.logs)
		}
		c.run(t, "", "docker", "push", image)
	}
	c.run(t, "", "docker", "image", "rm", image)
	c.run(t, "", "docker", "pull", image)
	c.run(t, "", "docker", "image", "rm", image)

	builder := "larder-test-" + strings.ToLower(rand.Text())
	c.run(t, "", "docker", "buildx", "create", "--name", builder, "--driver", "docker-container", "--driver-opt", "network=host")
	defer c.run(t, "", "docker", "buildx", "rm", builder)
	many := c.host + "/ours/many:v1"
	c.run(t, "", "docker", "buildx", "build", "--builder", builder, "--platform", "linux/amd64,linux/arm64", "--tag", many, "--push", ".")
	inspected := c.run(t, "", "docker", "buildx", "imagetools", "inspect", many)
	if !strings.Contains(inspected, "linux/amd64") || !strings.Contains(inspected, "linux/arm64") {
		t.Errorf("the pushed index is %s", inspected)
	}
}

// TestHelmAndCosign pushes a chart and signs it. It needs no Docker, and runs
// with make test/docker because it needs programs from outside go.mod too.
func TestHelmAndCosign(t *testing.T) {
	needDocker(t)
	clearOTEL(t)
	l := start(t, nil)
	c := newClient(t, l, l.URL)
	c.run(t, l.token, "helm", "registry", "login", "--plain-http", "--username", "anyone", "--password-stdin", c.host)
	c.run(t, "", "helm", "create", "quark")
	c.run(t, "", "helm", "package", "quark", "--version", "1.2.3")
	c.run(t, "", "helm", "push", "--plain-http", "quark-1.2.3.tgz", "oci://"+c.host+"/ours/charts")
	c.run(t, "", "helm", "pull", "--plain-http", "oci://"+c.host+"/ours/charts/quark", "--version", "1.2.3", "--destination", t.TempDir())

	c.run(t, l.token, "cosign", "login", "--username", "anyone", "--password-stdin", c.host)
	resp, _ := l.do(t, "HEAD", "/v2/ours/charts/quark/manifests/1.2.3")
	digest := resp.Header.Get("Docker-Content-Digest")
	signed := c.host + "/ours/charts/quark@" + digest
	c.run(t, "", "cosign", "generate-key-pair")
	// With no services in it, nothing leaves this machine.
	c.run(t, "", "cosign", "signing-config", "create", "--out", "offline.json")
	c.run(t, "", "cosign", "sign", "--yes", "--key", "cosign.key", "--signing-config", "offline.json", signed)
	c.run(t, "", "cosign", "verify", "--key", "cosign.pub", "--insecure-ignore-tlog=true", signed)
	if _, answer := l.get(t, "/v2/ours/charts/quark/referrers/"+digest); !strings.Contains(string(answer), "sigstore") {
		t.Errorf("the signature is not a referrer: %s", answer)
	}
}

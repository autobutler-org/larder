package deploy

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// debianImage is Debian 13 with systemd, which the image itself lacks. systemd
// mounts a service's credentials in a namespace of its own, and they reach the
// service only if mounts are shared. A machine boots like that, and a container
// does not.
const debianImage = `FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
RUN apt-get update && apt-get install --yes --no-install-recommends systemd systemd-sysv ca-certificates
STOPSIGNAL SIGRTMIN+3
CMD ["/bin/sh", "-c", "mount --make-rshared / && exec /sbin/init"]
`

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestLinuxExampleIsValid(t *testing.T) {
	if _, err := config.Parse([]byte(readFile(t, "linux/larder.yaml"))); err != nil {
		t.Error(err)
	}
}

// composeImage returns the pinned image of a service in compose.yaml.
func composeImage(t *testing.T, repository string) string {
	t.Helper()
	image := regexp.MustCompile(regexp.QuoteMeta(repository) + `:[^\s}]+@sha256:[0-9a-f]{64}`).FindString(readFile(t, "../compose.yaml"))
	if image == "" {
		t.Fatalf("compose.yaml has no image %s", repository)
	}
	return image
}

// commands returns the nth block of commands under a heading of docs/linux.md.
func commands(t *testing.T, heading string, n int) string {
	t.Helper()
	_, section, ok := strings.Cut(readFile(t, "../docs/linux.md"), "# "+heading+"\n")
	if !ok {
		t.Fatalf("docs/linux.md has no heading %q", heading)
	}
	section, _, _ = strings.Cut(section, "\n#")
	blocks := regexp.MustCompile("(?s)```sh\n(.*?)```").FindAllStringSubmatch(section, -1)
	if n >= len(blocks) {
		t.Fatalf("docs/linux.md has %d blocks of commands under %q", len(blocks), heading)
	}
	return blocks[n][1]
}

// TestDebian installs the release archive on Debian with the commands of
// docs/linux.md, beside a Postgres and an S3-compatible server and nothing else.
func TestDebian(t *testing.T) {
	needs(t, "LARDER_TEST_DEBIAN", "test/debian")
	id := "larder-debian-" + strings.ToLower(rand.Text()[:8])
	files := t.TempDir()
	run(t, "", "linux/package.sh", "test", files)
	run(t, debianImage, "docker", "build", "--tag", id, "-")
	run(t, "", "docker", "network", "create", id)
	t.Cleanup(func() {
		// The test's own context has ended by now.
		for _, args := range [][]string{
			{"rm", "--force", "--volumes", id, id + "-postgres", id + "-s3"}, {"network", "rm", id}, {"image", "rm", "--force", id},
		} {
			if _, err := try(context.Background(), "", "docker", args...); err != nil {
				t.Log(err)
			}
		}
	})
	const password = "only-for-this-test"
	run(t, "", "docker", "run", "--detach", "--name", id+"-postgres", "--network", id, "--network-alias", "postgres",
		"--env", "POSTGRES_USER=larder", "--env", "POSTGRES_PASSWORD="+password, composeImage(t, "postgres"))
	run(t, "", "docker", "run", "--detach", "--name", id+"-s3", "--network", id, "--network-alias", "s3", "--publish", "127.0.0.1::7070",
		"--env", "ROOT_ACCESS_KEY=larder", "--env", "ROOT_SECRET_KEY="+password, composeImage(t, "versity/versitygw"), "--quiet", "posix", "/tmp")
	run(t, "", "docker", "run", "--detach", "--name", id, "--network", id, "--privileged", "--cgroupns", "private",
		"--tmpfs", "/run", "--tmpfs", "/run/lock", "--publish", "127.0.0.1::443", "--publish", "127.0.0.1::9464", id)
	address := func(container, port string) string {
		t.Helper()
		first, _, _ := strings.Cut(run(t, "", "docker", "port", container, port), "\n")
		return first
	}
	// sh runs a script as root, and stops at the first command that fails.
	sh := func(script string) string {
		t.Helper()
		return run(t, "set -eu\ncd /root\n"+script, "docker", "exec", "--interactive", id, "bash")
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, err := try(context.Background(), "", "docker", "exec", id, "bash", "-c", "systemctl status --no-pager larder; journalctl --no-pager --lines 200")
			t.Log(logs, err)
		}
	})

	s3, err := minio.New(address(id+"-s3", "7070"), &minio.Options{Creds: credentials.NewStaticV4("larder", password, ""), Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, func() error { return s3.MakeBucket(t.Context(), "example-larder", minio.MakeBucketOptions{}) })
	eventually(t, 30*time.Second, func() error {
		_, err := try(t.Context(), "", "docker", "exec", id, "systemctl", "show", "--property", "Version")
		return err
	})

	eventually(t, 30*time.Second, func() error {
		// Over TCP: the image's setup phase answers on the socket only.
		_, err := try(t.Context(), "", "docker", "exec", id+"-postgres", "pg_isready", "--host", "127.0.0.1", "--username", "larder")
		return err
	})

	// Install. The archive for this machine's processor is the only one there.
	for _, name := range []string{"larder_test_linux_" + runtime.GOARCH + ".tar.gz", "SHA256SUMS"} {
		run(t, "", "docker", "cp", filepath.Join(files, name), id+":/root/")
	}
	sh(commands(t, "Install", 0))
	sh("sed -i -e 's|https://larder.example.com|https://" + publicName + "|' -e 's|https://nyc3.digitaloceanspaces.com|http://s3:7070|' /etc/larder/larder.yaml")
	sh("umask 077\nprintf %s 'postgres://larder:" + password + "@postgres/larder' >/etc/larder/secrets/database-url\n" +
		"printf %s 'larder:" + password + "' >/etc/larder/secrets/s3\n" + commands(t, "Secrets", 0))
	installCertificate := func() []byte {
		t.Helper()
		cert, key := certificate(t)
		sh("cat >tls.crt <<'end'\n" + string(cert) + "end\ncat >tls.key <<'end'\n" + string(key) + "end\n" + commands(t, "Certificate", 0))
		return cert
	}
	cert := installCertificate()

	// Start. larder doctor is one of the commands, and needs a running server.
	enable, doctor, ok := strings.Cut(commands(t, "Start", 0), "\n")
	if !ok || !strings.Contains(doctor, "larder doctor") {
		t.Fatalf("docs/linux.md starts larder with %q", enable)
	}
	sh(enable)
	eventually(t, time.Minute, func() error {
		_, err := try(t.Context(), "", "docker", "exec", id, "bash", "-c", "journalctl --unit larder | grep '\"msg\":\"listening\"'")
		return err
	})
	t.Log(sh(doctor))
	token := sh(commands(t, "Start", 1))
	client := func() registryClient { return newRegistryClient(t, address(id, "443"), token, cert) }
	first, err := client().pull(t.Context(), smallImage)
	if err != nil {
		t.Fatal(err)
	}

	// A renewed certificate and new exceptions need no restart.
	process := func() string { t.Helper(); return sh("systemctl show --property MainPID larder") }
	before := process()
	cert = installCertificate()
	if _, err := client().pull(t.Context(), smallImage); err != nil {
		t.Errorf("with the renewed certificate: %v", err)
	}
	sh("echo 'deny: [{protocol: oci, name: registry.k8s.io/evil, version: \"*\", reason: test}]' >/etc/larder/exceptions.yaml\n" +
		commands(t, "Change the exceptions", 0))
	if after := process(); after != before {
		t.Errorf("larder was restarted: %s, then %s", before, after)
	}

	// After a restart, with a new environment and without the upstream, the
	// image comes from the cache.
	sh("printf '%s\\n' OTEL_METRICS_EXPORTER=prometheus OTEL_EXPORTER_PROMETHEUS_HOST=0.0.0.0 >>/etc/larder/larder.env\n" +
		"echo '127.0.0.1 registry.k8s.io' >>/etc/hosts\n" + commands(t, "Upgrade", 0))
	var second string
	eventually(t, time.Minute, func() (err error) {
		second, err = client().pull(t.Context(), smallImage)
		return err
	})
	if second != first {
		t.Errorf("pulled %s, then %s", first, second)
	}
	if _, err := client().pull(t.Context(), "registry.k8s.io/pause:3.9"); err == nil {
		t.Error("the upstream was still there, so the second pull proves nothing")
	}
	metrics := scrape(t, "http://"+address(id, "9464")+"/metrics")
	if !regexp.MustCompile(`(?m)^larder_requests_total\{.*cache="hit".*operation="blob"`).MatchString(metrics) {
		t.Errorf("no cached layer was counted:\n%s", metrics)
	}

	// The threshold is in tenths: 2.0 of 10, where 0 is the least exposed.
	sh("systemd-analyze verify /etc/systemd/system/larder.service\nsystemd-analyze security --no-pager --threshold=20 larder.service")
	sh("systemctl stop larder")
	if got := sh("systemctl show --property Result --property ExecMainStatus larder"); !strings.Contains(got, "Result=success") || !strings.Contains(got, "ExecMainStatus=0") {
		t.Errorf("after a stop: %s", got)
	}
}

func scrape(t *testing.T, address string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatal(fmt.Errorf("GET %s: %d, %w", address, resp.StatusCode, err))
	}
	return string(body)
}

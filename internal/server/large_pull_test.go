package server

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
)

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// TestLargePull pulls a 2 GiB layer that is not cached, with Docker and with
// containerd. Larder sends nothing of a layer before it has verified all of it,
// so the upstream is slow enough to show whether the clients wait. Run it with
// make test/large-pull. docs/design.md has the result.
func TestLargePull(t *testing.T) {
	rate, err := strconv.Atoi(os.Getenv("LARDER_TEST_LARGE_PULL_RATE"))
	if err != nil || rate < 1 {
		t.Skip("set LARDER_TEST_LARGE_PULL_RATE to the upstream's MB/s, or run make test/large-pull")
	}
	clearOTEL(t)
	const gibibytes = 2 << 30
	var header bytes.Buffer
	if err := tar.NewWriter(&header).WriteHeader(&tar.Header{Name: "large", Size: gibibytes, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	const trailer = 1024
	size := int64(header.Len()) + gibibytes + trailer
	layer := func() io.Reader {
		return io.MultiReader(bytes.NewReader(header.Bytes()), io.LimitReader(zeros{}, gibibytes+trailer))
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, layer()); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("sha256:%x", hash.Sum(nil))
	encode := func(v any) (raw []byte, digest string) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw, fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	}
	type object = map[string]any
	image, imageDigest := encode(object{
		"architecture": "amd64", "os": "linux", "config": object{},
		"rootfs": object{"type": "layers", "diff_ids": []string{digest}},
	})
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	manifest, _ := encode(object{
		"schemaVersion": 2, "mediaType": manifestType,
		"config": object{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": imageDigest, "size": len(image)},
		"layers": []object{{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest, "size": size}},
	})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/":
		case strings.Contains(r.URL.Path, "/manifests/"):
			w.Header().Set("Content-Type", manifestType)
			_, _ = w.Write(manifest)
		case strings.HasSuffix(r.URL.Path, imageDigest):
			_, _ = w.Write(image)
		case strings.HasSuffix(r.URL.Path, digest):
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
			body, begin := layer(), time.Now()
			for sent := int64(0); sent < size; {
				n, err := io.CopyN(w, body, 1e6)
				if sent += n; err != nil {
					return
				}
				time.Sleep(time.Until(begin.Add(time.Duration(sent) * time.Microsecond / time.Duration(rate))))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer up.Close()

	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	address := strings.Replace(l.URL, "http://127.0.0.1", "localhost", 1)
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	login := exec.CommandContext(t.Context(), "docker", "login", "--username", "anyone", "--password-stdin", address)
	login.Stdin = strings.NewReader(l.token)
	if out, err := login.CombinedOutput(); err != nil {
		t.Fatalf("docker login: %v\n%s", err, out)
	}
	// Each client has its own repository, so both layers are uncached.
	t.Run("clients", func(t *testing.T) {
		for client, command := range map[string][]string{
			"docker":     {"docker", "pull", address + "/a.io/docker:latest"},
			"containerd": {"sudo", "ctr", "--namespace", "larder-test", "images", "pull", "--plain-http", "--user", "anyone:" + l.token, address + "/a.io/containerd:latest"},
		} {
			t.Run(client, func(t *testing.T) {
				t.Parallel()
				begin := time.Now()
				out, err := exec.CommandContext(t.Context(), command[0], command[1:]...).CombinedOutput()
				t.Logf("%s pulled for %s from an upstream with %d MB/s: %v", client, time.Since(begin).Round(time.Second), rate, err)
				if err != nil {
					t.Errorf("%s\n%s", bytes.ReplaceAll(out[max(0, len(out)-2000):], []byte(l.token), []byte("TOKEN")), l.logs)
				}
			})
		}
	})
	for _, version := range [][]string{{"docker", "version", "--format", "docker {{.Server.Version}}"}, {"sudo", "ctr", "version"}} {
		out, _ := exec.CommandContext(t.Context(), version[0], version[1:]...).CombinedOutput()
		t.Logf("%s", out)
	}
	t.Log(l.logs)
}

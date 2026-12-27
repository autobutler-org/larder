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
// containerd, from an upstream that is slow enough to show whether the clients
// wait. Then it pulls a smaller one whose last byte is wrong, which has to fail.
// Run it with make test/large-pull. docs/design.md has the result.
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
	// Takes 20 seconds, so that larder has sent some of it before it knows.
	damagedSize := int64(rate) * 20e6
	damaged := func(last string) io.Reader {
		return io.MultiReader(io.LimitReader(zeros{}, damagedSize-1), strings.NewReader(last))
	}
	digestOf := func(content io.Reader) string {
		hash := sha256.New()
		if _, err := io.Copy(hash, content); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("sha256:%x", hash.Sum(nil))
	}
	digest, damagedDigest := digestOf(layer()), digestOf(damaged("\x00"))
	encode := func(v any) (raw []byte, digest string) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw, fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	}
	type object = map[string]any
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	describe := func(digest string, size int64) (manifest, image []byte, imageDigest string) {
		image, imageDigest = encode(object{
			"architecture": "amd64", "os": "linux", "config": object{},
			"rootfs": object{"type": "layers", "diff_ids": []string{digest}},
		})
		manifest, _ = encode(object{
			"schemaVersion": 2, "mediaType": manifestType,
			"config": object{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": imageDigest, "size": len(image)},
			"layers": []object{{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest, "size": size}},
		})
		return manifest, image, imageDigest
	}
	manifest, image, imageDigest := describe(digest, size)
	damagedManifest, damagedImage, damagedImageDigest := describe(damagedDigest, damagedSize)
	send := func(w http.ResponseWriter, body io.Reader, size int64) {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		begin := time.Now()
		for sent := int64(0); sent < size; {
			n, err := io.CopyN(w, body, min(1e6, size-sent))
			if sent += n; err != nil {
				return
			}
			time.Sleep(time.Until(begin.Add(time.Duration(sent) * time.Microsecond / time.Duration(rate))))
		}
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/":
		case strings.Contains(r.URL.Path, "/damaged-") && strings.Contains(r.URL.Path, "/manifests/"):
			w.Header().Set("Content-Type", manifestType)
			_, _ = w.Write(damagedManifest)
		case strings.HasSuffix(r.URL.Path, damagedImageDigest):
			_, _ = w.Write(damagedImage)
		case strings.HasSuffix(r.URL.Path, damagedDigest):
			send(w, damaged("\x01"), damagedSize)
		case strings.Contains(r.URL.Path, "/manifests/"):
			w.Header().Set("Content-Type", manifestType)
			_, _ = w.Write(manifest)
		case strings.HasSuffix(r.URL.Path, imageDigest):
			_, _ = w.Write(image)
		case strings.HasSuffix(r.URL.Path, digest):
			send(w, layer(), size)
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
	// Each client has its own repository, so every layer is uncached.
	pull := func(t *testing.T, client, prefix string) ([]byte, error) {
		command := []string{"docker", "pull", address + "/a.io/" + prefix + "docker:latest"}
		if client == "containerd" {
			command = []string{"sudo", "ctr", "--namespace", "larder-test", "images", "pull", "--plain-http", "--user", "anyone:" + l.token, address + "/a.io/" + prefix + "containerd:latest"}
		}
		begin := time.Now()
		out, err := exec.CommandContext(t.Context(), command[0], command[1:]...).CombinedOutput()
		t.Logf("%s pulled for %s from an upstream with %d MB/s: %v", client, time.Since(begin).Round(time.Second), rate, err)
		return bytes.ReplaceAll(out[max(0, len(out)-2000):], []byte(l.token), []byte("TOKEN")), err
	}
	t.Run("clients", func(t *testing.T) {
		for _, client := range []string{"docker", "containerd"} {
			t.Run(client, func(t *testing.T) {
				t.Parallel()
				if out, err := pull(t, client, ""); err != nil {
					t.Errorf("%s\n%s", out, l.logs)
				}
			})
			t.Run(client+" damaged", func(t *testing.T) {
				t.Parallel()
				out, err := pull(t, client, "damaged-")
				if err == nil {
					t.Error("a layer that does not match its digest was accepted")
				}
				t.Logf("%s", out)
			})
		}
	})
	if n := strings.Count(l.logs.String(), "does not match its digest"); n < 2 {
		t.Errorf("larder logged %d mismatches, want one for each client", n)
	}
	var stored int
	if err := l.pool(t).QueryRow(t.Context(), "SELECT count(*) FROM objects WHERE digest = $1", damagedDigest).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("%d damaged layers are stored, %v", stored, err)
	}
	for _, version := range [][]string{{"docker", "version", "--format", "docker {{.Server.Version}}"}, {"sudo", "ctr", "version"}} {
		out, _ := exec.CommandContext(t.Context(), version[0], version[1:]...).CombinedOutput()
		t.Logf("%s", out)
	}
	t.Log(l.logs)
}

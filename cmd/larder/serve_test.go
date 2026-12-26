package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/testenv"
)

func serveConfig(t *testing.T, listen, databaseURL string, bucket testenv.Bucket) string {
	t.Helper()
	return writeConfig(t, fmt.Sprintf(`
listen: %s
database: {url_file: %s}
storage: {endpoint: "%s", bucket: %s, credentials_file: %s}
oci: {upstreams: {a.io: {url: https://a.io}}}
`, listen, writeConfig(t, databaseURL), bucket.Endpoint, bucket.Name, writeConfig(t, bucket.AccessKey+":"+bucket.SecretKey)))
}

func TestServe(t *testing.T) {
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "OTEL_") {
			t.Setenv(name, "")
		}
	}
	path := serveConfig(t, "127.0.0.1:0", testenv.Postgres(t), testenv.NewBucket(t))
	if code, _, stderr := runCLI(t, "serve", "--config", path); code != 1 || !strings.Contains(stderr, "run `larder migrate`") {
		t.Fatalf("on an empty database: exit code %d, stderr %q; want it refused with the command to run", code, stderr)
	}
	for _, want := range []string{"applied 1 migrations", "applied 0 migrations"} {
		if code, stdout, stderr := runCLI(t, "migrate", "--config", path); code != 0 || !strings.Contains(stdout, want) {
			t.Fatalf("migrate: exit code %d, %q, %q; want %q", code, stdout, stderr, want)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	logs, stderr := io.Pipe()
	code := make(chan int, 1)
	go func() {
		code <- dispatch(ctx, []string{"serve", "--config", path}, io.Discard, stderr)
		_ = stderr.Close()
	}()

	lines := bufio.NewScanner(logs)
	if !lines.Scan() {
		t.Fatal("larder logged nothing")
	}
	var started struct{ Msg, Addr string }
	if err := json.Unmarshal(lines.Bytes(), &started); err != nil || started.Msg != "listening" {
		t.Fatalf("first log line %q, %v; want listening", lines.Text(), err)
	}
	go func() {
		// Keep reading, so logging never blocks.
		_, _ = io.Copy(io.Discard, logs)
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+started.Addr+"/readyz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/readyz: %d", resp.StatusCode)
	}
	cancel()
	if got := <-code; got != 0 {
		t.Errorf("exit code %d after an interrupt, want 0", got)
	}
}

func TestServeSaysWhenTheAddressIsTaken(t *testing.T) {
	taken, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	// Fails before it needs either service.
	path := serveConfig(t, taken.Addr().String(), "postgres://unused", testenv.Bucket{Name: "unused", Endpoint: "http://unused"})
	code, _, stderr := runCLI(t, "serve", "--config", path)
	if code != 1 || !strings.Contains(stderr, "another listen address") {
		t.Errorf("exit code %d, stderr %q", code, stderr)
	}
}

package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/testenv"
)

func serveConfig(t *testing.T, listen, databaseURL string, bucket testenv.Bucket) string {
	t.Helper()
	rootKey := filepath.Join(t.TempDir(), "root.key")
	if code, stdout, stderr := runCLI(t, "key", "generate", "--out", rootKey); code != 0 || !strings.Contains(stdout, rootKey) {
		t.Fatalf("key generate: exit code %d, %q, %q", code, stdout, stderr)
	}
	return writeConfig(t, fmt.Sprintf(`
listen: %s
database: {url_file: %s}
storage: {endpoint: "%s", bucket: %s, credentials_file: %s}
encryption: {root_key_files: [%s]}
oci: {hosted: [ours/]}
`, listen, writeConfig(t, databaseURL), bucket.Endpoint, bucket.Name, writeConfig(t, bucket.AccessKey+":"+bucket.SecretKey), rootKey))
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
	for _, want := range []string{"applied 11 migrations", "applied 0 migrations"} {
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

// A signal makes a running server read the exceptions file again, and larder
// doctor says when it has.
func TestReloadAndDoctor(t *testing.T) {
	path := serveConfig(t, "127.0.0.1:0", testenv.Postgres(t), testenv.NewBucket(t))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	exceptions := writeConfig(t, "")
	path = writeConfig(t, string(raw)+"age_gate: {exceptions_file: "+exceptions+"}\n")
	if code, _, stderr := runCLI(t, "migrate", "--config", path); code != 0 {
		t.Fatal(stderr)
	}
	if code, stdout, stderr := runCLI(t, "doctor", "--config", path); code != 1 || !strings.Contains(stdout, "failed   servers: no server is running\n         Start larder serve") {
		t.Errorf("without a server: exit code %d, %q, %q", code, stdout, stderr)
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
	expect := func(message string) {
		t.Helper()
		for lines.Scan() {
			if strings.Contains(lines.Text(), message) {
				return
			}
		}
		t.Fatalf("larder never logged %q", message)
	}
	hangUp := func() {
		t.Helper()
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
	}
	expect(`"msg":"listening"`)
	doctor := func(want int, output string, args ...string) {
		t.Helper()
		if code, stdout, stderr := runCLI(t, append([]string{"doctor", "--config", path}, args...)...); code != want || !strings.Contains(stdout+stderr, output) {
			t.Errorf("doctor %v: exit code %d, %q, %q; want %d and %q", args, code, stdout, stderr, want, output)
		}
	}
	doctor(0, "1 of 1 running servers")
	if err := os.WriteFile(exceptions, []byte("deny: [{protocol: oci, name: a.io/evil, version: '*', reason: malware}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	doctor(1, "0 of 1 running servers")
	doctor(1, "after 10ms", "--wait-config", "--timeout", "10ms")
	hangUp()
	expect("reloaded the exceptions")
	doctor(0, "1 of 1 running servers", "--wait-config")
	if err := os.WriteFile(exceptions, []byte("deny: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	hangUp()
	expect("were not reloaded")
	doctor(1, "parse YAML")
	go func() { _, _ = io.Copy(io.Discard, logs) }()
	cancel()
	if got := <-code; got != 0 {
		t.Errorf("exit code %d after an interrupt, want 0", got)
	}
}

func TestDoctorChecksTheBucket(t *testing.T) {
	bucket := testenv.NewBucket(t)
	path := serveConfig(t, "127.0.0.1:0", testenv.Postgres(t), bucket)
	if code, _, stderr := runCLI(t, "migrate", "--config", path); code != 0 {
		t.Fatal(stderr)
	}
	_, stdout, _ := runCLI(t, "doctor", "--config", path)
	for _, want := range []string{
		"ok       config: ", "ok       database: Postgres 1", "ok       schema: every migration", "ok       clock: ", "ok       connections: ",
		"ok       root key: it is valid, and the first server", "ok       exceptions: ", "ok       bucket: the bucket " + bucket.Name + " can be", "ok       telemetry: ",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("doctor said %q; want %q", stdout, want)
		}
	}
	readOnly := bucket.Through(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut {
			testenv.Denies(w)
			return true
		}
		return false
	})
	path = serveConfig(t, "127.0.0.1:0", testenv.Postgres(t), readOnly)
	if code, stdout, _ := runCLI(t, "doctor", "--config", path); code != 1 || !strings.Contains(stdout, "s3:PutObject") || !strings.Contains(stdout, "failed   schema: ") {
		t.Errorf("exit code %d, %q; want the permission and the schema named", code, stdout)
	}
}

func TestTokenCommands(t *testing.T) {
	path := serveConfig(t, "127.0.0.1:0", testenv.Postgres(t), testenv.NewBucket(t))
	run := func(want int, args ...string) (stdout, stderr string) {
		t.Helper()
		code, stdout, stderr := runCLI(t, append(args, "--config", path)...)
		if code != want {
			t.Fatalf("%v: exit code %d, %q, %q", args, code, stdout, stderr)
		}
		return stdout, stderr
	}
	if _, stderr := run(1, "token", "list"); !strings.Contains(stderr, "run `larder migrate`") {
		t.Errorf("on an empty database: %q", stderr)
	}
	run(0, "migrate")
	if _, stderr := run(1, "token", "create", "--name", "alice", "--read", "docker.io/*"); !strings.Contains(stderr, "ends in a slash") {
		t.Errorf("a bad name: %q", stderr)
	}
	secret, note := run(0, "token", "create", "--name", "alice", "--read", "docker.io/,ghcr.io/a/b", "--expires", "30d")
	parts := strings.Split(strings.TrimSpace(secret), "_")
	if len(parts) != 3 || parts[0] != "larder" || strings.Contains(note, parts[2]) || !strings.Contains(note, parts[1]) {
		t.Fatalf("printed %q and %q, want the token alone on standard output", secret, note)
	}
	list, _ := run(0, "token", "list")
	if !strings.Contains(list, parts[1]) || !strings.Contains(list, `"alice"  read=docker.io/,ghcr.io/a/b`) || strings.Contains(list, parts[2]) {
		t.Errorf("listed %q", list)
	}
	run(0, "token", "revoke", "--id", parts[1])
	if _, stderr := run(1, "token", "revoke", "--id", parts[1]); !strings.Contains(stderr, "no token with that id") {
		t.Errorf("revoked twice: %q", stderr)
	}
	if list, _ := run(0, "token", "list"); list != "" {
		t.Errorf("listed %q after revoking", list)
	}
}

func TestRenewedCertificateIsServed(t *testing.T) {
	dir := t.TempDir()
	files := config.TLS{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}
	if _, err := tlsConfig(files, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("missing files were accepted")
	}
	issue := func(serial int64) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
		cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		for path, block := range map[string]*pem.Block{files.CertFile: {Type: "CERTIFICATE", Bytes: cert}, files.KeyFile: {Type: "PRIVATE KEY", Bytes: private}} {
			if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	issue(1)
	cfg, err := tlsConfig(files, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = cfg
	// httptest adds a certificate of its own unless there is one.
	listener := tls.NewListener(srv.Listener, cfg)
	srv.Listener = listener
	srv.Start()
	defer srv.Close()
	serial := func(version uint16) (int64, error) {
		dialer := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MaxVersion: version}} //nolint:gosec // only the serial number is read
		conn, err := dialer.DialContext(t.Context(), "tcp", listener.Addr().String())
		if err != nil {
			return 0, err
		}
		defer conn.Close()
		return conn.(*tls.Conn).ConnectionState().PeerCertificates[0].SerialNumber.Int64(), nil
	}
	check := func(when string, want int64) {
		t.Helper()
		if got, err := serial(tls.VersionTLS13); err != nil || got != want {
			t.Errorf("%s: certificate %d, %v; want %d", when, got, err, want)
		}
	}
	check("at first", 1)
	issue(2)
	check("after renewal", 2)
	// A client with Go's defaults, which are those of many container clients.
	conn, err := (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}).DialContext(t.Context(), "tcp", listener.Addr().String()) //nolint:gosec // only the key exchange is read
	if err != nil {
		t.Fatal(err)
	}
	if got := conn.(*tls.Conn).ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Errorf("the key exchange is %s, want the post-quantum X25519MLKEM768", got)
	}
	_ = conn.Close()
	if err := os.WriteFile(files.KeyFile, []byte("half written"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("with a broken key file", 2)
	if _, err := serial(tls.VersionTLS12); err == nil {
		t.Error("TLS 1.2 was accepted")
	}
}

func TestServeNeedsARootKey(t *testing.T) {
	path := serveConfig(t, "127.0.0.1:0", "postgres://unused", testenv.Bucket{Name: "unused", Endpoint: "http://unused"})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), "root.key", "none.key", 1)
	code, _, stderr := runCLI(t, "serve", "--config", writeConfig(t, text))
	if code != 1 || !strings.Contains(stderr, "larder key generate --out ") {
		t.Errorf("exit code %d, stderr %q; want the command that creates a key", code, stderr)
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

// A client that announces a body and never sends it must not hold its
// connection open.
func TestMissingBodyEndsTheRequest(t *testing.T) {
	const limit = 200 * time.Millisecond
	for name, handler := range map[string]http.HandlerFunc{
		"ignored": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
		"read":    func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) },
		// As an upload that is refused before its body is read.
		"refused": func(w http.ResponseWriter, _ *http.Request) {
			_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
			w.WriteHeader(http.StatusBadRequest)
		},
	} {
		t.Run(name, func(t *testing.T) {
			listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			web := newWebServer(handler, limit, time.Minute)
			go func() { _ = web.Serve(listener) }()
			defer web.Close()
			conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			begin := time.Now()
			_ = conn.SetDeadline(begin.Add(5 * time.Second))
			if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, conn); err != nil {
				t.Errorf("still open after %s: %v", time.Since(begin), err)
			}
		})
	}
}

// The limit must not end a slow answer to a request without a body, nor an
// upload whose handler moves the deadline as bytes arrive.
func TestSlowTransfersAreNotCut(t *testing.T) {
	const limit = 200 * time.Millisecond
	web := newWebServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(time.Minute))
			_, _ = io.Copy(io.Discard, r.Body)
		} else {
			time.Sleep(3 * limit)
		}
		if err := r.Context().Err(); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, "done")
	}), limit, limit)
	srv := httptest.NewUnstartedServer(web.Handler)
	srv.Config = web
	srv.Start()
	defer srv.Close()
	slow, send := io.Pipe()
	go func() {
		for range 4 {
			_, _ = io.WriteString(send, "x")
			time.Sleep(limit)
		}
		_ = send.Close()
	}()
	for method, body := range map[string]io.Reader{http.MethodGet: nil, http.MethodPut: slow} {
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL, body)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(got) != "done" {
			t.Errorf("%s: %d %q, %v", method, resp.StatusCode, got, err)
		}
	}
}

// A client that stops reading must not keep the download slot its handler
// holds. One that is only slow gets everything.
func TestStalledReaderEndsTheAnswer(t *testing.T) {
	const limit = 500 * time.Millisecond
	answer := make([]byte, 8<<20)
	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(protocol, func(t *testing.T) {
			ended := make(chan error, 1)
			web := newWebServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, err := w.Write(answer)
				ended <- err
			}), time.Minute, limit)
			srv := httptest.NewUnstartedServer(web.Handler)
			srv.Config = web
			srv.EnableHTTP2 = protocol == "HTTP/2.0"
			srv.StartTLS()
			defer srv.Close()
			get := func() *http.Response {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := srv.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				if resp.Proto != protocol {
					t.Fatalf("got %s", resp.Proto)
				}
				return resp
			}
			// Longer than the limit as a whole, and never idle for as long.
			slow := get()
			n := int64(0)
			for range 8 {
				time.Sleep(limit / 4)
				m, _ := io.CopyN(io.Discard, slow.Body, 1<<20)
				n += m
			}
			_ = slow.Body.Close()
			if err := <-ended; err != nil || n != int64(len(answer)) {
				t.Errorf("a slow client got %d bytes, %v", n, err)
			}
			stalled := get()
			defer stalled.Body.Close()
			select {
			case err := <-ended:
				if err == nil {
					t.Error("the answer went out whole, so the test proves nothing")
				}
			case <-time.After(20 * limit):
				t.Error("the handler still waits for a client that reads nothing")
			}
		})
	}
}

// What runs when larder is told to stop finishes, and nothing new starts.
func TestTransfersFinishOnShutdown(t *testing.T) {
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	running, finish := make(chan struct{}), make(chan struct{})
	web := newWebServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "first ")
		_ = http.NewResponseController(w).Flush()
		close(running)
		<-finish
		_, _ = io.WriteString(w, "second")
	}), time.Minute, time.Minute)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	reload, reloaded, ended := make(chan os.Signal), make(chan struct{}), make(chan error, 1)
	go func() {
		ended <- serveUntil(ctx, web, func() error { return web.Serve(listener) }, time.Minute, reload, func() { close(reloaded) })
	}()
	body := make(chan string, 1)
	go func() {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+listener.Addr().String(), nil)
		if err != nil {
			body <- err.Error()
			return
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			body <- err.Error()
			return
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		body <- fmt.Sprint(string(got), err)
	}()
	<-running
	stop()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", listener.Addr().String())
		if err != nil {
			break
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			t.Fatal("new connections are still accepted")
		}
	}
	reload <- syscall.SIGHUP
	<-reloaded
	close(finish)
	if got := <-body; got != "first second<nil>" {
		t.Errorf("the transfer gave %q", got)
	}
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

func TestShutdownHasALimit(t *testing.T) {
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	running := make(chan struct{})
	web := newWebServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(running)
		<-r.Context().Done()
	}), time.Minute, time.Minute)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ended := make(chan error, 1)
	go func() {
		ended <- serveUntil(ctx, web, func() error { return web.Serve(listener) }, 10*time.Millisecond, nil, nil)
	}()
	go func() {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+listener.Addr().String(), nil)
		if err != nil {
			return
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-running
	stop()
	if err := <-ended; err == nil || !strings.Contains(err.Error(), "still running after 10ms") {
		t.Errorf("ended with %v", err)
	}
}

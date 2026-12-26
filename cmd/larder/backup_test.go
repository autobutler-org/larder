package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/autobutler-org/larder/internal/testenv"
	"github.com/jackc/pgx/v5"
)

func execute(t *testing.T, databaseURL, sql string) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	if _, err := conn.Exec(t.Context(), sql); err != nil {
		t.Fatal(err)
	}
}

func TestBackupRestoreAndRotateCommands(t *testing.T) {
	bucket, backups := testenv.NewBucket(t), testenv.NewBucket(t)
	path := serveConfig(t, "127.0.0.1:0", testenv.Postgres(t), bucket)
	run := func(want int, args ...string) (stdout, stderr string) {
		t.Helper()
		code, stdout, stderr := runCLI(t, append(args, "--config", path)...)
		if code != want {
			t.Fatalf("%v: exit code %d, %q, %q", args, code, stdout, stderr)
		}
		return stdout, stderr
	}
	run(0, "migrate")
	if _, stderr := run(1, "backup"); !strings.Contains(stderr, "backup section") {
		t.Errorf("without a backup bucket: %q", stderr)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw) + fmt.Sprintf("backup: {endpoint: %q, bucket: %s, credentials_file: %s}\n",
		backups.Endpoint, backups.Name, writeConfig(t, backups.AccessKey+":"+backups.SecretKey))
	path = writeConfig(t, text)
	if _, stdout, _ := runCLI(t, "doctor", "--config", path); !strings.Contains(stdout, "the bucket "+backups.Name+" can be") {
		t.Errorf("doctor does not check the backup bucket: %q", stdout)
	}
	if _, stderr := run(0, "restore", "--list"); !strings.Contains(stderr, "no snapshots") {
		t.Errorf("an empty list: %q", stderr)
	}
	secret, _ := run(0, "token", "create", "--name", "alice", "--read", "*")
	if stdout, _ := run(0, "key", "rotate-data"); !strings.Contains(stdout, "data key 1") {
		t.Errorf("rotate-data in a database without a data key: %q", stdout)
	}
	if stdout, _ := run(0, "key", "rotate-data"); !strings.Contains(stdout, "data key 2") {
		t.Errorf("rotate-data: %q", stdout)
	}
	if stdout, _ := run(0, "key", "reencrypt"); !strings.Contains(stdout, "encrypted 0 hosted objects") {
		t.Errorf("reencrypt: %q", stdout)
	}
	run(0, "key", "rotate-root")
	taken, _ := run(0, "backup")
	name := strings.Fields(taken)[1]
	if stdout, _ := run(0, "restore", "--list"); !strings.Contains(stdout, name) {
		t.Errorf("listed %q, want %s", stdout, name)
	}
	if _, stderr := run(1, "restore"); !strings.Contains(stderr, "does not overwrite") {
		t.Errorf("onto a database: %q", stderr)
	}

	start := strings.Index(text, "url_file: ") + len("url_file: ")
	end := start + strings.Index(text[start:], "}")
	path = writeConfig(t, text[:start]+writeConfig(t, testenv.Postgres(t))+text[end:])
	if stdout, stderr := run(0, "restore"); !strings.Contains(stdout, name) || !strings.Contains(stderr, "larder cleanup allow") {
		t.Errorf("restore: %q, %q", stdout, stderr)
	}
	if list, _ := run(0, "token", "list"); !strings.Contains(list, strings.Split(secret, "_")[1]) {
		t.Errorf("the restored tokens are %q", list)
	}
	if stdout, _ := run(0, "cleanup", "allow"); !strings.Contains(stdout, "may delete") {
		t.Errorf("cleanup allow: %q", stdout)
	}
}

// A server that does not encrypt to the new root key must stop the rotation.
func TestRotateRootWaitsForTheServers(t *testing.T) {
	databaseURL := testenv.Postgres(t)
	path := serveConfig(t, "127.0.0.1:0", databaseURL, testenv.NewBucket(t))
	if code, _, stderr := runCLI(t, "migrate", "--config", path); code != 0 {
		t.Fatal(stderr)
	}
	execute(t, databaseURL, "INSERT INTO servers (id, config, root_keys, seen_at) VALUES ('other', 'x', '{abc}', now())")
	for _, command := range []string{"rotate-root", "rotate-data"} {
		if code, _, stderr := runCLI(t, "key", command, "--config", path); code != 1 || !strings.Contains(stderr, "1 of 1 running servers do not") {
			t.Errorf("%s: exit code %d, %q; want it refused", command, code, stderr)
		}
	}
}

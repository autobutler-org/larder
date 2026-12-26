package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const minimal = `
database: {url_file: /etc/larder/database-url}
storage: {endpoint: https://nyc3.example.com, bucket: artifacts, credentials_file: /etc/larder/s3}
encryption: {root_key_files: [/etc/larder/root.key]}
oci:
  upstreams:
    docker.io: {url: https://registry-1.docker.io}
`

func TestParse(t *testing.T) {
	cfg, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:8080" {
		t.Errorf("listen defaults to %q, want 127.0.0.1:8080", cfg.Listen)
	}
	if cfg.Storage.Region != "us-east-1" {
		t.Errorf("region defaults to %q, want us-east-1", cfg.Storage.Region)
	}
	if got := cfg.OCI.Upstreams["docker.io"].URL; got != "https://registry-1.docker.io" {
		t.Errorf("upstream url %q", got)
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct{ name, text, want string }{
		{"empty file", "", "oci.upstreams"},
		{"unknown key", minimal + "colour: red\n", `unknown key "colour"`},
		{"unknown nested key", "oci:\n  upstreams:\n    a.io: {url: https://a.io, uri: x}\n", `line 3: unknown key "uri"`},
		{"duplicate key", minimal + "oci: {}\n", "already defined"},
		{"two documents", minimal + "---\nlisten: x\n", "more than one"},
		{"bad listen", minimal + "listen: localhost\n", "listen"},
		{"listen on every address", minimal + "listen: ':8080'\n", "loopback"},
		{"listen on a public address", minimal + "listen: 192.0.2.1:8080\n", "loopback"},
		{"relative credentials file", "oci: {upstreams: {a.io: {url: https://a.io, credentials_file: x}}}\n", "credentials_file"},
		{"no database", "storage: {}\n", "database.url_file is required"},
		{"relative database file", "database: {url_file: x}\n", "database.url_file"},
		{"database url in the file", "database: {url: 'postgres://u:hunter2@h/d'}\n", `unknown key "url"`},
		{"no endpoint", "storage: {bucket: b}\n", "storage.endpoint"},
		{"endpoint with credentials", "storage: {endpoint: 'https://u:hunter2@h'}\n", "storage.endpoint must not contain credentials"},
		{"no bucket", "storage: {endpoint: https://h}\n", "storage.bucket is required"},
		{"no storage credentials", "storage: {endpoint: https://h, bucket: b}\n", "storage.credentials_file is required"},
		{"no root key", "storage: {}\n", "larder key generate --out"},
		{"relative root key", "encryption: {root_key_files: [root.key]}\n", "encryption.root_key_files must be an absolute path"},
		{"classic recovery key", "encryption: {recovery_recipient: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kudl5snhqx2jv6v}\n", "age1pq1"},
		{"upstream without url", "oci: {upstreams: {a.io: {}}}\n", "a.io"},
		{"upstream url with a path", "oci: {upstreams: {a.io: {url: https://a.io/v2}}}\n", "path"},
		{"upstream url with credentials", "oci: {upstreams: {a.io: {url: 'https://u:hunter2@a.io'}}}\n", "a.io"},
		{"upstream url scheme", "oci: {upstreams: {a.io: {url: ftp://a.io}}}\n", "http"},
		{"upstream name with a slash", "oci: {upstreams: {a.io/x: {url: https://a.io}}}\n", "a.io/x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.text))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q, want it to contain %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error %q contains the password", err)
			}
		})
	}
}

func TestReadPair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pair")
	for text, ok := range map[string]bool{"user:pass:word\n": true, "user": false, "user:": false, ":hunter2": false, "": false} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		name, secret, err := ReadPair(path)
		if ok && (err != nil || name != "user" || secret != "pass:word") {
			t.Errorf("%q read as %q, %q, %v", text, name, secret, err)
		}
		if !ok && (err == nil || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("%q gave %v, want an error without the secret", text, err)
		}
	}
	if _, _, err := ReadPair(path + ".missing"); err == nil {
		t.Error("a missing file was accepted")
	}
}

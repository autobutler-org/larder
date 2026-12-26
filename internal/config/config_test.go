package config

import (
	"strings"
	"testing"
)

const minimal = `
data_dir: /var/lib/larder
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
	if got := cfg.OCI.Upstreams["docker.io"].URL; got != "https://registry-1.docker.io" {
		t.Errorf("upstream url %q", got)
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct{ name, text, want string }{
		{"empty file", "", "data_dir is required"},
		{"unknown key", minimal + "colour: red\n", `unknown key "colour"`},
		{"unknown nested key", "data_dir: /d\noci:\n  upstreams:\n    a.io: {url: https://a.io, uri: x}\n", `line 4: unknown key "uri"`},
		{"duplicate key", minimal + "data_dir: /other\n", "already defined"},
		{"two documents", minimal + "---\nlisten: x\n", "more than one"},
		{"relative data dir", strings.Replace(minimal, "/var/lib/larder", "data", 1), "absolute"},
		{"bad listen", minimal + "listen: localhost\n", "listen"},
		{"no upstream", "data_dir: /d\n", "oci.upstreams"},
		{"upstream without url", "data_dir: /d\noci: {upstreams: {a.io: {}}}\n", "a.io"},
		{"upstream url with a path", "data_dir: /d\noci: {upstreams: {a.io: {url: https://a.io/v2}}}\n", "path"},
		{"upstream url with credentials", "data_dir: /d\noci: {upstreams: {a.io: {url: 'https://u:hunter2@a.io'}}}\n", "a.io"},
		{"upstream url scheme", "data_dir: /d\noci: {upstreams: {a.io: {url: ftp://a.io}}}\n", "http"},
		{"upstream name with a slash", "data_dir: /d\noci: {upstreams: {a.io/x: {url: https://a.io}}}\n", "a.io/x"},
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

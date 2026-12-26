package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = dispatch(t.Context(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeConfig(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "larder.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDispatch(t *testing.T) {
	good := writeConfig(t, "data_dir: /var/lib/larder\noci:\n  upstreams:\n    docker.io: {url: https://registry-1.docker.io}\n")
	unknown := writeConfig(t, "data_dir: /var/lib/larder\nlisten_on: x\n")
	tests := []struct {
		name           string
		args           []string
		code           int
		stdout, stderr string
	}{
		{"no arguments", nil, 2, "", "Usage:\n  larder <command>"},
		{"help", []string{"--help"}, 0, "config check", ""},
		{"unknown command", []string{"nope"}, 2, "", "Run 'larder --help' for usage."},
		{"group alone", []string{"config"}, 2, "", "larder config <command>"},
		{"unknown command in a group", []string{"config", "nope"}, 2, "", `unknown command "config nope"`},
		{"command help", []string{"config", "check", "--help"}, 0, "--config FILE", ""},
		{"unknown flag", []string{"version", "--nope"}, 2, "", "Run 'larder version --help' for usage."},
		{"unexpected argument", []string{"version", "extra"}, 2, "", `unexpected argument "extra"`},
		{"version", []string{"version"}, 0, "larder dev (commit none", ""},
		{"good config", []string{"config", "check", "--config", good}, 0, "is valid", ""},
		{"unknown key", []string{"config", "check", "--config", unknown}, 1, "", `unknown key "listen_on"`},
		{"missing file", []string{"config", "check", "--config", good + ".missing"}, 1, "", "--config"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, tt.args...)
			if code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			if !strings.Contains(stdout, tt.stdout) || (tt.stdout == "" && stdout != "") {
				t.Errorf("stdout %q, want it to contain %q", stdout, tt.stdout)
			}
			if !strings.Contains(stderr, tt.stderr) || (tt.stderr == "" && stderr != "") {
				t.Errorf("stderr %q, want it to contain %q", stderr, tt.stderr)
			}
		})
	}
}

// Every command must describe itself, since all help is generated.
func TestEveryCommandHasHelp(t *testing.T) {
	for _, c := range commands() {
		if c.summary == "" || c.about == "" {
			t.Errorf("%s has no summary or no about text", c.name)
		}
	}
}

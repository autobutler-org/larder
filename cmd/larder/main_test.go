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
	good := writeConfig(t, "database: {url_file: /d}\nstorage: {endpoint: https://s3, bucket: b, credentials_file: /s}\nencryption: {root_key_files: [/k]}\noci:\n  upstreams:\n    docker.io: {url: https://registry-1.docker.io}\n")
	unknown := writeConfig(t, "listen_on: x\n")
	list := writeConfig(t, "allow: [{protocol: oci, name: docker.io/library/caddy, digest: 'sha256:"+strings.Repeat("a", 64)+"', reason: r, approved_by: a, expires: 2999-01-01}]\n")
	raw, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	exceptions := writeConfig(t, string(raw)+"age_gate: {exceptions_file: "+list+"}\n")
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
		{"bad exceptions", []string{"config", "check", "--config", exceptions}, 1, "", "allow[0]: expires"},
		{"doctor help", []string{"doctor", "--help"}, 0, "--wait-config", ""},
		{"unknown key", []string{"config", "check", "--config", unknown}, 1, "", `unknown key "listen_on"`},
		{"key generate where it cannot write", []string{"key", "generate", "--out", good + "/x"}, 1, "", "create the key file"},
		{"migrate help", []string{"migrate", "--help"}, 0, "database.url_file", ""},
		{"migrate without a database", []string{"migrate", "--config", good}, 1, "", "read database.url_file"},
		{"restore help", []string{"restore", "--help"}, 0, "--recovery-key FILE", ""},
		{"rotate help", []string{"key", "rotate-root", "--help"}, 0, "larder key generate", ""},
		{"token create help", []string{"token", "create", "--help"}, 0, "--read NAMES", ""},
		{"token without a name", []string{"token", "create", "--read", "*"}, 2, "", "--name is required"},
		{"token without access", []string{"token", "create", "--name", "x"}, 2, "", "set --read or --push"},
		{"token without end", []string{"token", "create", "--name", "x", "--read", "*", "--expires", "0d"}, 2, "", "such as 90d"},
		{"token for too long", []string{"token", "create", "--name", "x", "--read", "*", "--expires", "99999999999d"}, 2, "", "at most 3650d"},
		{"revoke nothing", []string{"token", "revoke"}, 2, "", "--id is required"},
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

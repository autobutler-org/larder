package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	if cfg.Storage.MaxCacheBytes != 100<<30 {
		t.Errorf("max_cache_bytes defaults to %d, want 100 GiB", cfg.Storage.MaxCacheBytes)
	}
	if cfg.OCI.FreshFor != Duration(5*time.Minute) {
		t.Errorf("fresh_for defaults to %s, want 5m", time.Duration(cfg.OCI.FreshFor))
	}
	if cfg.AgeGate.Mode != Enforce || time.Duration(cfg.AgeGate.MinAge) != 7*24*time.Hour {
		t.Errorf("the age gate defaults to %+v, want enforce and 7 days", cfg.AgeGate)
	}
	if got := cfg.OCI.Upstreams["docker.io"].URL; got != "https://registry-1.docker.io" {
		t.Errorf("upstream url %q", got)
	}
}

func TestBackup(t *testing.T) {
	cfg, err := Parse([]byte(minimal))
	if err != nil || cfg.Backup != nil {
		t.Fatalf("without the section: %+v, %v", cfg.Backup, err)
	}
	cfg, err = Parse([]byte(minimal + "backup: {endpoint: https://s3.example.net, bucket: backups, credentials_file: /etc/larder/backup}\n"))
	if err != nil || cfg.Backup.Bucket != "backups" || cfg.Backup.Region != "us-east-1" {
		t.Errorf("got %+v, %v", cfg.Backup, err)
	}
}

func TestBytes(t *testing.T) {
	for text, want := range map[string]Bytes{"1MiB": 1 << 20, "500GiB": 500 << 30, "999999TiB": 999999 << 40} {
		var got Bytes
		if err := got.UnmarshalText([]byte(text)); err != nil || got != want {
			t.Errorf("%s is %d, %v; want %d", text, got, err, want)
		}
	}
}

func TestHostedAlone(t *testing.T) {
	text, _, _ := strings.Cut(minimal, "  upstreams:")
	text += "  hosted: [autobutler/, team/images/]\n"
	cfg, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.OCI.Hosted; len(got) != 2 || got[1] != "team/images/" {
		t.Errorf("hosted %v", got)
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
		{"listen on every address", minimal + "listen: ':8080'\n", "tls.cert_file and tls.key_file are required"},
		{"listen on a public address", minimal + "listen: 192.0.2.1:8080\n", "public_url is required"},
		{"relative credentials file", "oci: {upstreams: {a.io: {url: https://a.io, credentials_file: x}}}\n", "credentials_file"},
		{"no database", "storage: {}\n", "database.url_file is required"},
		{"relative database file", "database: {url_file: x}\n", "database.url_file"},
		{"database url in the file", "database: {url: 'postgres://u:hunter2@h/d'}\n", `unknown key "url"`},
		{"no endpoint", "storage: {bucket: b}\n", "storage.endpoint"},
		{"endpoint with credentials", "storage: {endpoint: 'https://u:hunter2@h'}\n", "storage.endpoint must not contain credentials"},
		{"cache limit without a unit", "storage: {max_cache_bytes: 500}\n", "such as 500GiB"},
		{"no cache", "storage: {max_cache_bytes: 0GiB}\n", "such as 500GiB"},
		{"huge cache limit", "storage: {max_cache_bytes: 9999999TiB}\n", "such as 500GiB"},
		{"no bucket", "storage: {endpoint: https://h}\n", "storage.bucket is required"},
		{"empty backup section", minimal + "backup: {}\n", "backup.bucket is required"},
		{"no backup credentials", minimal + "backup: {endpoint: https://h, bucket: b}\n", "backup.credentials_file is required"},
		{"backup in the same bucket", minimal + "backup: {endpoint: https://nyc3.example.com, bucket: artifacts, credentials_file: /c}\n", "another bucket"},
		{"no storage credentials", "storage: {endpoint: https://h, bucket: b}\n", "storage.credentials_file is required"},
		{"no root key", "storage: {}\n", "larder key generate --out"},
		{"relative root key", "encryption: {root_key_files: [root.key]}\n", "encryption.root_key_files must be an absolute path"},
		{"classic recovery key", "encryption: {recovery_recipient: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kudl5snhqx2jv6v}\n", "age1pq1"},
		{"upstream without url", "oci: {upstreams: {a.io: {}}}\n", "a.io"},
		{"upstream url with a path", "oci: {upstreams: {a.io: {url: https://a.io/v2}}}\n", "path"},
		{"upstream url with credentials", "oci: {upstreams: {a.io: {url: 'https://u:hunter2@a.io'}}}\n", "a.io"},
		{"upstream url scheme", "oci: {upstreams: {a.io: {url: ftp://a.io}}}\n", "http"},
		{"hub address with a path", "oci: {upstreams: {a.io: {url: https://a.io, hub_url: https://hub.docker.com/v2}}}\n", "hub_url must have no path"},
		{"negative fetch limit", "oci: {upstreams: {a.io: {url: https://a.io, max_fetches: -1}}}\n", "max_fetches must be 1 or more"},
		{"negative freshness", minimal + "  fresh_for: -1s\n", "must be a time such as"},
		{"fresh for longer than stale copies last", minimal + "  fresh_for: 8d\n", "oci.fresh_for"},
		{"unknown age gate mode", "age_gate: {mode: off}\n", "age_gate.mode"},
		{"no minimum age", "age_gate: {min_age: 0d}\n", `"0d" must be a time such as`},
		{"minimum age without a unit", "age_gate: {min_age: 7}\n", `"7" must be a time such as`},
		{"empty minimum age", "age_gate: {min_age: }\noci: {trusted: [x]}\n", "oci.trusted"},
		{"relative exceptions file", "age_gate: {exceptions_file: x}\n", "age_gate.exceptions_file"},
		{"trust everything", "oci: {trusted: ['*'], upstreams: {a.io: {url: https://a.io}}}\n", "oci.trusted"},
		{"trust a whole word", "oci: {trusted: [a.io], upstreams: {a.io: {url: https://a.io}}}\n", "oci.trusted"},
		{"trust an unknown upstream", "oci: {trusted: [b.io/x/], upstreams: {a.io: {url: https://a.io}}}\n", "oci.trusted"},
		{"upstream named like Go's", "oci: {upstreams: {go: {url: https://a.io}}}\n", "taken by Go modules"},
		{"hosted prefix named like Go's", minimal + "  hosted: [go/team/]\n", "taken by Go modules"},
		{"go without a mirror", minimal + "go: {sumdb: sum.golang.org}\n", "go.url"},
		{"checksum database without a name", minimal + "go: {url: https://a.io, sumdb: 'https://sum.golang.org'}\n", "go.sumdb must be the name"},
		{"checksum database at a path", minimal + "go: {url: https://a.io, sumdb: 'sum.golang.org https://a.io/x'}\n", "go.sumdb must have no path"},
		{"bad private pattern", minimal + "go: {url: https://a.io, private: ['a.io/[']}\n", "go.private"},
		{"two private patterns in one", minimal + "go: {url: https://a.io, private: ['a.io/x,a.io/y']}\n", "go.private"},
		{"hosted prefix without a slash", minimal + "  hosted: [autobutler]\n", "ends in a slash"},
		{"hosted prefix for everything", minimal + "  hosted: ['*']\n", "ends in a slash"},
		{"hosted prefix with capitals", minimal + "  hosted: [Autobutler/]\n", "ends in a slash"},
		{"hosted prefix of an upstream", minimal + "  hosted: [docker.io/autobutler/]\n", "docker.io is in oci.upstreams"},
		{"hosted prefix for packages", minimal + "  hosted: [npm/]\n", "npm is taken"},
		{"upstream called npm", "oci: {upstreams: {npm: {url: https://a.io}}}\n", "the name npm is taken"},
		{"npm url with a path", "npm: {url: https://a.io/npm}\n", "npm.url must have no path"},
		{"npm without url", "npm: {private: ['@a/*']}\n", "npm.url is required"},
		{"private wildcard", "npm: {url: https://a.io, private: ['auto*']}\n", "npm.private"},
		{"everything private", "npm: {url: https://a.io, private: ['*']}\n", "npm.private"},
		{"private scope without a wildcard", "npm: {url: https://a.io, private: ['@a/']}\n", "npm.private"},
		{"npm fetch limit", "npm: {url: https://a.io, max_fetches: -1}\n", "npm.max_fetches"},
		{"hosted prefix for pub", minimal + "  hosted: [pub/]\n", "pub is taken"},
		{"upstream called pub", "oci: {upstreams: {pub: {url: https://a.io}}}\n", "the name pub is taken"},
		{"pub url with a path", "pub: {url: https://a.io/pub}\n", "pub.url must have no path"},
		{"pub without url", "pub: {private: [ours]}\n", "pub.url is required"},
		{"pub all private", "pub: {url: https://a.io, private: ['*']}\n", "pub.private"},
		{"pub wildcard inside", "pub: {url: https://a.io, private: ['a*b']}\n", "pub.private"},
		{"npm freshness", "npm: {url: https://a.io, fresh_for: 8d}\n", "npm.fresh_for"},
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

const public = minimal + `
listen: ":8443"
public_url: https://larder.example.com
tls: {cert_file: /tls.crt, key_file: /tls.key}
auth:
  issuers:
    - {name: github, issuer: https://token.actions.githubusercontent.com, audience: https://larder.example.com}
    - {name: cluster, issuer: https://kubernetes.default.svc, audience: larder, ca_file: /ca.crt, token_file: /token}
  rules:
    - issuer: github
      match: {repository_id: 123456, ref: refs/heads/main}
      push: [autobutler/quark/]
    - issuer: cluster
      match: {sub: "system:serviceaccount:ci:runner"}
      read: ["*"]
`

func TestLogins(t *testing.T) {
	cfg, err := Parse([]byte(public))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Auth.Rules[0].Match["repository_id"]; got != "123456" {
		t.Errorf("repository_id is %q", got)
	}
	for _, tt := range []struct{ name, old, replacement, want string }{
		{"no tls", "tls: {cert_file: /tls.crt, key_file: /tls.key}", "", "tls.cert_file and tls.key_file are required"},
		{"half of tls", ", key_file: /tls.key", "", "tls.key_file is required"},
		{"no public url", "public_url: https://larder.example.com", "", "public_url is required"},
		{"public url in clear", "public_url: https", "public_url: http", "public_url must be an https address"},
		{"only issuer and audience", `{sub: "system:serviceaccount:ci:runner"}`, "{iss: https://kubernetes.default.svc, aud: larder}", "a claim that says who the token is for"},
		{"no match", `match: {sub: "system:serviceaccount:ci:runner"}`, "", "a claim that says who the token is for"},
		{"any GitHub user's main branch", "repository_id: 123456, ", "", "workflows of any GitHub user"},
		{"wildcard", "system:serviceaccount:ci:runner", "system:serviceaccount:ci:*", "there are no wildcards"},
		{"empty claim", `"system:serviceaccount:ci:runner"`, `""`, "match.sub must be"},
		{"unknown issuer", "issuer: cluster", "issuer: other", "not the name of one in auth.issuers"},
		{"no access", `read: ["*"]`, "", "gives no access"},
		{"partial wildcard", `read: ["*"]`, `read: ["docker.io/*"]`, "must be * for everything"},
		{"issuer in clear", "issuer: https://kub", "issuer: http://kub", "issuer must be an https address"},
		{"no audience", ", audience: larder", "", "audience is required"},
		{"two issuers of one name", "name: cluster", "name: github", "used twice"},
		{"reserved name", "name: cluster", "name: larder", "not larder"},
		{"token without an authority", "ca_file: /ca.crt, ", "", "token_file needs ca_file"},
		{"keys and token", "ca_file: /ca.crt", "keys_file: /keys", "keys_file replaces"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			text := strings.Replace(public, tt.old, tt.replacement, 1)
			if text == public {
				t.Fatal("nothing was replaced")
			}
			if _, err := Parse([]byte(text)); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestNPM(t *testing.T) {
	head, _, _ := strings.Cut(minimal, "oci:")
	cfg, err := Parse([]byte(head + "npm: {url: https://registry.npmjs.org, private: ['@ours/*', secret-thing]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NPM.FreshFor != Duration(5*time.Minute) {
		t.Errorf("fresh_for defaults to %s, want 5m", time.Duration(cfg.NPM.FreshFor))
	}
	for name, want := range map[string]bool{
		"@ours/a": true, "@OURS/a": true, "@ours2/a": false, "ours": false, "secret-thing": true, "Secret-Thing": true, "secret-thing2": false,
	} {
		if got := cfg.NPM.IsPrivate(name); got != want {
			t.Errorf("%s is private: %v, want %v", name, got, want)
		}
	}
	for name, ok := range map[string]bool{
		"npm/": true, "npm/left-pad": true, "npm/@babel/": true, "npm/@babel/core": true, "npm/JSONStream": true,
		"npm/@babel": false, "npm/@babel/*": false, "npm/a/b/c": true, "npm/A/b": false,
	} {
		if err := CheckAccess(name); (err == nil) != ok {
			t.Errorf("access to %s: %v, want it accepted: %v", name, err, ok)
		}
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

func TestGoDefaults(t *testing.T) {
	cfg, err := Parse([]byte(minimal + "go: {url: https://proxy.golang.org}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if name, address := cfg.Go.Checksums(); name != "sum.golang.org" || address != "https://sum.golang.org" || cfg.Go.Index != "https://index.golang.org" {
		t.Errorf("the checksum database is %s at %s and the index %s", name, address, cfg.Go.Index)
	}
	for name, ok := range map[string]bool{"go/": true, "go/github.com/BurntSushi/": true, "go/github.com/BurntSushi/toml": true, "go/*": false, "docker.io/Library/": false} {
		if err := CheckAccess(name); (err == nil) != ok {
			t.Errorf("access to %s: %v", name, err)
		}
	}
}

func TestPub(t *testing.T) {
	head, _, _ := strings.Cut(minimal, "oci:")
	cfg, err := Parse([]byte(head + "pub: {url: https://pub.dev, private: ['ours_*', secret]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Pub.FreshFor != Duration(5*time.Minute) {
		t.Errorf("fresh_for defaults to %s, want 5m", time.Duration(cfg.Pub.FreshFor))
	}
	for name, want := range map[string]bool{"ours_a": true, "Ours_a": true, "ours": false, "secret": true, "secret2": false} {
		if got := cfg.Pub.IsPrivate(name); got != want {
			t.Errorf("%s is private: %v, want %v", name, got, want)
		}
	}
	for _, name := range []string{"pub/", "pub/path", "pub/_fe_analyzer_shared"} {
		if err := CheckAccess(name); err != nil {
			t.Error(err)
		}
	}
}

package agegate

import (
	"strings"
	"testing"
	"time"
)

const (
	digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	other  = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	day    = 24 * time.Hour
)

var now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

func TestDecide(t *testing.T) {
	exceptions := Exceptions{
		Allow: []Allow{
			{Protocol: OCI, Name: "a.io/urgent", Digest: digest, Expires: now.Add(time.Hour)},
			{Protocol: OCI, Name: "a.io/expired", Digest: digest, Expires: now},
			{Protocol: OCI, Name: "a.io/both", Digest: digest, Expires: now.Add(time.Hour)},
		},
		Deny: []Deny{
			{Protocol: OCI, Name: "a.io/both", Digest: digest},
			{Protocol: OCI, Name: "a.io/bad", Version: "*"},
			{Protocol: OCI, Name: "a.io/ours/bad", Digest: digest},
		},
	}
	for _, tt := range []struct {
		name, item, version string
		released            time.Time
		want                Verdict
	}{
		{"old enough to the second", "a.io/r", digest, now.Add(-7 * day), Accept},
		{"a second too young", "a.io/r", digest, now.Add(-7*day + time.Second), Refuse},
		{"from the future", "a.io/r", digest, now.Add(time.Hour), Refuse},
		{"unknown time", "a.io/r", digest, time.Time{}, Refuse},
		{"trusted prefix", "a.io/ours/x", digest, time.Time{}, Accept},
		{"trusted name", "a.io/one", digest, now, Accept},
		{"like a trusted name", "a.io/one2", digest, now, Refuse},
		{"like a trusted prefix", "a.io/oursx/x", digest, now, Refuse},
		{"exception", "a.io/urgent", digest, now, Exception},
		{"exception for another digest", "a.io/urgent", other, now, Refuse},
		{"expired exception", "a.io/expired", digest, now, Refuse},
		{"deny beats allow", "a.io/both", digest, now.Add(-30 * day), Reject},
		{"deny everything of a name", "a.io/bad", other, now.Add(-30 * day), Reject},
		{"deny beats trust", "a.io/ours/bad", digest, now, Reject},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, mode := range []string{Observe, Enforce} {
				p := Policy{Mode: mode, MinAge: 7 * day, Trusted: []string{"a.io/ours/", "a.io/one"}, Exceptions: exceptions}
				d := p.Decide(now, Item{Protocol: OCI, Name: tt.item, Version: tt.version, Released: tt.released})
				if d.Verdict != tt.want {
					t.Errorf("%s: %s, want %s", mode, d.Verdict, tt.want)
				}
				if want := tt.want == Accept || tt.want == Exception || tt.want == Refuse && mode == Observe; d.Allowed() != want {
					t.Errorf("%s: allowed %v, want %v", mode, d.Allowed(), want)
				}
			}
		})
	}
}

func TestMessageSaysWhen(t *testing.T) {
	p := Policy{Mode: Enforce, MinAge: 7 * day}
	got := p.Decide(now, Item{Protocol: OCI, Name: "a.io/r", Version: digest, Released: now}).Message()
	for _, want := range []string{"a.io/r", digest, "2027-01-01T12:00:00Z", "2027-01-08T12:00:00Z", "minimum age 7d", "exceptions"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q does not say %q", got, want)
		}
	}
}

func TestParseExceptions(t *testing.T) {
	const good = `
allow:
  - {protocol: oci, name: docker.io/library/caddy, digest: "` + digest + `", reason: first use, approved_by: alice, expires: 2027-01-31}
  - {protocol: oci, name: docker.io/library/caddy, digest: "` + other + `", reason: old, approved_by: alice, expires: 2026-01-01T10:00:00Z}
deny:
  - {protocol: oci, name: docker.io/evil/app, version: "*", reason: malware report}
  - {protocol: oci, name: docker.io/evil/other, digest: "` + digest + `", reason: malware report}
`
	e, err := ParseExceptions([]byte(good), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Allow) != 2 || len(e.Deny) != 2 || !e.Allow[0].Expires.Equal(time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("read %+v", e)
	}
	if _, err := ParseExceptions(nil, now); err != nil {
		t.Errorf("an empty file: %v", err)
	}
	for _, tt := range []struct{ name, old, replacement, want string }{
		{"no digest", `digest: "` + digest + `", reason: first`, "reason: first", "allow[0]: digest"},
		{"short digest", digest + `", reason: first`, `sha256:11", reason: first`, "allow[0]: digest"},
		{"a tag for a digest", `digest: "` + digest + `", reason: first`, "version: latest, reason: first", "allow[0]: digest"},
		{"any version", `digest: "` + digest + `", reason: first`, `version: "*", reason: first`, "allow[0]: digest"},
		{"no reason", "reason: first use, ", "", "allow[0]: reason"},
		{"blank reason", "reason: first use", `reason: " "`, "allow[0]: reason"},
		{"no approver", "approved_by: alice, expires: 2027-01-31", "expires: 2027-01-31", "allow[0]: approved_by"},
		{"no expiry", ", expires: 2027-01-31", "", "allow[0]: expires"},
		{"expiry too far away", "2027-01-31", "2027-02-01", "allow[0]: expires"},
		{"expiry that is no date", "2027-01-31", "soon", "soon"},
		{"no name", "name: docker.io/library/caddy, digest: \"" + digest, "digest: \"" + digest, "allow[0]: name"},
		{"name without a registry", "docker.io/library/caddy, digest: \"" + digest, "caddy, digest: \"" + digest, "allow[0]: name"},
		{"unknown protocol", "{protocol: oci", "{protocol: maven", "allow[0]: protocol"},
		{"an image as a package", "{protocol: oci", "{protocol: npm", "allow[0]: name"},
		{"unknown key", "approved_by: alice", "approved: alice", "approved"},
		{"deny without a digest", `version: "*", `, "", "deny[0]: digest"},
		{"deny a tag", `version: "*"`, "version: latest", "deny[0]: digest"},
		{"deny without a reason", `"*", reason: malware report`, `"*"`, "deny[0]: reason"},
		{"two documents", "\ndeny:", "\n---\ndeny:", "more than one"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			text := strings.Replace(good, tt.old, tt.replacement, 1)
			if text == good {
				t.Fatal("nothing was replaced")
			}
			if _, err := ParseExceptions([]byte(text), now); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestGoModules(t *testing.T) {
	const good = `
allow:
  - {protocol: go, name: golang.org/toolchain, version: v0.0.1-go1.27.9.linux-amd64, reason: CVE-2026-0000, approved_by: alice, expires: 2027-01-08}
deny:
  - {protocol: go, name: github.com/Evil/lib, version: v1.2.3, reason: malware report}
  - {protocol: go, name: github.com/evil/all, version: "*", reason: malware report}
`
	e, err := ParseExceptions([]byte(good), now)
	if err != nil {
		t.Fatal(err)
	}
	// Trusted names are images, whatever a module is called.
	p := Policy{Mode: Enforce, MinAge: 7 * day, Trusted: []string{"github.com/ours/"}, Exceptions: e}
	for _, tt := range []struct {
		name, version string
		released      time.Time
		want          Verdict
	}{
		{"golang.org/toolchain", "v0.0.1-go1.27.9.linux-amd64", now, Exception},
		{"golang.org/toolchain", "v0.0.1-go1.27.9.darwin-arm64", now, Refuse},
		{"github.com/Evil/lib", "v1.2.3", now.Add(-30 * day), Reject},
		{"github.com/Evil/lib", "v1.2.4", now.Add(-30 * day), Accept},
		{"github.com/evil/all", "v9.0.0", now.Add(-30 * day), Reject},
		{"github.com/ours/lib", "v1.0.0", time.Time{}, Refuse},
	} {
		if d := p.Decide(now, Item{Protocol: Go, Name: tt.name, Version: tt.version, Released: tt.released}); d.Verdict != tt.want {
			t.Errorf("%s %s: %s, want %s", tt.name, tt.version, d.Verdict, tt.want)
		}
	}
	for _, tt := range []struct{ name, old, replacement, want string }{
		{"any version", "v0.0.1-go1.27.9.linux-amd64", "'*'", "allow[0]: version"},
		{"no version", "version: v0.0.1-go1.27.9.linux-amd64, ", "", "allow[0]: version"},
		{"short version", "v0.0.1-go1.27.9.linux-amd64", "v1.2", "allow[0]: version"},
		{"digest too", "version: v1.2.3", "version: v1.2.3, digest: '" + digest + "'", "deny[0]: version"},
		{"another major version", "v1.2.3", "v2.0.0", "deny[0]: version"},
		{"no module path", "github.com/evil/all", "evil", "deny[1]: name"},
	} {
		text := strings.Replace(good, tt.old, tt.replacement, 1)
		if _, err := ParseExceptions([]byte(text), now); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want it to contain %q", tt.name, err, tt.want)
		}
	}
}

func TestNPM(t *testing.T) {
	const good = `
allow: [{protocol: npm, name: "@babel/core", version: 7.0.0-beta.1, reason: CVE, approved_by: alice, expires: 2027-01-08}]
deny:
  - {protocol: npm, name: bad, version: "*", reason: malware}
  - {protocol: npm, name: half-bad, version: 1.0.1, reason: malware}
`
	e, err := ParseExceptions([]byte(good), now)
	if err != nil {
		t.Fatal(err)
	}
	// A package has no trusted names, whatever the list for images says.
	p := Policy{Mode: Enforce, MinAge: 7 * day, Trusted: []string{"x/"}, Exceptions: e}
	for _, tt := range []struct {
		name, version       string
		released, confirmed time.Time
		want                Verdict
		says                string
	}{
		{"@babel/core", "7.0.0-beta.1", now, now, Exception, ""},
		{"@babel/core", "7.0.0", now, now, Refuse, "published 2027-01-01T12:00:00Z and is available after 2027-01-08T12:00:00Z"},
		{"bad", "1.0.0", now.Add(-30 * day), now, Reject, "malware"},
		{"half-bad", "1.0.1", now.Add(-30 * day), now, Reject, "malware"},
		{"half-bad", "1.0.0", now.Add(-30 * day), now, Accept, ""},
		{"r", "1.0.0", time.Time{}, now, Refuse, "no time it was published"},
		{"x/r", "1.0.0", now, now, Refuse, "minimum age 7d"},
		{"r", "1.0.0", now.Add(-8 * day), now.Add(-2 * day), Refuse, "has not confirmed it"},
		{"r", "1.0.0", now.Add(-8 * day), now.Add(-day), Accept, ""},
	} {
		d := p.Decide(now, Item{Protocol: NPM, Name: tt.name, Version: tt.version, Released: tt.released, Confirmed: tt.confirmed})
		if d.Verdict != tt.want || tt.says != "" && !strings.Contains(d.Message(), tt.says) {
			t.Errorf("%s %s: %s, %q; want %s, saying %q", tt.name, tt.version, d.Verdict, d.Message(), tt.want, tt.says)
		}
	}
	for _, version := range []string{"latest", "^7.0.0", "7", `"*"`, "7.0.0, digest: 'sha256:1'"} {
		if _, err := ParseExceptions([]byte(strings.Replace(good, "7.0.0-beta.1", version, 1)), now); err == nil || !strings.Contains(err.Error(), "allow[0]: version") {
			t.Errorf("version %s: %v, want it refused", version, err)
		}
	}
}

func TestPub(t *testing.T) {
	const good = `
allow: [{protocol: pub, name: http, version: 1.2.0+3, reason: CVE, approved_by: alice, expires: 2027-01-08}]
deny: [{protocol: pub, name: _bad, version: "*", reason: malware}]
`
	e, err := ParseExceptions([]byte(good), now)
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Mode: Enforce, MinAge: 7 * day, Exceptions: e}
	for _, tt := range []struct {
		name, version string
		released      time.Time
		want          Verdict
	}{
		{"http", "1.2.0+3", now, Exception},
		{"http", "1.2.0+4", now, Refuse},
		{"_bad", "1.0.0", now.Add(-30 * day), Reject},
	} {
		if d := p.Decide(now, Item{Protocol: Pub, Name: tt.name, Version: tt.version, Released: tt.released}); d.Verdict != tt.want {
			t.Errorf("%s %s: %s, want %s", tt.name, tt.version, d.Verdict, tt.want)
		}
	}
	for old, wrong := range map[string]string{"1.2.0+3": "any", "name: http": "name: my-package"} {
		if _, err := ParseExceptions([]byte(strings.Replace(good, old, wrong, 1)), now); err == nil || !strings.Contains(err.Error(), "allow[0]") {
			t.Errorf("%s: %v, want it refused", wrong, err)
		}
	}
}

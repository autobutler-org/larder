package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
)

// githubToken asks GitHub Actions for a token of the running job. What it
// reports never holds a credential, since the log of a job is public.
func githubToken(t *testing.T, audience string) string {
	t.Helper()
	address, err := url.Parse(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
	secret := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if err != nil || address.Host == "" || secret == "" {
		t.Fatal("GitHub gives this job no tokens. Run this in a GitHub Actions job with the permission id-token: write")
	}
	query := address.Query()
	query.Set("audience", audience)
	address.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var answer struct{ Value string }
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil || resp.StatusCode != http.StatusOK || answer.Value == "" {
		t.Fatalf("GitHub gave no token: status %d, %v", resp.StatusCode, err)
	}
	return answer.Value
}

// TestGitHubLogin trades a token from GitHub Actions itself for one of
// larder's, and pulls with it. Only a job there can get one: make
// test/github-login.
func TestGitHubLogin(t *testing.T) {
	if os.Getenv("LARDER_TEST_GITHUB_LOGIN") == "" {
		t.Skip("only a GitHub Actions job can run this, with make test/github-login")
	}
	// The claims docs/configuration.md tells people to match.
	repository, ref := os.Getenv("GITHUB_REPOSITORY_ID"), os.Getenv("GITHUB_REF")
	if repository == "" || ref == "" {
		t.Fatal("GITHUB_REPOSITORY_ID or GITHUB_REF is not set. Run this in a GitHub Actions job")
	}
	tests := map[string]struct {
		repository, audience string
		// reason is why the login is refused, or empty.
		reason string
	}{
		"this repository":    {repository, audience, ""},
		"another repository": {repository + "0", audience, auth.ReasonNoRule},
		"another audience":   {repository, "https://other.example.com", auth.ReasonAudience},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			c := newCollector(t)
			up := newUpstream(t)
			up.push(t, "r", randomImage(t))
			backing := newServices(t)
			backing.auth = config.Auth{
				Issuers: []config.Issuer{{Name: "github", URL: "https://token.actions.githubusercontent.com", Audience: audience}},
				Rules:   []config.Rule{{Issuer: "github", Match: map[string]string{"repository_id": tt.repository, "ref": ref}, Read: []string{"a.io/r"}}},
			}
			l := backing.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
			theirs := githubToken(t, tt.audience)
			status, exchanged := l.exchange(t, theirs)
			if strings.Contains(l.logs.String(), theirs) || exchanged != "" && strings.Contains(l.logs.String(), exchanged) {
				t.Fatal("larder logged a token")
			}
			if tt.reason != "" {
				if status != http.StatusUnauthorized || exchanged != "" {
					t.Errorf("got %d, want 401 and no token", status)
				}
				l.flush(t)
				if got := c.sum("larder.login.failures", "issuer", "github", "reason", tt.reason); got != 1 {
					t.Errorf("%v failures for %s, want 1; log %s", got, tt.reason, l.logs)
				}
				return
			}
			if status != http.StatusOK || exchanged == "" {
				t.Fatalf("got %d, want 200 and a token; log %s", status, l.logs)
			}
			l.token = exchanged
			l.pull(t, "a.io/r:latest")
			if got := l.status(t, "/v2/a.io/other/manifests/latest", exchanged); got != http.StatusForbidden {
				t.Errorf("a pull outside the rule: %d, want 403", got)
			}
		})
	}
}

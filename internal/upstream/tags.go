package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
)

const (
	// FirstPage asks Tags for the start of the list.
	FirstPage = "n=1000"
	// maxAnswer bounds a page of tags, and an answer of Docker Hub's API.
	maxAnswer = 8 << 20
	// hubTimeout is short because a client may be waiting, and the answer is
	// not needed to serve it.
	hubTimeout = 3 * time.Second
)

// Tags returns one page of the tags of a repository. next asks for the page
// after it, and is empty when there is none.
func (c *Client) Tags(ctx context.Context, repository, page string) (tags []string, next string, err error) {
	resp, err := c.do(ctx, http.MethodGet, repository, "tags/list?"+page, nil)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	var body struct {
		Tags []string `json:"tags"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&body); err != nil {
		return nil, "", fmt.Errorf("read the list of tags: %w", err)
	}
	return body.Tags, nextPage(resp.Header.Get("Link")), nil
}

// nextPage reads a header such as </v2/r/tags/list?last=b&n=2>; rel="next". Only
// the query counts, so an upstream cannot lead anywhere else.
func nextPage(link string) string {
	target, rel, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(link), "<"), ">")
	if !ok || !strings.Contains(rel, "next") {
		return ""
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return u.Query().Encode()
}

// hub is Docker Hub's API. Larder sends it no credentials, so it says nothing
// about private repositories.
type hub struct {
	base string
	http *http.Client
}

func newHub(upstreamName string, registry *url.URL, cfg config.Upstream, tel *telemetry.Telemetry) *hub {
	address := cfg.HubURL
	if address == "" && registry.Scheme == "https" && registry.Host == "registry-1.docker.io" {
		address = "https://hub.docker.com"
	}
	base, err := url.Parse(address)
	if err != nil || address == "" {
		return nil
	}
	return &hub{base.Scheme + "://" + base.Host, &http.Client{
		Timeout:   hubTimeout,
		Transport: guard{httpsOnly: base.Scheme == "https", next: tel.Transport(upstreamName, "oci", false, newRouter(base))},
	}}
}

// Pushed returns when tag was pushed according to Docker Hub, if it points to
// digest there. It returns zero if it does not, if Docker Hub does not know,
// and for every other registry.
func (c *Client) Pushed(ctx context.Context, repository, tag, digest string) (time.Time, error) {
	namespace, name, ok := strings.Cut(repository, "/")
	if c.hub == nil || !ok || strings.Contains(name, "/") {
		return time.Time{}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.hub.base+"/v2/namespaces/"+namespace+"/repositories/"+name+"/tags/"+tag, nil)
	if err != nil {
		return time.Time{}, fmt.Errorf("build the request: %w", err)
	}
	resp, err := c.hub.http.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return time.Time{}, nil
	default:
		return time.Time{}, errors.New("Docker Hub's API answered " + resp.Status)
	}
	var body struct {
		Digest string    `json:"digest"`
		Pushed time.Time `json:"tag_last_pushed"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&body); err != nil {
		return time.Time{}, fmt.Errorf("read Docker Hub's answer: %w", err)
	}
	if body.Digest != digest {
		return time.Time{}, nil
	}
	return body.Pushed, nil
}

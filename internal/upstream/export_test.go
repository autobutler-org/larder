package upstream

import "net/http"

// trust makes c use a transport that accepts a test server's certificate.
func (c *Client) trust(rt http.RoundTripper) {
	c.rt = guard{httpsOnly: c.rt.(guard).httpsOnly, next: rt}
}

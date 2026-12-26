package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// defaultWait is for a 429 that does not say how long to wait.
	defaultWait = time.Minute
	// maxWait keeps a nonsense Retry-After from stopping an upstream for good.
	maxWait = 24 * time.Hour
)

// LimitedError means the registry asked to be left alone for a while.
type LimitedError struct{ Wait time.Duration }

func (e *LimitedError) Error() string {
	return fmt.Sprintf("the registry asked for no requests in the next %s", e.Wait.Round(time.Second))
}

// guard is under everything that talks to a registry: the content, the login,
// token endpoints and every redirect.
type guard struct {
	// httpsOnly refuses http. The registry library tries it by itself when
	// https fails for a host it takes for a local one, and would send the
	// credentials there.
	httpsOnly bool
	next      http.RoundTripper
}

func (g guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if g.httpsOnly && req.URL.Scheme != "https" {
		return nil, errors.New("refused a request without TLS, since the upstream's url is https")
	}
	// A redirected request knows the answer that caused it.
	first := req
	for first.Response != nil && first.Response.Request != nil {
		first = first.Response.Request
	}
	if canonicalHost(first.URL) != canonicalHost(req.URL) {
		req = req.Clone(req.Context())
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
	}
	resp, err := g.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		// The library puts the body of an error into its own error, which is
		// logged. A redirect can lead anywhere, so that could be anything.
		// Reading a little first lets the connection be used again.
		_, _ = io.CopyN(io.Discard, resp.Body, 4<<10)
		_ = resp.Body.Close()
		resp.Body, resp.ContentLength = http.NoBody, 0
	}
	after := resp.Header.Get("Retry-After")
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable && after != "" {
		return nil, &LimitedError{retryAfter(after, time.Now())}
	}
	return resp, nil
}

// retryAfter reads a Retry-After header: seconds, or a date.
func retryAfter(value string, now time.Time) time.Duration {
	wait := defaultWait
	if seconds, err := strconv.ParseUint(value, 10, 31); err == nil {
		wait = time.Duration(seconds) * time.Second
	} else if date, err := http.ParseTime(value); err == nil {
		wait = date.Sub(now)
	}
	return min(max(wait, time.Second), maxWait)
}

// canonicalHost is a URL's host with its port, in one spelling.
func canonicalHost(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// router sends what is for the configured host the direct way. Any other host
// was named by an answer, in a redirect or as a token endpoint, and must have a
// public address.
type router struct {
	host            string
	direct, outside *http.Transport
}

// newRouter returns the transports for a registry at base. The configured host
// may be private, since the operator chose it.
func newRouter(base *url.URL) router {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	direct := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		// Layers are compressed already, and a digest covers the bytes as sent.
		DisableCompression: true,
	}
	outside := direct.Clone()
	// Checked after the name was resolved, so no DNS answer gets around it.
	guarded := &net.Dialer{Timeout: dialer.Timeout, Control: func(_, address string, _ syscall.RawConn) error { return checkPublic(address) }}
	outside.DialContext = guarded.DialContext
	return router{host: canonicalHost(base), direct: direct, outside: outside}
}

func (r router) RoundTrip(req *http.Request) (*http.Response, error) {
	host := canonicalHost(req.URL)
	if host == r.host {
		return r.direct.RoundTrip(req)
	}
	proxy, err := r.direct.Proxy(req)
	if err != nil {
		return nil, err
	}
	if proxy == nil {
		return r.outside.RoundTrip(req)
	}
	// The connection goes to the proxy, which may be private and resolves the
	// name itself. Only an address in the URL can be checked here.
	if _, err := netip.ParseAddr(req.URL.Hostname()); err == nil {
		if err := checkPublic(host); err != nil {
			return nil, err
		}
	}
	return r.direct.RoundTrip(req)
}

// notPublic are ranges that netip has no method for. The IPv6 ones can wrap an
// IPv4 address that a gateway turns back into a private one.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
}

// nat64 is how an IPv6-only network reaches any IPv4 address, public ones too.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// checkPublic refuses an address, given with its port, inside a private
// network or on this machine.
func checkPublic(address string) error {
	parsed, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("refused to connect to %s: it is not an address", address)
	}
	ip := parsed.Addr().WithZone("").Unmap()
	if nat64.Contains(ip) {
		raw := ip.As16()
		ip = netip.AddrFrom4([4]byte(raw[12:]))
	}
	public := ip.IsGlobalUnicast() && !ip.IsPrivate()
	for _, prefix := range notPublic {
		public = public && !prefix.Contains(ip)
	}
	if !public {
		return fmt.Errorf("refused to connect to %s: the upstream led there, and only its own host may have a private address", ip)
	}
	return nil
}

// errStalled also matches context.DeadlineExceeded.
var errStalled = fmt.Errorf("the registry stopped sending: %w", context.DeadlineExceeded)

// stallGuard ends a body that sends nothing for a while, so a dead connection
// does not hold a fetch until its time limit.
type stallGuard struct {
	io.ReadCloser
	limit time.Duration
	// timer ends the request with errStalled. It runs only during a Read, since
	// a slow bucket is not the registry's fault.
	timer  *time.Timer
	ctx    context.Context
	cancel context.CancelCauseFunc
}

func newStallGuard(ctx context.Context, cancel context.CancelCauseFunc, body io.ReadCloser, limit time.Duration) *stallGuard {
	timer := time.AfterFunc(limit, func() { cancel(errStalled) })
	timer.Stop()
	return &stallGuard{ReadCloser: body, limit: limit, timer: timer, ctx: ctx, cancel: cancel}
}

func (s *stallGuard) Read(p []byte) (int, error) {
	s.timer.Reset(s.limit)
	n, err := s.ReadCloser.Read(p)
	s.timer.Stop()
	if err != nil && errors.Is(context.Cause(s.ctx), errStalled) {
		err = errStalled
	}
	return n, err
}

func (s *stallGuard) Close() error {
	s.timer.Stop()
	err := s.ReadCloser.Close()
	s.cancel(nil)
	return err
}

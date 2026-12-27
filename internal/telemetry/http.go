package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Outcomes of a registry request. Only OutcomeServerError uses error budget;
// docs/observability.md defines the objective.
const (
	OutcomeOK            = "ok"
	OutcomePolicyDenied  = "policy_denied"
	OutcomeClientError   = "client_error"
	OutcomeUpstreamError = "upstream_error"
	OutcomeServerError   = "server_error"
)

// Cache states of a registry request.
const (
	CacheHit   = "hit"
	CacheMiss  = "miss"
	CacheStale = "stale"
	// CacheHosted is a request for a hosted repository, which has no upstream.
	CacheHosted = "hosted"
	CacheNone   = "none"
)

// StatusClientGone is recorded when the client left before an answer.
const StatusClientGone = 499

// Request is what a handler tells telemetry about the request it serves.
// Every field but Name and Reference becomes a metric label, so its values
// must come from a fixed list.
type Request struct {
	// Route is the path template.
	Route string
	// Protocol is empty for requests that are not a registry's, such as
	// health checks. Those are left out of the larder.* request metrics.
	Protocol  string
	Operation string
	Cache     string
	// Outcome is derived from the status when empty.
	Outcome string
	// Upstream is a name from the configuration. It becomes a label only when
	// the outcome is OutcomeUpstreamError.
	Upstream string
	// Name and Reference go on the span and the log line only.
	Name, Reference string
	// Caller is who logged in, for the span and the log line only.
	Caller string
	// Err is logged, never sent to the client.
	Err error
}

type requestKey struct{}

// Describe returns the request being served, for the handler to fill in.
func Describe(ctx context.Context) *Request {
	if r, ok := ctx.Value(requestKey{}).(*Request); ok {
		return r
	}
	return new(Request)
}

// Middleware records a span, the metrics and a log line for each request. It
// continues the caller's trace and ignores its baggage and tracestate, which
// hold whatever the caller put there.
func (t *Telemetry) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		method, scheme := knownMethod(r.Method), "http"
		if r.TLS != nil {
			scheme = "https"
		}
		ctx := t.propagator.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		ctx = trace.ContextWithRemoteSpanContext(ctx, trace.SpanContextFromContext(ctx).WithTraceState(trace.TraceState{}))
		ctx, span := t.tracer.Start(ctx, method, trace.WithSpanKind(trace.SpanKindServer))
		info := &Request{Route: "other", Cache: CacheNone}
		ctx = context.WithValue(ctx, requestKey{}, info)
		// The metrics of a canceled request still count.
		rec := context.WithoutCancel(ctx)
		active := metric.WithAttributes(attribute.String("http.request.method", method), attribute.String("url.scheme", scheme))
		t.instruments.activeRequests.Add(rec, 1, active)
		rw := &responseWriter{ResponseWriter: w}
		received := &countingBody{ReadCloser: r.Body}
		defer func() {
			t.instruments.activeRequests.Add(rec, -1, active)
			p := recover()
			// A handler that cuts its answer short on purpose says why.
			cut, _ := p.(error)
			if p != nil && (info.Err == nil || !errors.Is(cut, http.ErrAbortHandler)) {
				info.Outcome = OutcomeServerError
				info.Err = fmt.Errorf("panic: %v", p)
				if rw.status == 0 {
					http.Error(rw, "internal error", http.StatusInternalServerError)
				}
			}
			t.finish(rec, span, method, scheme, info, rw, received.n.Load(), start)
			if p != nil {
				// The connection must not look like a complete answer.
				panic(http.ErrAbortHandler)
			}
		}()
		r = r.WithContext(ctx)
		r.Body = received
		next.ServeHTTP(rw, r)
	})
}

func (t *Telemetry) finish(ctx context.Context, span trace.Span, method, scheme string, info *Request, rw *responseWriter, received int64, start time.Time) {
	end := time.Now()
	status := rw.status
	if status == 0 {
		status = http.StatusOK
	}
	if rw.first.IsZero() {
		rw.first = end
	}
	outcome := info.Outcome
	switch {
	case outcome == OutcomeServerError:
	case rw.err != nil:
		// The client stopped reading.
		outcome = OutcomeClientError
	case outcome == "":
		outcome = outcomeOf(status)
	}

	t.instruments.serverDuration.Record(ctx, end.Sub(start).Seconds(), metric.WithAttributes(
		attribute.String("http.request.method", method), attribute.String("url.scheme", scheme),
		attribute.String("http.route", info.Route), attribute.Int("http.response.status_code", status)))
	level := slog.LevelDebug
	if info.Protocol != "" {
		level = slog.LevelInfo
		protocol := attribute.String("protocol", info.Protocol)
		t.instruments.firstByte.Record(ctx, rw.first.Sub(start).Seconds(), metric.WithAttributes(
			protocol, attribute.String("cache", info.Cache), attribute.String("outcome", outcome)))
		counted := []attribute.KeyValue{protocol, attribute.String("operation", info.Operation), attribute.String("cache", info.Cache), attribute.String("outcome", outcome)}
		if outcome == OutcomeUpstreamError && info.Upstream != "" {
			counted = append(counted, attribute.String("upstream", info.Upstream))
		}
		t.instruments.requests.Add(ctx, 1, metric.WithAttributes(counted...))
		t.instruments.transfer.Add(ctx, rw.written, metric.WithAttributes(protocol, attribute.String("direction", "to_client")))
		if received > 0 {
			t.instruments.transfer.Add(ctx, received, metric.WithAttributes(protocol, attribute.String("direction", "from_client")))
		}
	}

	span.SetName(method + " " + info.Route)
	span.SetAttributes(attribute.String("http.request.method", method), attribute.String("url.scheme", scheme),
		attribute.String("http.route", info.Route), attribute.Int("http.response.status_code", status),
		attribute.String("larder.outcome", outcome), attribute.String("larder.cache", info.Cache),
		attribute.String("larder.name", info.Name), attribute.String("larder.reference", info.Reference),
		attribute.String("larder.caller", info.Caller))
	attrs := []slog.Attr{
		slog.String("method", method), slog.String("route", info.Route), slog.Int("status", status),
		slog.String("outcome", outcome), slog.String("cache", info.Cache), slog.String("name", info.Name),
		slog.String("reference", info.Reference), slog.String("caller", info.Caller), slog.Int64("bytes", rw.written), slog.Int64("received", received), slog.Duration("duration", end.Sub(start)),
	}
	if info.Err != nil {
		msg := Scrub(info.Err.Error())
		attrs = append(attrs, slog.String("err", msg))
		span.SetAttributes(attribute.String("error.message", msg))
	}
	if outcome == OutcomeServerError || outcome == OutcomeUpstreamError {
		level = slog.LevelError
		span.SetStatus(codes.Error, outcome)
	}
	t.logger.LogAttrs(ctx, level, "request", attrs...)
	span.End(trace.WithTimestamp(end))
}

func outcomeOf(status int) string {
	switch {
	case status >= http.StatusInternalServerError:
		return OutcomeServerError
	case status >= http.StatusBadRequest:
		return OutcomeClientError
	}
	return OutcomeOK
}

// knownMethod keeps a method the client made up out of the labels.
func knownMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return m
	}
	return "_OTHER"
}

type responseWriter struct {
	http.ResponseWriter
	status  int
	first   time.Time
	written int64
	err     error
}

// Unwrap lets http.ResponseController reach the connection.
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status, w.first = status, time.Now()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.written += int64(n)
	if err != nil {
		w.err = err
	}
	return n, err
}

// countingBody counts what a client sent. The count is atomic because the
// bucket client may read from another goroutine.
type countingBody struct {
	io.ReadCloser
	n atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

// Transport records a client span and metrics for each request to upstream,
// under its name in the configuration. The trace context is sent along only
// when propagate is set. A request ends when its body is closed.
func (t *Telemetry) Transport(upstream, protocol string, propagate bool, next http.RoundTripper) http.RoundTripper {
	return &transport{telemetry: t, upstream: upstream, protocol: protocol, propagate: propagate, next: next}
}

type transport struct {
	telemetry          *Telemetry
	upstream, protocol string
	propagate          bool
	next               http.RoundTripper
}

func (tr *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	start := time.Now()
	target := url.URL{Scheme: req.URL.Scheme, Host: req.URL.Host, Path: req.URL.Path}
	ctx, span := tr.telemetry.tracer.Start(req.Context(), req.Method+" "+tr.upstream, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(
		attribute.String("http.request.method", req.Method), attribute.String("server.address", req.URL.Hostname()),
		attribute.String("url.full", target.String()), attribute.String("larder.upstream", tr.upstream)))
	req = req.Clone(ctx)
	if tr.propagate {
		tr.telemetry.propagator.Inject(ctx, propagation.HeaderCarrier(req.Header))
	}
	labels := []attribute.KeyValue{attribute.String("upstream", tr.upstream), attribute.String("http.request.method", req.Method)}
	if job, ok := ctx.Value(jobKey{}).(string); ok {
		labels = append(labels, attribute.String("job", job))
	}
	end := func(n int64, failure string) {
		if failure != "" {
			labels = append(labels, attribute.String("error.type", failure))
			span.SetAttributes(attribute.String("error.type", failure))
			span.SetStatus(codes.Error, failure)
		}
		rec := context.WithoutCancel(ctx)
		tr.telemetry.instruments.clientDuration.Record(rec, time.Since(start).Seconds(), metric.WithAttributes(labels...))
		tr.telemetry.instruments.transfer.Add(rec, n, metric.WithAttributes(attribute.String("protocol", tr.protocol), attribute.String("direction", "from_upstream")))
		span.End()
	}
	resp, err := tr.next.RoundTrip(req)
	if err != nil {
		end(0, errorType(err))
		return nil, err
	}
	labels = append(labels, attribute.Int("http.response.status_code", resp.StatusCode))
	span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))
	failure := ""
	if resp.StatusCode >= http.StatusBadRequest {
		failure = strconv.Itoa(resp.StatusCode)
	}
	resp.Body = &body{ReadCloser: resp.Body, failure: failure, end: end}
	return resp, nil
}

// body reports how much was read, and the first read error, when closed.
type body struct {
	io.ReadCloser
	read    int64
	failure string
	once    sync.Once
	end     func(int64, string)
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read += int64(n)
	if err != nil && !errors.Is(err, io.EOF) && b.failure == "" {
		b.failure = errorType(err)
	}
	return n, err
}

func (b *body) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() { b.end(b.read, b.failure) })
	return err
}

// errorType maps an error to a fixed list. Its text can hold anything.
func errorType(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "timeout"
	}
	return "connection"
}

var (
	query    = regexp.MustCompile(`\?[^\s"']+`)
	userinfo = regexp.MustCompile(`://[^/\s"'@]+@`)
)

// Scrub removes URL query strings and credentials from an error's text.
// Registries put signatures and tokens in them.
func Scrub(s string) string {
	return userinfo.ReplaceAllString(query.ReplaceAllString(s, "?REDACTED"), "://REDACTED@")
}

package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Sources of bytes that failed a digest check, for IntegrityFailure.
const (
	SourceUpstream = "upstream"
	SourceStorage  = "storage"
)

// Backends of a storage operation.
const (
	BackendPostgres = "postgres"
	BackendBucket   = "bucket"
)

// seconds are the histogram bounds of the HTTP semantic conventions, with
// more above 10 s for large layers.
var seconds = metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10, 30, 60, 300, 900)

type instruments struct {
	meter           metric.Meter
	serverDuration  metric.Float64Histogram
	firstByte       metric.Float64Histogram
	clientDuration  metric.Float64Histogram
	storageDuration metric.Float64Histogram
	requests        metric.Int64Counter
	transfer        metric.Int64Counter
	integrity       metric.Int64Counter
	loginFailures   metric.Int64Counter
	ageDecisions    metric.Int64Counter
	activeRequests  metric.Int64UpDownCounter
	activeFetches   metric.Int64UpDownCounter
	activeUploads   metric.Int64UpDownCounter
	waitingFetches  metric.Int64UpDownCounter
	fetchLimit      metric.Int64UpDownCounter
	leasesLost      metric.Int64Counter
	bucketRequests  metric.Int64UpDownCounter
}

func newInstruments(m metric.Meter) (*instruments, error) {
	var errs []error
	histogram := func(name, desc string) metric.Float64Histogram {
		h, err := m.Float64Histogram(name, metric.WithUnit("s"), metric.WithDescription(desc), seconds)
		errs = append(errs, err)
		return h
	}
	counter := func(name, unit, desc string) metric.Int64Counter {
		c, err := m.Int64Counter(name, metric.WithUnit(unit), metric.WithDescription(desc))
		errs = append(errs, err)
		return c
	}
	active := func(name, unit, desc string) metric.Int64UpDownCounter {
		c, err := m.Int64UpDownCounter(name, metric.WithUnit(unit), metric.WithDescription(desc))
		errs = append(errs, err)
		return c
	}
	i := &instruments{
		meter:           m,
		serverDuration:  histogram("http.server.request.duration", "Duration of HTTP server requests."),
		firstByte:       histogram("larder.request.time_to_first_byte", "From receiving a request to sending the first byte of its answer."),
		clientDuration:  histogram("http.client.request.duration", "Duration of requests to upstreams, body included."),
		storageDuration: histogram("larder.storage.operation.duration", "Duration of storage and database operations."),
		requests:        counter("larder.requests", "{request}", "Registry requests by how they ended."),
		transfer:        counter("larder.transfer", "By", "Bytes moved, by direction."),
		integrity:       counter("larder.integrity.failures", "{failure}", "Content that did not match its digest."),
		loginFailures:   counter("larder.login.failures", "{failure}", "Logins that were refused."),
		ageDecisions:    counter("larder.age_gate.decisions", "{decision}", "Decisions of the age gate."),
		activeRequests:  active("http.server.active_requests", "{request}", "HTTP server requests in progress."),
		activeFetches:   active("larder.fetches.active", "{fetch}", "Fetches from upstreams in progress."),
		activeUploads:   active("larder.uploads.active", "{upload}", "Blobs, or chunks of them, being received from clients."),
		waitingFetches:  active("larder.fetches.waiting", "{fetch}", "Fetches that wait for others from the same upstream to end."),
		fetchLimit:      active("larder.fetches.limit", "{fetch}", "The most fetches from an upstream at once."),
		leasesLost:      counter("larder.lease.lost", "{lease}", "Fetches whose lease ran out before they were done."),
		bucketRequests:  active("larder.bucket.requests.active", "{request}", "Requests to the bucket in progress or waiting for a connection."),
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("create the instruments: %w", err)
	}
	return i, nil
}

// StorageOperation starts timing an operation such as "write" on a backend.
// Call the result with the operation's error.
func (t *Telemetry) StorageOperation(ctx context.Context, backend, operation string) func(error) {
	start := time.Now()
	return func(err error) {
		result := "ok"
		switch {
		case errors.Is(err, context.Canceled):
			// The client left.
			result = "canceled"
		case err != nil:
			result = "error"
		}
		t.instruments.storageDuration.Record(context.WithoutCancel(ctx), time.Since(start).Seconds(), metric.WithAttributes(
			attribute.String("backend", backend), attribute.String("operation", operation), attribute.String("result", result)))
	}
}

// IntegrityFailure counts content whose bytes did not match its digest.
func (t *Telemetry) IntegrityFailure(ctx context.Context, source string) {
	t.instruments.integrity.Add(ctx, 1, metric.WithAttributes(attribute.String("source", source)))
}

// LoginFailure counts a refused login. issuer is a name from the configuration
// or a fixed one, and reason is from a fixed list.
func (t *Telemetry) LoginFailure(ctx context.Context, issuer, reason string) {
	t.instruments.loginFailures.Add(context.WithoutCancel(ctx), 1, metric.WithAttributes(attribute.String("issuer", issuer), attribute.String("reason", reason)))
}

// AgeGateDecision counts a decision of the age gate. Every value is from a
// fixed list.
func (t *Telemetry) AgeGateDecision(ctx context.Context, protocol, decision, mode string) {
	t.instruments.ageDecisions.Add(context.WithoutCancel(ctx), 1, metric.WithAttributes(
		attribute.String("protocol", protocol), attribute.String("decision", decision), attribute.String("mode", mode)))
}

// Fetch marks a fetch from upstream as active until the result is called.
func (t *Telemetry) Fetch(ctx context.Context, upstream string) func() {
	attrs := metric.WithAttributes(attribute.String("upstream", upstream))
	ctx = context.WithoutCancel(ctx)
	t.instruments.activeFetches.Add(ctx, 1, attrs)
	return func() { t.instruments.activeFetches.Add(ctx, -1, attrs) }
}

// Upload marks a blob, or a chunk of one, as being received until the result is
// called.
func (t *Telemetry) Upload(ctx context.Context) func() {
	ctx = context.WithoutCancel(ctx)
	t.instruments.activeUploads.Add(ctx, 1)
	return func() { t.instruments.activeUploads.Add(ctx, -1) }
}

// FetchWaiting marks a fetch from upstream as waiting for its turn until the
// result is called.
func (t *Telemetry) FetchWaiting(ctx context.Context, upstream string) func() {
	attrs := metric.WithAttributes(attribute.String("upstream", upstream))
	ctx = context.WithoutCancel(ctx)
	t.instruments.waitingFetches.Add(ctx, 1, attrs)
	return func() { t.instruments.waitingFetches.Add(ctx, -1, attrs) }
}

// FetchLimit reports the most fetches from upstream at once. Call it once per
// upstream. It also makes the counts that are still 0 visible.
func (t *Telemetry) FetchLimit(ctx context.Context, upstream string, limit int) {
	attrs := metric.WithAttributes(attribute.String("upstream", upstream))
	t.instruments.fetchLimit.Add(ctx, int64(limit), attrs)
	t.instruments.activeFetches.Add(ctx, 0, attrs)
	t.instruments.waitingFetches.Add(ctx, 0, attrs)
	t.instruments.leasesLost.Add(ctx, 0, attrs)
}

// LeaseLost counts a fetch whose lease ran out before it was done.
func (t *Telemetry) LeaseLost(ctx context.Context, upstream string) {
	t.instruments.leasesLost.Add(context.WithoutCancel(ctx), 1, metric.WithAttributes(attribute.String("upstream", upstream)))
}

// BucketTransport counts the requests to the bucket from their start until
// their body is closed.
func (t *Telemetry) BucketTransport(next http.RoundTripper) http.RoundTripper {
	return bucketTransport{t.instruments.bucketRequests, next}
}

type bucketTransport struct {
	active metric.Int64UpDownCounter
	next   http.RoundTripper
}

func (b bucketTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := context.WithoutCancel(req.Context())
	b.active.Add(ctx, 1)
	resp, err := b.next.RoundTrip(req)
	if err != nil {
		b.active.Add(ctx, -1)
		return nil, err
	}
	resp.Body = &body{ReadCloser: resp.Body, end: func(int64, string) { b.active.Add(ctx, -1) }}
	return resp, nil
}

// watchTimeout keeps a database that does not answer from holding up the
// export of every other metric.
const watchTimeout = 5 * time.Second

// WatchStorage reports, at each collection, the size of the cached and the
// hosted objects, pool's connections, and the most requests to the bucket
// allowed at once.
func (t *Telemetry) WatchStorage(sizes func(context.Context) (cached, hosted int64, err error), pool *pgxpool.Pool, bucketLimit int64) error {
	m := t.instruments.meter
	usage, err1 := m.Int64ObservableGauge("larder.storage.usage", metric.WithUnit("By"), metric.WithDescription("Bytes stored in the bucket."))
	limit, err2 := m.Int64ObservableUpDownCounter("larder.bucket.requests.limit", metric.WithUnit("{request}"), metric.WithDescription("The most requests to the bucket at once."))
	count, err3 := m.Int64ObservableUpDownCounter("db.client.connection.count", metric.WithUnit("{connection}"), metric.WithDescription("Database connections by state."))
	most, err4 := m.Int64ObservableUpDownCounter("db.client.connection.max", metric.WithUnit("{connection}"), metric.WithDescription("The most database connections allowed."))
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return fmt.Errorf("create the storage gauges: %w", err)
	}
	name := attribute.String("db.client.connection.pool.name", "larder")
	state := func(s string) metric.MeasurementOption {
		return metric.WithAttributes(name, attribute.String("db.client.connection.state", s))
	}
	_, err := m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		stats := pool.Stat()
		o.ObserveInt64(count, int64(stats.AcquiredConns()), state("used"))
		o.ObserveInt64(count, int64(stats.IdleConns()), state("idle"))
		o.ObserveInt64(most, int64(stats.MaxConns()), metric.WithAttributes(name))
		o.ObserveInt64(limit, bucketLimit)
		ctx, cancel := context.WithTimeout(ctx, watchTimeout)
		defer cancel()
		done := t.StorageOperation(ctx, BackendPostgres, "measure")
		// ponytail: sums every row at each export. Keep a running total if the
		// table grows past what that costs.
		cached, hosted, err := sizes(ctx)
		done(err)
		if err == nil {
			o.ObserveInt64(usage, cached, metric.WithAttributes(attribute.String("kind", "cache")))
			o.ObserveInt64(usage, hosted, metric.WithAttributes(attribute.String("kind", "hosted")))
		}
		// Not returned: the failed operation is already counted, and an error
		// here would be logged as a failed export.
		return nil
	}, usage, limit, count, most)
	if err != nil {
		return fmt.Errorf("register the storage gauges: %w", err)
	}
	return nil
}

// WatchReplicas reports, at each collection, how many different configurations
// the running servers use. 1 is right.
func (t *Telemetry) WatchReplicas(configs func(context.Context) (int64, error)) error {
	gauge, err := t.instruments.meter.Int64ObservableGauge("larder.replica.configs", metric.WithUnit("{configuration}"), metric.WithDescription("Different configurations in use by the running servers."))
	if err == nil {
		_, err = t.instruments.meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
			ctx, cancel := context.WithTimeout(ctx, watchTimeout)
			defer cancel()
			done := t.StorageOperation(ctx, BackendPostgres, "measure")
			n, err := configs(ctx)
			done(err)
			if err == nil {
				o.ObserveInt64(gauge, n)
			}
			// Not returned, as in WatchStorage.
			return nil
		}, gauge)
	}
	if err != nil {
		return fmt.Errorf("create the replica gauge: %w", err)
	}
	return nil
}

// WatchJob reports, at each collection, how many seconds ago a job last
// succeeded on any server. job is from a fixed list.
func (t *Telemetry) WatchJob(job string, age func(context.Context) (float64, error)) error {
	gauge, err := t.instruments.meter.Float64ObservableGauge("larder.job.last_success.age", metric.WithUnit("s"), metric.WithDescription("Time since a background job last succeeded."))
	if err == nil {
		_, err = t.instruments.meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
			ctx, cancel := context.WithTimeout(ctx, watchTimeout)
			defer cancel()
			done := t.StorageOperation(ctx, BackendPostgres, "measure")
			seconds, err := age(ctx)
			done(err)
			if err == nil {
				o.ObserveFloat64(gauge, seconds, metric.WithAttributes(attribute.String("job", job)))
			}
			// Not returned, as in WatchStorage.
			return nil
		}, gauge)
	}
	if err != nil {
		return fmt.Errorf("create the job gauge: %w", err)
	}
	return nil
}

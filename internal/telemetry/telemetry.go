// Package telemetry is larder's OpenTelemetry setup: traces, metrics and logs
// exported as the standard OTEL_* variables say, the instruments of the
// catalog in docs/observability.md, and the HTTP server and client
// instrumentation that records them.
//
// A signal is exported only when an exporter or an OTLP endpoint is set for
// it. Without one there is no connection and no warning. JSON logs go to the
// given writer in every case. Export runs in the background and drops data
// rather than delay a request.
//
// The package decides nothing about a request; handlers describe one with
// Describe. It records no credential, no query string and no client header.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const scope = "github.com/autobutler-org/larder"

// Telemetry holds the providers. Pass it down; the only OpenTelemetry global
// it sets is the error handler.
type Telemetry struct {
	tracer      trace.Tracer
	propagator  propagation.TextMapPropagator
	instruments *instruments
	logger      *slog.Logger
	shutdown    []func(context.Context) error
}

// New sets up telemetry for larder at version, writing JSON logs to w.
func New(ctx context.Context, version string, w io.Writer) (*Telemetry, error) {
	return build(ctx, version, w, enabled)
}

// Off returns telemetry that exports nothing, whatever the environment says,
// for a command that runs beside a server.
func Off(ctx context.Context) (*Telemetry, error) {
	return build(ctx, "", io.Discard, func(string) bool { return false })
}

func build(ctx context.Context, version string, w io.Writer, enabled func(signal string) bool) (*Telemetry, error) {
	res, err := describeService(version)
	if err != nil {
		return nil, err
	}
	stderr := traceIDs{slog.NewJSONHandler(w, nil)}
	// Export failures go to w only: sending them to the log exporter would
	// make a failing exporter feed itself.
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		slog.New(stderr).Warn("telemetry export failed", "err", Scrub(err.Error()))
	}))
	t := &Telemetry{propagator: propagation.TraceContext{}, logger: slog.New(stderr)}

	traceOpts := []sdktrace.TracerProviderOption{sdktrace.WithResource(res)}
	if enabled("TRACES") {
		exporter, err := autoexport.NewSpanExporter(ctx)
		if err != nil {
			return nil, fmt.Errorf("set up trace export: %w", err)
		}
		traceOpts = append(traceOpts, sdktrace.WithBatcher(exporter))
	}
	tracers := sdktrace.NewTracerProvider(traceOpts...)
	t.tracer = tracers.Tracer(scope)
	t.shutdown = append(t.shutdown, tracers.Shutdown)

	metricOpts := []sdkmetric.Option{sdkmetric.WithResource(res)}
	if enabled("METRICS") {
		reader, err := autoexport.NewMetricReader(ctx)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("set up metric export: %w", err), t.Shutdown(ctx))
		}
		metricOpts = append(metricOpts, sdkmetric.WithReader(reader))
	}
	meters := sdkmetric.NewMeterProvider(metricOpts...)
	t.shutdown = append(t.shutdown, meters.Shutdown)
	if t.instruments, err = newInstruments(meters.Meter(scope)); err != nil {
		return nil, errors.Join(err, t.Shutdown(ctx))
	}
	if err := runtime.Start(runtime.WithMeterProvider(meters)); err != nil {
		return nil, errors.Join(fmt.Errorf("start the Go runtime metrics: %w", err), t.Shutdown(ctx))
	}

	if enabled("LOGS") {
		exporter, err := autoexport.NewLogExporter(ctx)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("set up log export: %w", err), t.Shutdown(ctx))
		}
		logs := sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(sdklog.NewBatchProcessor(exporter)))
		t.shutdown = append(t.shutdown, logs.Shutdown)
		t.logger = slog.New(slog.NewMultiHandler(stderr, otelslog.NewHandler(scope, otelslog.WithLoggerProvider(logs))))
	}
	return t, nil
}

// Logger writes JSON lines with the trace and span IDs of the context they
// are logged with, and exports them when log export is on.
func (t *Telemetry) Logger() *slog.Logger { return t.logger }

// Shutdown sends what is still buffered, within ctx's deadline.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	var errs []error
	for _, stop := range t.shutdown {
		errs = append(errs, stop(ctx))
	}
	return errors.Join(errs...)
}

// enabled reports whether signal (TRACES, METRICS or LOGS) has somewhere to
// go. The SDK's own default is to send to localhost.
func enabled(signal string) bool {
	if strings.EqualFold(os.Getenv("OTEL_SDK_DISABLED"), "true") {
		return false
	}
	for _, name := range []string{"OTEL_" + signal + "_EXPORTER", "OTEL_EXPORTER_OTLP_" + signal + "_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT"} {
		if os.Getenv(name) != "" {
			return true
		}
	}
	return false
}

// describeService lets OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES win over
// larder's own name.
func describeService(version string) (*resource.Resource, error) {
	own := resource.NewSchemaless(attribute.String("service.name", "larder"), attribute.String("service.version", version))
	res, err := resource.Merge(resource.Default(), own)
	if err == nil {
		res, err = resource.Merge(res, resource.Environment())
	}
	if err != nil {
		return nil, fmt.Errorf("describe the service: %w", err)
	}
	return res, nil
}

// traceIDs adds trace_id and span_id to records logged inside a span.
type traceIDs struct{ slog.Handler }

func (h traceIDs) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r = r.Clone()
		r.AddAttrs(slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()))
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceIDs) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceIDs{h.Handler.WithAttrs(attrs)}
}

func (h traceIDs) WithGroup(name string) slog.Handler { return traceIDs{h.Handler.WithGroup(name)} }

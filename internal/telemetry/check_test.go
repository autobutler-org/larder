package telemetry

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"
)

// What larder doctor accepts has to be what the server accepts.
func TestCheckExportAgreesWithNew(t *testing.T) {
	collector, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	endpoint := "http://" + collector.Addr().String()
	for name, tc := range map[string]struct {
		env map[string]string
		// want is in the text of a check that passes.
		want string
	}{
		"nothing":            {nil, "not exported"},
		"disabled":           {map[string]string{"OTEL_SDK_DISABLED": "true", "OTEL_TRACES_EXPORTER": "nope"}, "not exported"},
		"endpoint":           {map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": endpoint}, "logs to 127.0.0.1"},
		"grpc":               {map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": endpoint, "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"}, "metrics to 127.0.0.1"},
		"one signal off":     {map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": endpoint, "OTEL_LOGS_EXPORTER": "none"}, "logs to none"},
		"prometheus":         {map[string]string{"OTEL_METRICS_EXPORTER": "prometheus", "OTEL_EXPORTER_PROMETHEUS_PORT": "0"}, "metrics to prometheus"},
		"unknown exporter":   {map[string]string{"OTEL_METRICS_EXPORTER": "nope"}, ""},
		"prometheus traces":  {map[string]string{"OTEL_TRACES_EXPORTER": "prometheus"}, ""},
		"unknown protocol":   {map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": endpoint, "OTEL_EXPORTER_OTLP_PROTOCOL": "nope"}, ""},
		"one signal's value": {map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": endpoint, "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL": "nope"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			for _, kv := range os.Environ() {
				if variable, _, _ := strings.Cut(kv, "="); strings.HasPrefix(variable, "OTEL_") || strings.HasSuffix(strings.ToUpper(variable), "_PROXY") {
					t.Setenv(variable, "")
				}
			}
			for variable, value := range tc.env {
				t.Setenv(variable, value)
			}
			text, err := CheckExport(t.Context())
			if tc.want == "" {
				if err == nil || !strings.Contains(err.Error(), "\nSet it to") {
					t.Errorf("%q, %v; want an error with a fix", text, err)
				}
			} else if err != nil || !strings.Contains(text, tc.want) {
				t.Errorf("%q, %v; want %q", text, err, tc.want)
			}
			// Prometheus's own listener would outlive this test otherwise.
			tel, newErr := New(t.Context(), "test", io.Discard)
			if (newErr == nil) != (err == nil) {
				t.Errorf("the server says %v and the check %v", newErr, err)
			}
			if tel != nil {
				// The collector never answers, so do not wait for it.
				now, cancel := context.WithCancel(t.Context())
				cancel()
				for _, stop := range tel.shutdown {
					_ = stop(now)
				}
			}
		})
	}
}

func TestCheckExportFindsNoCollector(t *testing.T) {
	gone, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = gone.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+gone.Addr().String())
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "collector:4318")
	_, err = CheckExport(t.Context())
	if err == nil || !strings.Contains(err.Error(), "Start the collector") || !strings.Contains(err.Error(), "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT is not an address") {
		t.Error(err)
	}
}

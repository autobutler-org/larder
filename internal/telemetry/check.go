package telemetry

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
)

// CheckExport reports where the environment sends telemetry, or what is wrong
// with that. It connects to each OTLP endpoint and sends nothing. Its texts
// hold no header and no password.
func CheckExport(ctx context.Context) (string, error) {
	var errs []error
	var to []string
	for _, signal := range []string{"TRACES", "METRICS", "LOGS"} {
		if !enabled(signal) {
			continue
		}
		name := strings.ToLower(signal)
		where, err := checkSignal(ctx, signal)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
		to = append(to, name+" to "+where)
	}
	if len(to) == 0 {
		return "not exported, since no OTEL_* variable here says where to", nil
	}
	return strings.Join(to, ", "), errors.Join(errs...)
}

func checkSignal(ctx context.Context, signal string) (string, error) {
	exporters := []string{"otlp", "console", "none"}
	if signal == "METRICS" {
		exporters = append(exporters, "prometheus")
	}
	exporter := cmp.Or(os.Getenv("OTEL_"+signal+"_EXPORTER"), "otlp")
	if !slices.Contains(exporters, exporter) {
		return "", fmt.Errorf("OTEL_%s_EXPORTER has a value larder does not know\nSet it to one of: %s", signal, strings.Join(exporters, ", "))
	}
	if exporter != "otlp" {
		return exporter, nil
	}
	// The first one set counts, as in the SDK.
	setting := func(name string) (variable, value string) {
		for _, variable := range []string{"OTEL_EXPORTER_OTLP_" + signal + "_" + name, "OTEL_EXPORTER_OTLP_" + name} {
			if value := os.Getenv(variable); value != "" {
				return variable, value
			}
		}
		return "", ""
	}
	variable, protocol := setting("PROTOCOL")
	fallback := "http://localhost:4318"
	switch protocol {
	case "", "http/protobuf":
	case "grpc":
		fallback = "http://localhost:4317"
	default:
		return "", fmt.Errorf("%s has a value larder does not know\nSet it to grpc or http/protobuf", variable)
	}
	variable, address := setting("ENDPOINT")
	endpoint, err := url.Parse(cmp.Or(address, fallback))
	if err != nil || endpoint.Scheme != "http" && endpoint.Scheme != "https" || endpoint.Hostname() == "" {
		return "", fmt.Errorf("%s is not an address\nSet it to one such as http://collector:4318", variable)
	}
	if err := reach(ctx, endpoint); err != nil {
		return "", fmt.Errorf("%s does not answer: %w\nStart the collector, or correct %s. Larder serves without it and drops the telemetry",
			endpoint.Host, err, cmp.Or(variable, "OTEL_EXPORTER_OTLP_ENDPOINT"))
	}
	return endpoint.Host, nil
}

// reach connects to endpoint, or to the proxy that is set for it.
func reach(ctx context.Context, endpoint *url.URL) error {
	proxy, err := http.ProxyFromEnvironment(&http.Request{URL: endpoint})
	if err != nil {
		return errors.New("the proxy in the environment is not an address")
	}
	if proxy != nil {
		endpoint = proxy
	}
	port := cmp.Or(endpoint.Port(), map[string]string{"http": "80", "https": "443"}[endpoint.Scheme], "1080")
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(endpoint.Hostname(), port))
	if err != nil {
		return err
	}
	return conn.Close()
}

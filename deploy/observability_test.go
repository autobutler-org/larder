package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/testenv"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"go.yaml.in/yaml/v3"
)

const (
	prometheusImage = "prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c"
	blackboxImage   = "prom/blackbox-exporter:v0.30.0@sha256:a4b19cef2800d1ab47dd77f7feb9cd9295d45419b0354339f45c912358b5286e"
)

// ruleFile is what these tests read of larder.rules.yml.
type ruleFile struct {
	Groups []struct {
		Rules []struct {
			Record, Alert, Expr string
			Labels, Annotations map[string]string
		}
	}
}

func readRules(t *testing.T) ruleFile {
	t.Helper()
	var rules ruleFile
	if err := yaml.Unmarshal(read(t, "observability/larder.rules.yml"), &rules); err != nil {
		t.Fatal(err)
	}
	return rules
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// expressions returns the queries of the rules and the dashboard.
func expressions(t *testing.T) []string {
	t.Helper()
	var found []string
	for _, group := range readRules(t).Groups {
		for _, rule := range group.Rules {
			found = append(found, rule.Expr)
		}
	}
	var dashboard struct {
		Panels []struct{ Targets []struct{ Expr string } }
	}
	if err := json.Unmarshal(read(t, "observability/dashboard.json"), &dashboard); err != nil {
		t.Fatal(err)
	}
	rules := len(found)
	for _, panel := range dashboard.Panels {
		for _, target := range panel.Targets {
			found = append(found, target.Expr)
		}
	}
	if rules == 0 || len(found) == rules {
		t.Fatal("found no queries")
	}
	return found
}

var metricName = regexp.MustCompile(`\b(larder|http|db|go)_[a-z_]+`)

// metrics returns the names of larder's metrics in the queries.
func metrics(t *testing.T) []string {
	t.Helper()
	// Labels, and what is grouped by, are not metrics.
	labels := regexp.MustCompile(`\{[^}]*\}|\b(by|without) \([^)]*\)`)
	var names []string
	for _, expr := range expressions(t) {
		names = append(names, metricName.FindAllString(labels.ReplaceAllString(expr, ""), -1)...)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// Prometheus appends the unit and the kind of a metric to its name.
var metricSuffix = regexp.MustCompile(`^(_seconds|_bytes)?(_total|_bucket|_count|_sum)?$`)

// The catalog is checked against larder itself by TestCatalog, and the exact
// names by TestOutsideCheck.
func TestQueriesUseMetricsOfTheCatalog(t *testing.T) {
	var catalog []string
	for _, row := range regexp.MustCompile("(?m)^\\| `([a-z_.]+)` \\| [a-z]+ \\|").FindAllStringSubmatch(string(read(t, "../docs/observability.md")), -1) {
		catalog = append(catalog, strings.ReplaceAll(row[1], ".", "_"))
	}
	for _, used := range metrics(t) {
		if !slices.ContainsFunc(catalog, func(known string) bool {
			suffix, ok := strings.CutPrefix(used, known)
			return ok && metricSuffix.MatchString(suffix)
		}) {
			t.Errorf("%s is not a metric of docs/observability.md", used)
		}
	}
	// A rule may use what another one records.
	recorded := map[string]bool{}
	for _, group := range readRules(t).Groups {
		for _, rule := range group.Rules {
			recorded[rule.Record] = true
		}
	}
	for _, expr := range expressions(t) {
		for _, used := range regexp.MustCompile(`larder:[a-z_]+:[a-z0-9_]+`).FindAllString(expr, -1) {
			if !recorded[used] {
				t.Errorf("no rule records %s", used)
			}
		}
	}
}

func TestEveryAlertSaysWhatToDo(t *testing.T) {
	docs := string(read(t, "../docs/observability.md"))
	for _, group := range readRules(t).Groups {
		for _, rule := range group.Rules {
			if rule.Alert == "" {
				continue
			}
			if !slices.Contains([]string{"page", "ticket", "info"}, rule.Labels["severity"]) {
				t.Errorf("%s has the severity %q", rule.Alert, rule.Labels["severity"])
			}
			if rule.Annotations["summary"] == "" || rule.Annotations["description"] == "" {
				t.Errorf("%s lacks a summary or a description", rule.Alert)
			}
			if !strings.HasSuffix(rule.Annotations["runbook_url"], "/docs/observability.md#"+strings.ToLower(rule.Alert)) || !strings.Contains(docs, "\n### "+rule.Alert+"\n") {
				t.Errorf("docs/observability.md has no section %s that the alert links to", rule.Alert)
			}
		}
	}
}

// tool returns a command that runs a program from this machine, or else from
// image, which sees dir under the same path and shares the network.
func tool(ctx context.Context, t *testing.T, program, image, dir string, args ...string) *exec.Cmd {
	t.Helper()
	if path, err := exec.LookPath(program); err == nil {
		return exec.CommandContext(ctx, path, args...)
	}
	if runtime.GOOS != "linux" {
		t.Skipf("%s is not on PATH, and its container cannot reach this machine's own addresses except on Linux", program)
	}
	container := "larder-test-" + strings.NewReplacer("_", "-").Replace(program) + "-" + filepath.Base(filepath.Dir(dir))
	// Killing the docker command would leave the container.
	t.Cleanup(func() {
		_ = exec.CommandContext(context.WithoutCancel(ctx), "docker", "rm", "--force", container).Run()
	})
	return exec.CommandContext(ctx, "docker", append([]string{
		"run", "--rm", "--name", container, "--network", "host", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--volume", dir + ":" + dir, "--workdir", dir, "--entrypoint", program, image,
	}, args...)...)
}

// background starts cmd and ends it with the test, which shows its output if
// it failed.
func background(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Cancel()
		_ = cmd.Wait()
		if t.Failed() {
			tail := output.Bytes()
			t.Logf("%s:\n%s", cmd.Path, tail[max(0, len(tail)-8000):])
		}
	})
}

func TestAlertRules(t *testing.T) {
	needs(t, "LARDER_TEST_ALERTS", "test/alerts")
	dir := t.TempDir()
	for _, file := range []string{"larder.rules.yml", "rules_test.yml"} {
		write(t, filepath.Join(dir, file), read(t, "observability/"+file))
	}
	if out, err := tool(t.Context(), t, "promtool", prometheusImage, dir, "test", "rules", filepath.Join(dir, "rules_test.yml")).CombinedOutput(); err != nil {
		t.Errorf("promtool: %v\n%s", err, out)
	}
}

func write(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

// query asks Prometheus and returns the value of each series, or the error.
func query(t *testing.T, address, expr string) (map[string]string, error) {
	t.Helper()
	body, err := fetch(t, "http://"+address+"/api/v1/query?query="+url.QueryEscape(expr))
	if err != nil {
		return nil, err
	}
	var answer struct {
		Data struct {
			Result []struct {
				Metric map[string]string
				Value  [2]any
			}
		}
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, series := range answer.Data.Result {
		values[fmt.Sprint(series.Metric)] = fmt.Sprint(series.Value[1])
	}
	return values, nil
}

func fetch(t *testing.T, address string) ([]byte, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s: %d %s", address, resp.StatusCode, body)
	}
	return body, err
}

// change replaces what a shipped file has as an example with this test's own.
func change(t *testing.T, path string, do func(file map[string]any)) []byte {
	t.Helper()
	file := map[string]any{}
	if err := yaml.Unmarshal(read(t, path), &file); err != nil {
		t.Fatal(err)
	}
	do(file)
	raw, err := yaml.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestOutsideCheck runs Prometheus and blackbox_exporter with the files in
// observability/ against a larder. Refusals by the age gate alert nobody, and
// stopping larder does. It only checks more often than once a minute.
func TestOutsideCheck(t *testing.T) {
	needs(t, "LARDER_TEST_ALERTS", "test/alerts")
	ctx, dir := t.Context(), t.TempDir()
	in := func(file string) string { return filepath.Join(dir, file) }
	bucket := testenv.NewBucket(t)
	databaseURL := testenv.Postgres(t)

	// A public registry with an image that is trusted, and one that is new.
	public := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(public.Close)
	host := strings.TrimPrefix(public.URL, "http://")
	publish := func(repository string) (manifest, layer v1.Hash) {
		t.Helper()
		img, err := random.Image(1024, 1)
		if err != nil {
			t.Fatal(err)
		}
		ref, err := name.ParseReference(host + "/" + repository + ":1")
		if err != nil {
			t.Fatal(err)
		}
		layers, err1 := img.Layers()
		err2 := remote.Write(ref, img, remote.WithContext(ctx))
		manifest, err3 := img.Digest()
		if err := errors.Join(err1, err2, err3); err != nil {
			t.Fatal(err)
		}
		if layer, err = layers[0].Digest(); err != nil {
			t.Fatal(err)
		}
		return manifest, layer
	}
	manifest, layer := publish("pause")
	publish("fresh")

	binary := os.Getenv("LARDER_BINARY")
	if binary == "" {
		binary = in("larder")
		run(t, "", "go", "build", "-o", binary, "../cmd/larder")
	}
	cert, key := certificate(t)
	address, metricsAddress := freeAddress(t), freeAddress(t)
	run(t, "", binary, "key", "generate", "--out", in("root.key"))
	write(t, in("tls.crt"), cert)
	write(t, in("tls.key"), key)
	write(t, in("database-url"), []byte(databaseURL))
	write(t, in("s3"), []byte(bucket.AccessKey+":"+bucket.SecretKey))
	write(t, in("larder.yaml"), fmt.Appendf(nil, `
listen: %s
public_url: https://%s
tls: {cert_file: %s, key_file: %s}
database: {url_file: %s}
storage: {endpoint: "%s", bucket: %s, credentials_file: %s}
encryption: {root_key_files: [%s]}
oci: {upstreams: {registry.k8s.io: {url: "%s"}}, trusted: [registry.k8s.io/pause]}
`, address, publicName, in("tls.crt"), in("tls.key"), in("database-url"), bucket.Endpoint, bucket.Name, in("s3"), in("root.key"), public.URL))
	run(t, "", binary, "migrate", "--config", in("larder.yaml"))
	token := run(t, "", binary, "token", "create", "--config", in("larder.yaml"), "--name", "outside-check", "--read", "registry.k8s.io/")
	write(t, in("larder-token"), []byte(token))

	running, stop := context.WithCancel(ctx)
	defer stop()
	larder := exec.CommandContext(running, binary, "serve", "--config", in("larder.yaml"))
	metricsHost, metricsPort, _ := net.SplitHostPort(metricsAddress)
	larder.Env = append(os.Environ(), "OTEL_METRICS_EXPORTER=prometheus", "OTEL_EXPORTER_PROMETHEUS_HOST="+metricsHost, "OTEL_EXPORTER_PROMETHEUS_PORT="+metricsPort)
	background(t, larder)

	prometheus, blackbox := freeAddress(t), freeAddress(t)
	write(t, in("blackbox.yml"), change(t, "observability/blackbox.yml", func(file map[string]any) {
		for _, module := range file["modules"].(map[string]any) {
			settings := module.(map[string]any)["http"].(map[string]any)
			settings["authorization"].(map[string]any)["credentials_file"] = in("larder-token")
			settings["tls_config"] = map[string]any{"ca_file": in("tls.crt")}
		}
	}))
	write(t, in("larder.rules.yml"), read(t, "observability/larder.rules.yml"))
	write(t, in("prometheus.yml"), change(t, "observability/prometheus.yml", func(file map[string]any) {
		file["global"] = map[string]any{"scrape_interval": "3s", "scrape_timeout": "3s", "evaluation_interval": "3s"}
		targets := func(job map[string]any, targets ...string) {
			job["static_configs"] = []any{map[string]any{"targets": targets}}
		}
		for _, entry := range file["scrape_configs"].([]any) {
			job := entry.(map[string]any)
			if job["job_name"] == "larder" {
				targets(job, metricsAddress)
				continue
			}
			// The certificate is for a name that does not resolve.
			job["params"].(map[string]any)["hostname"] = []string{publicName}
			base := "https://" + address + "/v2/registry.k8s.io/pause/"
			targets(job, base+"manifests/"+manifest.String(), base+"blobs/"+layer.String())
			rewrites := job["relabel_configs"].([]any)
			rewrites[len(rewrites)-1].(map[string]any)["replacement"] = blackbox
		}
	}))
	background(t, tool(ctx, t, "blackbox_exporter", blackboxImage, dir, "--config.file="+in("blackbox.yml"), "--web.listen-address="+blackbox))
	background(t, tool(ctx, t, "prometheus", prometheusImage, dir, "--config.file="+in("prometheus.yml"), "--storage.tsdb.path="+in("data"), "--web.listen-address="+prometheus))

	want := func(limit time.Duration, expr string) {
		t.Helper()
		eventually(t, limit, func() error {
			values, err := query(t, prometheus, expr)
			if err == nil && len(values) == 0 {
				all, _ := query(t, prometheus, `ALERTS or probe_success or up or {__name__=~"larder:.*_rate1h"}`)
				err = fmt.Errorf("nothing matches %s; there is %v", expr, all)
			}
			return err
		})
	}
	const alerts = `ALERTS{alertname=~"LarderAvailability.*|LarderLatency.*"}`
	quiet := func(when string) {
		t.Helper()
		if values, err := query(t, prometheus, alerts); err != nil || len(values) > 0 {
			t.Fatalf("%s: %v, %v; want no alert", when, values, err)
		}
	}
	want(time.Minute, `sum(probe_success{job="larder-outside"}) == 2`)

	const refusals = 300
	client := newRegistryClient(t, address, token, cert)
	for range refusals {
		if _, err := client.pull(ctx, "registry.k8s.io/fresh:1"); err == nil || !strings.Contains(err.Error(), "minimum age") {
			t.Fatalf("a new image: %v; want the age gate's refusal", err)
		}
	}
	want(time.Minute, fmt.Sprintf(`sum(larder_requests_total{outcome="policy_denied"}) >= %d and on() count_over_time(larder:availability_errors:ratio_rate5m[20s]) > 3`, refusals))
	quiet("after a burst of refusals")
	checkNames(t, metricsAddress)
	// The scrape job takes the name of the label job.
	want(time.Minute, `larder_job_last_success_age_seconds{exported_job="cleanup"}`)

	stop()
	want(2*time.Minute, `ALERTS{alertname="LarderAvailabilityFastBurn", alertstate="firing", severity="page"}`)
	// Larder's own metrics have nothing to say about it.
	if values, err := query(t, prometheus, `larder:server_errors:ratio_rate5m > 0`); err != nil || len(values) > 0 {
		t.Errorf("server errors: %v, %v", values, err)
	}
}

// checkNames compares the metric names in the queries with those larder offers
// to Prometheus. A counter of something that has not happened yet is missing.
func checkNames(t *testing.T, address string) {
	t.Helper()
	body, err := fetch(t, "http://"+address+"/metrics")
	if err != nil {
		t.Fatal(err)
	}
	unseen := []string{"larder_integrity_failures_total", "larder_job_failures_total", "larder_login_failures_total", "larder_lease_lost_total", "larder_storage_throttled_total"}
	for _, used := range metrics(t) {
		if !slices.Contains(unseen, used) && !regexp.MustCompile(`(?m)^`+used+`[{ ]`).Match(body) {
			t.Errorf("a query uses %s, which larder does not have:\n%s", used, regexp.MustCompile(`(?m)^# TYPE .*$`).FindAll(body, -1))
		}
	}
}

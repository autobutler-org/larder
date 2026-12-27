package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/autobutler-org/larder/internal/config"
	"go.yaml.in/yaml/v3"
)

const chartValues = `
config:
  public_url: https://larder.test
  storage: {endpoint: "https://s3.test", bucket: larder}
  age_gate: {mode: observe}
  oci: {hosted: [ours/]}
exceptions:
  deny: [{protocol: oci, name: docker.io/evil/app, version: "*", reason: malware}]
secrets: [larder, others]
env:
  OTEL_METRICS_EXPORTER: prometheus
  OTEL_EXPORTER_OTLP_ENDPOINT: http://collector:4318
  OTEL_RESOURCE_ATTRIBUTES: deployment.environment.name=test
`

// object is what the tests read of a rendered Kubernetes object.
type object struct {
	Kind     string
	Metadata struct {
		Name        string
		Annotations map[string]string
	}
	Data map[string]string
	Spec struct {
		Replicas int
		Template struct {
			Metadata struct{ Annotations map[string]string }
			Spec     podSpec
		}
	}
}

type podSpec struct {
	TerminationGracePeriodSeconds int `yaml:"terminationGracePeriodSeconds"`
	Volumes                       []map[string]any
	Containers                    []struct {
		Args         []string
		Env          []struct{ Name, Value string }
		VolumeMounts []struct {
			MountPath string `yaml:"mountPath"`
		} `yaml:"volumeMounts"`
		SecurityContext struct {
			ReadOnlyRootFilesystem bool `yaml:"readOnlyRootFilesystem"`
		} `yaml:"securityContext"`
	}
}

func needsHelm(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("install helm to test the chart")
	}
}

func valuesFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// render returns the chart's objects by kind and name.
func render(t *testing.T, args ...string) map[string]object {
	t.Helper()
	text := run(t, "", "helm", append([]string{"template", "larder", "chart/larder"}, args...)...)
	objects := map[string]object{}
	dec := yaml.NewDecoder(strings.NewReader(text))
	for {
		var o object
		if err := dec.Decode(&o); err != nil {
			break
		}
		objects[o.Kind+"/"+o.Metadata.Name] = o
	}
	return objects
}

func TestChart(t *testing.T) {
	needsHelm(t)
	values := valuesFile(t, chartValues)
	run(t, "", "helm", "lint", "--strict", "chart/larder", "--values", values)
	objects := render(t, "--values", values)
	for _, want := range []string{"PodDisruptionBudget/larder", "NetworkPolicy/larder", "Service/larder", "ServiceAccount/larder"} {
		if _, ok := objects[want]; !ok {
			t.Errorf("no %s", want)
		}
	}

	files, server := objects["ConfigMap/larder"].Data, objects["Deployment/larder"].Spec
	cfg, err := config.Parse([]byte(files["larder.yaml"]))
	if err != nil {
		t.Fatalf("larder refuses the configuration: %v\n%s", err, files["larder.yaml"])
	}
	if cfg.Listen != ":8443" || cfg.AgeGate.Mode != config.Observe || !strings.Contains(files["exceptions.yaml"], "docker.io/evil/app") {
		t.Errorf("configuration %+v, exceptions %q", cfg, files["exceptions.yaml"])
	}
	if server.Replicas != 2 {
		t.Errorf("%d replicas", server.Replicas)
	}

	migrate, ok := objects["Job/larder-migrate"]
	if !ok || migrate.Metadata.Annotations["helm.sh/hook"] != "pre-install,pre-upgrade" {
		t.Errorf("the migration is %+v", migrate)
	}
	if hook := objects["ConfigMap/larder-migrate"]; hook.Data["larder.yaml"] != files["larder.yaml"] || hook.Metadata.Annotations["helm.sh/hook"] != "pre-install,pre-upgrade" {
		t.Errorf("the migration's configuration is %+v", hook)
	}
	for name, pod := range map[string]podSpec{"server": server.Template.Spec, "migration": migrate.Spec.Template.Spec} {
		for _, volume := range pod.Volumes {
			if volume["secret"] == nil && volume["configMap"] == nil {
				t.Errorf("%s: a volume that is no Secret or ConfigMap: %v", name, volume)
			}
		}
		if len(pod.Containers) != 1 || !pod.Containers[0].SecurityContext.ReadOnlyRootFilesystem {
			t.Fatalf("%s: containers %+v", name, pod.Containers)
		}
		var mounts []string
		for _, mount := range pod.Containers[0].VolumeMounts {
			mounts = append(mounts, mount.MountPath)
		}
		for _, want := range []string{"/etc/larder/larder.yaml", "/etc/larder/secrets/larder", "/etc/larder/secrets/others"} {
			if !slices.Contains(mounts, want) {
				t.Errorf("%s: %s is not mounted: %v", name, want, mounts)
			}
		}
	}

	env := map[string]string{}
	for _, one := range server.Template.Spec.Containers[0].Env {
		env[one.Name] = one.Value
	}
	for name, want := range map[string]string{
		"OTEL_EXPORTER_OTLP_ENDPOINT":   "http://collector:4318",
		"OTEL_EXPORTER_PROMETHEUS_HOST": "0.0.0.0",
		"OTEL_RESOURCE_ATTRIBUTES":      "service.instance.id=$(POD_NAME),deployment.environment.name=test",
		"GOMEMLIMIT":                    "576MiB",
	} {
		if env[name] != want {
			t.Errorf("%s is %q, want %q", name, env[name], want)
		}
	}

	// Pods read the files when they start, so a change must replace them.
	changed := render(t, "--values", values, "--set", "exceptions.deny[0].name=docker.io/evil/other")["Deployment/larder"].Spec.Template.Metadata.Annotations
	if before := server.Template.Metadata.Annotations["checksum/files"]; before == "" || before == changed["checksum/files"] {
		t.Error("changed exceptions do not replace the pods")
	}
}

func TestChartSaysWhatIsMissing(t *testing.T) {
	needsHelm(t)
	values := valuesFile(t, chartValues)
	for setting, want := range map[string]string{
		"config.public_url=":                      "config.public_url is required",
		"config.storage.bucket=":                  "config.storage.bucket are required",
		"config.oci=null":                         "nothing to serve",
		"config.listen=:1":                        "set by the chart",
		"config.age_gate.exceptions_file=/x":      "put the entries in exceptions",
		"replicaCount=3":                          "replicaCount",
		"exceptions.alow[0].name=misspelled":      "alow",
		"networkPolicy.egressPorts[0]=notanumber": "egressPorts",
	} {
		if _, err := try(t.Context(), "", "helm", "template", "larder", "chart/larder", "--values", values, "--set", setting); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("--set %s: %v; want %q", setting, err, want)
		}
	}
}

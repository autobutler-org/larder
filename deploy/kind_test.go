package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

const (
	kindNode      = "kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0"
	ciliumVersion = "1.20.6"
	// The node ports of larder and of the bucket, which kind passes on to the
	// same ports of this machine.
	larderPort = 30443
	bucketPort = 30070

	kindConfig = `
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: true}
nodes:
  - role: control-plane
    extraPortMappings:
      - {containerPort: %d, hostPort: %[1]d, listenAddress: 127.0.0.1}
      - {containerPort: %d, hostPort: %[2]d, listenAddress: 127.0.0.1}
  - role: worker
  - role: worker
`

	// clusterServices is what a cloud would provide.
	clusterServices = `
apiVersion: v1
kind: Pod
metadata: {name: postgres, namespace: services, labels: {app: postgres}}
spec:
  containers:
    - name: postgres
      image: %[1]s
      args: [postgres, -c, max_connections=200, -c, fsync=off]
      env:
        - {name: POSTGRES_USER, value: larder}
        - {name: POSTGRES_PASSWORD, value: larder}
        - {name: PGDATA, value: /tmp/pgdata}
      readinessProbe:
        exec: {command: [pg_isready, -h, 127.0.0.1, -U, larder]}
        periodSeconds: 1
        failureThreshold: 60
---
apiVersion: v1
kind: Service
metadata: {name: postgres, namespace: services}
spec: {selector: {app: postgres}, ports: [{port: 5432}]}
---
apiVersion: v1
kind: Pod
metadata: {name: s3, namespace: services, labels: {app: s3}}
spec:
  containers:
    - name: s3
      image: %[2]s
      args: [--quiet, posix, /tmp]
      env:
        - {name: ROOT_ACCESS_KEY, value: larder}
        - {name: ROOT_SECRET_KEY, value: larder-secret}
        - {name: VGW_HEALTH, value: /health}
      readinessProbe:
        httpGet: {path: /health, port: 7070}
        periodSeconds: 1
        failureThreshold: 60
---
apiVersion: v1
kind: Service
metadata: {name: s3, namespace: services}
spec: {type: NodePort, selector: {app: s3}, ports: [{port: 7070, nodePort: %[3]d}]}
`

	// kindValues has no collector: nothing may need one.
	kindValues = `
config:
  public_url: https://larder.test
  storage: {endpoint: "http://s3.services:7070", bucket: larder}
  age_gate: {mode: observe}
  oci:
    upstreams: {registry.k8s.io: {url: "https://registry.k8s.io"}}
    hosted: [ours/]
env: {OTEL_METRICS_EXPORTER: prometheus}
service: {type: NodePort, nodePort: %d}
networkPolicy: {egressPorts: [443, 5432, 7070]}
`

	// Pods with a shell and nc, in the namespace of Errand's runners.
	errandPods = `
apiVersion: v1
kind: Pod
metadata: {name: runner, namespace: errand, labels: {app.kubernetes.io/component: runner}}
spec:
  containers: [{name: runner, image: %[1]q, command: [sleep, infinity]}]
---
apiVersion: v1
kind: Pod
metadata: {name: other, namespace: errand}
spec:
  containers: [{name: other, image: %[1]q, command: [sleep, infinity]}]
`
)

// TestKind installs the previous larder with the chart in a cluster of three
// nodes, and changes everything about it while clients pull and push. The
// cluster has Cilium, as DigitalOcean's do, so the network policies count.
//
// LARDER_TEST_PREVIOUS_CHART is an absolute path. It needs kind, helm, kubectl, a Docker daemon and the network.
func TestKind(t *testing.T) {
	needs(t, "LARDER_TEST_KIND", "test/kind")
	image, previousImage, previousChart := os.Getenv("LARDER_TEST_IMAGE"), os.Getenv("LARDER_TEST_PREVIOUS_IMAGE"), os.Getenv("LARDER_TEST_PREVIOUS_CHART")
	if image == "" || previousImage == "" || previousChart == "" {
		t.Fatal("set LARDER_TEST_IMAGE, LARDER_TEST_PREVIOUS_IMAGE and LARDER_TEST_PREVIOUS_CHART, or run make test/kind")
	}
	dir := t.TempDir()
	// Keeps this machine's own configuration out of it.
	t.Setenv("KUBECONFIG", filepath.Join(dir, "kubeconfig"))
	servicesImages := run(t, "", "docker", "compose", "--file", "../compose.yaml", "config", "--images")
	pinned := func(pattern string) string {
		found := regexp.MustCompile(`(?m)^` + pattern + `.*$`).FindString(servicesImages)
		if found == "" {
			t.Fatalf("compose.yaml has no image %s", pattern)
		}
		return found
	}
	s3Image := pinned("versity/versitygw")

	step(t, "create the cluster")
	const cluster = "larder-test"
	defer func() {
		// Not the test's context, which may be over.
		if _, err := try(context.Background(), "", "kind", "delete", "cluster", "--name", cluster); err != nil {
			t.Log(err)
		}
	}()
	run(t, fmt.Sprintf(kindConfig, larderPort, bucketPort), "kind", "create", "cluster", "--name", cluster, "--image", kindNode, "--config", "-")
	defer describeFailure(t)
	run(t, "", "helm", "install", "cilium", "cilium", "--repo", "https://helm.cilium.io", "--version", ciliumVersion, "--namespace", "kube-system",
		"--set", "ipam.mode=kubernetes,operator.replicas=1,envoy.enabled=false,hubble.enabled=false", "--wait", "--timeout", "5m")
	run(t, "", "kubectl", "wait", "node", "--all", "--for=condition=Ready", "--timeout=3m")
	run(t, "", "kind", "load", "docker-image", "--name", cluster, image, previousImage)

	step(t, "create what the platform provides")
	for _, namespace := range []string{"services", "larder", "errand"} {
		run(t, "", "kubectl", "create", "namespace", namespace)
	}
	run(t, fmt.Sprintf(clusterServices, pinned("postgres"), s3Image, bucketPort), "kubectl", "apply", "--filename", "-")
	run(t, fmt.Sprintf(errandPods, s3Image), "kubectl", "apply", "--filename", "-")
	run(t, "", "kubectl", "wait", "pod", "--all", "--namespace", "services", "--for=condition=Ready", "--timeout=3m")
	bucket, err := minio.New(fmt.Sprintf("127.0.0.1:%d", bucketPort), &minio.Options{Creds: credentials.NewStaticV4("larder", "larder-secret", ""), Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, time.Minute, func() error { return bucket.MakeBucket(t.Context(), "larder", minio.MakeBucketOptions{}) })
	cert, key := certificate(t)
	for name, content := range map[string]string{
		"tls.crt": string(cert), "tls.key": string(key), "s3": "larder:larder-secret",
		"database-url": "postgres://larder:larder@postgres.services:5432/larder?sslmode=disable",
		"values.yaml":  fmt.Sprintf(kindValues, larderPort),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// As docs/kubernetes.md says.
	run(t, "", "docker", "run", "--rm", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--volume", dir+":/out", image, "key", "generate", "--out", "/out/root.key")
	in := func(name string) string { return filepath.Join(dir, name) }
	kubectl := func(args ...string) string {
		t.Helper()
		return run(t, "", "kubectl", append([]string{"--namespace", "larder"}, args...)...)
	}
	kubectl("create", "secret", "generic", "larder", "--from-file="+in("root.key"), "--from-file="+in("database-url"), "--from-file="+in("s3"))
	kubectl("create", "secret", "tls", "larder-tls", "--cert="+in("tls.crt"), "--key="+in("tls.key"))

	step(t, "install the previous version")
	release := func(chart, image string, set ...string) {
		t.Helper()
		colon := strings.LastIndex(image, ":")
		args := []string{
			"upgrade", "--install", "larder", chart, "--namespace", "larder", "--values", in("values.yaml"), "--wait", "--timeout", "5m",
			"--set", "image.repository=" + image[:colon] + ",image.tag=" + image[colon+1:],
		}
		for _, one := range set {
			args = append(args, "--set", one)
		}
		run(t, "", "helm", args...)
	}
	// The servers refuse an empty database, so this fails unless the migration
	// ran before them.
	release(previousChart, previousImage)
	if nodes := strings.Fields(kubectl("get", "pods", "--selector", "app.kubernetes.io/component=server", "--output", "jsonpath={.items[*].spec.nodeName}")); len(nodes) != 2 || nodes[0] == nodes[1] {
		t.Errorf("the pods run on %v, want two nodes", nodes)
	}
	token := kubectl("exec", "deploy/larder", "--", "larder", "token", "create", "--name", "test", "--read", "*", "--push", "ours/")
	address := fmt.Sprintf("127.0.0.1:%d", larderPort)
	client := newRegistryClient(t, address, token, cert)
	var digest string
	eventually(t, time.Minute, func() (err error) {
		digest, err = client.pull(t.Context(), smallImage)
		return err
	})

	load := startLoad(t, address, token, cert, digest)
	defer load.stop()
	settled := func(name string, mayRetry bool) {
		t.Helper()
		// Pods that leave wait for 15 seconds first, and then close.
		time.Sleep(20 * time.Second)
		load.check(t, name, mayRetry)
	}
	step(t, "scale from two to four replicas")
	release(previousChart, previousImage, "replicas=4")
	settled("scaling", false)

	step(t, "kill a pod")
	victim := strings.Fields(kubectl("get", "pods", "--selector", "app.kubernetes.io/component=server", "--output", "jsonpath={.items[*].metadata.name}"))[0]
	kubectl("delete", "pod", victim, "--grace-period=0", "--force")
	kubectl("rollout", "status", "deployment/larder", "--timeout=3m")
	settled("killing a pod", true)

	step(t, "upgrade under load")
	release("chart/larder", image, "replicas=4")
	settled("the upgrade", false)
	load.stop()

	step(t, "ask doctor")
	eventually(t, 2*time.Minute, func() error {
		_, err := try(t.Context(), "", "kubectl", "--namespace", "larder", "exec", "deploy/larder", "--", "larder", "doctor")
		return err
	})

	step(t, "pull with a node's containerd")
	// As docs/clients.md says. Without another server in it, only larder answers.
	node := cluster + "-worker"
	run(t, string(cert), "docker", "exec", "--interactive", node, "cp", "/dev/stdin", "/etc/larder.crt")
	run(t, "", "docker", "exec", node, "sh", "-c", "echo 127.0.0.1 "+publicName+" >>/etc/hosts && mkdir -p /etc/containerd/certs.d/registry.k8s.io")
	run(t, fmt.Sprintf(`server = "https://%[1]s:%[2]d/v2/registry.k8s.io"
capabilities = ["pull", "resolve"]
override_path = true
ca = "/etc/larder.crt"

[header]
  authorization = "Bearer %[3]s"
`, publicName, larderPort, strings.TrimSpace(token)), "docker", "exec", "--interactive", node, "cp", "/dev/stdin", "/etc/containerd/certs.d/registry.k8s.io/hosts.toml")
	run(t, "", "docker", "exec", node, "crictl", "pull", "registry.k8s.io/pause:3.9")
	if logs := kubectl("logs", "--selector", "app.kubernetes.io/component=server", "--tail=-1"); strings.Contains(logs, strings.TrimSpace(token)) {
		t.Error("a log has the token")
	}
	// The name is the same, so only larder can say that it is not there.
	if _, err := try(t.Context(), "", "docker", "exec", node, "sh", "-c", "sed -i s/larder_/larderx/ /etc/containerd/certs.d/registry.k8s.io/hosts.toml && crictl pull registry.k8s.io/pause:3.8"); err == nil {
		t.Error("the node pulled without a valid token, so not through larder")
	}

	step(t, "pull the same image from the cache")
	// Nothing answers there, so only the cache can have it.
	release("chart/larder", image, `config.oci.upstreams.registry\.k8s\.io.url=https://registry.invalid`)
	eventually(t, time.Minute, func() error {
		cached, err := client.pull(t.Context(), smallImage)
		if err == nil && cached != digest {
			err = fmt.Errorf("the cache has %s, want %s", cached, digest)
		}
		return err
	})
	run(t, "", "kubectl", "wait", "pod", "--all", "--namespace", "errand", "--for=condition=Ready", "--timeout=2m")
	// A variable of the chart's values reached larder, which has no collector.
	eventually(t, time.Minute, func() error {
		pod := strings.Fields(kubectl("get", "pods", "--selector", "app.kubernetes.io/component=server", "--output", "jsonpath={.items[*].status.podIP}"))[0]
		metrics, err := try(t.Context(), "", "kubectl", "--namespace", "errand", "exec", "other", "--", "wget", "-q", "-T", "5", "-O", "-", "http://"+pod+":9464/metrics")
		if err == nil && !strings.Contains(metrics, "larder_requests_total{") {
			err = fmt.Errorf("no metrics of larder in %.500s", metrics)
		}
		return err
	})

	step(t, "keep Errand's runners away from public registries")
	run(t, "", "kubectl", "apply", "--filename", "errand/")
	connect := func(pod, host string) error {
		_, err := try(t.Context(), "", "kubectl", "--namespace", "errand", "exec", pod, "--", "nc", "-z", "-w", "5", host, "443")
		return err
	}
	for _, host := range []string{"larder.larder.svc.cluster.local", "api.github.com", "github.com"} {
		eventually(t, time.Minute, func() error { return connect("runner", host) })
	}
	for _, host := range []string{"registry-1.docker.io", "ghcr.io", "pkg-containers.githubusercontent.com", "quay.io", "registry.npmjs.org", "proxy.golang.org", "pub.dev"} {
		// Without the policy it works, so the policy is what stops the runner.
		eventually(t, time.Minute, func() error { return connect("other", host) })
		if connect("runner", host) == nil {
			t.Errorf("a runner reaches %s", host)
		}
	}
}

func step(t *testing.T, name string) {
	t.Helper()
	t.Logf("%s: %s", time.Now().Format(time.TimeOnly), name)
}

// describeFailure logs the state of the cluster after a failure.
func describeFailure(t *testing.T) {
	if !t.Failed() {
		return
	}
	for _, args := range [][]string{
		{"get", "pods", "--all-namespaces", "--output", "wide"},
		{"get", "events", "--all-namespaces", "--sort-by=.lastTimestamp"},
		{"--namespace", "larder", "describe", "pods"},
		{"--namespace", "larder", "logs", "--selector", "app.kubernetes.io/name=larder", "--prefix", "--tail=60", "--ignore-errors"},
	} {
		out, err := try(context.Background(), "", "kubectl", args...)
		t.Logf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// errWrong means larder answered with something else than it should.
var errWrong = errors.New("wrong content")

// load is clients that pull and push all the time.
type load struct {
	pulls, pushes, retries atomic.Int64

	mu       sync.Mutex
	failures []string
	stop     func()
}

// startLoad pulls smallImage, which must have digest, and pushes images and
// pulls them back.
//
// The clients repeat what go-containerregistry and Docker do. If larder does
// not answer at all, they start over, as the kubelet does. Only a pod that is
// killed may cause that.
func startLoad(t *testing.T, address, token string, cert []byte, digest string) *load {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	l := &load{}
	var running sync.WaitGroup
	l.stop = func() {
		cancel()
		running.Wait()
	}
	for i := range 6 {
		client := newRegistryClient(t, address, token, cert)
		rt := client.rt.(*http.Transport)
		rt.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
		}
		running.Go(func() {
			for n := 0; ctx.Err() == nil; n++ {
				do := func(ctx context.Context) error {
					got, err := client.pull(ctx, smallImage)
					if err == nil && got != digest {
						return fmt.Errorf("%w: pulled %s, want %s", errWrong, got, digest)
					}
					return err
				}
				count := &l.pulls
				if i%2 == 1 {
					ours := fmt.Sprintf("ours/app-%d:v%d", i, n)
					count = &l.pushes
					do = func(ctx context.Context) error {
						pushed, err := client.push(ctx, ours)
						if err != nil {
							return err
						}
						got, err := client.pull(ctx, ours)
						if err == nil && got != pushed {
							return fmt.Errorf("%w: pulled %s, pushed %s", errWrong, got, pushed)
						}
						return err
					}
				}
				if l.do(ctx, do) {
					count.Add(1)
				}
				// The next one may go to another pod.
				rt.CloseIdleConnections()
			}
		})
	}
	return l
}

// do reports whether operation worked, and records why not.
func (l *load) do(ctx context.Context, operation func(context.Context) error) bool {
	for attempt := 1; ; attempt++ {
		limited, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := operation(limited)
		cancel()
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		var answer *transport.Error
		if errors.As(err, &answer) || errors.Is(err, errWrong) || attempt == layerAttempts {
			l.mu.Lock()
			l.failures = append(l.failures, fmt.Sprintf("%s: %v", time.Now().Format(time.TimeOnly), err))
			l.mu.Unlock()
			return false
		}
		l.retries.Add(1)
		time.Sleep(time.Duration(attempt) * time.Second)
	}
}

// check fails the test if an operation failed since the last check, or if none
// was done, which would show nothing.
func (l *load) check(t *testing.T, during string, mayRetry bool) {
	t.Helper()
	pulls, pushes, retries := l.pulls.Swap(0), l.pushes.Swap(0), l.retries.Swap(0)
	l.mu.Lock()
	defer l.mu.Unlock()
	report, _ := json.MarshalIndent(l.failures[:min(len(l.failures), 10)], "", "  ")
	t.Logf("during %s: %d pulls, %d pushes, %d started over, %d failed", during, pulls, pushes, retries, len(l.failures))
	if len(l.failures) > 0 {
		t.Errorf("requests failed during %s: %s", during, report)
	}
	if retries > 0 && !mayRetry {
		t.Errorf("during %s larder did not answer %d times", during, retries)
	}
	if pulls < 10 || pushes < 10 {
		t.Errorf("only %d pulls and %d pushes during %s", pulls, pushes, during)
	}
	l.failures = nil
}

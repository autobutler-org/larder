package server

import (
	"os"
	"os/exec"
	"regexp"
	"testing"
)

// TestConformance runs the suite of the OCI distribution specification, which
// make test/conformance builds and names in LARDER_TEST_CONFORMANCE.
func TestConformance(t *testing.T) {
	suite := os.Getenv("LARDER_TEST_CONFORMANCE")
	if suite == "" {
		t.Skip("run make test/conformance")
	}
	clearOTEL(t)
	for name, order := range map[string]string{"manifests deleted first": "1", "blobs deleted first": "0"} {
		t.Run(name, func(t *testing.T) {
			l := start(t, nil)
			cmd := exec.CommandContext(t.Context(), suite, "-ginkgo.no-color")
			cmd.Dir = t.TempDir()
			cmd.Env = append(os.Environ(),
				"OCI_ROOT_URL="+l.URL, "OCI_NAMESPACE=ours/conformance", "OCI_CROSSMOUNT_NAMESPACE=ours/mounted",
				"OCI_USERNAME=anyone", "OCI_PASSWORD="+l.token, "OCI_REPORT_DIR=none", "OCI_AUTOMATIC_CROSSMOUNT=0",
				"OCI_TEST_PULL=1", "OCI_TEST_PUSH=1", "OCI_TEST_CONTENT_DISCOVERY=1", "OCI_TEST_CONTENT_MANAGEMENT=1",
				"OCI_DELETE_MANIFEST_BEFORE_BLOBS="+order)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s\n%s", err, out, l.logs)
			}
			ran := regexp.MustCompile(`(?m)^Ran .*$|^.*\d+ Passed.*$`).FindAllString(string(out), -1)
			if len(ran) != 2 {
				t.Errorf("the suite did not say what it ran:\n%s", out)
			}
			t.Log(ran)
		})
	}
}

// Package testenv gives a test its own schema in a real Postgres and its own
// bucket in a real S3-compatible server, and removes both when the test ends.
//
// LARDER_TEST_DATABASE_URL is a postgres:// URL. LARDER_TEST_S3_URL is
// http://ACCESS_KEY:SECRET_KEY@HOST:PORT. Without them a test is skipped, and
// in CI it fails, since a check that did not run must not read as a pass. The
// package starts nothing: `make services/up` does.
package testenv

import (
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

const howTo = "Run `make services/up`, then `make test/services`"

// maySkip reports whether a missing service skips a test. A CI job on a
// machine that cannot run containers sets LARDER_TEST_SERVICES=skip.
func maySkip() bool {
	return os.Getenv("CI") == "" || os.Getenv("LARDER_TEST_SERVICES") == "skip"
}

func setting(t testing.TB, name string) *url.URL {
	t.Helper()
	raw := os.Getenv(name)
	if raw == "" {
		if maySkip() {
			t.Skipf("%s is not set. %s", name, howTo)
		}
		t.Fatalf("%s is not set, and CI must run this test. %s", name, howTo)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User == nil {
		t.Fatalf("%s is not a URL with a login and a host. %s", name, howTo)
	}
	return u
}

// cleanupContext outlives the test's own context.
func cleanupContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 20*time.Second)
}

// Postgres returns the URL of a new, empty schema.
func Postgres(t testing.TB) string {
	t.Helper()
	u := setting(t, "LARDER_TEST_DATABASE_URL")
	base := u.String()
	exec := func(ctx context.Context, sql string) error {
		conn, err := pgx.Connect(ctx, base)
		if err != nil {
			return err
		}
		defer conn.Close(ctx)
		_, err = conn.Exec(ctx, sql)
		return err
	}
	schema := "larder_test_" + strings.ToLower(rand.Text())
	if err := exec(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("Postgres at %s: %v. %s", u.Host, err, howTo)
	}
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		if err := exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop the test schema: %v", err)
		}
	})
	query := u.Query()
	query.Set("search_path", schema)
	u.RawQuery = query.Encode()
	return u.String()
}

// Bucket is a bucket of one test.
type Bucket struct {
	Name string
	// Endpoint is the server's URL, without the login.
	Endpoint             string
	AccessKey, SecretKey string
	Client               *minio.Client
}

// NewBucket creates an empty bucket.
func NewBucket(t testing.TB) Bucket {
	t.Helper()
	u := setting(t, "LARDER_TEST_S3_URL")
	secret, _ := u.User.Password()
	b := Bucket{
		Name:      "larder-test-" + strings.ToLower(rand.Text()),
		Endpoint:  u.Scheme + "://" + u.Host,
		AccessKey: u.User.Username(), SecretKey: secret,
	}
	client, err := minio.New(u.Host, &minio.Options{
		Creds: credentials.NewStaticV4(b.AccessKey, secret, ""), Secure: u.Scheme == "https", Region: "us-east-1", MaxRetries: 2,
	})
	if err != nil {
		t.Fatalf("LARDER_TEST_S3_URL: %v", err)
	}
	b.Client = client
	if err := client.MakeBucket(t.Context(), b.Name, minio.MakeBucketOptions{}); err != nil {
		t.Fatalf("the S3 server at %s: %v. %s", u.Host, err, howTo)
	}
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		if err := client.RemoveBucketWithOptions(ctx, b.Name, minio.RemoveBucketOptions{}); err == nil {
			return
		}
		for object := range client.ListObjectsIter(ctx, b.Name, minio.ListObjectsOptions{Recursive: true}) {
			if err := client.RemoveObject(ctx, b.Name, object.Key, minio.RemoveObjectOptions{}); err != nil {
				t.Errorf("empty the test bucket: %v", err)
			}
		}
		for upload := range client.ListIncompleteUploads(ctx, b.Name, "", true) {
			_ = client.RemoveIncompleteUpload(ctx, b.Name, upload.Key)
		}
		if err := client.RemoveBucket(ctx, b.Name); err != nil {
			t.Errorf("remove the test bucket: %v", err)
		}
	})
	return b
}

// Through returns the bucket as reached through a proxy that asks instead
// about every request first. When that returns true, it has answered.
func (b Bucket) Through(t testing.TB, instead func(http.ResponseWriter, *http.Request) bool) Bucket {
	t.Helper()
	target, err := url.Parse(b.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		// The signature covers the Host header, so it must stay as sent.
		r.Out.Host = r.In.Host
	}}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !instead(w, r) {
			proxy.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(front.Close)
	b.Endpoint = front.URL
	return b
}

// Denies answers as a bucket does when the key lacks a permission.
func Denies(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, "<Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>")
}

// Objects lists the names in the bucket, but for the one that says which
// database uses it.
func (b Bucket) Objects(t testing.TB) []string {
	t.Helper()
	ctx, cancel := cleanupContext()
	defer cancel()
	var names []string
	for object := range b.Client.ListObjectsIter(ctx, b.Name, minio.ListObjectsOptions{Recursive: true}) {
		if object.Err != nil {
			t.Fatal(object.Err)
		}
		if object.Key != "larder/turn" {
			names = append(names, object.Key)
		}
	}
	return names
}

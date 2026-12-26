package testenv

import (
	"bytes"
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/minio/minio-go/v7"
)

func TestPostgresGivesEachTestItsOwnSchema(t *testing.T) {
	for range 2 {
		conn, err := pgx.Connect(t.Context(), Postgres(t))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(t.Context())
		if _, err := conn.Exec(t.Context(), "CREATE TABLE same_name (id int)"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBucketStoresAndReads(t *testing.T) {
	b := NewBucket(t)
	const text = "some bytes"
	if _, err := b.Client.PutObject(t.Context(), b.Name, "o", bytes.NewReader([]byte(text)), int64(len(text)), minio.PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	object, err := b.Client.GetObject(t.Context(), b.Name, "o", minio.GetObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer object.Close()
	if raw, err := io.ReadAll(object); err != nil || string(raw) != text {
		t.Errorf("read %q, %v", raw, err)
	}
	if got := b.Objects(t); len(got) != 1 || got[0] != "o" {
		t.Errorf("objects %v, want [o]", got)
	}
}

func TestMissingServiceSkipsOnlyOutsideCI(t *testing.T) {
	for _, tt := range []struct {
		ci, services string
		skip         bool
	}{{"", "", true}, {"true", "", false}, {"true", "skip", true}} {
		t.Setenv("CI", tt.ci)
		t.Setenv("LARDER_TEST_SERVICES", tt.services)
		if got := maySkip(); got != tt.skip {
			t.Errorf("CI=%q LARDER_TEST_SERVICES=%q: may skip %v, want %v", tt.ci, tt.services, got, tt.skip)
		}
	}
}

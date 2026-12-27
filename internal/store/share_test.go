package store

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/minio/minio-go/v7"
)

// What a caller reads before the end of a fetch must be what larder wrote for
// this very item.
func TestChangedSharedBlobIsRefused(t *testing.T) {
	const size = 2*partSize + 10
	for name, tt := range map[string]struct {
		change string
		want   error
	}{
		"nothing":     {"", nil},
		"the size":    {"UPDATE fetches SET size = 5", ErrDamaged},
		"the header":  {"UPDATE fetches SET header_sha256 = sha256('x')", ErrDamaged},
		"the item":    {"UPDATE fetches SET repository = 'other'", ErrDamaged},
		"the bytes":   {"bytes", ErrDamaged},
		"the failure": {"UPDATE fetches SET failure = 'failed'", ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			s, bucket := newStore(t)
			item := Item{Upstream: "a.io", Repository: "r", Kind: KindBlob, Reference: keyFor("r", "x").Digest}
			lease, err := s.Claim(t.Context(), item)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Shared(t.Context(), item); !errors.Is(err, ErrNotFound) {
				t.Errorf("before the write: %v, want ErrNotFound", err)
			}
			r, w := io.Pipe()
			saved := make(chan error, 1)
			go func() { saved <- lease.Save(t.Context(), item.Reference, "", size, r) }()
			if _, err := io.CopyN(w, zeros{}, size-1); err != nil {
				t.Fatal(err)
			}
			shared, err := s.findShared(t.Context(), item)
			if err != nil || shared.Parts == 0 {
				t.Fatalf("%d parts, %v; want some", shared.Parts, err)
			}
			switch tt.change {
			case "":
			case "bytes":
				if _, err := bucket.Client.PutObject(t.Context(), bucket.Name, partName(shared.Name, 1), strings.NewReader(strings.Repeat("x", 1000)), 1000, minio.PutObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			default:
				if _, err := s.pool.Exec(t.Context(), tt.change); err != nil {
					t.Fatal(err)
				}
			}
			if name == "the item" {
				item.Repository = "other"
			}
			reader, err := s.Shared(t.Context(), item)
			if err == nil {
				_, err = io.ReadFull(reader, make([]byte, 1))
				reader.Close()
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("reading it gave %v, want %v", err, tt.want)
			}
			_ = w.CloseWithError(errors.New("the end"))
			if err := <-saved; err == nil {
				t.Error("half a blob was saved")
			}
			if left := bucket.Objects(t); len(left) != 0 {
				t.Errorf("the objects %v are left", left)
			}
			idle(t, s)
		})
	}
}

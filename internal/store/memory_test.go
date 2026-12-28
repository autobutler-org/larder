package store

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/minio/minio-go/v7"
)

func read(t *testing.T, s *Store, key Key, whole bool) ([]byte, error) {
	t.Helper()
	content, err := s.Get(t.Context(), key, whole)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	return io.ReadAll(content)
}

// Memory saves the trip to the bucket and none of the checks.
func TestSmallObjectsAreKeptInMemory(t *testing.T) {
	s, bucket := newStore(t)
	small, large := randomBytes(maxKept), randomBytes(maxKept+1)
	smallKey, largeKey := save(t, s, small), save(t, s, large)
	for key, want := range map[Key][]byte{smallKey: small, largeKey: large} {
		// Any read fills the memory.
		if got, err := read(t, s, key, false); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%d bytes, %v", len(got), err)
		}
	}
	for _, name := range bucket.Objects(t) {
		if err := bucket.Client.RemoveObject(t.Context(), bucket.Name, name, minio.RemoveObjectOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, whole := range []bool{true, false} {
		if got, err := read(t, s, smallKey, whole); err != nil || !bytes.Equal(got, small) {
			t.Errorf("a small object, whole %v: %d bytes, %v; want it from memory", whole, len(got), err)
		}
	}
	if _, err := read(t, s, largeKey, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("a large object: %v, want ErrNotFound", err)
	}
	other := smallKey
	other.Repository = "other"
	if _, err := read(t, s, other, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("another repository: %v, want ErrNotFound", err)
	}
	if _, err := s.pool.Exec(t.Context(), "UPDATE objects SET size = size - 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := read(t, s, smallKey, true); !errors.Is(err, ErrDamaged) {
		t.Errorf("a changed row: %v, want ErrDamaged", err)
	}
	if _, err := s.pool.Exec(t.Context(), "DELETE FROM objects"); err != nil {
		t.Fatal(err)
	}
	if _, err := read(t, s, smallKey, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("an evicted object: %v, want ErrNotFound", err)
	}
}

func TestMemoryIsLimited(t *testing.T) {
	m := newMemory(3 * (10 + keptOverhead))
	ten := make([]byte, 10)
	for _, name := range []string{"a", "b", "c"} {
		m.put(name, ten)
	}
	m.get("a")
	m.put("c", ten) // counts once
	m.put("d", ten)
	for name, want := range map[string]bool{"a": true, "b": false, "c": true, "d": true} {
		if _, ok := m.get(name); ok != want {
			t.Errorf("%s is kept: %v, want %v", name, ok, want)
		}
	}
	if m.left != 0 {
		t.Errorf("%d bytes are left, want 0", m.left)
	}
}

package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"filippo.io/age"
	"github.com/minio/minio-go/v7"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func save(t testing.TB, s *Store, content []byte) Key {
	t.Helper()
	key := Key{Upstream: "a.io", Repository: "r", Kind: KindBlob, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(content))}
	if err := put(t, t.Context(), s, key, "", int64(len(content)), bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	return key
}

// The sizes around a chunk, and around what the first request reads. A size
// larder computed wrong would fail the upload.
func TestSizesAndRanges(t *testing.T) {
	s, _ := newStore(t)
	for _, size := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3 * chunkSize, headSize, headSize + 5, 5*chunkSize + 7} {
		content := randomBytes(size)
		key := save(t, s, content)
		for _, whole := range []bool{true, false} {
			opened, err := s.Get(t.Context(), key, whole)
			if err != nil {
				t.Fatalf("%d bytes: %v", size, err)
			}
			if err := iotest.TestReader(opened, content); err != nil {
				t.Errorf("%d bytes, whole %v: %v", size, whole, err)
			}
			_ = opened.Close()
		}
	}
}

func TestObjectReplacedWhileReadIsDamage(t *testing.T) {
	cfg, bucket := newConfig(t)
	migrate(t, cfg)
	s, err := open(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := s.Get(t.Context(), save(t, s, randomBytes(1<<20)), false)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	other := randomBytes(1<<20 + 5000)
	if _, err := bucket.Client.PutObject(t.Context(), bucket.Name, bucket.Objects(t)[0], bytes.NewReader(other), int64(len(other)), minio.PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, opened); !errors.Is(err, ErrDamaged) {
		t.Errorf("got %v, want ErrDamaged", err)
	}
}

func TestServersThatStartTogetherShareADataKey(t *testing.T) {
	cfg, _ := newConfig(t)
	migrate(t, cfg)
	stores := make([]*Store, 6)
	errs := make([]error, len(stores))
	var wg sync.WaitGroup
	for i := range stores {
		wg.Go(func() { stores[i], errs[i] = open(t, cfg) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := stores[0].pool.QueryRow(t.Context(), "SELECT count(*) FROM data_keys").Scan(&count); err != nil || count != 1 {
		t.Errorf("%d data keys, %v; want 1", count, err)
	}
}

func TestStockAgeToolOpensAnObject(t *testing.T) {
	cfg, bucket := newConfig(t)
	migrate(t, cfg)
	s, err := open(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	content := randomBytes(100_000)
	save(t, s, content)

	// What an operator does by hand: age -d -i root.key < the row, then
	// age -d -i that < the object.
	decrypt := func(identities io.Reader, r io.Reader) []byte {
		t.Helper()
		ids, err := age.ParseIdentities(identities)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := age.Decrypt(r, ids...)
		if err != nil {
			t.Fatal(err)
		}
		out, err := io.ReadAll(plain)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	rootKey, err := os.Open(cfg.Encryption.RootKeyFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	defer rootKey.Close()
	var wrapped []byte
	if err := s.pool.QueryRow(t.Context(), "SELECT wrapped FROM data_keys").Scan(&wrapped); err != nil {
		t.Fatal(err)
	}
	object, err := bucket.Client.GetObject(t.Context(), bucket.Name, bucket.Objects(t)[0], minio.GetObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer object.Close()
	if got := decrypt(bytes.NewReader(decrypt(rootKey, bytes.NewReader(wrapped))), object); !bytes.Equal(got, content) {
		t.Error("the age library read something else")
	}
}

func TestRootKeyMustOpenTheDataKeys(t *testing.T) {
	cfg, _ := newConfig(t)
	migrate(t, cfg)
	s, err := open(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	content := randomBytes(10)
	key := save(t, s, content)

	other := cfg
	other.Encryption.RootKeyFiles = []string{newKey(t)}
	if _, err := open(t, other); err == nil || !strings.Contains(err.Error(), "encryption.root_key_files") {
		t.Errorf("another root key gave %v, want it refused", err)
	}

	// A recovery key set later opens the keys that were there before.
	recovery, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Encryption.RecoveryRecipient = recovery.Recipient().String()
	if _, err := open(t, cfg); err != nil {
		t.Fatal(err)
	}
	var count int
	var wrapped []byte
	if err := s.pool.QueryRow(t.Context(), "SELECT count(*) OVER (), wrapped FROM data_keys").Scan(&count, &wrapped); err != nil || count != 1 {
		t.Fatalf("%d data keys, %v; want 1", count, err)
	}
	if _, err := age.Decrypt(bytes.NewReader(wrapped), recovery); err != nil {
		t.Errorf("the recovery key does not open the data key: %v", err)
	}
	// It is for opening things by hand, until there is a command to move to a
	// new root key with it.
	alone := cfg
	alone.Encryption.RootKeyFiles = []string{write(t, recovery.String()+"\n")}
	if _, err := open(t, alone); err == nil || !strings.Contains(err.Error(), "recovery key cannot stand in") {
		t.Errorf("a recovery key as the root key gave %v, want it refused", err)
	}
	if opened, err := s.Get(t.Context(), key, true); err != nil {
		t.Errorf("after the data key was wrapped again: %v", err)
	} else {
		_ = opened.Close()
	}
}

const gibibyte = 1 << 30

// zeros is an endless reader. The ciphers take as long for zeros as for
// anything else.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// BenchmarkGiB measures the encryption alone, and whole writes and reads that
// also hash and move the bytes to and from the test's S3 server.
func BenchmarkGiB(b *testing.B) {
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		b.Fatal(err)
	}
	b.Run("encrypt", func(b *testing.B) {
		b.SetBytes(gibibyte)
		for b.Loop() {
			sealed, _, _, err := seal(io.LimitReader(zeros{}, gibibyte), gibibyte, key.Recipient())
			if err != nil {
				b.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, sealed); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("decrypt", func(b *testing.B) {
		sealed, size, _, err := seal(io.LimitReader(zeros{}, gibibyte), gibibyte, key.Recipient())
		if err != nil {
			b.Fatal(err)
		}
		encrypted := make([]byte, size)
		if _, err := io.ReadFull(sealed, encrypted); err != nil {
			b.Fatal(err)
		}
		b.SetBytes(gibibyte)
		for b.Loop() {
			plain, size, err := age.DecryptReaderAt(bytes.NewReader(encrypted), size, key)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, io.NewSectionReader(plain, 0, size)); err != nil {
				b.Fatal(err)
			}
		}
	})
	s, _ := newStore(b)
	hash := sha256.New()
	if _, err := io.CopyN(hash, zeros{}, gibibyte); err != nil {
		b.Fatal(err)
	}
	content := Key{Upstream: "a.io", Repository: "r", Kind: KindBlob, Digest: fmt.Sprintf("sha256:%x", hash.Sum(nil))}
	b.Run("save", func(b *testing.B) {
		b.SetBytes(gibibyte)
		for b.Loop() {
			if err := put(b, b.Context(), s, content, "", gibibyte, io.LimitReader(zeros{}, gibibyte)); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("get", func(b *testing.B) {
		b.SetBytes(gibibyte)
		for b.Loop() {
			opened, err := s.Get(b.Context(), content, true)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, opened); err != nil {
				b.Fatal(err)
			}
			_ = opened.Close()
		}
	})
}

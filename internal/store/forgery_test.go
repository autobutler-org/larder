package store

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"filippo.io/age"
	"github.com/minio/minio-go/v7"
)

// Public keys are not secrets. Someone who has the root key's public half and
// can write to the database encrypts a data key of their own to it.
func TestPlantedDataKeyIsRefused(t *testing.T) {
	cfg, _ := newConfig(t)
	migrate(t, cfg)
	s, err := open(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg.Encryption.RootKeyFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mine, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var planted bytes.Buffer
	w, err := age.Encrypt(&planted, ids[0].(*age.HybridIdentity).Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, "# larder data key\n"+mine.String()+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(t.Context(), "UPDATE data_keys SET wrapped = $1", planted.Bytes()); err != nil {
		t.Fatal(err)
	}
	content := []byte("private")
	if err := put(t, t.Context(), s, keyFor("r", "private"), "", int64(len(content)), bytes.NewReader(content)); err == nil {
		t.Error("larder encrypted an object to a planted key")
	}
	if _, err := open(t, cfg); err == nil {
		t.Error("larder started with a planted key")
	}
}

// Someone who can write to the database, and to the bucket, and may read the
// repository "mine", tries to read what is in "private" through it.
func TestRepositoryCannotBeMappedToAnothersContent(t *testing.T) {
	const secret, public = "private bytes", "public bytes!"
	for name, attack := range map[string]struct {
		do func(t *testing.T, s *Store, exec func(sql string, args ...any), copyObject func(from, to string))
		// digest is what they then ask for in "mine".
		digest string
	}{
		"the private repository's row, copied": {func(_ *testing.T, _ *Store, exec func(string, ...any), _ func(string, string)) {
			exec(`INSERT INTO contents SELECT (jsonb_populate_record(c, '{"repository":"mine"}')).* FROM contents AS c WHERE repository = 'private'`)
		}, secret},
		"another object in their own row": {func(_ *testing.T, _ *Store, exec func(string, ...any), _ func(string, string)) {
			exec(`UPDATE contents SET object = (SELECT object FROM contents WHERE repository = 'private') WHERE repository = 'mine'`)
		}, public},
		"another object under the same name": {func(t *testing.T, s *Store, exec func(string, ...any), copyObject func(string, string)) {
			var from, to string
			if err := s.pool.QueryRow(t.Context(), `SELECT p.object, m.object FROM contents AS p, contents AS m WHERE p.repository = 'private' AND m.repository = 'mine'`).Scan(&from, &to); err != nil {
				t.Fatal(err)
			}
			copyObject(from, to)
			exec(`UPDATE objects AS m SET size = p.size, header_sha256 = p.header_sha256, data_key = p.data_key FROM objects AS p WHERE p.name = $1 AND m.name = $2`, from, to)
		}, public},
		"the private object, given the digest of something larder is about to store": {func(t *testing.T, s *Store, exec func(string, ...any), _ func(string, string)) {
			exec(`UPDATE objects SET digest = $1 WHERE name = (SELECT object FROM contents WHERE repository = 'private')`, keyFor("mine", "new").Digest)
			// larder finds a ready object of that digest and uses it.
			_ = put(t, t.Context(), s, keyFor("mine", "new"), "", 3, bytes.NewReader([]byte("new")))
		}, "new"},
	} {
		t.Run(name, func(t *testing.T) {
			s, bucket := newStore(t)
			for repository, content := range map[string]string{"private": secret, "mine": public} {
				if err := put(t, t.Context(), s, keyFor(repository, content), "", int64(len(content)), bytes.NewReader([]byte(content))); err != nil {
					t.Fatal(err)
				}
			}
			exec := func(sql string, args ...any) {
				t.Helper()
				if tag, err := s.pool.Exec(t.Context(), sql, args...); err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("%v, %v", tag, err)
				}
			}
			copyObject := func(from, to string) {
				t.Helper()
				if _, err := bucket.Client.CopyObject(t.Context(), minio.CopyDestOptions{Bucket: bucket.Name, Object: to}, minio.CopySrcOptions{Bucket: bucket.Name, Object: from}); err != nil {
					t.Fatal(err)
				}
			}
			attack.do(t, s, exec, copyObject)
			opened, err := s.Get(t.Context(), keyFor("mine", attack.digest), true)
			if err == nil {
				got, _ := io.ReadAll(opened)
				_ = opened.Close()
				t.Fatalf("read %q", got)
			}
			if attack.digest != "new" && !errors.Is(err, ErrDamaged) {
				t.Errorf("got %v, want ErrDamaged", err)
			}
		})
	}
}

// Someone who can write to the database, and may push to "mine", tries to get
// at a blob being uploaded to "private", or to move a tag.
func TestForgedUploadsAndTagsAreRefused(t *testing.T) {
	const secret, public = "private bytes", "public bytes!"
	digest := func(content string) string { return keyFor("", content).Digest }
	chunk := func(content string) Chunk {
		return Chunk{Start: -1, Size: int64(len(content)), Reader: bytes.NewReader([]byte(content))}
	}
	for name, attack := range map[string]string{
		"the upload, moved":          `UPDATE uploads SET repository = 'mine' WHERE id = '%[1]s'`,
		"its segment, moved":         `UPDATE upload_segments SET upload = '%[2]s', start = 13 WHERE upload = '%[1]s'`,
		"its object in a segment":    `UPDATE upload_segments SET object = (SELECT object FROM upload_segments WHERE upload = '%[1]s') WHERE upload = '%[2]s'`,
		"its segment instead of one": `WITH gone AS (DELETE FROM upload_segments WHERE upload = '%[2]s') UPDATE upload_segments SET start = 1, upload = '%[2]s' WHERE upload = '%[1]s'`,
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newStore(t)
			ids := map[string]string{}
			for repository, content := range map[string]string{"private": secret, "mine": public} {
				id, err := s.BeginUpload(t.Context(), repository)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := s.Append(t.Context(), repository, id, chunk(content)); err != nil {
					t.Fatal(err)
				}
				ids[repository] = id
			}
			if _, err := s.pool.Exec(t.Context(), fmt.Sprintf(attack, ids["private"], ids["mine"])); err != nil {
				t.Fatal(err)
			}
			for _, id := range ids {
				for _, content := range []string{secret, public + secret} {
					_ = s.FinishUpload(t.Context(), "mine", id, digest(content), Chunk{Start: -1, Reader: bytes.NewReader(nil)})
					if opened, err := s.Get(t.Context(), Key{Hosted, "mine", KindBlob, digest(content)}, true); err == nil {
						_ = opened.Close()
						t.Errorf("the upload became %q", content)
					}
				}
			}
		})
	}
	t.Run("a tag, moved", func(t *testing.T) {
		s, _ := newStore(t)
		for tag, content := range map[string]string{"prod": secret, "dev": public} {
			if err := s.PutManifest(t.Context(), HostedManifest{Repository: "r", Digest: digest(content), MediaType: "text/x", Raw: []byte(content), Tag: tag}); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := s.HostedTag(t.Context(), "r", "prod"); err != nil || got != digest(secret) {
			t.Fatalf("%s, %v", got, err)
		}
		if _, err := s.pool.Exec(t.Context(), `UPDATE hosted_tags SET (digest, mac) = (SELECT digest, mac FROM hosted_tags WHERE tag = 'dev') WHERE tag = 'prod'`); err != nil {
			t.Fatal(err)
		}
		if got, err := s.HostedTag(t.Context(), "r", "prod"); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s, %v; want ErrDamaged", got, err)
		}
	})
}

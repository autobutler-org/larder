// Package store keeps fetched content: objects in an S3-compatible bucket, and
// Postgres rows that say which repository each belongs to. It holds nothing in
// memory or on disk that another server would need, so any number of servers
// can share one database and one bucket.
//
// A server claims an item before it fetches it (fetches.go), so one download
// serves all of them. Save writes in a fixed order: a row in state "writing",
// the object, then the state "ready" once the digest matched, if the claim
// still holds. Get only sees ready objects, so a
// server killed at any point leaves nothing that can be served, and a row that
// names what it left. AbortAbandoned removes unfinished multipart uploads.
// Nothing removes other leftovers yet (issue 13).
//
// The number of requests, uploads and downloads at once is limited (bucket.go),
// and an upload holds one part in memory.
//
// Objects are encrypted before they leave the process, as age files (object.go)
// to a data key that internal/keys opens with the root key. The package knows
// nothing about registries or HTTP.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
)

// Kinds of content.
const (
	KindManifest = "manifest"
	KindBlob     = "blob"
)

// opTimeout bounds each operation but writing an object's bytes, so a
// dependency that does not answer fails the request instead of hanging it.
const opTimeout = 10 * time.Second

var (
	// ErrNotFound means the repository has no such content.
	ErrNotFound = errors.New("not stored")
	// ErrDigestMismatch means the bytes read do not have the digest wanted.
	ErrDigestMismatch = errors.New("the content does not match its digest")
	// ErrDamaged means an object in the bucket is not what larder stored.
	ErrDamaged = errors.New("the stored copy is damaged")
	// ErrDatabase means Postgres did not do what was asked.
	ErrDatabase = errors.New("the database is unavailable")
	// ErrBucket means the bucket did not do what was asked.
	ErrBucket = errors.New("the bucket is unavailable")
)

// SourceError is a failure of the reader given to Save, not of the store.
type SourceError struct{ Err error }

func (e *SourceError) Error() string { return e.Err.Error() }
func (e *SourceError) Unwrap() error { return e.Err }

// Key names one piece of content in one repository.
type Key struct {
	Upstream, Repository, Kind, Digest string
}

// Content is stored content, open for reading.
type Content struct {
	io.ReadSeeker
	Digest, MediaType string
	Size              int64
	sealed            *object
	release           func()
}

// Until says that nothing at or after end will be read, so the bucket is not
// asked for more. It is a hint: reading on works.
func (c *Content) Until(end int64) { c.sealed.until = c.sealed.offset(end) }

// Close ends the request to the bucket.
func (c *Content) Close() error {
	defer c.release()
	return c.sealed.Close()
}

// Store is one database and one bucket.
type Store struct {
	pool   *pgxpool.Pool
	client *minio.Client
	bucket string
	root   *keys.Root
	tel    *telemetry.Telemetry
	// Manifests need no upload slot: they are small, and must not wait for
	// large layers.
	uploads, downloads *limiter
}

// Open connects to the database and the bucket cfg names. It fails when either
// cannot be used, when the database's schema is too old, and when the root key
// does not open the data keys. It creates the first data key.
func Open(ctx context.Context, cfg config.Config, tel *telemetry.Telemetry) (_ *Store, err error) {
	ctx, cancel := context.WithTimeout(ctx, 3*opTimeout)
	defer cancel()
	root, err := keys.Load(cfg.Encryption.RootKeyFiles, cfg.Encryption.RecoveryRecipient)
	if err != nil {
		return nil, err
	}
	pool, err := db.Open(ctx, cfg.Database.URLFile)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			pool.Close()
		}
	}()
	if err := db.CheckSchema(ctx, pool); err != nil {
		return nil, err
	}
	if err := prepareDataKeys(ctx, pool, root, cfg.Encryption.RecoveryRecipient); err != nil {
		return nil, err
	}
	requests := newLimiter(maxRequests)
	client, err := newClient(cfg.Storage, requests, tel.StorageThrottled)
	if err != nil {
		return nil, err
	}
	found, err := client.BucketExists(ctx, cfg.Storage.Bucket)
	if err != nil {
		return nil, fmt.Errorf("reach the bucket %s: %w\nCheck storage.endpoint, storage.region and storage.credentials_file", cfg.Storage.Bucket, err)
	}
	if !found {
		return nil, fmt.Errorf("%s has no bucket %s; create it, or correct storage.bucket", cfg.Storage.Endpoint, cfg.Storage.Bucket)
	}
	s := &Store{
		pool: pool, client: client, bucket: cfg.Storage.Bucket, root: root, tel: tel,
		uploads: newLimiter(maxUploads), downloads: newLimiter(maxDownloads),
	}
	if err := tel.WatchStorage(db.New(pool).TotalSize, pool, requests.watch(), s.uploads.watch(), s.downloads.watch()); err != nil {
		return nil, err
	}
	return s, nil
}

// prepareDataKeys checks that root opens every data key, creates one if there
// is none, and wraps those again that are not encrypted to today's recovery
// key.
func prepareDataKeys(ctx context.Context, pool *pgxpool.Pool, root *keys.Root, recovery string) error {
	// Read committed, so what follows the lock sees what its last holder did.
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.LockDataKeys(ctx); err != nil {
			return err
		}
		stored, err := q.DataKeys(ctx)
		if err != nil {
			return err
		}
		for _, key := range stored {
			wrapped, err := root.Rewrap(keys.Wrapped{ID: key.ID, Sealed: key.Wrapped, MAC: key.Mac})
			if err != nil {
				return fmt.Errorf("data key %d: %w\nCheck that encryption.root_key_files names the root key this database was created with", key.ID, err)
			}
			if key.RecoveryRecipient == recovery {
				continue
			}
			if err := q.RewrapDataKey(ctx, db.RewrapDataKeyParams{ID: key.ID, Wrapped: wrapped.Sealed, Mac: wrapped.MAC, RecoveryRecipient: recovery}); err != nil {
				return err
			}
		}
		if len(stored) > 0 {
			return nil
		}
		wrapped, err := root.NewDataKey(1)
		if err != nil {
			return err
		}
		return q.InsertDataKey(ctx, db.InsertDataKeyParams{ID: wrapped.ID, Wrapped: wrapped.Sealed, Mac: wrapped.MAC, RecoveryRecipient: recovery})
	})
	if err != nil {
		return fmt.Errorf("prepare the data keys: %w", err)
	}
	return nil
}

// Database returns the database connections, which other packages share.
func (s *Store) Database() *pgxpool.Pool { return s.pool }

// Root returns the root key.
func (s *Store) Root() *keys.Root { return s.root }

// Close closes the database connections.
func (s *Store) Close() { s.pool.Close() }

// Health makes one round trip to the database and one to the bucket, and
// returns what each answered.
func (s *Store) Health(ctx context.Context) (database, bucket error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := s.pool.Ping(ctx); err != nil {
			database = fmt.Errorf("%w: %w", ErrDatabase, err)
		}
	})
	wg.Go(func() {
		found, err := s.client.BucketExists(ctx, s.bucket)
		if err == nil && !found {
			err = errors.New("it does not exist")
		}
		if err != nil {
			bucket = fmt.Errorf("%w: %w", ErrBucket, err)
		}
	})
	wg.Wait()
	return database, bucket
}

// query runs one database operation within opTimeout. A row that is not there
// is an answer, not a failure of the database.
func (s *Store) query(ctx context.Context, operation string, do func(context.Context, *db.Queries) error) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	done := s.tel.StorageOperation(ctx, telemetry.BackendPostgres, operation)
	err := do(ctx, db.New(s.pool))
	if errors.Is(err, pgx.ErrNoRows) {
		done(nil)
		return err
	}
	done(err)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrDatabase, operation, err)
	}
	return nil
}

// Get opens stored content, or returns ErrNotFound. The content is read from
// the bucket with ctx, and the caller closes it. whole says that it will be
// read from start to end, which then takes a single request to the bucket.
// Any other use works too, with more requests.
func (s *Store) Get(ctx context.Context, key Key, whole bool) (*Content, error) {
	var row db.FindContentRow
	err := s.query(ctx, "find", func(ctx context.Context, q *db.Queries) (err error) {
		row, err = q.FindContent(ctx, db.FindContentParams{Upstream: key.Upstream, Repository: key.Repository, Kind: key.Kind, Digest: key.Digest})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	dataKey, err := s.root.DataKey(keys.Wrapped{ID: row.KeyID, Sealed: row.Wrapped, MAC: row.KeyMac})
	if err != nil {
		return nil, err
	}
	if !dataKey.Signed(row.ObjectMac, objectFields(row.Name, key.Digest, row.Size, row.HeaderSha256)...) ||
		!dataKey.Signed(row.Mac, contentFields(key, row.Name, row.MediaType)...) {
		return nil, s.forged(ctx, key)
	}

	waiting, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	if err := s.downloads.acquire(waiting); err != nil {
		return nil, fmt.Errorf("%w: %d other downloads are running: %w", ErrBucket, maxDownloads, err)
	}
	content, err := s.open(ctx, key, row, dataKey, whole)
	if err != nil {
		s.downloads.release()
		return nil, err
	}
	return content, nil
}

// open opens the object of a row. Closing the content gives its download slot
// back.
func (s *Store) open(ctx context.Context, key Key, row db.FindContentRow, dataKey *keys.DataKey, whole bool) (*Content, error) {
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "open")
	sealed := &object{ctx: ctx, store: s, name: row.Name}
	err := sealed.open(whole)
	if err != nil {
		_ = sealed.Close()
	}
	switch minio.ToErrorResponse(err).Code {
	case minio.NoSuchKey:
		done(nil)
		// Someone removed the object. Forget it, so it is fetched again.
		if err := s.forget(ctx, row.Name); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	case minio.InvalidRange:
		// The object is empty. Larder writes no such object.
		done(nil)
		return nil, sealed.damaged(errors.New("it is empty"))
	}
	if err != nil {
		done(err)
		return nil, fmt.Errorf("%w: open %s: %w", ErrBucket, row.Name, err)
	}
	plain, err := unseal(sealed, row.HeaderSha256, dataKey, row.Size, whole)
	done(sealed.err)
	if err != nil {
		_ = sealed.Close()
		return nil, sealed.damaged(err)
	}
	return &Content{
		ReadSeeker: io.NewSectionReader(plain, 0, row.Size), sealed: sealed, release: sync.OnceFunc(s.downloads.release),
		Digest: key.Digest, MediaType: row.MediaType, Size: row.Size,
	}, nil
}

// Save reads content to its end, stores it as what the leased item is, and ends
// the lease. digest is the item's own, or what its tag points to. size is the
// number of bytes r will give, or -1. When it fails it stores nothing: with
// ErrDigestMismatch if the bytes do not have the digest, with ErrLeaseLost if
// the lease ran out, and with a *SourceError if reading from r failed. Only
// ErrLeaseLost and ErrDamaged end the lease.
func (l *Lease) Save(ctx context.Context, digest, mediaType string, size int64, r io.Reader) error {
	s, key := l.store, l.Item.Key(digest)
	if key.Kind != KindManifest {
		if err := s.uploads.acquire(ctx); err != nil {
			return fmt.Errorf("%w: %d other uploads are running: %w", ErrBucket, maxUploads, err)
		}
		defer s.uploads.release()
	}
	name := "o/" + rand.Text()
	var current db.CurrentDataKeyRow
	if err := s.query(ctx, "begin", func(ctx context.Context, q *db.Queries) (err error) {
		if current, err = q.CurrentDataKey(ctx); err != nil {
			return err
		}
		return q.BeginObject(ctx, db.BeginObjectParams{Name: name, Digest: key.Digest, DataKey: current.ID})
	}); err != nil {
		return err
	}

	// From here on ctx only ends the reading. The writes that follow must be
	// able to finish or to clean up.
	ctx = context.WithoutCancel(ctx)
	hash := sha256.New()
	src := &source{r: io.TeeReader(r, hash)}
	sealed, sealedSize, header, dataKey, err := s.sealCurrent(src, size, current)
	if err != nil {
		s.discard(ctx, name, "")
		if src.err != nil {
			return &SourceError{src.err}
		}
		return err
	}
	buffer := int64(partSize)
	if sealedSize >= 0 {
		// One more byte than there is, so that the first read finds the end.
		buffer = min(buffer, sealedSize+1)
	}
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "write")
	uploadID, err := s.upload(ctx, name, sealed, make([]byte, buffer), func() error {
		if src.err != nil {
			return src.err
		}
		if "sha256:"+hex.EncodeToString(hash.Sum(nil)) != key.Digest {
			return ErrDigestMismatch
		}
		return nil
	})
	if err != nil {
		s.discard(ctx, name, uploadID)
	}
	if src.err != nil {
		return &SourceError{src.err}
	}
	if errors.Is(err, ErrDigestMismatch) {
		return ErrDigestMismatch
	}
	done(err)
	if err != nil {
		return err
	}

	var kept string
	forged := false
	err = l.query(ctx, "finish", func(ctx context.Context, _ *db.Queries) error {
		// Read committed, so what follows the lock sees what its last holder did.
		return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := q.LockDigest(ctx, key.Digest); err != nil {
				return err
			}
			// From here to the commit nobody else can claim the item.
			if err := held(q.EndFetch(ctx, l.fence)); err != nil {
				return err
			}
			if err := q.FinishObject(ctx, db.FinishObjectParams{Name: name, Size: src.n, HeaderSha256: header[:], Mac: dataKey.Sign(objectFields(name, key.Digest, src.n, header[:])...)}); err != nil {
				return err
			}
			ready, err := q.ReadyObject(ctx, key.Digest)
			if err != nil {
				return err
			}
			kept = ready.Name
			// It may be one that was there before, and then larder vouches for
			// it only if it is what larder stored for this digest.
			signer, err := s.root.DataKey(keys.Wrapped{ID: ready.KeyID, Sealed: ready.Wrapped, MAC: ready.KeyMac})
			if err != nil || !signer.Signed(ready.Mac, objectFields(kept, key.Digest, ready.Size, ready.HeaderSha256)...) {
				forged = true
				return nil
			}
			if err := q.UpsertContent(ctx, db.UpsertContentParams{
				Upstream: key.Upstream, Repository: key.Repository, Kind: key.Kind, Digest: key.Digest, Object: kept, MediaType: mediaType,
				Mac: signer.Sign(contentFields(key, kept, mediaType)...),
			}); err != nil {
				return err
			}
			return l.point(ctx, q, digest)
		})
	})
	if errors.Is(err, ErrLeaseLost) {
		s.discard(ctx, name, "")
		return err
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: the row of %s was removed during the write", ErrDatabase, name)
	}
	if err != nil {
		// The commit may have happened even so. Deleting the object now could
		// leave a ready row that names nothing.
		return err
	}
	if kept != name {
		// Another server, or another repository, stored the same bytes first.
		s.discard(ctx, name, "")
	}
	if forged {
		return s.forged(ctx, key)
	}
	return nil
}

// objectFields is what an object's row says, for its signature.
func objectFields(name, digest string, size int64, header []byte) []string {
	return []string{"object", name, digest, strconv.FormatInt(size, 10), string(header)}
}

// contentFields is what the row of a repository's content says.
func contentFields(key Key, object, mediaType string) []string {
	return []string{"content", key.Upstream, key.Repository, key.Kind, key.Digest, object, mediaType}
}

// forged counts and reports rows that larder did not write.
func (s *Store) forged(ctx context.Context, key Key) error {
	s.tel.IntegrityFailure(ctx, telemetry.SourceStorage)
	return fmt.Errorf("%w: the database rows of %s in %s/%s were changed by something else than larder; find out how, then delete the row of that digest in objects",
		ErrDamaged, key.Digest, key.Upstream, key.Repository)
}

// sealCurrent encrypts src to a data key as it is stored.
func (s *Store) sealCurrent(src io.Reader, size int64, current db.CurrentDataKeyRow) (io.Reader, int64, [sha256.Size]byte, *keys.DataKey, error) {
	key, err := s.root.DataKey(keys.Wrapped{ID: current.ID, Sealed: current.Wrapped, MAC: current.Mac})
	if err != nil {
		return nil, 0, [sha256.Size]byte{}, nil, err
	}
	sealed, sealedSize, header, err := seal(src, size, key.Recipient())
	return sealed, sealedSize, header, key, err
}

// discard removes an object that never became ready. The row goes last, so it
// names the object for as long as there may be one.
func (s *Store) discard(ctx context.Context, name, uploadID string) {
	err := s.remove(ctx, name, uploadID)
	if err == nil {
		err = s.forget(ctx, name)
	}
	if err != nil {
		s.tel.Logger().WarnContext(ctx, "an unfinished object was left behind", "object", name, "err", err)
	}
}

func (s *Store) forget(ctx context.Context, name string) error {
	return s.query(ctx, "forget", func(ctx context.Context, q *db.Queries) error { return q.DeleteObject(ctx, name) })
}

// source counts the bytes of the reader it wraps and remembers its error,
// which an upload does not tell apart from its own.
type source struct {
	r   io.Reader
	n   int64
	err error
}

func (s *source) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.n += int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

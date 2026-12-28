// Package store keeps fetched and pushed content: objects in an S3-compatible
// bucket, and Postgres rows that say which repository each belongs to. It holds
// nothing in memory or on disk that another server would need, so any number of
// servers can share one database and one bucket. Small objects stay in memory
// (memory.go), which only saves requests to the bucket.
//
// A server claims an item before it fetches it (fetches.go), so one download
// serves all of them. Save writes in a fixed order: a row in state "writing",
// the object, then the state "ready" once the digest matched, if the claim
// still holds. Get only sees ready objects, so a
// server killed at any point leaves nothing that can be served, and a row that
// names what it left. Only Shared (share.go) reads a blob before that, and says
// so. Cleanup removes that, and evicts cached objects (cleanup.go).
// A change of the data key adds one for new objects, and Reencrypt moves the
// hosted ones to it (rotate.go).
//
// The number of requests, uploads and downloads at once is limited (bucket.go),
// and an upload holds one part in memory.
//
// Pushed content belongs to a hosted repository (hosted.go). A client may send
// a blob in several requests, each to another server (uploads.go).
//
// Objects are encrypted before they leave the process, as age files (object.go)
// to a data key that internal/keys opens with the root key. The package knows
// nothing about registries or HTTP.
package store

import (
	"bytes"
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

// Hosted is the Upstream of a Key in a hosted repository. No upstream has this
// name.
const Hosted = ""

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
	// sealed is nil for content from memory.
	sealed  *object
	release func()
}

// Until says that nothing at or after end will be read, so the bucket is not
// asked for more. It is a hint: reading on works.
func (c *Content) Until(end int64) {
	if c.sealed != nil {
		c.sealed.until = c.sealed.offset(end)
	}
}

// Close ends the request to the bucket.
func (c *Content) Close() error {
	if c.sealed == nil {
		return nil
	}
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
	uploads, downloads *shares
	memory             *memory
	// cacheLimit is the most bytes of cached objects cleanup leaves, and
	// readLimit how long one may be read.
	cacheLimit int64
	readLimit  time.Duration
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
	client, err := newClient("storage", cfg.Storage, requests, tel.StorageThrottled)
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
		uploads: newShares(maxUploads), downloads: newShares(maxDownloads), memory: newMemory(maxMemory),
		cacheLimit: int64(cfg.Storage.MaxCacheBytes), readLimit: ReadLimit,
	}
	if err := tel.WatchStorage(usage(pool), s.cacheLimit, pool, requests.watch(), s.uploads.all.watch(), s.downloads.all.watch()); err != nil {
		return nil, err
	}
	if err := tel.WatchJobs(jobAges(pool)); err != nil {
		return nil, err
	}
	return s, nil
}

// usage measures the objects that can be fetched again, the hosted ones, and
// those that wait to be deleted.
func usage(pool *pgxpool.Pool) func(context.Context) (telemetry.Usage, error) {
	return func(ctx context.Context) (telemetry.Usage, error) {
		row, err := db.New(pool).TotalSize(ctx)
		return telemetry.Usage(row), err
	}
}

// jobAges returns how many seconds ago each job last succeeded.
func jobAges(pool *pgxpool.Pool) func(context.Context) (map[string]float64, error) {
	return func(ctx context.Context) (map[string]float64, error) {
		rows, err := db.New(pool).JobAges(ctx)
		ages := make(map[string]float64, len(rows))
		for _, row := range rows {
			ages[row.Name] = row.Seconds
		}
		return ages, err
	}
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
			wrapped, stale, err := root.Rewrap(keys.Wrapped{ID: key.ID, Sealed: key.Wrapped, MAC: key.Mac})
			if err != nil {
				return fmt.Errorf("data key %d: %w\nCheck that encryption.root_key_files names the root key this database was created with", key.ID, err)
			}
			if !stale {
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

// isAnswer reports whether err is something the database said, and not a
// failure of it.
func isAnswer(err error) bool {
	_, offset := errors.AsType[*OffsetError](err)
	_, key := errors.AsType[keyError](err)
	return offset || key || errors.Is(err, ErrLeaseLost) || errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrMissingReference) || errors.Is(err, ErrDamaged)
}

// query runs one database operation within opTimeout.
func (s *Store) query(ctx context.Context, operation string, do func(context.Context, *db.Queries) error) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	done := s.tel.StorageOperation(ctx, telemetry.BackendPostgres, operation)
	err := do(ctx, db.New(s.pool))
	if isAnswer(err) {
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
	if row.Idle {
		// It must not be evicted next, and a client that was told a blob is
		// there has a day to push the manifest.
		if err := s.query(ctx, "touch", func(ctx context.Context, q *db.Queries) error {
			return one(q.UseContent(ctx, db.UseContentParams{Upstream: key.Upstream, Repository: key.Repository, Kind: key.Kind, Digest: key.Digest}))
		}); err != nil {
			return nil, err
		}
	}

	content, err := s.openKept(ctx, row, dataKey, whole)
	if errors.Is(err, errGone) {
		return nil, s.gone(ctx, row.Name, key.Digest)
	}
	if err != nil {
		return nil, err
	}
	content.Digest, content.MediaType = key.Digest, row.MediaType
	return content, nil
}

// openKept is open for an object whose row was checked. A small one is read
// from memory, or into it.
func (s *Store) openKept(ctx context.Context, row db.FindContentRow, key *keys.DataKey, whole bool) (*Content, error) {
	if row.Size > maxKept {
		return s.open(ctx, row.Name, row.Size, row.HeaderSha256, key, whole)
	}
	raw, ok := s.memory.get(row.Name)
	if !ok {
		content, err := s.open(ctx, row.Name, row.Size, row.HeaderSha256, key, true)
		if err != nil {
			return nil, err
		}
		defer content.Close()
		raw = make([]byte, row.Size)
		if _, err := io.ReadFull(content, raw); err != nil {
			return nil, err
		}
		s.memory.put(row.Name, raw)
	}
	return &Content{ReadSeeker: bytes.NewReader(raw), Size: row.Size}, nil
}

// errGone means the bucket does not have an object it should have.
var errGone = errors.New("the bucket does not have it")

// gone returns ErrNotFound for an object someone removed, and forgets it, so it
// is fetched again. One that a hosted repository needs has no other source. It
// is never forgotten: the bucket may be the wrong one, or be restored.
func (s *Store) gone(ctx context.Context, name, digest string) error {
	hosted := false
	if err := s.tx(ctx, "forget", func(ctx context.Context, q *db.Queries) (err error) {
		if err := hold(ctx, q, name, digest); err != nil {
			return err
		}
		if err := q.ForgetCached(ctx, name); err != nil {
			return err
		}
		hosted, err = q.ObjectExists(ctx, name)
		return err
	}); err != nil {
		return err
	}
	if !hosted {
		return ErrNotFound
	}
	s.tel.IntegrityFailure(ctx, telemetry.SourceStorage)
	return fmt.Errorf("%w: the bucket has no object %s, which a hosted repository needs; restore it, or delete its row in objects and push again", ErrDamaged, name)
}

// open opens an object for reading, decrypted. The error is errGone when the
// bucket does not have it. Closing the content gives its download slot back.
// Reading it ends with ErrTooSlow after readLimit.
func (s *Store) open(ctx context.Context, name string, size int64, header []byte, key *keys.DataKey, whole bool) (_ *Content, err error) {
	waiting, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	release, err := s.downloads.acquire(waiting)
	if err != nil {
		return nil, fmt.Errorf("%w: %d other downloads are running, or %d of the same caller: %w", ErrBucket, maxDownloads, maxDownloads/callerShare, err)
	}
	defer func() {
		if err != nil {
			release()
		}
	}()
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "open")
	ctx, expire := context.WithTimeoutCause(ctx, s.readLimit, ErrTooSlow)
	defer func() {
		if err != nil {
			expire()
		}
	}()
	sealed := &object{ctx: ctx, store: s, name: name}
	err = sealed.open(whole)
	if err != nil {
		_ = sealed.Close()
	}
	switch minio.ToErrorResponse(err).Code {
	case minio.NoSuchKey:
		done(nil)
		return nil, errGone
	case minio.InvalidRange:
		// The object is empty. Larder writes no such object.
		done(nil)
		return nil, sealed.damaged(errors.New("it is empty"))
	}
	if err != nil {
		done(err)
		return nil, fmt.Errorf("%w: open %s: %w", ErrBucket, name, err)
	}
	plain, err := unseal(sealed, header, key, size, whole)
	done(sealed.err)
	if err != nil {
		_ = sealed.Close()
		return nil, sealed.damaged(err)
	}
	return &Content{
		ReadSeeker: io.NewSectionReader(plain, 0, size), sealed: sealed, release: sync.OnceFunc(func() {
			expire()
			release()
		}), Size: size,
	}, nil
}

// Save reads content to its end, stores it as what the leased item is, and ends
// the lease. digest is the item's own, or what its tag points to. size is the
// number of bytes r will give, or -1. When it fails it stores nothing: with
// ErrDigestMismatch if the bytes do not have the digest, with ErrLeaseLost if
// the lease ran out, and with a *SourceError if reading from r failed. Only
// ErrLeaseLost ends the lease. A blob can be read with Shared meanwhile.
func (l *Lease) Save(ctx context.Context, digest, mediaType string, size int64, r io.Reader) error {
	var shared *Lease
	if l.Item.Kind == KindBlob {
		shared = l
	}
	return l.store.save(ctx, l.Item.Key(digest), mediaType, size, r, shared, l.end(digest))
}

// SaveTag is Save for a tag whose digest nobody knows before the end of r. It
// calls check once r is read, and stores nothing if that returns an error.
func (l *Lease) SaveTag(ctx context.Context, mediaType string, size int64, r io.Reader, check func() error) error {
	if l.Item.Kind != KindManifest {
		release, err := l.store.acquireUpload(ctx)
		if err != nil {
			return err
		}
		defer release()
	}
	w, err := l.store.write(ctx, "", size, r, nil)
	if err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)
	if err := check(); err != nil {
		l.store.discard(ctx, w.name, "")
		return err
	}
	return l.store.commit(ctx, w, l.Item.Key(w.digest), mediaType, l.end(w.digest))
}

// end ends the lease as its content is recorded.
func (l *Lease) end(digest string) also {
	return func(ctx context.Context, q *db.Queries, _ *keys.DataKey) error {
		// From here to the commit nobody else can claim the item.
		if err := held(q.EndFetch(ctx, l.fence)); err != nil {
			return err
		}
		return l.point(ctx, q, digest)
	}
}

// save reads r to its end and stores it under key. It returns
// ErrDigestMismatch, and stores nothing, when the bytes do not have key's
// digest, and a *SourceError when reading from r failed. shared is as for
// write, and it and also may be nil.
func (s *Store) save(ctx context.Context, key Key, mediaType string, size int64, r io.Reader, shared *Lease, also also) error {
	if key.Kind != KindManifest {
		release, err := s.acquireUpload(ctx)
		if err != nil {
			return err
		}
		defer release()
	}
	w, err := s.write(ctx, key.Digest, size, r, shared)
	if err != nil {
		return err
	}
	return s.commit(context.WithoutCancel(ctx), w, key, mediaType, also)
}

// acquireUpload waits for an upload slot, which the result gives back.
func (s *Store) acquireUpload(ctx context.Context) (release func(), err error) {
	release, err = s.uploads.acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %d other uploads are running, or %d of the same caller: %w", ErrBucket, maxUploads, maxUploads/callerShare, err)
	}
	return release, nil
}

// written is an object that is complete in the bucket and not ready.
type written struct {
	name, digest string
	size         int64
	header       []byte
	key          *keys.DataKey
	// state is what its row says: "writing", or "segment".
	state string
}

func (w written) mac() []byte {
	return w.key.Sign(objectFields(w.name, w.digest, w.size, w.header)...)
}

// write encrypts r into a new object, whose row says the digest wanted. It
// returns ErrDigestMismatch when the bytes have another, unless wanted is
// empty, and leaves nothing behind when it fails. ctx only ends the reading.
// The writes that follow must be able to finish or to clean up. Unless shared
// is nil, other servers can read the object while that lease lasts.
func (s *Store) write(ctx context.Context, wanted string, size int64, r io.Reader, shared *Lease) (written, error) {
	name := objectPrefix + rand.Text()
	var current db.CurrentDataKeyRow
	if err := s.query(ctx, "begin", func(ctx context.Context, q *db.Queries) (err error) {
		if current, err = q.CurrentDataKey(ctx); err != nil {
			return err
		}
		return q.BeginObject(ctx, db.BeginObjectParams{Name: name, Digest: wanted, DataKey: current.ID})
	}); err != nil {
		return written{}, err
	}

	ctx = context.WithoutCancel(ctx)
	hash := sha256.New()
	src := &source{r: io.TeeReader(r, hash)}
	sealed, sealedSize, header, dataKey, err := s.sealCurrent(src, size, current)
	if err != nil {
		s.discard(ctx, name, "")
		if src.err != nil {
			return written{}, &SourceError{src.err}
		}
		return written{}, err
	}
	if shared != nil {
		if err := shared.share(ctx, name, size, header[:], dataKey); err != nil {
			s.discard(ctx, name, "")
			return written{}, err
		}
	}
	buffer := int64(partSize)
	if sealedSize >= 0 {
		// One more byte than there is, so that the first read finds the end.
		buffer = min(buffer, sealedSize+1)
	}
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "write")
	uploadID, err := s.upload(ctx, name, sealed, make([]byte, buffer), shared, func() error {
		if src.err != nil {
			return src.err
		}
		if wanted != "" && "sha256:"+hex.EncodeToString(hash.Sum(nil)) != wanted {
			return ErrDigestMismatch
		}
		return nil
	})
	if err != nil {
		s.discard(ctx, name, uploadID)
	}
	if src.err != nil {
		return written{}, &SourceError{src.err}
	}
	if errors.Is(err, ErrDigestMismatch) {
		return written{}, ErrDigestMismatch
	}
	done(err)
	if err != nil {
		return written{}, err
	}
	if shared != nil && uploadID != "" {
		if err := s.removeParts(ctx, name); err != nil {
			s.tel.Logger().WarnContext(ctx, "parts of a stored object were left behind, which are deleted in a few days", "object", name, "err", err)
		}
	}
	return written{name, "sha256:" + hex.EncodeToString(hash.Sum(nil)), src.n, header[:], dataKey, "writing"}, nil
}

// also is what commit does in the same transaction once the content is
// recorded. signer is the data key of its object. An error undoes everything.
type also func(ctx context.Context, q *db.Queries, signer *keys.DataKey) error

// commit makes w ready and records it under key. If the digest has a ready
// object already, that one is used and w is removed.
func (s *Store) commit(ctx context.Context, w written, key Key, mediaType string, also also) error {
	if err := s.checkReady(ctx, key.Digest); err != nil {
		// A segment stays, so the client can try to finish again.
		if w.state == "writing" {
			s.discard(ctx, w.name, "")
		}
		return err
	}
	var kept string
	forged := false
	err := s.query(ctx, "finish", func(ctx context.Context, _ *db.Queries) error {
		// Read committed, so what follows the lock sees what its last holder did.
		return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := q.LockDigest(ctx, key.Digest); err != nil {
				return err
			}
			if err := q.FinishObject(ctx, db.FinishObjectParams{Name: w.name, Digest: w.digest, State: w.state, Size: w.size, HeaderSha256: w.header, Mac: w.mac()}); err != nil {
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
			if err := record(ctx, q, key, kept, mediaType, signer); err != nil || also == nil {
				return err
			}
			return also(ctx, q, signer)
		})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		// Cleanup took the write for abandoned, maybe before the object was
		// complete.
		s.discard(ctx, w.name, "")
		return fmt.Errorf("%w: the row of %s was removed during the write", ErrDatabase, w.name)
	}
	if isAnswer(err) {
		// Undone, so the object belongs to nothing.
		s.discard(ctx, w.name, "")
		return err
	}
	if err != nil {
		// The commit may have happened even so. Deleting the object now could
		// leave a ready row that names nothing.
		return err
	}
	if kept != w.name {
		// Another server, or another repository, stored the same bytes first.
		s.discard(ctx, w.name, "")
	}
	if forged {
		return s.forged(ctx, key)
	}
	return nil
}

// record says that a repository has an object. signer is its data key.
func record(ctx context.Context, q *db.Queries, key Key, object, mediaType string, signer *keys.DataKey) error {
	if key.Upstream == Hosted {
		if err := q.MarkHosted(ctx, object); err != nil {
			return err
		}
	}
	return q.UpsertContent(ctx, db.UpsertContentParams{
		Upstream: key.Upstream, Repository: key.Repository, Kind: key.Kind, Digest: key.Digest, Object: object, MediaType: mediaType,
		Mac: signer.Sign(contentFields(key, object, mediaType)...),
	})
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

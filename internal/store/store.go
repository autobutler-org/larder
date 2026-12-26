// Package store keeps fetched and pushed content: objects in an S3-compatible
// bucket, and Postgres rows that say which repository each belongs to. It holds
// nothing in memory or on disk that another server would need, so any number of
// servers can share one database and one bucket.
//
// A server claims an item before it fetches it (fetches.go), so one download
// serves all of them. Save writes in a fixed order: a row in state "writing",
// the object, then the state "ready" once the digest matched, if the claim
// still holds. Get only sees ready objects, so a
// server killed at any point leaves nothing that can be served, and a row that
// names what it left. Nothing removes such leftovers yet (issue 13).
//
// Pushed content belongs to a hosted repository (hosted.go). A client may send
// a blob in several requests, each to another server (uploads.go).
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
	"net"
	"net/http"
	"net/url"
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
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Kinds of content.
const (
	KindManifest = "manifest"
	KindBlob     = "blob"
)

// Hosted is the Upstream of a Key in a hosted repository. No upstream has this
// name.
const Hosted = ""

const (
	// opTimeout bounds each operation but moving an object's bytes, so a
	// dependency that does not answer fails the request instead of hanging it.
	opTimeout = 10 * time.Second
	// partSize is how much of an object is held in memory per upload.
	partSize = 16 << 20
	// maxBucketRequests is the most requests to the bucket at once. More wait.
	maxBucketRequests = 256
)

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
	io.ReadSeekCloser
	Digest, MediaType string
	Size              int64
}

// Store is one database and one bucket.
type Store struct {
	pool   *pgxpool.Pool
	client *minio.Client
	bucket string
	root   *keys.Root
	tel    *telemetry.Telemetry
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
	client, err := newClient(cfg.Storage, tel)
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
	if err := tel.WatchStorage(usage(pool), pool, maxBucketRequests); err != nil {
		return nil, err
	}
	return &Store{pool: pool, client: client, bucket: cfg.Storage.Bucket, root: root, tel: tel}, nil
}

// usage measures the objects that can be fetched again, and the hosted ones.
func usage(pool *pgxpool.Pool) func(context.Context) (cached, hosted int64, err error) {
	return func(ctx context.Context) (cached, hosted int64, err error) {
		row, err := db.New(pool).TotalSize(ctx)
		return row.Cached, row.Hosted, err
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

func newClient(cfg config.Storage, tel *telemetry.Telemetry) (*minio.Client, error) {
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, errors.New("storage.endpoint is not a valid URL")
	}
	access, secret, err := config.ReadPair(cfg.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("storage.credentials_file: %w", err)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client, err := minio.New(endpoint.Host, &minio.Options{
		Creds:  credentials.NewStaticV4(access, secret, ""),
		Secure: endpoint.Scheme == "https",
		Region: cfg.Region,
		// The default of 10 would hold a request for many seconds in an outage.
		MaxRetries: 3,
		Transport: tel.BucketTransport(&http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialer.DialContext,
			MaxConnsPerHost:       maxBucketRequests,
			MaxIdleConnsPerHost:   64,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			DisableCompression:    true,
		}),
	})
	if err != nil {
		return nil, fmt.Errorf("set up the bucket client: %w", err)
	}
	return client, nil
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
// the bucket with ctx, and the caller closes it.
func (s *Store) Get(ctx context.Context, key Key) (*Content, error) {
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

	content, err := s.open(ctx, row.Name, row.Size, row.HeaderSha256, dataKey)
	if errors.Is(err, errGone) {
		return nil, s.gone(ctx, row.Name)
	}
	if err != nil {
		return nil, err
	}
	content.Digest, content.MediaType = key.Digest, row.MediaType
	return content, nil
}

// errGone means the bucket does not have an object it should have.
var errGone = errors.New("the bucket does not have it")

// gone returns ErrNotFound for an object someone removed, and forgets it, so it
// is fetched again. One that a hosted repository needs has no other source. It
// is never forgotten: the bucket may be the wrong one, or be restored.
func (s *Store) gone(ctx context.Context, name string) error {
	hosted := false
	if err := s.query(ctx, "forget", func(ctx context.Context, q *db.Queries) (err error) {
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
// bucket does not have it.
func (s *Store) open(ctx context.Context, name string, size int64, header []byte, key *keys.DataKey) (*Content, error) {
	opening, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "open")
	sealed, err := s.openObject(opening, name)
	switch minio.ToErrorResponse(err).Code {
	case minio.NoSuchKey:
		done(nil)
		return nil, errGone
	case minio.InvalidRange:
		// The object is empty. Larder writes no such object.
		done(nil)
		return nil, (&object{ctx: ctx, store: s, name: name}).damaged(errors.New("it is empty"))
	}
	if err != nil {
		done(err)
		return nil, fmt.Errorf("%w: open %s: %w", ErrBucket, name, err)
	}
	plain, got, err := unseal(sealed, header, key)
	done(sealed.err)
	if err == nil && got != size {
		err = fmt.Errorf("it holds %d bytes, want %d", got, size)
	}
	if err != nil {
		_ = sealed.Close()
		return nil, sealed.damaged(err)
	}
	_ = sealed.Close()
	sealed.ctx = ctx
	return &Content{ReadSeekCloser: plaintext{io.NewSectionReader(verified{plain, sealed}, 0, size), sealed}, Size: size}, nil
}

// Save reads content to its end, stores it as what the leased item is, and ends
// the lease. digest is the item's own, or what its tag points to, or empty if
// nothing says what it must be: then it is the digest of the bytes. size is the
// number of bytes r will give, or -1. When it fails it stores nothing: with
// ErrDigestMismatch if the bytes do not have the digest, with ErrLeaseLost if
// the lease ran out, and with a *SourceError if reading from r failed. Only
// ErrLeaseLost ends the lease.
func (l *Lease) Save(ctx context.Context, digest, mediaType string, size int64, r io.Reader) error {
	w, err := l.store.write(ctx, digest, size, r)
	if err != nil {
		return err
	}
	return l.store.commit(context.WithoutCancel(ctx), w, l.Item.Key(w.digest), mediaType, func(ctx context.Context, q *db.Queries, _ *keys.DataKey) error {
		// From here to the commit nobody else can claim the item.
		if err := held(q.EndFetch(ctx, l.fence)); err != nil {
			return err
		}
		return l.point(ctx, q, w.digest)
	})
}

// save reads r to its end and stores it under key. It fails as write does. also
// may be nil.
func (s *Store) save(ctx context.Context, key Key, mediaType string, size int64, r io.Reader, also also) error {
	w, err := s.write(ctx, key.Digest, size, r)
	if err != nil {
		return err
	}
	return s.commit(context.WithoutCancel(ctx), w, key, mediaType, also)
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

// write encrypts r into a new object, whose row says the digest wanted, or
// nothing if that is empty. It leaves nothing behind when it fails: with
// ErrDigestMismatch if the bytes do not have the digest wanted, and with a
// *SourceError if reading from r failed. ctx only ends the reading. The writes
// that follow must be able to finish or to clean up.
func (s *Store) write(ctx context.Context, wanted string, size int64, r io.Reader) (written, error) {
	name := "o/" + rand.Text()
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
		s.discard(ctx, name)
		if src.err != nil {
			return written{}, &SourceError{src.err}
		}
		return written{}, err
	}
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "write")
	_, err = s.client.PutObject(ctx, s.bucket, name, sealed, sealedSize, minio.PutObjectOptions{
		ContentType: "application/octet-stream", PartSize: partSize,
		// Buffers each part, so a failed one can be sent again, and lets the
		// bucket refuse bytes damaged on the way.
		SendContentMd5: true,
	})
	if src.err != nil {
		s.discard(ctx, name)
		return written{}, &SourceError{src.err}
	}
	done(err)
	if err != nil {
		s.discard(ctx, name)
		return written{}, fmt.Errorf("%w: write %s: %w", ErrBucket, name, err)
	}
	digest := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if wanted != "" && digest != wanted {
		s.discard(ctx, name)
		return written{}, ErrDigestMismatch
	}
	return written{name, digest, src.n, header[:], dataKey, "writing"}, nil
}

// also is what commit does in the same transaction once the content is
// recorded. signer is the data key of its object. An error undoes everything.
type also func(ctx context.Context, q *db.Queries, signer *keys.DataKey) error

// commit makes w ready and records it under key. If the digest has a ready
// object already, that one is used and w is removed.
func (s *Store) commit(ctx context.Context, w written, key Key, mediaType string, also also) error {
	if key.Upstream == Hosted {
		if err := s.checkReady(ctx, key.Digest); err != nil {
			// A segment stays, so the client can try to finish again.
			if w.state == "writing" {
				s.discard(ctx, w.name)
			}
			return err
		}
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
		return fmt.Errorf("%w: the row of %s was removed during the write", ErrDatabase, w.name)
	}
	if isAnswer(err) {
		// Undone, so the object belongs to nothing.
		s.discard(ctx, w.name)
		return err
	}
	if err != nil {
		// The commit may have happened even so. Deleting the object now could
		// leave a ready row that names nothing.
		return err
	}
	if kept != w.name {
		// Another server, or another repository, stored the same bytes first.
		s.discard(ctx, w.name)
	}
	if forged {
		return s.forged(ctx, key)
	}
	return nil
}

// record says that a repository has an object. signer is its data key.
func record(ctx context.Context, q *db.Queries, key Key, object, mediaType string, signer *keys.DataKey) error {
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
func (s *Store) discard(ctx context.Context, name string) {
	limited, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "delete")
	err := s.client.RemoveObject(limited, s.bucket, name, minio.RemoveObjectOptions{})
	done(err)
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

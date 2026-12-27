package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/minio/minio-go/v7"
	"golang.org/x/sync/errgroup"
)

// A blob that is being fetched is written with a multipart upload, whose parts
// nobody can read before it is complete. So the writer puts every part but the
// last into the bucket under a name of its own as well, and the row in fetches
// says how many there are. Together they are the beginning of the age file, and
// any server can read it. They are deleted before the object becomes ready. A
// killed server's are deleted with its object.

// shareEvery is how often a reader looks for another part.
const shareEvery = time.Second

// errUnshared means that nobody writes the object any more. It may be ready.
var errUnshared = errors.New("the fetch ended")

func partName(object string, number int) string { return object + "." + strconv.Itoa(number) }

// sharedFields is what the row of a fetch says about its object.
func sharedFields(item Item, object string, size int64, header []byte) []string {
	return []string{"shared", item.Upstream, item.Repository, item.Kind, item.Reference, object, strconv.FormatInt(size, 10), string(header)}
}

// share lets other servers read what w will hold. size is -1 if unknown.
func (l *Lease) share(ctx context.Context, object string, size int64, header []byte, key *keys.DataKey) error {
	return l.store.query(ctx, "share", func(ctx context.Context, q *db.Queries) error {
		return held(q.ShareFetch(ctx, db.ShareFetchParams{
			Fence: l.fence, Object: object, Size: size, HeaderSha256: header, Mac: key.Sign(sharedFields(l.Item, object, size, header)...),
		}))
	})
}

// addPart says that one more part can be read.
func (l *Lease) addPart(ctx context.Context) error {
	return l.store.query(ctx, "share", func(ctx context.Context, q *db.Queries) error { return held(q.AddSharedPart(ctx, l.fence)) })
}

// removeParts deletes the parts of an object that can be read on their own.
func (s *Store) removeParts(ctx context.Context, object string) error {
	var group errgroup.Group
	group.SetLimit(deletesAtOnce)
	for part, err := range s.List(ctx, object+".") {
		if err != nil {
			return errors.Join(err, group.Wait())
		}
		group.Go(func() error {
			if err := s.client.RemoveObject(ctx, s.bucket, part.Name, minio.RemoveObjectOptions{}); err != nil {
				return fmt.Errorf("%w: delete %s: %w", ErrBucket, part.Name, err)
			}
			return nil
		})
	}
	return group.Wait()
}

// Shared reads a blob from its start while a server fetches it. Nothing has
// verified its digest. It may have all of
// its bytes, and yet never ends with io.EOF: when all that can be read
// before the end of the fetch was read, or anything fails, it returns another
// error. It is not safe for concurrent use.
type Shared struct {
	// Size is what the upstream says the blob has, or -1.
	Size int64

	ctx    context.Context
	store  *Store
	item   Item
	object string
	header []byte
	key    *keys.DataKey
	// parts is how many there are, and next the number of the next to open.
	parts, next int
	part        *object
	at          int64
	// release gives back the download slot of part.
	release func()
	// err is why no more bytes come, to tell it from damage.
	err    error
	stream io.Reader
}

// Shared returns the blob that a server fetches for item at the moment, or
// ErrNotFound. It is read with ctx, and the caller closes it.
func (s *Store) Shared(ctx context.Context, item Item) (*Shared, error) {
	row, err := s.findShared(ctx, item)
	if err != nil {
		return nil, err
	}
	key, err := s.root.DataKey(keys.Wrapped{ID: row.KeyID, Sealed: row.Wrapped, MAC: row.KeyMac})
	if err != nil {
		return nil, err
	}
	if !key.Signed(row.Mac, sharedFields(item, row.Name, row.Size, row.HeaderSha256)...) {
		s.tel.IntegrityFailure(ctx, telemetry.SourceStorage)
		return nil, fmt.Errorf("%w: the row in fetches of %s in %s/%s was changed by something else than larder; find out how",
			ErrDamaged, item.Reference, item.Upstream, item.Repository)
	}
	return &Shared{Size: row.Size, ctx: ctx, store: s, item: item, object: row.Name, header: row.HeaderSha256, key: key, parts: int(row.Parts), next: 1}, nil
}

func (s *Store) findShared(ctx context.Context, item Item) (row db.FindSharedRow, err error) {
	err = s.query(ctx, "find_shared", func(ctx context.Context, q *db.Queries) (err error) {
		row, err = q.FindShared(ctx, db.FindSharedParams{Upstream: item.Upstream, Repository: item.Repository, Kind: item.Kind, Reference: item.Reference})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return row, err
}

func (r *Shared) Read(p []byte) (int, error) {
	if r.stream == nil {
		if err := r.begin(); err != nil {
			return 0, r.damaged(err)
		}
	}
	n, err := r.stream.Read(p)
	if err != nil {
		err = r.damaged(err)
	}
	return n, err
}

// begin checks that the first part starts the object of the signed row, whose
// header holds the key of all the rest.
func (r *Shared) begin() error {
	var read bytes.Buffer
	raw, err := age.ExtractHeader(io.TeeReader(sealedParts{r}, &read))
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(raw); !bytes.Equal(sum[:], r.header) {
		return errors.New("it is another object")
	}
	r.stream, err = age.Decrypt(io.MultiReader(&read, sealedParts{r}), r.key)
	return err
}

// damaged returns why the parts ended, if they did. Otherwise err means that
// they are not what larder stored, which it counts.
func (r *Shared) damaged(err error) error {
	if r.err != nil {
		return r.err
	}
	r.store.tel.IntegrityFailure(r.ctx, telemetry.SourceStorage)
	r.err = fmt.Errorf("%w: a part of %s: %w", ErrDamaged, r.object, err)
	return r.err
}

// Close ends the request to the bucket.
func (r *Shared) Close() {
	if r.part != nil {
		_ = r.part.Close()
		r.part = nil
		r.release()
	}
}

// sealedParts reads the encrypted bytes of the parts, one after the other.
type sealedParts struct{ *Shared }

func (r sealedParts) Read(p []byte) (n int, err error) {
	if r.err == nil && (r.part == nil || r.at == r.part.size) {
		r.err = r.open()
	}
	if r.err != nil {
		return 0, r.err
	}
	n, r.err = r.part.ReadAt(p[:min(int64(len(p)), r.part.size-r.at)], r.at)
	r.at += int64(n)
	return n, r.err
}

// open waits for the next part and opens it.
func (r sealedParts) open() error {
	r.Close()
	for r.next > r.parts {
		select {
		case <-time.After(shareEvery):
		case <-r.ctx.Done():
			return r.ctx.Err()
		}
		row, err := r.store.findShared(r.ctx, r.item)
		if errors.Is(err, ErrNotFound) || err == nil && row.Name != r.object {
			return errUnshared
		}
		if err != nil {
			return err
		}
		r.parts = int(row.Parts)
	}
	waiting, cancel := context.WithTimeout(r.ctx, opTimeout)
	defer cancel()
	release, err := r.store.downloads.acquire(waiting)
	if err != nil {
		return fmt.Errorf("%w: %d other downloads are running, or %d of the same caller: %w", ErrBucket, maxDownloads, maxDownloads/callerShare, err)
	}
	r.release = release
	r.part, r.at = &object{ctx: r.ctx, store: r.store, name: partName(r.object, r.next)}, 0
	done := r.store.tel.StorageOperation(r.ctx, telemetry.BackendBucket, "open")
	err = r.part.open(true)
	if minio.ToErrorResponse(err).Code == minio.NoSuchKey || err == nil && r.part.size == 0 {
		// Deleted, since the object is complete.
		done(nil)
		return errUnshared
	}
	done(err)
	if err != nil {
		return fmt.Errorf("%w: open %s: %w", ErrBucket, r.part.name, err)
	}
	r.next++
	return nil
}

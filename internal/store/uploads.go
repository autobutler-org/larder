package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/jackc/pgx/v5"
)

// An upload is a blob a client sends in one or more requests. Each may reach
// another server, so nothing about it is held in memory: the bytes of each
// request become an encrypted object of their own, a segment, and Postgres
// says which segments an upload has. At the end a single segment becomes the
// blob as it is, and several are joined into a new object.

// blobType is the media type of every pushed blob.
const blobType = "application/octet-stream"

// OffsetError means a chunk does not start where the upload ended.
type OffsetError struct {
	// Size is how many bytes the upload has.
	Size int64
}

func (e *OffsetError) Error() string {
	return "the upload has " + strconv.FormatInt(e.Size, 10) + " bytes, and the chunk does not start there"
}

// BeginUpload starts an upload to a hosted repository.
func (s *Store) BeginUpload(ctx context.Context, repository string) (id string, err error) {
	id = rand.Text()
	return id, s.query(ctx, "upload_begin", func(ctx context.Context, q *db.Queries) error {
		return q.BeginUpload(ctx, db.BeginUploadParams{ID: id, Repository: repository})
	})
}

// UploadSize returns how many bytes an upload has, or ErrNotFound.
func (s *Store) UploadSize(ctx context.Context, repository, id string) (size int64, err error) {
	err = s.query(ctx, "upload_find", func(ctx context.Context, q *db.Queries) (err error) {
		size, err = q.UploadSize(ctx, db.UploadSizeParams{ID: id, Repository: repository})
		return notFound(err)
	})
	return size, err
}

// notFound turns a missing row into ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// Chunk is the body of one request of an upload.
type Chunk struct {
	// Start is where the client says it begins, or -1 for wherever the upload
	// ended.
	Start int64
	// Size is the number of bytes, or -1.
	Size int64
	io.Reader
}

// Append adds a chunk to an upload and returns the size it has then. It
// returns an *OffsetError when the chunk starts anywhere but at the end, also
// when another server added one meanwhile, and a *SourceError when the chunk
// could not be read. Either way the upload is as it was.
func (s *Store) Append(ctx context.Context, repository, id string, chunk Chunk) (int64, error) {
	size, err := s.UploadSize(ctx, repository, id)
	if err != nil {
		return 0, err
	}
	if chunk.Start >= 0 && chunk.Start != size {
		return 0, &OffsetError{size}
	}
	if chunk.Size == 0 {
		return size, nil
	}
	defer s.tel.Upload(ctx)()
	if err := s.acquireUpload(ctx); err != nil {
		return 0, err
	}
	defer s.uploads.release()
	w, err := s.write(ctx, "", chunk.Size, chunk, nil)
	if err != nil {
		return 0, err
	}
	ctx = context.WithoutCancel(ctx)
	if w.size == 0 {
		s.discard(ctx, w.name, "")
		return size, nil
	}
	err = s.query(ctx, "upload_append", func(ctx context.Context, _ *db.Queries) error {
		// Read committed, so what follows the lock sees what its last holder did.
		return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			q := db.New(tx)
			now, err := q.LockUpload(ctx, db.LockUploadParams{ID: id, Repository: repository})
			if err != nil {
				return notFound(err)
			}
			if now != size {
				return &OffsetError{now}
			}
			n, err := q.FinishSegment(ctx, db.FinishSegmentParams{Name: w.name, Digest: w.digest, Size: w.size, HeaderSha256: w.header, Mac: w.mac()})
			if err != nil {
				return err
			}
			if n != 1 {
				return pgx.ErrNoRows
			}
			if err := q.InsertSegment(ctx, db.InsertSegmentParams{
				Upload: id, Start: size, Object: w.name, Mac: w.key.Sign(segmentFields(repository, id, size, w.name)...),
			}); err != nil {
				return err
			}
			return q.GrowUpload(ctx, db.GrowUploadParams{ID: id, Received: w.size})
		})
	})
	if isAnswer(err) {
		s.discard(ctx, w.name, "")
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("%w: the row of %s was removed during the write", ErrDatabase, w.name)
	}
	if err != nil {
		return 0, err
	}
	return size + w.size, nil
}

// segmentFields is what the row of a segment says, for its signature.
func segmentFields(repository, upload string, start int64, object string) []string {
	return []string{"segment", repository, upload, strconv.FormatInt(start, 10), object}
}

// PutBlob stores a whole blob in a hosted repository. It returns
// ErrDigestMismatch and a *SourceError as Save does.
func (s *Store) PutBlob(ctx context.Context, repository, digest string, size int64, r io.Reader) error {
	defer s.tel.Upload(ctx)()
	return s.save(ctx, Key{Upstream: Hosted, Repository: repository, Kind: KindBlob, Digest: digest}, blobType, size, r, nil, nil)
}

// FinishUpload adds the last chunk, which may be empty, and turns the upload
// into the blob digest names. The errors are those of Append, and
// ErrDigestMismatch, which ends the upload too.
func (s *Store) FinishUpload(ctx context.Context, repository, id, digest string, last Chunk) error {
	size, err := s.UploadSize(ctx, repository, id)
	if err != nil {
		return err
	}
	if last.Start >= 0 && last.Start != size {
		return &OffsetError{size}
	}
	if size == 0 {
		// The whole blob, so no segment is needed.
		err = s.PutBlob(ctx, repository, digest, last.Size, last)
	} else {
		if size, err = s.Append(ctx, repository, id, last); err != nil {
			return err
		}
		err = s.join(ctx, Key{Upstream: Hosted, Repository: repository, Kind: KindBlob, Digest: digest}, id, size)
	}
	if err != nil && !errors.Is(err, ErrDigestMismatch) {
		return err
	}
	// The blob is stored, or never will be. Failing now would only make the
	// client send it again.
	if cleanup := s.CancelUpload(context.WithoutCancel(ctx), repository, id); cleanup != nil && !errors.Is(cleanup, ErrNotFound) {
		s.tel.Logger().WarnContext(ctx, "a finished upload was left behind", "err", cleanup)
	}
	return err
}

// join makes one object of the segments of an upload.
func (s *Store) join(ctx context.Context, key Key, id string, size int64) error {
	var rows []db.SegmentsRow
	if err := s.query(ctx, "upload_segments", func(ctx context.Context, q *db.Queries) (err error) {
		rows, err = q.Segments(ctx, id)
		return err
	}); err != nil {
		return err
	}
	segments, end := make([]written, 0, len(rows)), int64(0)
	for _, row := range rows {
		dataKey, err := s.root.DataKey(keys.Wrapped{ID: row.KeyID, Sealed: row.Wrapped, MAC: row.KeyMac})
		if err != nil {
			return err
		}
		if row.Start != end || !dataKey.Signed(row.Mac, objectFields(row.Name, row.Digest, row.Size, row.HeaderSha256)...) ||
			!dataKey.Signed(row.SegmentMac, segmentFields(key.Repository, id, row.Start, row.Name)...) {
			return s.forged(ctx, key)
		}
		segments = append(segments, written{row.Name, row.Digest, row.Size, row.HeaderSha256, dataKey, "segment"})
		end += row.Size
	}
	if end < size {
		return fmt.Errorf("%w: another request ended the upload", ErrNotFound)
	}
	if len(segments) == 1 {
		if segments[0].digest != key.Digest {
			return ErrDigestMismatch
		}
		return s.commit(context.WithoutCancel(ctx), segments[0], key, blobType, nil)
	}
	reader := &joined{ctx: ctx, store: s, segments: segments}
	defer reader.close()
	err := s.save(ctx, key, blobType, end, reader, nil, nil)
	if se, ok := errors.AsType[*SourceError](err); ok {
		// The source is the bucket, not a client.
		return se.Err
	}
	return err
}

// joined reads segments one after the other, with one of them open at a time.
type joined struct {
	ctx      context.Context
	store    *Store
	segments []written
	current  *Content
}

func (j *joined) Read(p []byte) (int, error) {
	for {
		if j.current == nil {
			if len(j.segments) == 0 {
				return 0, io.EOF
			}
			next := j.segments[0]
			content, err := j.store.open(j.ctx, next.name, next.size, next.header, next.key, true)
			if errors.Is(err, errGone) {
				err = fmt.Errorf("%w: segment %s of the upload is gone", ErrBucket, next.name)
			}
			if err != nil {
				return 0, err
			}
			j.current, j.segments = content, j.segments[1:]
		}
		n, err := j.current.Read(p)
		if !errors.Is(err, io.EOF) {
			return n, err
		}
		j.close()
		if n > 0 {
			return n, nil
		}
	}
}

func (j *joined) close() {
	if j.current != nil {
		_ = j.current.Close()
		j.current = nil
	}
}

// CancelUpload ends an upload and removes its segments, or returns
// ErrNotFound. A blob made from it stays.
func (s *Store) CancelUpload(ctx context.Context, repository, id string) error {
	return s.endUpload(ctx, func(ctx context.Context, q *db.Queries) (string, error) {
		_, err := q.LockUpload(ctx, db.LockUploadParams{ID: id, Repository: repository})
		return id, err
	})
}

// endUpload ends the upload that lock locks and names.
func (s *Store) endUpload(ctx context.Context, lock func(context.Context, *db.Queries) (id string, err error)) error {
	var left []string
	if err := s.tx(ctx, "upload_end", func(ctx context.Context, q *db.Queries) error {
		id, err := lock(ctx, q)
		if err != nil {
			return notFound(err)
		}
		if left, err = q.AbandonSegments(ctx, id); err != nil {
			return err
		}
		return q.DeleteUpload(ctx, id)
	}); err != nil {
		return err
	}
	// Their rows say "writing" now, so no server can make a blob of one while
	// it is removed.
	for _, name := range left {
		s.discard(context.WithoutCancel(ctx), name, "")
	}
	return nil
}

package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/minio/minio-go/v7"
)

const (
	// headSize is how much of an object the first request reads. It holds the
	// age header and all of most manifests, which then need no second request.
	headSize = 256 << 10
	// age seals the plaintext in chunks of this many bytes, each with a tag,
	// after a nonce.
	chunkSize, tagSize, nonceSize = 64 << 10, 16, 16
)

// seal returns r encrypted to key as an age file, its size, and the SHA-256 of
// its header. size is the number of bytes r will give, or -1, which gives -1.
func seal(r io.Reader, size int64, key age.Recipient) (sealed io.Reader, sealedSize int64, header [sha256.Size]byte, err error) {
	encrypted, err := age.EncryptReader(r, key)
	if err != nil {
		return nil, 0, header, fmt.Errorf("encrypt: %w", err)
	}
	var read bytes.Buffer
	raw, err := age.ExtractHeader(io.TeeReader(encrypted, &read))
	if err != nil {
		return nil, 0, header, fmt.Errorf("encrypt: %w", err)
	}
	sealedSize = -1
	if size >= 0 {
		sealedSize = int64(len(raw)) + nonceSize + sealedLen(size)
	}
	return io.MultiReader(&read, encrypted), sealedSize, sha256.Sum256(raw), nil
}

// unseal opens an encrypted object that should hold size bytes. It refuses one
// whose header or length is not the one recorded, or whose first chunk is
// damaged. Every read checks the chunks it returns bytes from.
func unseal(sealed *object, header []byte, key age.Identity, size int64, whole bool) (*plaintext, error) {
	raw, err := age.ExtractHeader(bytes.NewReader(sealed.head))
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(raw); !bytes.Equal(sum[:], header) {
		return nil, errors.New("it is another object")
	}
	sealed.payload, sealed.until = int64(len(raw))+nonceSize, sealed.size
	if want := sealed.payload + sealedLen(size); sealed.size != want {
		return nil, fmt.Errorf("it has %d bytes, want %d", sealed.size, want)
	}
	p := &plaintext{sealed: sealed, key: key}
	if !whole {
		return p, p.seekable()
	}
	stream, err := age.Decrypt(io.NewSectionReader(sealed, 0, sealed.size), key)
	if err != nil {
		return nil, err
	}
	p.stream = bufio.NewReaderSize(stream, chunkSize)
	if _, err := p.stream.Peek(1); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return p, nil
}

// sealedLen is how long size bytes are in chunks. An empty file has one too.
func sealedLen(size int64) int64 {
	return size + max(1, (size+chunkSize-1)/chunkSize)*tagSize
}

// plaintext reads an object decrypted, and reports damage. It is not safe for
// concurrent use, unlike most.
type plaintext struct {
	sealed *object
	key    age.Identity
	// stream reads the object once from its start, and at is how far it is.
	stream *bufio.Reader
	at     int64
	// random reads anywhere. To open it reads the last chunk.
	random io.ReaderAt
}

func (p *plaintext) seekable() (err error) {
	p.stream = nil
	p.random, _, err = age.DecryptReaderAt(p.sealed, p.sealed.size, p.key)
	return err
}

func (p *plaintext) ReadAt(b []byte, off int64) (n int, err error) {
	if p.stream != nil && off == p.at {
		n, err = io.ReadFull(p.stream, b)
		p.at += int64(n)
	} else {
		if p.random == nil {
			err = p.seekable()
		}
		if err == nil {
			n, err = p.random.ReadAt(b, off)
		}
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return n, p.sealed.damaged(err)
	}
	return n, err
}

// object reads the encrypted bytes of one object of the bucket. A read that
// goes on where the last one ended uses the same request.
type object struct {
	ctx        context.Context
	store      *Store
	name, etag string
	// size is the whole object's, and head its first bytes.
	size int64
	head []byte
	// payload is where the first chunk starts, and until where reading ends.
	payload, until int64
	// body is the answer to a request for the bytes from off to end.
	body     io.ReadCloser
	cancel   context.CancelFunc
	off, end int64
	// err is the last failure of the bucket, to tell it from damage.
	err error
}

// open reads the head of the object, and leaves the request open for the rest
// if whole is set. The error is minio's.
func (o *object) open(whole bool) error {
	opts := minio.GetObjectOptions{}
	if !whole {
		if err := opts.SetRange(0, headSize-1); err != nil {
			return err
		}
	}
	info, header, err := o.request(opts)
	if err != nil {
		return err
	}
	o.etag, o.size = info.ETag, info.Size
	// "bytes 0-262143/1048576". Without it the answer is the whole object.
	_, total, partial := strings.Cut(header.Get("Content-Range"), "/")
	if partial {
		if o.size, err = strconv.ParseInt(total, 10, 64); err != nil {
			return fmt.Errorf("the bucket sent an unusable Content-Range: %w", err)
		}
	}
	o.head = make([]byte, min(o.size, headSize))
	if err := o.within(func() error { _, err := io.ReadFull(o.body, o.head); return err }); err != nil {
		return err
	}
	o.off, o.end = int64(len(o.head)), o.size
	if partial || o.off == o.end {
		_ = o.Close()
	}
	return nil
}

// request asks the bucket for the object. The answer's body stays open.
func (o *object) request(opts minio.GetObjectOptions) (info minio.ObjectInfo, header http.Header, err error) {
	_ = o.Close()
	var ctx context.Context
	ctx, o.cancel = context.WithCancel(o.ctx)
	err = o.within(func() (err error) {
		var body io.ReadCloser
		body, info, header, err = minio.Core{Client: o.store.client}.GetObject(ctx, o.store.bucket, o.name, opts)
		if err == nil {
			o.body = body
		}
		return err
	})
	return info, header, err
}

// within ends the request if do, which waits for the bucket, takes too long.
// How long the client takes between two reads does not count.
func (o *object) within(do func() error) error {
	timer := time.AfterFunc(opTimeout, o.cancel)
	err := do()
	if !timer.Stop() && err != nil && o.ctx.Err() == nil {
		return context.DeadlineExceeded
	}
	return err
}

// offset is where the chunk that holds the plaintext byte before end ends.
func (o *object) offset(end int64) int64 {
	chunks := (end + chunkSize - 1) / chunkSize
	return min(o.payload+chunks*(chunkSize+tagSize), o.size)
}

// ReadAt is not safe for concurrent use, unlike most.
func (o *object) ReadAt(p []byte, off int64) (n int, err error) {
	if off < int64(len(o.head)) {
		n = copy(p, o.head[off:])
	}
	for n < len(p) {
		at := off + int64(n)
		if at >= o.size {
			return n, io.EOF
		}
		if o.body == nil || o.off != at {
			if err := o.seek(at); err != nil {
				return n, err
			}
		}
		want := min(int64(len(p)-n), o.end-at)
		var m int
		err := o.within(func() (err error) { m, err = io.ReadFull(o.body, p[n:n+int(want)]); return err })
		n, o.off = n+m, at+int64(m)
		if err != nil {
			return n, o.fail(err)
		}
		if o.off == o.end {
			// Another request may have the slot.
			_ = o.Close()
		}
	}
	return n, nil
}

// seek asks for the bytes from off on, as far as they will be read.
func (o *object) seek(off int64) error {
	end := o.size
	if off < o.until {
		end = o.until
	}
	opts := minio.GetObjectOptions{}
	if err := errors.Join(opts.SetMatchETag(o.etag), opts.SetRange(off, end-1)); err != nil {
		return o.fail(err)
	}
	_, _, err := o.request(opts)
	if minio.ToErrorResponse(err).Code == minio.PreconditionFailed {
		// Damage, not an outage: larder never writes to a name twice.
		return errors.New("it was replaced while it was read")
	}
	if err != nil {
		return o.fail(err)
	}
	o.off, o.end = off, end
	return nil
}

func (o *object) fail(err error) error {
	if errors.Is(context.Cause(o.ctx), ErrTooSlow) {
		o.err = ErrTooSlow
		return o.err
	}
	o.err = fmt.Errorf("%w: read %s: %w", ErrBucket, o.name, err)
	return o.err
}

func (o *object) Close() (err error) {
	if o.body != nil {
		err = o.body.Close()
		o.body = nil
	}
	if o.cancel != nil {
		o.cancel()
		o.cancel = nil
	}
	return err
}

// damaged returns the bucket's failure if there was one. Otherwise err means
// the object is not what larder stored, which it counts.
func (o *object) damaged(err error) error {
	if o.err != nil {
		return o.err
	}
	o.store.tel.IntegrityFailure(o.ctx, telemetry.SourceStorage)
	return fmt.Errorf("%w: object %s: %w; remove the object and larder fetches it again, or if it is hosted, delete its row in objects and push it again", ErrDamaged, o.name, err)
}

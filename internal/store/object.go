package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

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
		// An empty file has one chunk too.
		chunks := max(1, (size+chunkSize-1)/chunkSize)
		sealedSize = int64(len(raw)) + nonceSize + size + chunks*tagSize
	}
	return io.MultiReader(&read, encrypted), sealedSize, sha256.Sum256(raw), nil
}

// unseal opens an encrypted object for reading. It refuses one whose header is
// not the one recorded, or whose last chunk, and with it the length, is not
// authentic. Every later read checks the chunks it returns bytes from.
func unseal(sealed *object, header []byte, key age.Identity) (plain io.ReaderAt, size int64, err error) {
	raw, err := age.ExtractHeader(bytes.NewReader(sealed.head))
	if err != nil {
		return nil, 0, err
	}
	if sum := sha256.Sum256(raw); !bytes.Equal(sum[:], header) {
		return nil, 0, errors.New("it is another object")
	}
	return age.DecryptReaderAt(sealed, sealed.size, key)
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
	body io.ReadCloser
	off  int64
	// err is the last failure of the bucket, to tell it from damage.
	err error
}

// openObject reads the head of an object. The error is minio's.
func (s *Store) openObject(ctx context.Context, name string) (*object, error) {
	opts := minio.GetObjectOptions{}
	if err := opts.SetRange(0, headSize-1); err != nil {
		return nil, err
	}
	body, info, header, err := minio.Core{Client: s.client}.GetObject(ctx, s.bucket, name, opts)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	o := &object{ctx: ctx, store: s, name: name, etag: info.ETag, size: info.Size}
	// "bytes 0-262143/1048576". Without it the answer is the whole object.
	if _, total, ok := strings.Cut(header.Get("Content-Range"), "/"); ok {
		if o.size, err = strconv.ParseInt(total, 10, 64); err != nil {
			return nil, fmt.Errorf("the bucket sent an unusable Content-Range: %w", err)
		}
	}
	o.head = make([]byte, min(o.size, headSize))
	if _, err := io.ReadFull(body, o.head); err != nil {
		return nil, err
	}
	return o, nil
}

// ReadAt is not safe for concurrent use, unlike most.
func (o *object) ReadAt(p []byte, off int64) (n int, err error) {
	if off < int64(len(o.head)) {
		n = copy(p, o.head[off:])
	}
	if n == len(p) {
		return n, nil
	}
	off += int64(n)
	if off >= o.size {
		return n, io.EOF
	}
	if o.body == nil || o.off != off {
		_ = o.Close()
		opts := minio.GetObjectOptions{}
		if err := errors.Join(opts.SetMatchETag(o.etag), opts.SetRange(off, 0)); err != nil {
			return n, o.fail(err)
		}
		body, _, _, err := minio.Core{Client: o.store.client}.GetObject(o.ctx, o.store.bucket, o.name, opts)
		if minio.ToErrorResponse(err).Code == minio.PreconditionFailed {
			// Damage, not an outage: larder never writes to a name twice.
			return n, errors.New("it was replaced while it was read")
		}
		if err != nil {
			return n, o.fail(err)
		}
		o.body, o.off = body, off
	}
	want := min(int64(len(p)-n), o.size-off)
	m, err := io.ReadFull(o.body, p[n:n+int(want)])
	n, o.off = n+m, o.off+int64(m)
	if err != nil {
		return n, o.fail(err)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (o *object) fail(err error) error {
	o.err = fmt.Errorf("%w: read %s: %w", ErrBucket, o.name, err)
	return o.err
}

func (o *object) Close() error {
	if o.body == nil {
		return nil
	}
	err := o.body.Close()
	o.body = nil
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

// verified reads the plaintext of an object and reports damage.
type verified struct {
	io.ReaderAt
	sealed *object
}

func (v verified) ReadAt(p []byte, off int64) (int, error) {
	n, err := v.ReaderAt.ReadAt(p, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, v.sealed.damaged(err)
	}
	return n, err
}

// plaintext is an object open for reading, decrypted.
type plaintext struct {
	*io.SectionReader
	*object
}

// Both halves have a ReadAt; readers get the decrypted one.
func (p plaintext) ReadAt(b []byte, off int64) (int, error) { return p.SectionReader.ReadAt(b, off) }

package store

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3's Content-MD5, against damage on the way
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"golang.org/x/sync/errgroup"
)

const (
	// partSize is how much of an object is held in memory per upload. S3
	// allows 10,000 parts, so an object can have 156 GiB.
	partSize = 16 << 20
	maxParts = 10_000
	// maxUploads is the most uploads at once, and with partSize sets how much
	// memory they take. docs/configuration.md has the sum.
	maxUploads = 16
	// maxDownloads leaves some of maxRequests for everything else, since a
	// download lasts as long as its client is slow.
	maxDownloads = 200
	// maxRequests is the most requests to the bucket at once.
	maxRequests = 256
	// One caller may have the most uploads, and the most downloads, divided by
	// callerShare at once.
	callerShare = 2
	// maxAttempts includes the first one. The waits between them start under
	// 200 ms, double, and stay under a second, each cut by a random amount.
	maxAttempts = 5
	// partTimeout bounds sending one part, or joining all of them, with its
	// attempts.
	partTimeout = 5 * time.Minute
)

// limiter lets a fixed number of holders in. The others wait.
type limiter struct {
	slots   chan struct{}
	waiting atomic.Int64
}

func newLimiter(n int) *limiter { return &limiter{slots: make(chan struct{}, n)} }

func (l *limiter) acquire(ctx context.Context) error {
	select {
	case l.slots <- struct{}{}:
		return nil
	default:
	}
	l.waiting.Add(1)
	defer l.waiting.Add(-1)
	select {
	case l.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *limiter) release() { <-l.slots }

// watch is how telemetry sees the limiter.
func (l *limiter) watch() telemetry.Limit {
	return telemetry.Limit{Active: func() int64 { return int64(len(l.slots)) }, Waiting: l.waiting.Load, Max: int64(cap(l.slots))}
}

type callerKey struct{}

// WithCaller says who the uploads and downloads under ctx are for, so they
// count toward that caller's share. Without a caller only the total limits
// them.
func WithCaller(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, callerKey{}, name)
}

// shares is a limiter that gives each caller only a part of its slots, so one
// with slow transfers cannot hold them all.
type shares struct {
	all *limiter
	// callers are those who have or wait for a slot.
	mu      sync.Mutex
	callers map[string]*share
}

type share struct {
	*limiter
	users int
}

func newShares(n int) *shares { return &shares{all: newLimiter(n), callers: map[string]*share{}} }

// acquire waits for a slot, which the result gives back. Call it once.
func (s *shares) acquire(ctx context.Context) (release func(), err error) {
	name, _ := ctx.Value(callerKey{}).(string)
	if name == "" {
		return s.all.release, s.all.acquire(ctx)
	}
	own := s.enter(name)
	// First the caller's own, so whoever waits for it holds nothing of the rest.
	if err := own.acquire(ctx); err != nil {
		s.leave(name)
		return nil, err
	}
	giveBack := func() {
		own.release()
		s.leave(name)
	}
	if err := s.all.acquire(ctx); err != nil {
		giveBack()
		return nil, err
	}
	return func() {
		s.all.release()
		giveBack()
	}, nil
}

func (s *shares) enter(name string) *share {
	s.mu.Lock()
	defer s.mu.Unlock()
	own := s.callers[name]
	if own == nil {
		own = &share{limiter: newLimiter(cap(s.all.slots) / callerShare)}
		s.callers[name] = own
	}
	own.users++
	return own
}

func (s *shares) leave(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.callers[name].users--; s.callers[name].users == 0 {
		delete(s.callers, name)
	}
}

// limited holds a slot for each request until its body is closed, and reports
// the ones the bucket refused because there were too many.
type limited struct {
	next      http.RoundTripper
	requests  *limiter
	throttled func(context.Context)
}

func (t limited) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.requests.acquire(req.Context()); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	// A bucket can answer before it has read everything. The body must not be
	// rewound for another attempt while it is still being sent.
	sent := func() {}
	if req.Body != nil && req.Body != http.NoBody {
		body := &sentBody{ReadCloser: req.Body, closed: make(chan struct{})}
		req = req.Clone(req.Context())
		req.Body = body
		sent = func() { <-body.closed }
	}
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		sent()
		t.requests.release()
		return nil, err
	}
	if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests {
		t.throttled(req.Context())
	}
	resp.Body = &heldBody{ReadCloser: resp.Body, release: sync.OnceFunc(func() {
		sent()
		t.requests.release()
	})}
	return resp, nil
}

// sentBody says when the transport is done with a request's body. It always
// closes it, at the latest shortly after the answer's body was closed.
type sentBody struct {
	io.ReadCloser
	once   sync.Once
	closed chan struct{}
}

func (b *sentBody) Close() error {
	defer b.once.Do(func() { close(b.closed) })
	return b.ReadCloser.Close()
}

type heldBody struct {
	io.ReadCloser
	release func()
}

func (b *heldBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}

// NewClient returns a client for a bucket that makes no more than most
// requests at once. section is where the configuration has cfg, for errors.
func NewClient(section string, cfg config.Storage, most int) (*minio.Client, error) {
	return newClient(section, cfg, newLimiter(most), func(context.Context) {})
}

func newClient(section string, cfg config.Storage, requests *limiter, throttled func(context.Context)) (*minio.Client, error) {
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("%s.endpoint is not a valid URL", section)
	}
	access, secret, err := config.ReadPair(cfg.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("%s.credentials_file: %w", section, err)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client, err := minio.New(endpoint.Host, &minio.Options{
		Creds:      credentials.NewStaticV4(access, secret, ""),
		Secure:     endpoint.Scheme == "https",
		Region:     cfg.Region,
		MaxRetries: maxAttempts,
		Transport: limited{requests: requests, throttled: throttled, next: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         dialer.DialContext,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
			// Joining the parts of a large object takes a while.
			ResponseHeaderTimeout: 2 * time.Minute,
			DisableCompression:    true,
		}},
	})
	if err != nil {
		return nil, fmt.Errorf("set up the bucket client: %w", err)
	}
	return client, nil
}

// upload writes sealed to a new object, one part at a time through buf, and
// calls check once it has read everything and before the object can exist. The
// multipart upload's ID, if there is one, is valid also after an error. shared
// is as for write.
func (s *Store) upload(ctx context.Context, name string, sealed io.Reader, buf []byte, shared *Lease, check func() error) (uploadID string, err error) {
	core := minio.Core{Client: s.client}
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream"}
	send := func(what string, do func(ctx context.Context) error) error {
		ctx, cancel := context.WithTimeout(ctx, partTimeout)
		defer cancel()
		if err := do(ctx); err != nil {
			return fmt.Errorf("%w: %s %s: %w", ErrBucket, what, name, err)
		}
		return nil
	}
	var parts []minio.CompletePart
	for {
		n, err := io.ReadFull(sealed, buf)
		last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !last {
			return uploadID, fmt.Errorf("encrypt %s: %w", name, err)
		}
		if last {
			if err := check(); err != nil {
				return uploadID, err
			}
		}
		// Lets the bucket refuse bytes damaged on the way.
		hash := md5.Sum(buf[:n]) // #nosec G401
		sum := base64.StdEncoding.EncodeToString(hash[:])
		if last && uploadID == "" {
			return "", send("write", func(ctx context.Context) error {
				_, err := core.PutObject(ctx, s.bucket, name, bytes.NewReader(buf[:n]), int64(n), sum, "", opts)
				return err
			})
		}
		if len(buf) < partSize || n > 0 && len(parts) == maxParts {
			return uploadID, fmt.Errorf("%s has more bytes than promised, or than the bucket takes", name)
		}
		if uploadID == "" {
			if err := send("start", func(ctx context.Context) (err error) {
				uploadID, err = core.NewMultipartUpload(ctx, s.bucket, name, opts)
				return err
			}); err != nil {
				return "", err
			}
			if err := s.keepUpload(ctx, name, uploadID); err != nil {
				return uploadID, err
			}
		}
		if n > 0 {
			// Whoever wants the last part can wait for the whole object.
			share := shared != nil && !last
			var copied errgroup.Group
			if share {
				copied.Go(func() error {
					return send("share", func(ctx context.Context) error {
						_, err := core.PutObject(ctx, s.bucket, partName(name, len(parts)+1), bytes.NewReader(buf[:n]), int64(n), sum, "", opts)
						return err
					})
				})
			}
			var part minio.ObjectPart
			err := send("write", func(ctx context.Context) (err error) {
				part, err = core.PutObjectPart(ctx, s.bucket, name, uploadID, len(parts)+1, bytes.NewReader(buf[:n]), int64(n), minio.PutObjectPartOptions{Md5Base64: sum})
				return err
			})
			if err := errors.Join(err, copied.Wait()); err != nil {
				return uploadID, err
			}
			parts = append(parts, minio.CompletePart{PartNumber: part.PartNumber, ETag: part.ETag})
			if err := s.keepUpload(ctx, name, uploadID); err != nil {
				return uploadID, err
			}
			if share {
				if err := shared.addPart(ctx); err != nil {
					return uploadID, err
				}
			}
		}
		if last {
			return uploadID, send("complete", func(ctx context.Context) error {
				_, err := core.CompleteMultipartUpload(ctx, s.bucket, name, uploadID, parts, minio.PutObjectOptions{})
				return err
			})
		}
	}
}

// keepUpload tells the other servers that an upload goes on.
func (s *Store) keepUpload(ctx context.Context, name, uploadID string) error {
	return s.query(ctx, "upload", func(ctx context.Context, q *db.Queries) error {
		n, err := q.KeepUpload(ctx, db.KeepUploadParams{Name: name, UploadID: uploadID})
		if err == nil && n == 0 {
			err = errors.New("another server took the upload for abandoned")
		}
		return err
	})
}

// remove deletes an object that is not ready, and aborts its upload if it has
// one, with the parts that could be read. None has to exist.
func (s *Store) remove(ctx context.Context, name, uploadID string) (err error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	done := s.tel.StorageOperation(ctx, telemetry.BackendBucket, "delete")
	defer func() { done(err) }()
	if uploadID != "" {
		err := minio.Core{Client: s.client}.AbortMultipartUpload(ctx, s.bucket, name, uploadID)
		if err != nil && minio.ToErrorResponse(err).Code != minio.NoSuchUpload {
			return fmt.Errorf("%w: abort the upload of %s: %w", ErrBucket, name, err)
		}
		if err := s.removeParts(ctx, name); err != nil {
			return err
		}
	}
	// Also after an abort: the upload may have been completed.
	if err := s.client.RemoveObject(ctx, s.bucket, name, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("%w: delete %s: %w", ErrBucket, name, err)
	}
	return nil
}

// Stored is one object in the bucket.
type Stored struct {
	Name string
	// Size counts the encrypted bytes.
	Size     int64
	Modified time.Time
}

// List goes through every object in the bucket whose name starts with prefix,
// a page at a time. It ends at the first error.
func (s *Store) List(ctx context.Context, prefix string) iter.Seq2[Stored, error] {
	return func(yield func(Stored, error) bool) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		for object := range s.client.ListObjectsIter(ctx, s.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
			if object.Err != nil {
				yield(Stored{}, fmt.Errorf("%w: list: %w", ErrBucket, object.Err))
				return
			}
			if !yield(Stored{object.Key, object.Size, object.LastModified}, nil) {
				return
			}
		}
		// The iterator of a canceled context ends without saying so.
		if err := ctx.Err(); err != nil {
			yield(Stored{}, fmt.Errorf("%w: list: %w", ErrBucket, err))
		}
	}
}

// CheckBucket does to the bucket cfg names everything larder does while it
// runs, with an object of its own, and says which permission is missing. section
// is where the configuration has cfg.
func CheckBucket(ctx context.Context, section string, cfg config.Storage) error {
	client, err := NewClient(section, cfg, 1)
	if err != nil {
		return err
	}
	core := minio.Core{Client: client}
	name := "doctor/" + rand.Text()
	const text = "larder doctor"
	try := func(what, permission string, do func(context.Context) error) error {
		ctx, cancel := context.WithTimeout(ctx, opTimeout)
		defer cancel()
		err := do(ctx)
		if err == nil {
			return nil
		}
		refused, _ := errors.AsType[minio.ErrorResponse](err)
		switch {
		case refused.Code == "SignatureDoesNotMatch" || refused.Code == "InvalidAccessKeyId":
			return fmt.Errorf("the bucket %s refuses the key: %w\nCheck %s.credentials_file", cfg.Bucket, err, section)
		case refused.StatusCode == http.StatusForbidden:
			return fmt.Errorf("the key in %s.credentials_file may not %s the bucket %s: %w\nGive it the permission %s", section, what, cfg.Bucket, err, permission)
		}
		return fmt.Errorf("could not %s the bucket %s: %w\nCheck %[4]s.endpoint, %[4]s.region and %[4]s.bucket", what, cfg.Bucket, err, section)
	}
	if err := try("list", "s3:ListBucket", func(ctx context.Context) error {
		for object := range client.ListObjectsIter(ctx, cfg.Bucket, minio.ListObjectsOptions{Prefix: name}) {
			return object.Err
		}
		return ctx.Err()
	}); err != nil {
		// Without the bucket or a valid key, the rest would only repeat it.
		return err
	}
	if err := try("write to", "s3:PutObject", func(ctx context.Context) error {
		_, err := core.PutObject(ctx, cfg.Bucket, name, bytes.NewReader([]byte(text)), int64(len(text)), "", "", minio.PutObjectOptions{})
		return err
	}); err != nil {
		return err
	}
	return errors.Join(
		try("read from", "s3:GetObject", func(ctx context.Context) error {
			opts := minio.GetObjectOptions{}
			if err := opts.SetRange(1, 3); err != nil {
				return err
			}
			body, _, _, err := core.GetObject(ctx, cfg.Bucket, name, opts)
			if err != nil {
				return err
			}
			defer body.Close()
			got, err := io.ReadAll(body)
			if err == nil && string(got) != text[1:4] {
				err = fmt.Errorf("a range of 3 bytes gave %d other ones", len(got))
			}
			return err
		}),
		try("abort uploads to", "s3:AbortMultipartUpload", func(ctx context.Context) error {
			id, err := core.NewMultipartUpload(ctx, cfg.Bucket, name, minio.PutObjectOptions{})
			if err != nil {
				return err
			}
			return core.AbortMultipartUpload(ctx, cfg.Bucket, name, id)
		}),
		try("delete from", "s3:DeleteObject", func(ctx context.Context) error {
			if err := client.RemoveObject(ctx, cfg.Bucket, name, minio.RemoveObjectOptions{}); err != nil {
				return fmt.Errorf("%s is left there: %w", name, err)
			}
			return nil
		}),
	)
}

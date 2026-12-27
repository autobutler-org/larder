package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/autobutler-org/larder/internal/store"
)

// followEvery is how often a caller looks whether a fetch has begun.
const followEvery = time.Second

// Pending is a layer that is being fetched, by any server, and that a caller
// may have. Its first bytes can be read before all of it is verified.
type Pending struct {
	Digest string

	registry *Registry
	item     store.Item
	shared   *store.Shared
	// done gets the result of the fetch, and ended says that it did.
	done  chan error
	ended bool
	err   error
}

// follow waits for item until ctx ends. If the server that fetches it dies,
// this one takes over.
func (r *Registry) follow(ctx context.Context, from *source, item store.Item) *Pending {
	p := &Pending{Digest: item.Reference, registry: r, item: item, done: make(chan error, 1)}
	go func() { p.done <- r.refresh(ctx, from, item, fetchTimeout) }()
	return p
}

// look finds the fetch, if it has begun to write.
func (p *Pending) look(ctx context.Context) bool {
	if p.shared == nil {
		shared, err := p.registry.store.Shared(ctx, p.item)
		if err == nil {
			p.shared = shared
		} else if !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil {
			// The caller can still have the layer once it is stored.
			p.registry.tel.Logger().WarnContext(ctx, "a layer cannot be read while it is fetched", "digest", p.Digest, "err", err)
		}
	}
	return p.shared != nil
}

// wait returns once the fetch has begun to write or has ended.
func (p *Pending) wait(ctx context.Context) {
	for !p.ended && !p.look(ctx) {
		select {
		case p.err = <-p.done:
			p.ended = true
		case <-time.After(followEvery):
		}
	}
}

// finish waits for the end of the fetch and returns why it failed.
func (p *Pending) finish() error {
	if !p.ended {
		p.err, p.ended = <-p.done, true
	}
	return p.err
}

// Size returns how many bytes the layer has, or -1 if that is not known yet.
// With wait it returns -1 only if the upstream did not say, or the fetch ended.
func (p *Pending) Size(ctx context.Context, wait bool) int64 {
	if wait {
		p.wait(ctx)
	} else {
		p.look(ctx)
	}
	if p.shared == nil {
		return -1
	}
	return p.shared.Size
}

// Stored waits for the end of the fetch and opens the verified layer, as Blob
// does.
func (p *Pending) Stored(ctx context.Context, whole bool) (*store.Content, error) {
	if err := p.finish(); err != nil {
		return nil, err
	}
	return p.registry.fetched(ctx, p.item.Key(p.Digest), whole)
}

// Copy writes the layer from the byte start on to w, as it arrives. If the size
// is known, the last byte only follows once all of them have the right digest.
// So whoever knows the size, or that Copy failed, can tell a layer that is not
// what its digest says.
//
// ponytail: when the server that fetches dies, or a part cannot be read, the
// rest follows only once the layer is stored. Follow the next fetch from here,
// after comparing the bytes before, if clients give up on that.
func (p *Pending) Copy(ctx context.Context, w io.Writer, start int64) error {
	hash := sha256.New()
	to := &skipper{w: w, skip: start}
	out := io.MultiWriter(hash, to)
	sent, size := int64(0), int64(-1)
	if p.wait(ctx); p.shared != nil {
		var unverified io.Reader = p.shared
		if size = p.shared.Size; size >= 0 {
			unverified = io.LimitReader(unverified, size-1)
		}
		var err error
		sent, err = io.Copy(out, unverified)
		p.shared.Close()
		if errors.Is(err, ErrCaller) {
			return err
		}
	}
	content, err := p.Stored(ctx, sent == 0 && start == 0)
	if err != nil {
		return err
	}
	defer content.Close()
	if size >= 0 && content.Size != size || content.Size < sent {
		return p.registry.mismatch(ctx, p.Digest, store.ErrDigestMismatch)
	}
	if sent == 0 {
		// All that the caller gets is verified.
		if _, err := content.Seek(start, io.SeekStart); err != nil {
			return err
		}
		to.skip = 0
		_, err := io.Copy(to, content)
		return err
	}
	if _, err := content.Seek(sent, io.SeekStart); err != nil {
		return err
	}
	// What was sent may come from another fetch than what is stored.
	if rest := content.Size - sent; rest > 0 {
		if _, err := io.CopyN(out, content, rest-1); err != nil {
			return err
		}
	}
	last, err := io.ReadAll(content)
	if err != nil {
		return err
	}
	_, _ = hash.Write(last)
	if "sha256:"+hex.EncodeToString(hash.Sum(nil)) != p.Digest {
		return p.registry.mismatch(ctx, p.Digest, store.ErrDigestMismatch)
	}
	_, err = to.Write(last)
	return err
}

// ErrCaller means that whoever asked for a layer stopped reading it.
var ErrCaller = errors.New("the caller stopped reading")

// skipper drops the first bytes, and tells the caller's failures from others.
type skipper struct {
	w    io.Writer
	skip int64
}

func (s *skipper) Write(p []byte) (int, error) {
	dropped := min(s.skip, int64(len(p)))
	s.skip -= dropped
	if dropped == int64(len(p)) {
		return len(p), nil
	}
	n, err := s.w.Write(p[dropped:])
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrCaller, err)
	}
	return n + int(dropped), err
}

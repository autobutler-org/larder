// Package goindex reads the public Go index, which says when the module mirror
// first had each version, and hands it to the store page by page. The time in
// a module's own files cannot be trusted, since its author chooses it. The
// package decides nothing about ages.
package goindex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/upstream"
)

const (
	// Interval is how often a server reads what is new.
	Interval = time.Minute
	// pageSize is the most entries the index gives at once.
	pageSize = 2000
	// maxPage is far more bytes than so many entries take.
	maxPage = 16 << 20
	// pageTimeout has to be shorter than the time Postgres lets a transaction
	// wait, which sql/queries/go_index.sql sets.
	pageTimeout = time.Minute
)

// Reader reads the index into a store.
type Reader struct {
	files  *upstream.Files
	store  *store.Store
	minAge time.Duration
	tel    *telemetry.Telemetry
}

// New returns a reader that keeps the entries younger than minAge.
func New(cfg config.Go, minAge time.Duration, st *store.Store, tel *telemetry.Telemetry) (*Reader, error) {
	files, err := upstream.NewFiles(config.GoIndex, cfg.Index, "go", tel)
	return &Reader{files: files, store: st, minAge: minAge, tel: tel}, err
}

// Run reads the index until ctx ends. Every server runs it, and the store lets
// one of them read at a time.
func (r *Reader) Run(ctx context.Context) {
	for {
		wait := Interval
		if err := r.Read(ctx); err != nil && ctx.Err() == nil {
			r.tel.JobFailed(ctx, "go_index")
			if limit, ok := errors.AsType[*upstream.LimitedError](err); ok {
				wait = max(wait, limit.Wait)
			}
			r.tel.Logger().WarnContext(ctx, "the Go index was not read to its end, so new versions stay refused; larder tries again", "err", err, "wait", wait)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Read reads from the saved position to the end of the index. It returns
// without an error, and has done nothing, while another server reads.
func (r *Reader) Read(ctx context.Context) error {
	start := time.Now()
	for pages := 1; ; pages++ {
		more, err := r.store.ReadGoIndex(ctx, r.minAge, r.page)
		if err != nil {
			return err
		}
		if !more {
			if pages > 1 {
				r.tel.Logger().InfoContext(ctx, "read the Go index", "pages", pages, "duration", time.Since(start))
			}
			return nil
		}
	}
}

// page returns the entries from since on. It asks more than once only if so
// many are older than until that a single answer brings nothing new.
func (r *Reader) page(ctx context.Context, since, until time.Time) (entries []store.GoEntry, last bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	for {
		got, err := r.request(ctx, since)
		if err != nil {
			return nil, false, fmt.Errorf("read the Go index: %w", err)
		}
		entries = append(entries, got...)
		if len(got) < pageSize {
			return entries, true, nil
		}
		newest := got[len(got)-1].CachedAt
		if newest.After(until) {
			return entries, false, nil
		}
		if !newest.After(since) {
			return nil, false, fmt.Errorf("read the Go index: a whole page has the time %s, so there is no way past it", since)
		}
		since = newest
	}
}

func (r *Reader) request(ctx context.Context, since time.Time) ([]store.GoEntry, error) {
	resp, err := r.files.Get(ctx, "/index", url.Values{"since": {since.UTC().Format(time.RFC3339Nano)}, "limit": {strconv.Itoa(pageSize)}})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var entries []store.GoEntry
	lines := json.NewDecoder(io.LimitReader(resp.Body, maxPage))
	for {
		var line struct {
			Path, Version string
			Timestamp     time.Time
		}
		if err := lines.Decode(&line); errors.Is(err, io.EOF) {
			return entries, nil
		} else if err != nil {
			return nil, fmt.Errorf("line %d: %w", len(entries)+1, err)
		}
		if line.Path == "" || line.Version == "" || line.Timestamp.IsZero() {
			return nil, fmt.Errorf("line %d has no path, version or timestamp", len(entries)+1)
		}
		entries = append(entries, store.GoEntry{Module: line.Path, Version: line.Version, CachedAt: line.Timestamp})
	}
}

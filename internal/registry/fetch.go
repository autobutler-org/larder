package registry

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/upstream"
	"golang.org/x/sync/singleflight"
)

const (
	// fetchTimeout bounds one fetch, with its body and any wait for its turn or
	// for another server.
	fetchTimeout = 30 * time.Minute
	// stalePatience is how long a caller waits for the upstream when there is
	// an older copy to serve instead. The fetch goes on.
	stalePatience = 5 * time.Second
	// layerPatience is how long a caller waits for a whole layer before it gets
	// what is there. containerd wants headers within 30 seconds. A fetch that
	// ends sooner is answered with its status and with verified bytes only.
	layerPatience = 10 * time.Second
	// pollEvery is how often a server looks whether another one is done.
	pollEvery = 250 * time.Millisecond
	// A failed fetch is not tried again for a while, by any server.
	rememberMissing = time.Minute
	rememberFailure = 10 * time.Second
	// stopTimeout is how long fetches get to clean up at shutdown.
	stopTimeout = 10 * time.Second
)

// errPatience means that the fetch goes on and the caller would not wait.
var errPatience = fmt.Errorf("no answer in time: %w", context.DeadlineExceeded)

// fetcher runs fetches apart from the requests that want them.
type fetcher struct {
	// flights are this server's fetches by item. The claims in the database
	// would be enough for correctness; this spares it a poll per caller.
	flights *singleflight.Group
	closing context.Context
	stop    context.CancelFunc
	running *sync.WaitGroup
}

func newFetcher() fetcher {
	closing, stop := context.WithCancel(context.Background())
	return fetcher{flights: new(singleflight.Group), closing: closing, stop: stop, running: new(sync.WaitGroup)}
}

// Close ends the fetches still running and gives their items up. Call it once
// no request is running.
func (f fetcher) Close() {
	f.stop()
	done := make(chan struct{})
	go func() {
		f.running.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(stopTimeout):
	}
}

// refresh returns once the store has what the upstream now says item is, or
// with why not. The fetch does not end when the caller leaves or runs out of
// patience, since others may be waiting for it, on any server.
func (r *Registry) refresh(ctx context.Context, from *source, item store.Item, patience time.Duration) error {
	flight := r.flights.DoChan(item.Upstream+" "+item.Repository+" "+item.Kind+" "+item.Reference, func() (any, error) {
		r.running.Add(1)
		defer r.running.Done()
		// Keeps the trace of the first caller, but not their share of the
		// store: others may wait for this fetch.
		ctx, cancel := context.WithTimeout(store.WithCaller(context.WithoutCancel(ctx), ""), fetchTimeout)
		defer cancel()
		defer context.AfterFunc(r.closing, cancel)()
		return nil, r.obtain(ctx, from, item)
	})
	timer := time.NewTimer(patience)
	defer timer.Stop()
	select {
	case done := <-flight:
		return done.Err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return fmt.Errorf("%w: after %s: %w", ErrUpstream, patience, errPatience)
	}
}

// obtain claims item and fetches it, or waits until another server has.
func (r *Registry) obtain(ctx context.Context, from *source, item store.Item) error {
	for {
		lease, err := r.claim(ctx, item)
		if failure, ok := errors.AsType[store.Failure](err); ok {
			return remembered(failure)
		}
		if err != nil {
			return err
		}
		if err = r.hold(ctx, lease, func(ctx context.Context) error { return r.fetch(ctx, from, lease) }); !errors.Is(err, store.ErrLeaseLost) {
			return err
		}
		// This server was paused or cut off from the database for too long.
		// Another one may have the item, so look again.
		r.tel.LeaseLost(ctx, item.Upstream)
		r.tel.Logger().WarnContext(ctx, "a fetch outlived its lease, so its result was dropped",
			"upstream", item.Upstream, "repository", item.Repository, "reference", item.Reference)
	}
}

// claim takes item for this server, once no other claim on it runs.
func (r *Registry) claim(ctx context.Context, item store.Item) (*store.Lease, error) {
	for {
		lease, err := r.store.Claim(ctx, item)
		if !errors.Is(err, store.ErrBusy) {
			return lease, err
		}
		select {
		case <-time.After(pollEvery):
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: another server's fetch did not end: %w", ErrUpstream, ctx.Err())
		}
	}
}

// hold does the work lease is for, and renews the lease meanwhile. do ends the
// lease unless it fails.
func (r *Registry) hold(ctx context.Context, lease *store.Lease, do func(context.Context) error) error {
	working, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var renewing sync.WaitGroup
	renewing.Go(func() {
		ticker := time.NewTicker(store.RenewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-working.Done():
				return
			case <-ticker.C:
				// Any other error may pass before the lease ends.
				if err := lease.Renew(working); errors.Is(err, store.ErrLeaseLost) {
					cancel(err)
					return
				}
			}
		}
	})
	err := do(working)
	if err != nil && errors.Is(context.Cause(working), store.ErrLeaseLost) {
		err = store.ErrLeaseLost
	}
	cancel(nil)
	renewing.Wait()
	if err == nil || errors.Is(err, store.ErrLeaseLost) {
		return err
	}

	// The item must be given up also when ctx has ended.
	ending := context.WithoutCancel(ctx)
	var settled error
	if failure, wait := failureOf(err); wait > 0 {
		settled = lease.Fail(ending, failure, wait)
	} else {
		settled = lease.Release(ending)
	}
	if settled != nil && !errors.Is(settled, store.ErrLeaseLost) {
		r.tel.Logger().WarnContext(ctx, "a failed fetch was not given up, so others wait until its lease ends", "err", settled)
	}
	return err
}

// fetch waits for its turn at the upstream and downloads the item.
func (r *Registry) fetch(ctx context.Context, from *source, lease *store.Lease) error {
	// Another server may have finished between the caller's look and the claim.
	present, known, err := from.present(ctx, lease.Item)
	if err != nil {
		return err
	}
	if present {
		return lease.Release(ctx)
	}
	return r.inTurn(ctx, from, func() error { return from.download(ctx, lease, known) })
}

// inTurn waits for one of the upstream's slots and does what asks it, unless it
// wants to be left alone. If it says so now, every server remembers.
func (r *Registry) inTurn(ctx context.Context, from *source, do func() error) error {
	leave, err := r.enter(ctx, from)
	if err != nil {
		return err
	}
	defer leave()
	wait, err := r.store.Paused(ctx, from.name)
	if err != nil {
		return err
	}
	if wait > 0 {
		return upstreamError(&upstream.LimitedError{Wait: wait})
	}
	err = do()
	if limit, ok := errors.AsType[*upstream.LimitedError](err); ok {
		// Before leave, so the next in line sees it.
		if err := r.store.Pause(context.WithoutCancel(ctx), from.name, limit.Wait); err != nil {
			return err
		}
	}
	return err
}

// enter waits for one of the upstream's slots. Call the result to free it.
func (r *Registry) enter(ctx context.Context, from *source) (leave func(), err error) {
	select {
	case from.slots <- struct{}{}:
	default:
		waited := r.tel.FetchWaiting(ctx, from.name)
		select {
		case from.slots <- struct{}{}:
			waited()
		case <-ctx.Done():
			waited()
			return nil, fmt.Errorf("%w: too many other fetches from it: %w", ErrUpstream, ctx.Err())
		}
	}
	done := r.tel.Fetch(ctx, from.name)
	return func() {
		done()
		<-from.slots
	}, nil
}

// failureOf says what all servers should remember of err, and for how long. A
// time of 0 means nothing: the item can be claimed again at once.
func failureOf(err error) (store.Failure, time.Duration) {
	_, limited := errors.AsType[*upstream.LimitedError](err)
	switch {
	case limited, errors.Is(err, context.Canceled):
		// The pause covers the whole upstream. Canceled means a shutdown.
		return "", 0
	case errors.Is(err, ErrNotFound):
		return store.FailureNotFound, rememberMissing
	case !errors.Is(err, ErrUpstream):
		// Postgres or the bucket, which may be back any moment.
		return "", 0
	case errors.Is(err, upstream.ErrDenied):
		return store.FailureDenied, rememberFailure
	case errors.Is(err, context.DeadlineExceeded):
		return store.FailureTimeout, rememberFailure
	}
	return store.FailureOther, rememberFailure
}

// remembered is the error failureOf made failure from.
func remembered(failure store.Failure) error {
	switch failure {
	case store.FailureNotFound:
		return fmt.Errorf("%w: %w", ErrNotFound, failure)
	case store.FailureDenied:
		return fmt.Errorf("%w: %w: %w", ErrUpstream, upstream.ErrDenied, failure)
	case store.FailureTimeout:
		return fmt.Errorf("%w: %w: %w", ErrUpstream, context.DeadlineExceeded, failure)
	}
	return fmt.Errorf("%w: %w", ErrUpstream, failure)
}

package registry

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/upstream"
)

const (
	// roundEvery is how often a server looks for repositories to watch. The
	// store says when each is due.
	roundEvery = time.Minute
	// maxTags and maxPages bound the listing of one repository, and maxChecks
	// the tags checked in one run.
	maxTags   = 10_000
	maxPages  = 100
	maxChecks = 100
	// maxFailures in a row end the run.
	maxFailures = 5
	// askTimeout is for one request of the watch, which has no caller to leave.
	askTimeout = 20 * time.Second
)

// tagPattern is what the specification allows. An upstream's list goes into
// URLs, so it is checked.
var tagPattern = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)

// StartWatch watches the tags of the repositories in use until Close, so that
// the age of an image counts from its release and not from its first use.
func (r *Registry) StartWatch() {
	r.running.Go(func() {
		ticker := time.NewTicker(roundEvery)
		defer ticker.Stop()
		for {
			select {
			case <-r.closing.Done():
				return
			case <-ticker.C:
				if err := r.WatchRound(r.closing); err != nil && r.closing.Err() == nil {
					r.tel.JobFailed(r.closing, telemetry.JobTagWatch)
					r.tel.Logger().WarnContext(r.closing, "the tag watch tries again shortly", "err", telemetry.Scrub(err.Error()))
				}
			}
		}
	})
}

// WatchRound watches every repository that is due and that no other server is
// at. A failing upstream is logged and tried again when the repository is due
// next; the error is larder's own.
func (r *Registry) WatchRound(ctx context.Context) error {
	due, err := r.store.DueRepositories(ctx, slices.Collect(maps.Keys(r.upstreams)))
	if err != nil {
		return err
	}
	for _, item := range due {
		lease, err := r.store.Claim(ctx, item)
		if _, failed := errors.AsType[store.Failure](err); failed || errors.Is(err, store.ErrBusy) {
			continue
		}
		if err != nil {
			return err
		}
		err = r.hold(ctx, lease, func(ctx context.Context) error { return r.watch(ctx, lease) })
		// Without the lease, another server has the repository or will.
		if err != nil && !errors.Is(err, store.ErrLeaseLost) {
			return err
		}
	}
	return nil
}

// watch looks for new and moved tags of the repository lease is for, and ends
// the lease.
func (r *Registry) watch(ctx context.Context, lease *store.Lease) error {
	// Another server may have been here since the round began.
	due, err := r.store.StillDue(ctx, lease.Item)
	if err != nil {
		return err
	}
	if !due {
		return lease.Release(ctx)
	}
	job, end := r.tel.Job(ctx, telemetry.JobTagWatch)
	defer end()
	name := lease.Item.Upstream + "/" + lease.Item.Repository
	err = r.watchTags(job, r.upstreams[lease.Item.Upstream], lease.Item)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil && !ofUpstream(err) {
		return err
	}
	if err != nil {
		r.tel.JobFailed(job, telemetry.JobTagWatch)
		r.tel.Logger().WarnContext(job, "a repository could not be watched, so its new tags are found later; larder tries again in an hour", "name", name, "err", telemetry.Scrub(err.Error()))
	}
	return lease.Watched(ctx, err == nil)
}

// ofUpstream tells the errors of an upstream from larder's own.
func ofUpstream(err error) bool { return errors.Is(err, ErrUpstream) || errors.Is(err, ErrNotFound) }

func (r *Registry) watchTags(ctx context.Context, from *source, item store.Item) error {
	tags, err := r.listTags(ctx, from, item)
	if err != nil {
		return err
	}
	check, err := r.store.NoteTags(ctx, item, tags, maxChecks)
	if err != nil {
		return err
	}
	failed, inRow := 0, 0
	for _, tag := range check {
		if err = r.checkTag(ctx, from, store.Item{Upstream: item.Upstream, Repository: item.Repository, Kind: store.KindManifest, Reference: tag}); err == nil {
			inRow = 0
			continue
		}
		if ctx.Err() != nil || !ofUpstream(err) {
			return err
		}
		failed++
		inRow++
		if _, limited := errors.AsType[*upstream.LimitedError](err); limited || inRow == maxFailures || failed == len(check) {
			return fmt.Errorf("%d of %d tags failed: %w", failed, len(check), err)
		}
		r.tel.Logger().WarnContext(ctx, "a tag could not be watched; larder tries again in an hour", "name", item.Upstream+"/"+item.Repository, "tag", tag, "err", telemetry.Scrub(err.Error()))
	}
	return nil
}

// listTags returns the tags of item's repository, but not those of signatures
// and the like, which follow the image they describe.
func (r *Registry) listTags(ctx context.Context, from *source, item store.Item) ([]string, error) {
	var tags []string
	next := upstream.FirstPage
	for pages := 0; next != ""; pages++ {
		if pages == maxPages || len(tags) > maxTags {
			r.tel.Logger().WarnContext(ctx, "a repository has more tags than larder watches; the age of the others counts from their first use",
				"name", item.Upstream+"/"+item.Repository, "watched", min(len(tags), maxTags))
			break
		}
		err := r.ask(ctx, from, func(ctx context.Context) error {
			page, following, err := from.Tags(ctx, item.Repository, next)
			if err != nil {
				return upstreamError(err)
			}
			next = following
			for _, tag := range page {
				if tagPattern.MatchString(tag) && !aboutPattern.MatchString(tag) {
					tags = append(tags, tag)
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("list the tags: %w", err)
		}
	}
	return tags[:min(len(tags), maxTags)], nil
}

// checkTag records what a tag points to now, without pulling it.
func (r *Registry) checkTag(ctx context.Context, from *source, item store.Item) error {
	lease, err := r.claim(ctx, item)
	if _, failed := errors.AsType[store.Failure](err); failed {
		// A client's request for it failed a moment ago.
		return nil
	}
	if err != nil {
		return err
	}
	var failure error
	err = r.hold(ctx, lease, func(ctx context.Context) error {
		digest := ""
		failure = r.ask(ctx, from, func(ctx context.Context) (err error) {
			if digest, err = from.Digest(ctx, item.Repository, item.Reference, manifestTypes); err != nil {
				return upstreamError(err)
			}
			return nil
		})
		if failure != nil && !errors.Is(failure, ErrNotFound) {
			// Not remembered: a client may still get it with GET.
			return lease.Release(ctx)
		}
		failure = nil
		if !digestPattern.MatchString(digest) {
			digest = ""
		}
		return lease.Sight(ctx, digest)
	})
	if errors.Is(err, store.ErrLeaseLost) {
		return nil
	}
	if err != nil {
		return err
	}
	return failure
}

// ask sends one short request of the watch, which waits for its turn like any
// fetch.
func (r *Registry) ask(ctx context.Context, from *source, request func(context.Context) error) error {
	return r.inTurn(ctx, from, func() error {
		ctx, cancel := context.WithTimeout(ctx, askTimeout)
		defer cancel()
		return request(ctx)
	})
}

// appraise decides about a manifest larder has just seen under item, a tag or a
// digest. If it is too young, Docker Hub may know that it was pushed earlier.
func (r *Registry) appraise(ctx context.Context, from *source, item store.Item, digest string) (j *judge, allowed bool, err error) {
	key := item.Key(digest)
	if j, err = r.judge(ctx, key, digest); err != nil {
		return nil, false, err
	}
	describes := !item.IsTag() || aboutPattern.MatchString(item.Reference)
	decision := j.manifest(digest, describes)
	_, known := j.seen[digest]
	if !known || !item.IsTag() || decision.Verdict != agegate.Refuse {
		return j, decision.Allowed(), nil
	}
	pushed, err := from.Pushed(ctx, item.Repository, item.Reference, digest)
	if err != nil {
		// Its clock runs from when larder saw it.
		r.tel.Logger().WarnContext(ctx, "Docker Hub did not say when a tag was pushed; larder asks again with the next check of the tag",
			"name", j.name, "tag", item.Reference, "err", telemetry.Scrub(err.Error()))
		return j, decision.Allowed(), nil
	}
	if pushed.IsZero() || !pushed.Before(decision.Released) {
		return j, decision.Allowed(), nil
	}
	if err := r.store.Sight(ctx, key, pushed); err != nil {
		return nil, false, err
	}
	if j, err = r.judge(ctx, key, digest); err != nil {
		return nil, false, err
	}
	return j, j.manifest(digest, describes).Allowed(), nil
}

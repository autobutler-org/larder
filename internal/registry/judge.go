package registry

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// judge decides about digests of one repository. A manifest is allowed by
// itself, or by an index that names it; a layer only by a manifest that names
// it; and a signature also by the image it describes.
type judge struct {
	policy *agegate.Policy
	name   string
	now    time.Time
	seen   map[string]store.Manifest
	// sighted says since when a digest is known by other means than its
	// manifest, which may not be in seen.
	sighted map[string]time.Time
	// parents are the manifests that name a digest.
	parents map[string][]store.Manifest
	decided map[string]agegate.Decision
}

func (r *Registry) judge(ctx context.Context, key store.Key, digests ...string) (*judge, error) {
	line, err := r.store.Lineage(ctx, key, digests...)
	if err != nil {
		return nil, err
	}
	j := &judge{
		policy: r.policy.Load(), name: key.Upstream + "/" + key.Repository, now: line.Now, sighted: line.Sighted,
		seen: map[string]store.Manifest{}, parents: map[string][]store.Manifest{}, decided: map[string]agegate.Decision{},
	}
	for _, m := range line.Seen {
		j.seen[m.Digest] = m
		for _, child := range m.Children {
			j.parents[child] = append(j.parents[child], m)
		}
	}
	return j, nil
}

// own is the decision about a digest by itself.
func (j *judge) own(digest string) agegate.Decision {
	released := j.seen[digest].FirstSeen
	if at := j.sighted[digest]; !at.IsZero() && (released.IsZero() || at.Before(released)) {
		released = at
	}
	return j.policy.Decide(j.now, agegate.Item{Protocol: agegate.OCI, Name: j.name, Version: digest, Released: released})
}

// blob decides about a layer or a config.
func (j *judge) blob(digest string) agegate.Decision {
	from := make([]agegate.Decision, 0, len(j.parents[digest]))
	for _, parent := range j.parents[digest] {
		from = append(from, j.lender(parent.Digest))
	}
	return combine(j.own(digest), from)
}

// manifest decides about a manifest. describes says whether it may be served
// because of the image it describes.
func (j *judge) manifest(digest string, describes bool) agegate.Decision {
	var from []agegate.Decision
	for _, parent := range j.parents[digest] {
		// A signature names no manifests. One that does is up to something.
		if parent.Subject == "" {
			from = append(from, j.lender(parent.Digest))
		}
	}
	if subject := j.seen[digest].Subject; describes && subject != "" {
		from = append(from, j.lender(subject))
	}
	return combine(j.own(digest), from)
}

// lender is the decision about a manifest that others may follow.
func (j *judge) lender(digest string) agegate.Decision {
	if d, ok := j.decided[digest]; ok {
		return d
	}
	// What is found on the way back here, in a circle, has nothing to lend.
	j.decided[digest] = agegate.Decision{Verdict: agegate.Refuse}
	j.decided[digest] = j.manifest(digest, true)
	return j.decided[digest]
}

// combine applies what others decided to an item's own decision. An entry of
// the exceptions file for the item itself is final. Otherwise one that is
// allowed is enough, then a denied one refuses, also what is old by itself:
// the parts of a denied image are denied unless another image has them.
func combine(own agegate.Decision, from []agegate.Decision) agegate.Decision {
	if own.Verdict == agegate.Reject || own.Verdict == agegate.Exception {
		return own
	}
	first := func(want agegate.Verdict) (agegate.Decision, bool) {
		i := slices.IndexFunc(from, func(d agegate.Decision) bool { return d.Verdict == want })
		if i < 0 {
			return agegate.Decision{}, false
		}
		return from[i], true
	}
	denied, isDenied := first(agegate.Reject)
	if own.Verdict == agegate.Accept && !isDenied {
		return own
	}
	for _, verdict := range []agegate.Verdict{agegate.Accept, agegate.Exception} {
		if d, ok := first(verdict); ok {
			return d
		}
	}
	if isDenied {
		return denied
	}
	// Whichever is available first says when to come back.
	for _, d := range from {
		if !d.Released.IsZero() && (own.Released.IsZero() || d.Released.Before(own.Released)) {
			own = d
		}
	}
	return own
}

// settle counts and logs the decision about a digest or the version of a package or module, and returns an error if
// it may not be served.
func (r *Registry) settle(ctx context.Context, name, version string, d agegate.Decision) error {
	r.tel.AgeGateDecision(ctx, d.Protocol, string(d.Verdict), d.Mode)
	if d.Verdict == agegate.Accept {
		return nil
	}
	what, since := "digest", "first_seen"
	if d.Protocol != agegate.OCI {
		what, since = "version", "published"
	}
	attrs := []slog.Attr{
		slog.String("decision", string(d.Verdict)), slog.String("mode", d.Mode), slog.Bool("served", d.Allowed()),
		slog.String("name", name), slog.String(what, version), slog.String("caller", telemetry.Describe(ctx).Caller),
	}
	if d.Version != version {
		attrs = append(attrs, slog.String("decided_by", d.Version))
	}
	if d.Reason != "" {
		attrs = append(attrs, slog.String("reason", d.Reason))
	}
	if d.Verdict == agegate.Exception {
		attrs = append(attrs, slog.String("approved_by", d.ApprovedBy), slog.Time("expires", d.Expires))
	}
	if d.Verdict == agegate.Refuse && !d.Released.IsZero() {
		attrs = append(attrs, slog.Time(since, d.Released), slog.Time("available", d.Available()))
	}
	r.tel.Logger().LogAttrs(ctx, slog.LevelInfo, "age gate", attrs...)
	if d.Allowed() {
		return nil
	}
	return &agegate.RefusedError{Decision: d}
}

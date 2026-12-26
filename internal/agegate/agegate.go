// Package agegate decides whether a release is old enough to be served. The
// decision is a pure function of the rules, the time and the release, so
// every server with the same rules decides the same. The package also reads
// the exceptions file. It knows nothing about where release times come from,
// stores nothing, and never looks at a clock.
package agegate

import (
	"cmp"
	"slices"
	"strconv"
	"time"

	"github.com/autobutler-org/larder/internal/config"
)

// The protocols. Their values are metric labels.
const (
	// OCI is for container images. A version of one is a digest.
	OCI = "oci"
	// Go is for Go modules, named by their path.
	Go = "go"
	// NPM is for packages of an npm registry.
	NPM = "npm"
	Pub = "pub"
)

// Modes, as the configuration names them.
const (
	Enforce = config.Enforce
	Observe = config.Observe
)

// Verdict is what the rules say. Its values are metric labels.
type Verdict string

// Verdicts.
const (
	// Accept is for a release that is old enough or from a trusted name.
	Accept Verdict = "allow"
	// Exception is for one the exceptions file allows.
	Exception Verdict = "exception"
	// Refuse is for one that is too young, or whose release time is unknown.
	Refuse Verdict = "refuse"
	// Reject is for one the exceptions file denies.
	Reject Verdict = "deny"
)

// Policy is a set of rules. It must not be changed once in use.
type Policy struct {
	Mode   string
	MinAge time.Duration
	// Trusted lists names and prefixes of images that need no age.
	Trusted    []string
	Exceptions Exceptions
}

// Item is one release.
type Item struct {
	Protocol, Name, Version string
	// Released is zero when nothing trustworthy says when that was.
	Released time.Time
	// Confirmed is when the upstream last said that the release exists, or
	// zero if that does not matter. Only the age it had then counts: it may
	// have been withdrawn since.
	Confirmed time.Time
}

// Decision is the answer for one item.
type Decision struct {
	Item
	Verdict Verdict
	Mode    string
	MinAge  time.Duration
	// Reason, ApprovedBy and Expires come from the entry of the exceptions
	// file that decided, if one did.
	Reason, ApprovedBy string
	Expires            time.Time
	// Unconfirmed means that the item is refused only because the upstream has
	// not confirmed it since it became old enough.
	Unconfirmed bool
}

// Decide applies the rules to an item.
func (p Policy) Decide(now time.Time, item Item) Decision {
	d := Decision{Item: item, Verdict: Refuse, Mode: p.Mode, MinAge: p.MinAge}
	for _, e := range p.Exceptions.Deny {
		if e.Protocol == item.Protocol && e.Name == item.Name && (e.Version == "*" || cmp.Or(e.Digest, e.Version) == item.Version) {
			d.Verdict, d.Reason = Reject, e.Reason
			return d
		}
	}
	for _, e := range p.Exceptions.Allow {
		if e.Protocol == item.Protocol && e.Name == item.Name && cmp.Or(e.Digest, e.Version) == item.Version && now.Before(e.Expires) {
			d.Verdict, d.Reason, d.ApprovedBy, d.Expires = Exception, e.Reason, e.ApprovedBy, e.Expires
			return d
		}
	}
	oldEnough := !item.Released.IsZero() && now.Sub(item.Released) >= p.MinAge
	d.Unconfirmed = oldEnough && !item.Confirmed.IsZero() && item.Confirmed.Sub(item.Released) < p.MinAge
	if item.Protocol == OCI && config.Covers(p.Trusted, item.Name) || oldEnough && !d.Unconfirmed {
		d.Verdict = Accept
	}
	return d
}

// Allowed reports whether the item may be served. In observe mode a refusal
// is only reported. A deny entry holds in both modes.
func (d Decision) Allowed() bool {
	return slices.Contains([]Verdict{Accept, Exception}, d.Verdict) || d.Verdict == Refuse && d.Mode == Observe
}

// Available is when the item becomes old enough, or zero if that is unknown.
func (d Decision) Available() time.Time {
	if d.Released.IsZero() {
		return time.Time{}
	}
	return d.Released.Add(d.MinAge)
}

// Message tells a client why the item is not served and what to do.
func (d Decision) Message() string {
	what := "larder: " + d.Protocol + " " + d.Name + " " + d.Version
	const urgent = " For an urgent fix, add it to the exceptions file."
	switch {
	case d.Verdict == Reject:
		return what + " is denied by the exceptions file: " + d.Reason
	case d.Released.IsZero() && d.Protocol == Go:
		return what + " is new to larder, which serves it once the Go index shows that it is old enough (minimum age " + age(d.MinAge) +
			"). Try again in a few minutes." + urgent
	case d.Released.IsZero() && d.Protocol != OCI:
		return what + " is refused: the registry gives no time it was published." + urgent
	case d.Released.IsZero():
		return what + " has no known release: larder has not seen an allowed manifest that names it, or cannot trust its record. Pull the image by its tag or by the digest of its manifest." + urgent
	}
	released := " was first seen "
	if d.Protocol != OCI {
		released = " was published "
	}
	if d.Unconfirmed {
		return what + released + d.Released.UTC().Format(time.RFC3339) + ", but the registry has not confirmed it since it became old enough (minimum age " +
			age(d.MinAge) + "). Try again when the registry answers." + urgent
	}
	return what + released + d.Released.UTC().Format(time.RFC3339) + " and is available after " +
		d.Available().UTC().Format(time.RFC3339) + " (minimum age " + age(d.MinAge) + ")." + urgent
}

func age(d time.Duration) string {
	const day = 24 * time.Hour
	if d%day == 0 {
		return strconv.Itoa(int(d/day)) + "d"
	}
	return d.String()
}

// RefusedError is returned for an item that may not be served.
type RefusedError struct{ Decision }

func (e *RefusedError) Error() string { return e.Message() }

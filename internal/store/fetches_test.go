package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLeaseThatRanOut(t *testing.T) {
	s, bucket := newStore(t)
	key := keyFor("r", "x")
	item := Item{Upstream: key.Upstream, Repository: key.Repository, Kind: key.Kind, Reference: key.Digest}
	claim := func() *Lease {
		t.Helper()
		lease, err := s.Claim(t.Context(), item)
		if err != nil {
			t.Fatal(err)
		}
		return lease
	}
	expire := func() {
		t.Helper()
		if _, err := s.pool.Exec(t.Context(), "UPDATE fetches SET until = clock_timestamp()"); err != nil {
			t.Fatal(err)
		}
	}
	old := claim()
	if _, err := s.Claim(t.Context(), item); !errors.Is(err, ErrBusy) {
		t.Errorf("a second claim gave %v, want ErrBusy", err)
	}
	if err := old.Renew(t.Context()); err != nil {
		t.Errorf("renew: %v", err)
	}
	expire()
	// attempts are all the ways the old holder could still act.
	attempts := func(when string) {
		t.Helper()
		for name, err := range map[string]error{
			"renew":   old.Renew(t.Context()),
			"save":    old.Save(t.Context(), key.Digest, "", 1, strings.NewReader("x")),
			"fail":    old.Fail(t.Context(), FailureOther, time.Minute),
			"confirm": old.Confirm(t.Context(), key.Digest),
			"release": old.Release(t.Context()),
		} {
			if !errors.Is(err, ErrLeaseLost) {
				t.Errorf("%s: %s gave %v, want ErrLeaseLost", when, name, err)
			}
		}
		if stored := bucket.Objects(t); len(stored) != 0 || rows(t, s.pool) != 0 {
			t.Errorf("%s: objects %v and %d rows, want none", when, stored, rows(t, s.pool))
		}
	}
	attempts("nobody else has it")
	current := claim()
	attempts("another server has it")
	if err := current.Save(t.Context(), key.Digest, "", 1, strings.NewReader("x")); err != nil {
		t.Errorf("the new holder: %v", err)
	}
	if err := current.Release(t.Context()); !errors.Is(err, ErrLeaseLost) {
		t.Errorf("the lease did not end with the save: %v", err)
	}
}

func TestTagHistory(t *testing.T) {
	s, _ := newStore(t)
	one, two := keyFor("r", "one"), keyFor("r", "two")
	tag := Item{Upstream: one.Upstream, Repository: "r", Kind: KindManifest, Reference: "latest"}
	expect := func(when string, asked bool, want ...string) {
		t.Helper()
		history, age, err := s.Tag(t.Context(), tag)
		if err != nil || !slices.Equal(history, want) || (age < time.Hour) != asked {
			t.Errorf("%s: %v asked for %s ago, %v; want %v", when, history, age, err, want)
		}
	}
	claim := func() *Lease {
		t.Helper()
		lease, err := s.Claim(t.Context(), tag)
		if err != nil {
			t.Fatal(err)
		}
		return lease
	}
	expect("never asked for", false)
	if err := claim().Confirm(t.Context(), one.Digest); err != nil {
		t.Fatal(err)
	}
	expect("confirmed without a copy", true, one.Digest)
	if err := claim().Save(t.Context(), two.Digest, "", 3, strings.NewReader("two")); err != nil {
		t.Fatal(err)
	}
	expect("moved", true, two.Digest, one.Digest)
	if err := claim().Confirm(t.Context(), one.Digest); err != nil {
		t.Fatal(err)
	}
	expect("moved back", true, one.Digest, two.Digest)
	if err := claim().Fail(t.Context(), FailureNotFound, 0); err != nil {
		t.Fatal(err)
	}
	expect("removed", false, one.Digest, two.Digest)
}

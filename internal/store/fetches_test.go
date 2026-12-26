package store

import (
	"errors"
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

func TestTagRowCannotBeChanged(t *testing.T) {
	s, _ := newStore(t)
	one, two := keyFor("r", "one"), keyFor("r", "two")
	tag := Item{Upstream: one.Upstream, Repository: "r", Kind: one.Kind, Reference: "latest"}
	if err := put(t, t.Context(), s, two, "", 3, strings.NewReader("two")); err != nil {
		t.Fatal(err)
	}
	lease, err := s.Claim(t.Context(), tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Save(t.Context(), one.Digest, "", 3, strings.NewReader("one")); err != nil {
		t.Fatal(err)
	}
	content, err := s.Find(t.Context(), tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := content.Close(); err != nil || content.Digest != one.Digest || content.Age <= 0 {
		t.Errorf("found %s of age %s, %v", content.Digest, content.Age, err)
	}
	for _, change := range []string{"digest = '" + two.Digest + "'", "tag = 'stable'", "repository = 'other'"} {
		if _, err := s.pool.Exec(t.Context(), "UPDATE tags SET "+change); err != nil {
			t.Fatal(err)
		}
		changed := tag
		if strings.HasPrefix(change, "tag") {
			changed.Reference = "stable"
		} else if strings.HasPrefix(change, "repository") {
			changed.Repository = "other"
		}
		if _, err := s.Find(t.Context(), changed); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s gave %v, want ErrDamaged", change, err)
		}
		if _, err := s.pool.Exec(t.Context(), "UPDATE tags SET digest = $1, tag = 'latest', repository = 'r'", one.Digest); err != nil {
			t.Fatal(err)
		}
	}
}

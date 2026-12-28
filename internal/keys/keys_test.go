package keys

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func generate(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root.key")
	if err := Generate(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T, recovery string, files ...string) *Root {
	t.Helper()
	root, err := Load(files, recovery)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestGenerate(t *testing.T) {
	path := generate(t)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v; want 0600", info.Mode(), err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := Generate(path); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("a second key gave %v, want it refused", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("the first key was overwritten")
	}
}

func TestLoadSaysHowToMakeAKey(t *testing.T) {
	classic, err := age.GenerateX25519Identity() //nolint:staticcheck // the kind larder must refuse
	if err != nil {
		t.Fatal(err)
	}
	write := func(text string) string {
		path := filepath.Join(t.TempDir(), "key")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	one, _ := os.ReadFile(generate(t))
	two, _ := os.ReadFile(generate(t))
	for name, path := range map[string]string{
		"missing":          filepath.Join(t.TempDir(), "none"),
		"empty":            write(""),
		"not post-quantum": write(classic.String()),
		"two keys":         write(string(one) + string(two)),
		"garbage":          write("AGE-SECRET-KEY-PQ-1HUNTER2"),
	} {
		_, err := Load([]string{path}, "")
		if err == nil || !strings.Contains(err.Error(), "larder key generate --out "+path) {
			t.Errorf("%s: %v, want the command that creates a key", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "HUNTER2") || strings.Contains(err.Error(), classic.String())) {
			t.Errorf("%s: the error holds the key", name)
		}
	}
}

func TestDataKeysOpenWithRootAndRecovery(t *testing.T) {
	recovery, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	first, second := generate(t), generate(t)
	wrapped, err := load(t, recovery.Recipient().String(), first).NewDataKey(1)
	if err != nil {
		t.Fatal(err)
	}
	want, err := load(t, "", first).DataKey(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	// While the root key changes, a server has both.
	if got, err := load(t, "", second, first).DataKey(wrapped); err != nil || got.String() != want.String() {
		t.Errorf("with two root keys: %v", err)
	}
	if _, err := load(t, "", second).DataKey(wrapped); err == nil {
		t.Error("another root key opened it")
	}
	// The recovery key's own server would have to trust what anyone can write.
	path := filepath.Join(t.TempDir(), "recovery.key")
	if err := os.WriteFile(path, []byte(recovery.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(t, "", path).DataKey(wrapped); err == nil || !strings.Contains(err.Error(), "recovery key cannot stand in") {
		t.Errorf("a recovery key as the root key: %v", err)
	}
	// Unless an operator says so, to move everything to a new root key.
	with, err := load(t, "", second).WithRecovery(path)
	if err != nil {
		t.Fatal(err)
	}
	moved, _, err := with.Rewrap(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := load(t, "", second).DataKey(moved); err != nil || got.String() != want.String() {
		t.Errorf("moved to the second root key: %v", err)
	}
	if _, err := load(t, "", first).DataKey(moved); err == nil {
		t.Error("the first root key still opens it")
	}
	// The stock format: the private half alone opens it, with any age tool.
	r, err := age.Decrypt(bytes.NewReader(wrapped.Sealed), recovery)
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := age.ParseIdentities(bytes.NewReader(text)); err != nil || len(ids) != 1 {
		t.Errorf("the recovery key gave %d identities, %v", len(ids), err)
	}
}

// Each secret is signed with what it is for and its ID, so a row moved to
// another place in the database is refused.
func TestSecretsAreBoundToTheirPlace(t *testing.T) {
	root := load(t, "", generate(t))
	wrapped, err := root.wrap("something else", 1, "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.DataKey(wrapped); err == nil {
		t.Error("another secret was taken for a data key")
	}
	good, err := root.NewDataKey(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.DataKey(good); err != nil {
		t.Error(err)
	}
	good.ID = 2
	if _, err := root.DataKey(good); err == nil {
		t.Error("a data key was taken for another one")
	}
}

// Moving to a new root key wraps every secret again, also one whose recovery
// key is still right. A start of a server does so only for a stale one.
func TestRewrapAlwaysMovesToTheFirstRootKey(t *testing.T) {
	recovery, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	public, before, after := recovery.Recipient().String(), generate(t), generate(t)
	for name, tt := range map[string]struct {
		was, now string
		stale    bool
	}{"no recovery key": {"", "", false}, "the same": {public, public, false}, "added": {"", public, true}, "removed": {public, "", true}} {
		root, both := load(t, tt.was, before), load(t, tt.now, after, before)
		data, err1 := root.NewDataKey(1)
		token, err2 := root.NewTokenKey(1)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		data, staleData, err1 := both.Rewrap(data)
		token, staleToken, err2 := both.RewrapTokenKey(token)
		if err1 != nil || err2 != nil || staleData != tt.stale || staleToken != tt.stale {
			t.Errorf("%s: stale %v and %v, want %v; %v, %v", name, staleData, staleToken, tt.stale, err1, err2)
		}
		alone := load(t, "", after)
		if _, err := alone.DataKey(data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := alone.TokenKey(token); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An opened key stays in memory, but only for exactly the row it came from.
func TestOpenedKeysAreKept(t *testing.T) {
	root := load(t, "", generate(t))
	wrapped, err := root.NewDataKey(1)
	if err != nil {
		t.Fatal(err)
	}
	first, err := root.DataKey(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := root.DataKey(wrapped); err != nil || again != first {
		t.Errorf("the key was opened twice, %v", err)
	}
	for name, change := range map[string]func(*Wrapped){
		"another ID":  func(w *Wrapped) { w.ID = 2 },
		"another MAC": func(w *Wrapped) { w.MAC = append(bytes.Clone(w.MAC[1:]), 0) },
		"another age file": func(w *Wrapped) {
			w.Sealed = append(bytes.Clone(w.Sealed), 0)
		},
	} {
		changed := wrapped
		change(&changed)
		if _, err := root.DataKey(changed); err == nil {
			t.Errorf("%s was accepted once the key was open", name)
		}
	}
	if _, err := root.TokenKey(wrapped); err == nil {
		t.Error("a data key was taken for a token key once it was open")
	}
}

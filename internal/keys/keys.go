// Package keys handles larder's root key and what it protects. The root key is
// an age post-quantum identity in a file the platform gives every server.
// Secrets in the database, such as the data keys objects are encrypted to, are
// age files encrypted to it, and optionally to an offline recovery key.
//
// Anyone can encrypt to a public key, so each wrapped secret also carries an
// HMAC under a key derived from the root key's private half, and is refused
// without a valid one. Data keys sign the rows of what they encrypt likewise.
//
// The package puts together age, HKDF and HMAC and has no cryptography of its
// own. It does not touch the database.
package keys

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"filippo.io/age"
)

const (
	keyFileComment = "# larder root key. Keep a copy outside larder: without it, nothing larder stored can be read.\n"
	dataKeyPurpose = "larder data key"
	// tokenKeyPurpose marks a key that signs tokens.
	tokenKeyPurpose = "larder token key"
	// tokenKeySize is the bytes of such a key, for HMAC-SHA256.
	tokenKeySize = 32
	// recoveryMark goes before the recovery key in a secret encrypted to one.
	recoveryMark = "recovery key "

	// What a derived key signs.
	signsWrapped = "larder wrapped secrets v1"
	signsRows    = "larder object rows v1"
	signsBackup  = "larder snapshots v1"
)

// Generate writes a new root key to path. It never overwrites a file.
func Generate(path string) (err error) {
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		return fmt.Errorf("generate a key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists, and larder does not overwrite keys; choose another --out", path)
	}
	if err != nil {
		return fmt.Errorf("create the key file: %w", err)
	}
	_, err = f.WriteString(keyFileComment + key.String() + "\n")
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("write the key file: %w", errors.Join(err, os.Remove(path)))
	}
	return nil
}

// Root is a loaded root key.
type Root struct {
	identities []age.Identity
	// signers has the derived key of each identity. The first one signs.
	signers    [][]byte
	recipients []age.Recipient
	// recovery is the recovery key among the recipients, or empty.
	recovery string
	// names and snapshots have one entry for each root key as well.
	names     []string
	snapshots [][]byte
	// unsigned accepts secrets that no root key here signed.
	unsigned bool
	// opened has the secrets that were opened, by openedAs. The same wrapped
	// secret always opens to the same one. Rows come from larder alone, or they
	// do not open, so there are only as many as there were keys.
	opened *sync.Map
}

// openedAs is all that decides whether and how a secret opens.
type openedAs struct {
	purpose     string
	id          int64
	sealed, mac string
}

// once returns what open returned for this secret before, or calls it. A
// failure is not kept.
func once[T any](r *Root, purpose string, wrapped Wrapped, open func() (T, error)) (T, error) {
	as := openedAs{purpose, wrapped.ID, string(wrapped.Sealed), string(wrapped.MAC)}
	if known, ok := r.opened.Load(as); ok {
		if key, ok := known.(T); ok {
			return key, nil
		}
	}
	key, err := open()
	if err != nil {
		return key, err
	}
	r.opened.Store(as, key)
	return key, nil
}

// Load reads the root keys in files. All of them open secrets, and the first
// one wraps new ones. recovery is a public key that can open them too, or
// empty.
func Load(files []string, recovery string) (*Root, error) {
	root := &Root{recovery: recovery, opened: new(sync.Map)}
	for _, path := range files {
		key, err := readKey(path)
		if err != nil {
			return nil, fmt.Errorf("encryption.root_key_files: %w\nIf there is no root key yet, create one with: larder key generate --out %s", err, path)
		}
		signer, err1 := derive(key, signsWrapped)
		snapshot, err2 := derive(key, signsBackup)
		if err := errors.Join(err1, err2); err != nil {
			return nil, err
		}
		name := sha256.Sum256([]byte(key.Recipient().String()))
		root.names, root.snapshots = append(root.names, hex.EncodeToString(name[:])), append(root.snapshots, snapshot)
		root.identities, root.signers = append(root.identities, key), append(root.signers, signer)
		if len(root.recipients) == 0 {
			root.recipients = append(root.recipients, key.Recipient())
		}
	}
	if recovery != "" {
		recipient, err := age.ParseHybridRecipient(recovery)
		if err != nil {
			return nil, errors.New("encryption.recovery_recipient is not a post-quantum age public key, which starts with age1pq1")
		}
		root.recipients = append(root.recipients, recipient)
	}
	return root, nil
}

// WithRecovery returns a copy of r that also opens what is encrypted to the
// recovery key in the file at path. That key cannot check who wrote a secret,
// so the copy takes every secret it can open for larder's. Use it only for the
// commands an operator runs because the root key is lost.
func (r *Root) WithRecovery(path string) (*Root, error) {
	key, err := readKey(path)
	if err != nil {
		return nil, fmt.Errorf("the recovery key: %w", err)
	}
	with := *r
	with.identities, with.unsigned = append(slices.Clone(r.identities), key), true
	with.opened = new(sync.Map)
	return &with, nil
}

// Names identifies the root keys by a hash of their public halves, in order.
// They are not secret.
func (r *Root) Names() []string { return r.names }

// Seal returns a writer that encrypts to the first root key and to the recovery
// key. The caller closes it.
func (r *Root) Seal(w io.Writer) (io.WriteCloser, error) { return age.Encrypt(w, r.recipients...) }

// Unseal decrypts what Seal wrote. Its end is checked only by reading up to it.
func (r *Root) Unseal(sealed io.Reader) (io.Reader, error) {
	plain, err := age.Decrypt(sealed, r.identities...)
	if err != nil {
		return nil, fmt.Errorf("no key given opens it: %w", err)
	}
	return plain, nil
}

// SnapshotMAC returns an HMAC for the contents of a snapshot, under the first
// root key.
func (r *Root) SnapshotMAC() hash.Hash { return hmac.New(sha256.New, r.snapshots[0]) }

// SnapshotCheck returns a writer for the contents of a snapshot, and a function
// that says whether mac is the HMAC of them under any root key. Anyone can
// encrypt to a public key, so nothing else shows that larder wrote it. With
// WithRecovery it is always true.
func (r *Root) SnapshotCheck() (io.Writer, func(mac []byte) bool) {
	var writers []io.Writer
	var sums []hash.Hash
	for _, key := range r.snapshots {
		h := hmac.New(sha256.New, key)
		writers, sums = append(writers, h), append(sums, h)
	}
	return io.MultiWriter(writers...), func(mac []byte) bool {
		return r.unsigned || slices.ContainsFunc(sums, func(h hash.Hash) bool { return hmac.Equal(mac, h.Sum(nil)) })
	}
}

func readKey(path string) (*age.HybridIdentity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// The parser's own error can repeat the key.
	if ids, err := age.ParseIdentities(bytes.NewReader(raw)); err == nil && len(ids) == 1 {
		if key, ok := ids[0].(*age.HybridIdentity); ok {
			return key, nil
		}
	}
	return nil, fmt.Errorf("%s must hold one post-quantum age key, which starts with AGE-SECRET-KEY-PQ-1", path)
}

// derive returns the key for one use that only the holder of key's private half
// can compute.
func derive(key *age.HybridIdentity, use string) ([]byte, error) {
	derived, err := hkdf.Key(sha256.New, []byte(key.String()), nil, use, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive a key: %w", err)
	}
	return derived, nil
}

// sign returns the HMAC of fields. Each goes with its length, so no two lists
// give the same bytes.
func sign(key []byte, fields ...string) []byte {
	h := hmac.New(sha256.New, key)
	for _, field := range fields {
		_ = binary.Write(h, binary.BigEndian, uint64(len(field)))
		_, _ = io.WriteString(h, field)
	}
	return h.Sum(nil)
}

// Wrapped is a secret as it is stored: an age file, and an HMAC of it, its
// purpose and its ID.
type Wrapped struct {
	ID          int64
	Sealed, MAC []byte
}

// DataKey encrypts objects and signs what the database says about them.
type DataKey struct {
	*age.HybridIdentity
	signer []byte
}

// Sign returns an HMAC of fields, the first of which should say what they are.
func (k *DataKey) Sign(fields ...string) []byte { return sign(k.signer, fields...) }

// Signed reports whether mac is k's HMAC of fields.
func (k *DataKey) Signed(mac []byte, fields ...string) bool {
	return hmac.Equal(mac, sign(k.signer, fields...))
}

// NewDataKey returns a new data key to store under id.
func (r *Root) NewDataKey(id int64) (Wrapped, error) {
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		return Wrapped{}, fmt.Errorf("generate a data key: %w", err)
	}
	return r.wrap(dataKeyPurpose, id, key.String())
}

// DataKey opens a wrapped data key, and keeps it open.
func (r *Root) DataKey(wrapped Wrapped) (*DataKey, error) {
	return once(r, dataKeyPurpose, wrapped, func() (*DataKey, error) { return r.openDataKey(wrapped) })
}

func (r *Root) openDataKey(wrapped Wrapped) (*DataKey, error) {
	text, _, err := r.unwrap(dataKeyPurpose, wrapped)
	if err != nil {
		return nil, err
	}
	key, err := age.ParseHybridIdentity(text)
	if err != nil {
		return nil, errors.New("a data key is not a post-quantum age key")
	}
	signer, err := derive(key, signsRows)
	if err != nil {
		return nil, err
	}
	return &DataKey{key, signer}, nil
}

// Rewrap wraps a data key again, to the recipients of today. stale reports
// whether the recovery key it was encrypted to, if any, is not today's.
func (r *Root) Rewrap(wrapped Wrapped) (_ Wrapped, stale bool, err error) {
	if _, err := r.DataKey(wrapped); err != nil {
		return Wrapped{}, false, err
	}
	return r.rewrap(dataKeyPurpose, wrapped)
}

func (r *Root) rewrap(purpose string, wrapped Wrapped) (_ Wrapped, stale bool, err error) {
	text, recovery, err := r.unwrap(purpose, wrapped)
	if err != nil {
		return Wrapped{}, false, err
	}
	again, err := r.wrap(purpose, wrapped.ID, text)
	return again, recovery != r.recovery, err
}

// NewTokenKey returns a new key that signs tokens, to store under id.
func (r *Root) NewTokenKey(id int64) (Wrapped, error) {
	key := make([]byte, tokenKeySize)
	if _, err := rand.Read(key); err != nil {
		return Wrapped{}, fmt.Errorf("generate a token key: %w", err)
	}
	return r.wrap(tokenKeyPurpose, id, base64.StdEncoding.EncodeToString(key))
}

// TokenKey opens a wrapped token key, and keeps it open. The caller must not
// change it.
func (r *Root) TokenKey(wrapped Wrapped) ([]byte, error) {
	return once(r, tokenKeyPurpose, wrapped, func() ([]byte, error) { return r.openTokenKey(wrapped) })
}

func (r *Root) openTokenKey(wrapped Wrapped) ([]byte, error) {
	text, _, err := r.unwrap(tokenKeyPurpose, wrapped)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(key) != tokenKeySize {
		return nil, errors.New("a token key in the database is not a key")
	}
	return key, nil
}

// RewrapTokenKey is Rewrap for a token key.
func (r *Root) RewrapTokenKey(wrapped Wrapped) (_ Wrapped, stale bool, err error) {
	if _, err := r.TokenKey(wrapped); err != nil {
		return Wrapped{}, false, err
	}
	return r.rewrap(tokenKeyPurpose, wrapped)
}

// wrap encrypts one line of text and signs the result. The purpose goes first,
// and then the recovery key it is encrypted to: an age file does not say, and
// nothing outside it can be believed. Both are comments, which the age tool
// skips, so an unwrapped data key works as an identity file.
func (r *Root) wrap(purpose string, id int64, text string) (Wrapped, error) {
	notes := "# " + purpose + "\n"
	if r.recovery != "" {
		notes += "# " + recoveryMark + r.recovery + "\n"
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r.recipients...)
	if err == nil {
		_, err = io.WriteString(w, notes+text+"\n")
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		return Wrapped{}, fmt.Errorf("wrap the %s: %w", purpose, err)
	}
	return Wrapped{id, out.Bytes(), signWrapped(r.signers[0], purpose, id, out.Bytes())}, nil
}

func signWrapped(key []byte, purpose string, id int64, sealed []byte) []byte {
	return sign(key, purpose, strconv.FormatInt(id, 10), string(sealed))
}

// unwrap returns what wrap was given, and the recovery key it encrypted it to.
func (r *Root) unwrap(purpose string, wrapped Wrapped) (text, recovery string, err error) {
	// Before decrypting, so a secret someone else encrypted is never used.
	if !r.unsigned && !slices.ContainsFunc(r.signers, func(key []byte) bool {
		return hmac.Equal(wrapped.MAC, signWrapped(key, purpose, wrapped.ID, wrapped.Sealed))
	}) {
		return "", "", fmt.Errorf("the %s in the database was not written with this root key. A recovery key cannot stand in for the root key here: "+
			"move to a new root key with larder key rotate-root --recovery-key", purpose)
	}
	plain, err := age.Decrypt(bytes.NewReader(wrapped.Sealed), r.identities...)
	if err != nil {
		return "", "", fmt.Errorf("the root key does not open the %s in the database: %w", purpose, err)
	}
	raw, err := io.ReadAll(plain)
	if err != nil {
		return "", "", fmt.Errorf("the %s in the database is damaged: %w", purpose, err)
	}
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if note, ok := strings.CutPrefix(line, "# "); !ok {
			text = line
		} else if key, ok := strings.CutPrefix(note, recoveryMark); ok {
			recovery = key
		}
	}
	return text, recovery, nil
}

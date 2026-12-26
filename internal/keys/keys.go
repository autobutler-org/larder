// Package keys handles larder's root key and what it protects. The root key is
// an age post-quantum identity in a file the platform gives every server.
// Secrets in the database, such as the data keys objects are encrypted to, are
// age files encrypted to it, and optionally to an offline recovery key.
//
// The public half of the root key is a secret as well: someone who can write
// to the database and has it could plant a data key they know. Nothing here
// prints or stores it.
//
// The package has no cryptography of its own, and does not touch the database.
package keys

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

const (
	keyFileComment = "# larder root key. Keep a copy outside larder: without it, nothing larder stored can be read.\n"
	dataKeyPurpose = "larder data key"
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
	recipients []age.Recipient
}

// Load reads the root keys in files. All of them open secrets, and the first
// one wraps new ones. recovery is a public key that can open them too, or
// empty.
func Load(files []string, recovery string) (*Root, error) {
	root := &Root{}
	for _, path := range files {
		key, err := readKey(path)
		if err != nil {
			return nil, fmt.Errorf("encryption.root_key_files: %w\nIf there is no root key yet, create one with: larder key generate --out %s", err, path)
		}
		root.identities = append(root.identities, key)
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

// NewDataKey returns a new data key, wrapped for storage.
func (r *Root) NewDataKey() (wrapped []byte, err error) {
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, fmt.Errorf("generate a data key: %w", err)
	}
	return r.wrap(dataKeyPurpose, key.String())
}

// DataKey opens a wrapped data key.
func (r *Root) DataKey(wrapped []byte) (*age.HybridIdentity, error) {
	text, err := r.unwrap(dataKeyPurpose, wrapped)
	if err != nil {
		return nil, err
	}
	key, err := age.ParseHybridIdentity(text)
	if err != nil {
		return nil, errors.New("a data key is not a post-quantum age key")
	}
	return key, nil
}

// Rewrap wraps a data key again, to the recipients of today.
func (r *Root) Rewrap(wrapped []byte) ([]byte, error) {
	key, err := r.DataKey(wrapped)
	if err != nil {
		return nil, err
	}
	return r.wrap(dataKeyPurpose, key.String())
}

// wrap encrypts one line of text. The purpose goes first as a comment, which
// the age tool skips, so an unwrapped data key works as an identity file.
func (r *Root) wrap(purpose, text string) ([]byte, error) {
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r.recipients...)
	if err == nil {
		_, err = io.WriteString(w, "# "+purpose+"\n"+text+"\n")
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("wrap the %s: %w", purpose, err)
	}
	return out.Bytes(), nil
}

func (r *Root) unwrap(purpose string, wrapped []byte) (string, error) {
	plain, err := age.Decrypt(bytes.NewReader(wrapped), r.identities...)
	if err != nil {
		return "", fmt.Errorf("the root key does not open the %s in the database: %w", purpose, err)
	}
	raw, err := io.ReadAll(plain)
	if err != nil {
		return "", fmt.Errorf("the %s in the database is damaged: %w", purpose, err)
	}
	text, ok := strings.CutPrefix(string(raw), "# "+purpose+"\n")
	if !ok {
		return "", fmt.Errorf("a secret in the database is not a %s, though it is stored as one", purpose)
	}
	return strings.TrimSpace(text), nil
}

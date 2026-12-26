// Package auth decides who a request is from and what they may read and push.
// It knows static tokens, one-hour tokens given in exchange for an OpenID
// Connect token (oidc.go), and the short tokens container clients fetch for
// single repositories. The rows live in Postgres, so every server knows every
// token, and a revoked one stops working everywhere at the next request.
//
// Someone who can only write to the database cannot make a row that works:
// each carries an HMAC under a key that only the root key opens.
//
// The package does not read requests or write answers; internal/login does.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// opTimeout bounds each database operation.
	opTimeout = 10 * time.Second
	// ScopedLifetime is how long a token for single repositories works. Clients
	// fetch another one when it ends.
	ScopedLifetime = 5 * time.Minute

	// A token is tokenPrefix, its row's id, "_" and its secret. A scoped one is
	// scopedPrefix, its contents, "." and its HMAC. The prefixes let secret
	// scanners find them.
	tokenPrefix  = "larder_"
	scopedPrefix = "larder-scoped_"

	// What an HMAC is for, so one kind of token cannot pass as the other.
	purposeToken  = "larder token row"
	purposeScoped = "larder scoped token"
)

// IssuerLarder is the issuer named in refusals of larder's own tokens.
const IssuerLarder = "larder"

// Reasons a login is refused. They are metric labels.
const (
	ReasonMalformed   = "malformed"
	ReasonUnknown     = "unknown"
	ReasonInvalid     = "invalid"
	ReasonExpired     = "expired"
	ReasonIssuer      = "issuer"
	ReasonAudience    = "audience"
	ReasonAlgorithm   = "algorithm"
	ReasonSignature   = "signature"
	ReasonNoRule      = "no_rule"
	ReasonUnavailable = "unavailable"
)

// ErrDatabase means Postgres did not do what was asked.
var ErrDatabase = errors.New("the database is unavailable")

// Refusal is a login that was refused. Its text holds nothing from the token.
type Refusal struct {
	// Issuer is IssuerLarder, a name from the configuration, or "unknown".
	Issuer string
	Reason string
}

func (r *Refusal) Error() string { return "login refused: issuer " + r.Issuer + ", reason " + r.Reason }

// Access lists names, as config.CheckAccess describes them.
type Access struct {
	Read []string `json:"read"`
	Push []string `json:"push"`
}

// CanRead reports whether name, such as docker.io/library/alpine, may be
// pulled. Whoever may push a name may read it.
func (a Access) CanRead(name string) bool { return covers(a.Read, name) || covers(a.Push, name) }

// CanPush reports whether name may be pushed.
func (a Access) CanPush(name string) bool { return covers(a.Push, name) }

func covers(list []string, name string) bool {
	for _, entry := range list {
		if entry == "*" || entry == name || strings.HasSuffix(entry, "/") && strings.HasPrefix(name, entry) {
			return true
		}
	}
	return false
}

// Caller is someone who has logged in.
type Caller struct {
	// Name is the static token's name, or the issuer's name and the subject.
	Name string
	Access
	// Scoped means the token is for single repositories. The person behind it
	// may have access to more.
	Scoped  bool
	tokenID string
	expires time.Time
}

// Token is a stored token, without its secret.
type Token struct {
	ID, Name, Issuer string
	Access
	Expires time.Time
}

// Tokens creates and checks tokens.
type Tokens struct {
	pool *pgxpool.Pool
	root *keys.Root
}

// Open prepares the signing key: it checks that root opens it, creates it if
// there is none, and encrypts it to today's recovery key.
func Open(ctx context.Context, pool *pgxpool.Pool, root *keys.Root, recovery string) (*Tokens, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	// Read committed, so what follows the lock sees what its last holder did.
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.LockTokenKeys(ctx); err != nil {
			return err
		}
		stored, err := q.TokenKeys(ctx)
		if err != nil {
			return err
		}
		for _, key := range stored {
			wrapped, err := root.RewrapTokenKey(keys.Wrapped{ID: key.ID, Sealed: key.Wrapped, MAC: key.Mac})
			if err != nil {
				return fmt.Errorf("token key %d: %w\nCheck that encryption.root_key_files names the root key this database was created with", key.ID, err)
			}
			if key.RecoveryRecipient == recovery {
				continue
			}
			if err := q.RewrapTokenKey(ctx, db.RewrapTokenKeyParams{ID: key.ID, Wrapped: wrapped.Sealed, Mac: wrapped.MAC, RecoveryRecipient: recovery}); err != nil {
				return err
			}
		}
		if len(stored) > 0 {
			return nil
		}
		wrapped, err := root.NewTokenKey(1)
		if err != nil {
			return err
		}
		return q.InsertTokenKey(ctx, db.InsertTokenKeyParams{ID: wrapped.ID, Wrapped: wrapped.Sealed, Mac: wrapped.MAC, RecoveryRecipient: recovery})
	})
	if err != nil {
		return nil, fmt.Errorf("prepare the token key: %w", err)
	}
	return &Tokens{pool: pool, root: root}, nil
}

// signed is what the HMAC of a row covers.
type signed struct {
	ID      string `json:"id"`
	Secret  string `json:"secret"`
	Name    string `json:"name"`
	Issuer  string `json:"issuer"`
	Access  Access `json:"access"`
	Expires int64  `json:"expires"`
}

// mac signs v for a purpose. JSON keeps the fields apart.
func mac(key []byte, purpose string, v any) ([]byte, error) {
	h := hmac.New(sha256.New, key)
	if err := json.NewEncoder(h).Encode([]any{purpose, v}); err != nil {
		return nil, fmt.Errorf("sign a token: %w", err)
	}
	return h.Sum(nil), nil
}

// Create stores a token that works for lifetime and returns it. It cannot be
// read again. issuer is empty for a static token.
func (t *Tokens) Create(ctx context.Context, name, issuer string, access Access, lifetime time.Duration) (string, Token, error) {
	if name == "" || len(name) > 1024 || strings.ContainsFunc(name, unicode.IsControl) {
		return "", Token{}, errors.New("a token needs a name of at most 1024 bytes with no control characters")
	}
	if lifetime < time.Second {
		return "", Token{}, errors.New("a token must work for at least a second")
	}
	// Never nil, so the row reads back as it was signed.
	access = Access{Read: append([]string{}, access.Read...), Push: append([]string{}, access.Push...)}
	if len(access.Read)+len(access.Push) == 0 {
		return "", Token{}, errors.New("a token needs something to read or push")
	}
	for _, entry := range append(append([]string{}, access.Read...), access.Push...) {
		if err := config.CheckAccess(entry); err != nil {
			return "", Token{}, err
		}
	}
	token := Token{ID: rand.Text(), Name: name, Issuer: issuer, Access: access, Expires: time.Now().Add(lifetime).Truncate(time.Second)}
	secret := rand.Text() + rand.Text()

	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	q := db.New(t.pool)
	current, err := q.CurrentTokenKey(ctx)
	if err != nil {
		return "", Token{}, fmt.Errorf("%w: find the token key: %w", ErrDatabase, err)
	}
	key, err := t.root.TokenKey(keys.Wrapped{ID: current.ID, Sealed: current.Wrapped, MAC: current.Mac})
	if err != nil {
		return "", Token{}, err
	}
	sum, err := mac(key, purposeToken, signed{token.ID, secret, name, issuer, access, token.Expires.Unix()})
	if err != nil {
		return "", Token{}, err
	}
	if err := q.DeleteExpiredTokens(ctx); err != nil {
		return "", Token{}, fmt.Errorf("%w: remove expired tokens: %w", ErrDatabase, err)
	}
	if err := q.InsertToken(ctx, db.InsertTokenParams{
		ID: token.ID, Name: name, Issuer: issuer, ReadAccess: access.Read, PushAccess: access.Push,
		ExpiresAt: token.Expires, TokenKey: current.ID, Mac: sum,
	}); err != nil {
		return "", Token{}, fmt.Errorf("%w: store the token: %w", ErrDatabase, err)
	}
	return tokenPrefix + token.ID + "_" + secret, token, nil
}

// List returns the tokens that have not expired.
func (t *Tokens) List(ctx context.Context) ([]Token, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	rows, err := db.New(t.pool).ListTokens(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: list the tokens: %w", ErrDatabase, err)
	}
	tokens := make([]Token, 0, len(rows))
	for _, row := range rows {
		tokens = append(tokens, Token{row.ID, row.Name, row.Issuer, Access{row.ReadAccess, row.PushAccess}, row.ExpiresAt})
	}
	return tokens, nil
}

// Revoke ends a token, and every scoped token fetched with it. found is false
// when there is no such token.
func (t *Tokens) Revoke(ctx context.Context, id string) (found bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	n, err := db.New(t.pool).DeleteToken(ctx, id)
	if err != nil {
		return false, fmt.Errorf("%w: revoke the token: %w", ErrDatabase, err)
	}
	return n > 0, nil
}

// find returns a token's row and its signing key.
func (t *Tokens) find(ctx context.Context, id string) (db.FindTokenRow, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	row, err := db.New(t.pool).FindToken(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return row, nil, &Refusal{IssuerLarder, ReasonUnknown}
	}
	if err != nil {
		return row, nil, fmt.Errorf("%w: find the token: %w", ErrDatabase, err)
	}
	key, err := t.root.TokenKey(keys.Wrapped{ID: row.KeyID, Sealed: row.Wrapped, MAC: row.KeyMac})
	return row, key, err
}

// Check returns who a token belongs to. The error is a *Refusal when the token
// does not work.
func (t *Tokens) Check(ctx context.Context, token string) (Caller, error) {
	if contents, ok := strings.CutPrefix(token, scopedPrefix); ok {
		return t.checkScoped(ctx, contents)
	}
	rest, ok := strings.CutPrefix(token, tokenPrefix)
	id, secret, ok2 := strings.Cut(rest, "_")
	if !ok || !ok2 || !plain(id) {
		return Caller{}, &Refusal{IssuerLarder, ReasonMalformed}
	}
	row, key, err := t.find(ctx, id)
	if err != nil {
		return Caller{}, err
	}
	access := Access{row.ReadAccess, row.PushAccess}
	want, err := mac(key, purposeToken, signed{id, secret, row.Name, row.Issuer, access, row.ExpiresAt.Unix()})
	if err != nil {
		return Caller{}, err
	}
	if !hmac.Equal(want, row.Mac) {
		return Caller{}, &Refusal{IssuerLarder, ReasonInvalid}
	}
	if !time.Now().Before(row.ExpiresAt) {
		return Caller{}, &Refusal{IssuerLarder, ReasonExpired}
	}
	name := row.Name
	if row.Issuer != "" {
		name = row.Issuer + ":" + name
	}
	return Caller{Name: name, Access: access, tokenID: id, expires: row.ExpiresAt}, nil
}

// plain reports whether an id can be one of larder's, so nothing else reaches
// the database.
func plain(id string) bool {
	return id != "" && len(id) <= 64 && !strings.ContainsFunc(id, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	})
}

// scoped is the contents of a scoped token.
type scoped struct {
	// Parent is the id of the token it was fetched with. It ends with it.
	Parent  string `json:"parent"`
	Name    string `json:"name"`
	Access  Access `json:"access"`
	Expires int64  `json:"expires"`
}

// Scope returns a token for the repositories in want that caller has access
// to, and how long it works. Nothing is stored. A scoped token cannot be
// exchanged for another.
func (t *Tokens) Scope(ctx context.Context, caller Caller, want Access) (string, time.Duration, error) {
	if caller.Scoped {
		return "", 0, &Refusal{IssuerLarder, ReasonInvalid}
	}
	granted := Access{Read: []string{}, Push: []string{}}
	for _, name := range want.Read {
		if caller.CanRead(name) {
			granted.Read = append(granted.Read, name)
		}
	}
	for _, name := range want.Push {
		if caller.CanPush(name) {
			granted.Push = append(granted.Push, name)
		}
	}
	lifetime := min(ScopedLifetime, time.Until(caller.expires))
	contents := scoped{caller.tokenID, caller.Name, granted, time.Now().Add(lifetime).Unix()}
	_, key, err := t.find(ctx, caller.tokenID)
	if err != nil {
		return "", 0, err
	}
	sum, err := mac(key, purposeScoped, contents)
	if err != nil {
		return "", 0, err
	}
	raw, err := json.Marshal(contents)
	if err != nil {
		return "", 0, fmt.Errorf("encode a token: %w", err)
	}
	return scopedPrefix + base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sum), lifetime, nil
}

func (t *Tokens) checkScoped(ctx context.Context, token string) (Caller, error) {
	malformed := &Refusal{IssuerLarder, ReasonMalformed}
	encoded, encodedSum, _ := strings.Cut(token, ".")
	raw, err1 := base64.RawURLEncoding.DecodeString(encoded)
	sum, err2 := base64.RawURLEncoding.DecodeString(encodedSum)
	var contents scoped
	if errors.Join(err1, err2) != nil || json.Unmarshal(raw, &contents) != nil || !plain(contents.Parent) {
		return Caller{}, malformed
	}
	// Only the parent's existence is asked here. What it says is not used, so
	// changing its row changes nothing.
	_, key, err := t.find(ctx, contents.Parent)
	if err != nil {
		return Caller{}, err
	}
	want, err := mac(key, purposeScoped, contents)
	if err != nil {
		return Caller{}, err
	}
	if !hmac.Equal(want, sum) {
		return Caller{}, &Refusal{IssuerLarder, ReasonInvalid}
	}
	if time.Now().Unix() >= contents.Expires {
		return Caller{}, &Refusal{IssuerLarder, ReasonExpired}
	}
	return Caller{Name: contents.Name, Access: contents.Access, Scoped: true}, nil
}

// Package replica lets the running servers say which configuration each of
// them uses, so that a rollout of new rules can be followed. The servers never
// act on it, and it does not tell them to change anything.
package replica

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// Interval is how often a server announces itself. The queries take one
	// that has been silent for a minute as gone.
	Interval = 15 * time.Second
	// opTimeout keeps a database that does not answer from holding up a server.
	opTimeout = 5 * time.Second
)

// Hash identifies a configuration together with its exceptions. Comments and
// layout of the files do not change it. Neither holds a secret.
func Hash(cfg config.Config, exceptions agegate.Exceptions) (string, error) {
	h := sha256.New()
	if err := json.NewEncoder(h).Encode([]any{cfg, exceptions}); err != nil {
		return "", fmt.Errorf("hash the configuration: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Announce records that the server id runs, and which configuration hash and
// root keys it uses.
func Announce(ctx context.Context, pool *pgxpool.Pool, id, hash string, rootKeys []string) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	q := db.New(pool)
	err := q.AnnounceServer(ctx, db.AnnounceServerParams{ID: id, Config: hash, RootKeys: rootKeys})
	if err == nil {
		err = q.RemoveDeadServers(ctx)
	}
	if err != nil {
		return fmt.Errorf("record this server's configuration: %w", err)
	}
	return nil
}

// Leave removes a server that stops.
func Leave(ctx context.Context, pool *pgxpool.Pool, id string) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	return db.New(pool).RemoveServer(ctx, id)
}

// Status is how many servers run, and how many of them use a configuration.
type Status struct{ Running, Matching int }

// Match reports whether servers run and all of them use the configuration.
func (s Status) Match() bool { return s.Running > 0 && s.Matching == s.Running }

func (s Status) String() string {
	if s.Running == 0 {
		return "no server is running"
	}
	return fmt.Sprintf("%d of %d running servers use this configuration", s.Matching, s.Running)
}

// Check compares the running servers with the configuration hash.
func Check(ctx context.Context, pool *pgxpool.Pool, hash string) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	servers, err := db.New(pool).RunningServers(ctx)
	if err != nil {
		return Status{}, fmt.Errorf("list the running servers: %w", err)
	}
	s := Status{Running: len(servers)}
	for _, server := range servers {
		if server.Config == hash {
			s.Matching++
		}
	}
	return s, nil
}

// CheckRootKey makes sure that every running server accepts the root key name,
// and if first is set, that it encrypts to it. It is an error if one does not.
func CheckRootKey(ctx context.Context, pool *pgxpool.Pool, name string, first bool) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	servers, err := db.New(pool).RunningServers(ctx)
	if err != nil {
		return fmt.Errorf("list the running servers: %w", err)
	}
	missing := 0
	for _, server := range servers {
		if at := slices.Index(server.RootKeys, name); at < 0 || first && at > 0 {
			missing++
		}
	}
	if missing == 0 {
		return nil
	}
	how := "accept"
	if first {
		how = "encrypt to"
	}
	return fmt.Errorf("%d of %d running servers do not %s the first key in encryption.root_key_files\n"+
		"Give them the same list and restart them. One that was killed counts for another minute", missing, len(servers), how)
}

// Wait checks until every running server uses the configuration hash or ctx
// ends. It passes each new status to report.
func Wait(ctx context.Context, pool *pgxpool.Pool, hash string, every time.Duration, report func(Status)) error {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	last := Status{-1, -1}
	for {
		status, err := Check(ctx, pool, hash)
		if err != nil && ctx.Err() == nil {
			return err
		}
		if err == nil && status != last {
			report(status)
			last = status
		}
		if err == nil && status.Match() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

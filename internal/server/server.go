// Package server puts larder together: the store, the registry and the HTTP
// handlers, wrapped in telemetry. It does not listen; cmd/larder does.
package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/backup"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/goindex"
	"github.com/autobutler-org/larder/internal/goproxy"
	"github.com/autobutler-org/larder/internal/login"
	"github.com/autobutler-org/larder/internal/npm"
	"github.com/autobutler-org/larder/internal/oci"
	"github.com/autobutler-org/larder/internal/pub"
	"github.com/autobutler-org/larder/internal/registry"
	"github.com/autobutler-org/larder/internal/replica"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// jobInterval is how often a server looks whether a background job is due.
const jobInterval = 15 * time.Second

// backupInterval is how often a server looks whether a backup is due.
const backupInterval = time.Minute

// Server is a ready http.Handler and what it must close.
type Server struct {
	http.Handler
	cfg   config.Config
	store *store.Store
	reg   *registry.Registry
	tel   *telemetry.Telemetry
	// index is nil when larder serves no Go modules.
	index *goindex.Reader
	// id is what the other servers know this one by, and hash what its
	// configuration is. mu keeps announcements of hash in order.
	id   string
	mu   sync.Mutex
	hash string
	stop context.CancelFunc
	done sync.WaitGroup
}

// New connects to the database and the bucket and returns a server for cfg.
func New(ctx context.Context, cfg config.Config, tel *telemetry.Telemetry) (*Server, error) {
	st, err := store.Open(ctx, cfg, tel)
	if err != nil {
		return nil, err
	}
	policy, hash, err := loadRules(ctx, cfg, st)
	if err != nil {
		st.Close()
		return nil, err
	}
	reg, err := registry.New(cfg.OCI, cfg.NPM, cfg.Pub, cfg.Go, policy, st, tel)
	if err != nil {
		st.Close()
		return nil, err
	}
	tokens, err := auth.Open(ctx, st.Database(), st.Root(), cfg.Encryption.RecoveryRecipient)
	if err != nil {
		st.Close()
		return nil, err
	}
	issuers, err := auth.NewIssuers(cfg.Auth, func(name string, next http.RoundTripper) http.RoundTripper {
		return tel.Transport(name, "auth", false, next)
	})
	if err != nil {
		st.Close()
		return nil, err
	}
	gate := login.New(tokens, issuers, cfg.PublicURL, tel)
	mux := http.NewServeMux()
	// Every path needs a login unless it is listed here without one.
	// Some npm commands leave the path of the registry out of the address of a
	// tarball, so packages also answers those and nothing else.
	packages := npm.Handler(reg, gate)
	mux.Handle("/", packages)
	mux.Handle("/npm/", packages)
	mux.Handle("/pub/", pub.Handler(reg, gate))
	mux.Handle("/v2/", oci.Handler(reg, st, gate))
	var index *goindex.Reader
	if cfg.Go != nil {
		if index, err = goindex.New(*cfg.Go, policy.MinAge, st, tel); err != nil {
			st.Close()
			return nil, err
		}
		mux.Handle(goproxy.Prefix, goproxy.Handler(reg, gate))
	}
	mux.HandleFunc(login.TokenPath, gate.Token)
	mux.HandleFunc(login.OIDCPath, gate.Exchange)
	// Neither probe depends on Postgres or the bucket. Every server shares
	// those, so taking servers out of rotation or restarting them would only
	// turn a clear 503 into a refused connection.
	for _, route := range []string{"/healthz", "/readyz"} {
		mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
			telemetry.Describe(r.Context()).Route = route
			_, _ = io.WriteString(w, "ok\n")
		})
	}
	mux.Handle("GET /v1/larder/health", gate.Require(health(st)))
	s := &Server{Handler: tel.Middleware(mux), cfg: cfg, store: st, reg: reg, tel: tel, index: index, id: rand.Text()}
	err = s.announce(ctx, hash)
	if err == nil {
		err = tel.WatchReplicas(db.New(st.Database()).CountConfigs)
	}
	if err == nil && index != nil {
		err = tel.WatchJob("go_index", st.GoIndexAge)
	}
	if err == nil {
		err = tel.WatchJob(telemetry.JobTagWatch, db.New(st.Database()).TagWatchAge)
	}
	var backups *backup.Backup
	if err == nil && cfg.Backup != nil {
		backups, err = watchBackups(ctx, cfg, st, tel)
	}
	if err != nil {
		st.Close()
		return nil, err
	}
	running, stop := context.WithCancel(context.WithoutCancel(ctx))
	s.stop = stop
	s.done.Go(func() { s.keepAnnouncing(running) })
	for _, job := range s.jobs() {
		s.done.Go(func() { s.keepRunning(running, job) })
	}
	if s.index != nil {
		s.done.Go(func() { s.index.Run(running) })
	}
	if backups != nil {
		s.done.Go(func() { s.keepBackingUp(running, backups) })
	}
	return s, nil
}

// watchBackups sets backups up and reports how old the last one is.
func watchBackups(ctx context.Context, cfg config.Config, st *store.Store, tel *telemetry.Telemetry) (*backup.Backup, error) {
	b, err := backup.New(cfg, st.Database(), st.Root())
	if err != nil {
		return nil, err
	}
	if err := b.Prepare(ctx); err != nil {
		return nil, err
	}
	return b, tel.WatchJob(telemetry.JobBackup, db.New(st.Database()).BackupAge)
}

// loadRules reads the exceptions file and returns the age gate's rules, and
// the hash of the whole configuration.
func loadRules(ctx context.Context, cfg config.Config, st *store.Store) (agegate.Policy, string, error) {
	// The database's clock, so all servers agree whether the file is valid.
	now, err := st.Now(ctx)
	if err != nil {
		return agegate.Policy{}, "", err
	}
	exceptions, err := agegate.LoadExceptions(cfg.AgeGate.ExceptionsFile, now)
	if err != nil {
		return agegate.Policy{}, "", err
	}
	hash, err := replica.Hash(cfg, exceptions)
	return agegate.Policy{Mode: cfg.AgeGate.Mode, MinAge: time.Duration(cfg.AgeGate.MinAge), Trusted: cfg.OCI.Trusted, Exceptions: exceptions}, hash, err
}

// Reload reads the exceptions file again. If it is not valid, the rules stay
// as they are.
func (s *Server) Reload(ctx context.Context) {
	policy, hash, err := loadRules(ctx, s.cfg, s.store)
	if err != nil {
		s.tel.Logger().ErrorContext(ctx, "the exceptions were not reloaded, so the previous ones stay in use", "err", err)
		return
	}
	s.reg.SetPolicy(policy)
	s.tel.Logger().InfoContext(ctx, "reloaded the exceptions", "allow", len(policy.Exceptions.Allow), "deny", len(policy.Exceptions.Deny))
	if err := s.announce(ctx, hash); err != nil {
		s.tel.Logger().WarnContext(ctx, "larder tries again shortly", "err", err)
	}
}

// announce tells the other servers which configuration this one uses. An
// empty hash means the same as before.
func (s *Server) announce(ctx context.Context, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if hash != "" {
		s.hash = hash
	}
	return replica.Announce(ctx, s.store.Database(), s.id, s.hash, s.store.Root().Names())
}

func (s *Server) keepAnnouncing(ctx context.Context) {
	ticker := time.NewTicker(replica.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.announce(ctx, ""); err != nil && ctx.Err() == nil {
				s.tel.Logger().WarnContext(ctx, "larder tries again shortly", "err", err)
			}
		}
	}
}

// keepBackingUp takes the backups that are due, unless another server does.
func (s *Server) keepBackingUp(ctx context.Context, b *backup.Backup) {
	ticker := time.NewTicker(backupInterval)
	defer ticker.Stop()
	for {
		done, err := b.Run(ctx, false)
		switch {
		case err == nil:
			s.tel.Logger().InfoContext(ctx, "took a backup", "snapshot", done.Snapshot, "copied", done.Copied)
			if done.Cleanup != nil {
				s.tel.Logger().WarnContext(ctx, "old backups were not deleted; larder tries again after the next one", "err", done.Cleanup)
			}
		case errors.Is(err, backup.ErrNotDue), ctx.Err() != nil:
		case errors.Is(err, backup.ErrNewerSchema):
			s.tel.Logger().InfoContext(ctx, "no backup from this server", "err", err)
		default:
			s.tel.JobFailed(ctx, telemetry.JobBackup)
			s.tel.Logger().ErrorContext(ctx, "the backup failed; larder tries again shortly", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// jobs are the background work the servers share.
func (s *Server) jobs() []store.Job {
	return []store.Job{
		{Name: "cleanup", Every: time.Minute, Limit: 5 * time.Minute, Do: s.store.Cleanup},
		{Name: "sweep", Every: 24 * time.Hour, Limit: time.Hour, Do: func(ctx context.Context) error { return s.store.Sweep(ctx, registry.BlobsOf) }},
	}
}

// keepRunning does job whenever it is due and no other server does it.
func (s *Server) keepRunning(ctx context.Context, job store.Job) {
	ticker := time.NewTicker(jobInterval)
	defer ticker.Stop()
	for {
		if err := s.store.Run(ctx, job); err != nil && ctx.Err() == nil {
			s.tel.JobFailed(ctx, job.Name)
			s.tel.Logger().WarnContext(ctx, "a background job failed, and larder tries again later", "job", job.Name, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// health reports whether the database and the bucket answer.
func health(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info := telemetry.Describe(r.Context())
		info.Route = "/v1/larder/health"
		database, bucket := st.Health(r.Context())
		info.Err = errors.Join(database, bucket)
		w.Header().Set("Content-Type", "application/json")
		if info.Err != nil {
			info.Outcome = telemetry.OutcomeServerError
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		word := map[bool]string{true: "ok", false: "unavailable"}
		_ = json.NewEncoder(w).Encode(map[string]string{"database": word[database == nil], "bucket": word[bucket == nil]})
	}
}

// StartWatch starts the background watch of upstream tags, which StopFetches
// ends. New does not, so a test decides when the watch runs.
func (s *Server) StartWatch() { s.reg.StartWatch() }

// StopFetches ends the fetches that go on after their callers left, and the tag
// watch, so another server can start them again at once. Call it once no request is running.
func (s *Server) StopFetches() { s.reg.Close() }

// Close closes the database connections. Call it after StopFetches and once
// telemetry is shut down, which reads the connection counts once more.
func (s *Server) Close() {
	s.stop()
	s.done.Wait()
	// If this fails, the others take it as gone in a minute.
	_ = replica.Leave(context.Background(), s.store.Database(), s.id)
	s.store.Close()
}

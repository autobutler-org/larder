// Package server puts larder together: the store, the registry and the HTTP
// handlers, wrapped in telemetry. It does not listen; cmd/larder does.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/login"
	"github.com/autobutler-org/larder/internal/oci"
	"github.com/autobutler-org/larder/internal/registry"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// Server is a ready http.Handler and what it must close.
type Server struct {
	http.Handler
	store    *store.Store
	registry *registry.Registry
}

// New connects to the database and the bucket and returns a server for cfg.
func New(ctx context.Context, cfg config.Config, tel *telemetry.Telemetry) (*Server, error) {
	st, err := store.Open(ctx, cfg, tel)
	if err != nil {
		return nil, err
	}
	reg, err := registry.New(cfg.OCI, st, tel)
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
	mux.Handle("/", gate.Require(http.NotFoundHandler()))
	mux.Handle("/v2/", oci.Handler(reg, gate))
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
	return &Server{Handler: tel.Middleware(mux), store: st, registry: reg}, nil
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

// StopFetches ends the fetches that go on after their callers left, so another
// server can start them again at once. Call it once no request is running.
func (s *Server) StopFetches() { s.registry.Close() }

// Close closes the database connections. Call it after StopFetches and once
// telemetry is shut down, which reads the connection counts once more.
func (s *Server) Close() { s.store.Close() }

// Package server puts larder together: the store, the registry and the HTTP
// handlers, wrapped in telemetry. It does not listen; cmd/larder does.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/oci"
	"github.com/autobutler-org/larder/internal/registry"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
)

// Server is a ready http.Handler and what it must close.
type Server struct {
	http.Handler
	store *store.Store
}

// New connects to the database and the bucket and returns a server for cfg.
func New(ctx context.Context, cfg config.Config, tel *telemetry.Telemetry) (*Server, error) {
	st, err := store.Open(ctx, cfg, tel)
	if err != nil {
		return nil, err
	}
	reg, err := registry.New(cfg.OCI.Upstreams, st, tel)
	if err != nil {
		st.Close()
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/v2/", oci.Handler(reg))
	// Neither probe depends on Postgres or the bucket. Every server shares
	// those, so taking servers out of rotation or restarting them would only
	// turn a clear 503 into a refused connection.
	for _, route := range []string{"/healthz", "/readyz"} {
		mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
			telemetry.Describe(r.Context()).Route = route
			_, _ = io.WriteString(w, "ok\n")
		})
	}
	mux.HandleFunc("GET /v1/larder/health", health(st))
	return &Server{Handler: tel.Middleware(mux), store: st}, nil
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

// Close closes the database connections. Call it once no request is running
// and telemetry is shut down, which reads the connection counts once more.
func (s *Server) Close() { s.store.Close() }

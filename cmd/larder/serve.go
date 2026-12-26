package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/server"
	"github.com/autobutler-org/larder/internal/telemetry"
)

const (
	// drainTimeout is how long running requests get to finish on shutdown.
	drainTimeout = 30 * time.Second
	// flushTimeout is how long telemetry gets to send what is buffered.
	flushTimeout = 5 * time.Second
	// bodyTimeout is how long a client gets to send the body of a request.
	bodyTimeout = 10 * time.Second
)

func serveCommand() command {
	return command{
		name:    "serve",
		summary: "Serve images from the configured upstreams.",
		about: `Serve images from the configured upstreams until interrupted, for example
docker pull localhost:8080/docker.io/library/alpine:3.22.

Run larder migrate first; an older database schema is refused. Any number of
servers can share one database and one bucket.

There is no login and no encryption yet, so listen must be a loopback address.
Telemetry is exported as the standard OTEL_* environment variables say, and
nowhere without them. JSON logs go to standard error.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(ctx context.Context, _, stderr io.Writer) int {
				cfg, err := loadConfig(*path)
				if err == nil {
					err = serve(ctx, cfg, stderr)
				}
				if err != nil {
					fmt.Fprintf(stderr, "larder: %v\n", err)
					return 1
				}
				return 0
			}
		},
	}
}

// serve runs the server until ctx ends, then lets running requests finish.
func serve(ctx context.Context, cfg config.Config, stderr io.Writer) error {
	// The listener comes first, so a taken address is reported at once.
	listener, err := new(net.ListenConfig).Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w\nStop what uses the address, or set another listen address", cfg.Listen, err)
	}
	defer listener.Close()
	tel, err := telemetry.New(ctx, version, stderr)
	if err != nil {
		return err
	}
	var srv *server.Server
	defer func() {
		flush, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
		defer cancel()
		// A collector that is down is not a failure of the server.
		if err := tel.Shutdown(flush); err != nil {
			tel.Logger().Warn("some telemetry was not sent")
		}
		if srv != nil {
			srv.Close()
		}
	}()
	if srv, err = server.New(ctx, cfg, tel); err != nil {
		return err
	}

	web := newWebServer(srv, bodyTimeout)
	failed := make(chan error, 1)
	go func() { failed <- web.Serve(listener) }()
	tel.Logger().Info("listening", "addr", listener.Addr().String(), "version", version)
	select {
	case err := <-failed:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}
	tel.Logger().Info("shutting down")
	drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	if err := web.Shutdown(drain); err != nil {
		return errors.Join(fmt.Errorf("requests were still running after %s: %w", drainTimeout, err), web.Close())
	}
	return nil
}

// newWebServer serves handler and gives clients bodyLimit to send a request's
// body. A handler that takes large uploads must move the deadline as bytes
// arrive, with http.ResponseController. http.Server's ReadTimeout would do the
// same for bodies, but also end slow downloads.
func newWebServer(handler http.Handler, bodyLimit time.Duration) *http.Server {
	limited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 {
			// Fails only where there is no connection to time.
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyLimit))
		}
		handler.ServeHTTP(w, r)
	})
	return &http.Server{Handler: limited, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
}

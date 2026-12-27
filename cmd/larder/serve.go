package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/server"
	"github.com/autobutler-org/larder/internal/telemetry"
)

const (
	// drainTimeout is how long running requests get to finish on shutdown. What
	// starts larder has to wait a little longer before it kills it.
	drainTimeout = 10 * time.Minute
	// flushTimeout is how long telemetry gets to send what is buffered.
	flushTimeout = 5 * time.Second
	// bodyTimeout is how long a client gets to send the body of a request.
	bodyTimeout = 10 * time.Second
	// stallTimeout is how long a client may take to read what one write sends.
	stallTimeout = 2 * time.Minute
)

func serveCommand() command {
	return command{
		name:    "serve",
		summary: "Serve images and packages from the configured upstreams, and hosted images.",
		about: `Serve images and packages from the configured upstreams until interrupted,
for example docker pull localhost:8080/docker.io/library/alpine:3.22, or
npm install left-pad --registry=http://localhost:8080/npm/. Clients can push
images to the prefixes in oci.hosted.

Run larder migrate first; an older database schema is refused. Any number of
servers can share one database and one bucket.

Every request needs a token, except /healthz and /readyz. Create one with larder
token create. A listen address that is not loopback needs a certificate in tls.
Images and package versions younger than age_gate.min_age are refused. SIGHUP reloads the exceptions
file; every other change needs a restart. After an interrupt or SIGTERM larder
takes no new requests and gives running ones ten minutes. A second one ends it
at once.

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
	// From the start, since the signal ends a process that does not ask for it.
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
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
		if srv != nil {
			srv.StopFetches()
		}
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
	srv.StartWatch()

	web := newWebServer(srv, bodyTimeout, stallTimeout)
	// Clients reach this with failed handshakes, which are not ours to log.
	web.ErrorLog = slog.NewLogLogger(tel.Logger().Handler(), slog.LevelDebug)
	start := func() error { return web.Serve(listener) }
	if cfg.TLS != (config.TLS{}) {
		if web.TLSConfig, err = tlsConfig(cfg.TLS, tel.Logger()); err != nil {
			return err
		}
		start = func() error { return web.ServeTLS(listener, "", "") }
	}
	tel.Logger().Info("listening", "addr", listener.Addr().String(), "version", version)
	context.AfterFunc(ctx, func() { tel.Logger().Info("shutting down", "transfers_have", drainTimeout.String()) })
	return serveUntil(ctx, web, start, drainTimeout, reload, func() { srv.Reload(context.WithoutCancel(ctx)) })
}

// serveUntil runs start, which serves web, until ctx ends. Then it takes no new
// connections and lets running requests finish for up to drain. It calls
// onReload for each signal on reload, also during that time: larder still
// counts as running then, and larder doctor --wait-config waits for it.
func serveUntil(ctx context.Context, web *http.Server, start func() error, drain time.Duration, reload <-chan os.Signal, onReload func()) error {
	failed := make(chan error, 1)
	go func() { failed <- start() }()
	drained := make(chan error, 1)
	stopped := ctx.Done()
	for {
		select {
		case err := <-failed:
			return fmt.Errorf("serve: %w", err)
		case <-reload:
			onReload()
		case <-stopped:
			// Shutdown makes start return at once, which is no failure.
			stopped, failed = nil, nil
			go func() {
				limited, cancel := context.WithTimeout(context.WithoutCancel(ctx), drain)
				defer cancel()
				drained <- web.Shutdown(limited)
			}()
		case err := <-drained:
			if err != nil {
				return errors.Join(fmt.Errorf("requests were still running after %s: %w", drain, err), web.Close())
			}
			return nil
		}
	}
}

// newWebServer serves handler. It ends the answer to a client that takes longer
// than writeLimit to read a piece of it, since a download holds one of a few
// slots, and gives clients bodyLimit to send a request's body. A handler that takes large uploads must move the deadline as bytes
// arrive, with http.ResponseController. http.Server's ReadTimeout would do the
// same for bodies, but also end slow downloads.
func newWebServer(handler http.Handler, bodyLimit, writeLimit time.Duration) *http.Server {
	limited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Setting a deadline fails only where there is no connection to time.
		out := &timedWriter{w, http.NewResponseController(w), writeLimit}
		_ = out.conn.SetWriteDeadline(time.Time{})
		if r.ContentLength != 0 {
			_ = out.conn.SetReadDeadline(time.Now().Add(bodyLimit))
		}
		handler.ServeHTTP(out, r)
		// net/http sends what is left of the answer now, and reads what is left
		// of the body.
		_ = out.conn.SetWriteDeadline(time.Now().Add(writeLimit))
		if r.ContentLength != 0 {
			_ = out.conn.SetReadDeadline(time.Now().Add(bodyLimit))
		}
	})
	return &http.Server{Handler: limited, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
}

// timedWriter gives the client limit to take each piece of an answer. No time
// runs between two writes, when larder may be waiting for the bucket.
type timedWriter struct {
	http.ResponseWriter
	conn  *http.ResponseController
	limit time.Duration
}

// Unwrap lets http.ResponseController reach the connection.
func (w *timedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *timedWriter) Write(p []byte) (n int, err error) {
	// Small enough that a slow client takes one in time.
	const piece = 32 << 10
	for {
		_ = w.conn.SetWriteDeadline(time.Now().Add(w.limit))
		m, err := w.ResponseWriter.Write(p[:min(len(p), piece)])
		_ = w.conn.SetWriteDeadline(time.Time{})
		n, p = n+m, p[m:]
		if err != nil || len(p) == 0 {
			return n, err
		}
	}
}

// tlsConfig serves the certificate the files hold at each handshake, so one
// that was renewed is used without a restart.
//
// ponytail: reads both files per handshake, which costs less than the
// handshake. Watch their times if that ever shows.
func tlsConfig(files config.TLS, logger *slog.Logger) (*tls.Config, error) {
	var last atomic.Pointer[tls.Certificate]
	load := func() error {
		cert, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
		if err == nil {
			last.Store(&cert)
		}
		return err
	}
	if err := load(); err != nil {
		return nil, fmt.Errorf("load tls.cert_file and tls.key_file: %w", err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if err := load(); err != nil {
				// One file may be replaced before the other.
				logger.Warn("the certificate cannot be loaded, so the last one stays in use", "err", err)
			}
			return last.Load(), nil
		},
	}, nil
}

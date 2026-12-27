package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/autobutler-org/larder/internal/doctor"
	"github.com/autobutler-org/larder/internal/replica"
)

func doctorCommand() command {
	return command{
		name:    "doctor",
		summary: "Check everything larder needs, and that every running server uses this configuration.",
		about: `Check the configuration and what it names: the certificate, the database with its
schema, version, clock and connection limit, the root key, the exceptions file,
the running servers, the bucket, the backups, the login issuers, the upstreams,
and where telemetry goes. Run it where larder runs, with the same OTEL_*
variables.

Each check prints a line that starts with ok, skipped or failed, and a failure
says how to fix it. The exit code is 1 if any failed. In each bucket doctor lists,
writes, reads and deletes an object of its own, and it changes nothing else.

After a change to the exceptions file, send SIGHUP to each server and run larder
doctor --wait-config. It returns once all of them use the new file. A server
that finds the file invalid keeps its previous rules and logs why. One that is
shutting down counts until its last transfer ended.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			wait := fs.Bool("wait-config", false, "wait until every running server uses this configuration")
			timeout := fs.Duration("timeout", 15*time.Minute, "stop waiting after this `time`")
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				cfg, err := loadConfig(*path)
				if err != nil {
					fmt.Fprintf(stderr, "larder: %v\n", err)
					return 1
				}
				opts := doctor.Options{Progress: func(s replica.Status) { fmt.Fprintln(stdout, s) }}
				if *wait {
					opts.Wait = *timeout
				}
				results := doctor.Run(ctx, cfg, opts)
				failed := 0
				fmt.Fprintf(stdout, "%-8s config: %s is valid\n", "ok", *path)
				for _, r := range results {
					fmt.Fprintln(stdout, r)
					if r.Err != nil {
						failed++
					}
				}
				if failed > 0 {
					fmt.Fprintf(stderr, "larder: %d of %d checks failed; the lines above say how to fix them\n", failed, len(results)+1)
					return 1
				}
				return 0
			}
		},
	}
}

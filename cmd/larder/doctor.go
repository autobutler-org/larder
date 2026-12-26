package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/replica"
)

func doctorCommand() command {
	return command{
		name:    "doctor",
		summary: "Check that every running server uses this configuration.",
		about: `Check the configuration file, the exceptions file and the database, and that
every running server uses exactly these two files. The exit code is 1 if not.

After a change to the exceptions file, send SIGHUP to each server and run larder
doctor --wait-config. It returns once all of them use the new file. A server
that finds the file invalid keeps its previous rules and logs why.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			wait := fs.Bool("wait-config", false, "wait until every running server uses this configuration")
			timeout := fs.Duration("timeout", 5*time.Minute, "stop waiting after this `time`")
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				limit := time.Duration(0)
				if *wait {
					limit = *timeout
				}
				if err := checkServers(ctx, *path, limit, stdout); err != nil {
					fmt.Fprintf(stderr, "larder: %v\n", err)
					return 1
				}
				return 0
			}
		},
	}
}

// checkServers compares the running servers with the files path names. It
// gives them until limit to agree.
func checkServers(ctx context.Context, path string, limit time.Duration, stdout io.Writer) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, cfg.Database.URLFile)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.CheckSchema(ctx, pool); err != nil {
		return err
	}
	now, err := db.New(pool).Now(ctx)
	if err != nil {
		return fmt.Errorf("ask the database for the time: %w", err)
	}
	exceptions, err := agegate.LoadExceptions(cfg.AgeGate.ExceptionsFile, now)
	if err != nil {
		return err
	}
	hash, err := replica.Hash(cfg, exceptions)
	if err != nil {
		return err
	}
	report := func(s replica.Status) { fmt.Fprintln(stdout, s) }
	const fix = "Start larder serve, or send SIGHUP to servers after a change to the exceptions file and restart them after any other; a server's log says if it refused the file"
	if limit <= 0 {
		status, err := replica.Check(ctx, pool, hash)
		if err != nil {
			return err
		}
		report(status)
		if !status.Match() {
			return errors.New("the running servers do not all use this configuration\n" + fix)
		}
		return nil
	}
	waiting, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	err = replica.Wait(waiting, pool, hash, time.Second, report)
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("after %s the running servers still do not all use this configuration\n%s", limit, fix)
	}
	return err
}

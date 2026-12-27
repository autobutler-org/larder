// Command larder is a small artifact registry. It parses arguments,
// dispatches to a subcommand from the command table (commands.go), which all
// usage text is generated from, and turns the result into an exit code: 0 on
// success, 2 for a usage error, 1 for a runtime failure. It holds no business
// logic; that lives in internal/ packages.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// Stamped at build time by the Makefile with -ldflags "-X main.version=...".
// They are vars only because -X cannot set a const; nothing assigns them at
// run time.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A second signal ends larder at once instead of waiting for transfers.
	context.AfterFunc(ctx, stop)
	code := dispatch(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

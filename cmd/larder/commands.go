package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
)

// command is one entry of the command table. Dispatch and all help are
// generated from the table and from the flags each command defines, so help
// cannot drift from behavior.
type command struct {
	// name is the words after larder, such as "config check".
	name string
	// summary is the one line in the command list.
	summary string
	// about is the text under the synopsis.
	about string
	// setup defines the command's flags on fs and returns what runs it.
	setup func(fs *flag.FlagSet) runner
}

// runner runs a command once its flags are parsed and returns the exit code.
type runner func(ctx context.Context, stdout, stderr io.Writer) int

// commands is the command table, in the order help lists it.
func commands() []command {
	return []command{
		backupCommand(),
		cleanupAllowCommand(),
		configCheckCommand(),
		doctorCommand(),
		keyGenerateCommand(),
		keyReencryptCommand(),
		keyRotateDataCommand(),
		keyRotateRootCommand(),
		migrateCommand(),
		restoreCommand(),
		serveCommand(),
		tokenCreateCommand(),
		tokenListCommand(),
		tokenRevokeCommand(),
		versionCommand(),
	}
}

func versionCommand() command {
	return command{
		name:    "version",
		summary: "Print the version stamped into this binary.",
		about:   "Print the version, commit and build date stamped into this binary.\nAn unstamped build reports dev.",
		setup: func(*flag.FlagSet) runner {
			return func(_ context.Context, stdout, _ io.Writer) int {
				fmt.Fprintf(stdout, "larder %s (commit %s, built %s)\n", version, commit, date)
				return 0
			}
		},
	}
}

func configCheckCommand() command {
	return command{
		name:    "config check",
		summary: "Check the configuration file.",
		about:   "Parse the configuration file, and the exceptions file it names, and report\nevery problem in them. An unknown key is an error. Nothing is started or changed.",
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(_ context.Context, stdout, stderr io.Writer) int {
				cfg, err := loadConfig(*path)
				if err == nil {
					_, err = agegate.LoadExceptions(cfg.AgeGate.ExceptionsFile, time.Now())
				}
				if err != nil {
					fmt.Fprintf(stderr, "larder: %v\n", err)
					return 1
				}
				fmt.Fprintf(stdout, "%s is valid\n", *path)
				return 0
			}
		},
	}
}

func keyGenerateCommand() command {
	return command{
		name:    "key generate",
		summary: "Create a root key.",
		about: `Write a new root key to a file only its owner can read. An existing file is
never overwritten.

Every larder server needs the same key. Keep a copy somewhere else as well:
without it, nothing larder stored can be read.`,
		setup: func(fs *flag.FlagSet) runner {
			out := fs.String("out", "/etc/larder/root.key", "write the key to `file`")
			return func(_ context.Context, stdout, stderr io.Writer) int {
				if err := keys.Generate(*out); err != nil {
					fmt.Fprintf(stderr, "larder: %v\n", err)
					return 1
				}
				fmt.Fprintf(stdout, "wrote %s\nKeep a copy outside larder, and name the file in encryption.root_key_files.\n", *out)
				return 0
			}
		},
	}
}

func migrateCommand() command {
	return command{
		name:    "migrate",
		summary: "Create or update the database schema.",
		about: `Apply every pending migration to the database named by database.url_file. The
migrations are built into this binary. It is safe to run several at once and to
repeat. Run it before larder serve, and before an upgrade.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				applied, version, err := migrate(ctx, *path)
				if err != nil {
					fmt.Fprintf(stderr, "larder: %v\n", err)
					return 1
				}
				fmt.Fprintf(stdout, "applied %d migrations; the schema is at version %d\n", applied, version)
				return 0
			}
		},
	}
}

func migrate(ctx context.Context, path string) (applied, version int, err error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return 0, 0, err
	}
	pool, err := db.Open(ctx, cfg.Database.URLFile)
	if err != nil {
		return 0, 0, err
	}
	defer pool.Close()
	return db.Migrate(ctx, pool)
}

func configFlag(fs *flag.FlagSet) *string {
	return fs.String("config", "/etc/larder/larder.yaml", "read the configuration from `file`")
}

func loadConfig(path string) (config.Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return config.Config{}, fmt.Errorf("read the configuration: %w\nName the file with --config; docs/configuration.md has an example", err)
	}
	cfg, err := config.Parse(raw)
	if err != nil {
		return config.Config{}, fmt.Errorf("%s:\n  %s", path, strings.ReplaceAll(err.Error(), "\n", "\n  "))
	}
	return cfg, nil
}

const usageHeader = `larder is a small artifact registry.

Usage:
  larder <command> [flags]
  larder [-h | --help]

`

// dispatch finds the command args name and runs it.
func dispatch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	table := commands()
	if len(args) == 0 {
		fmt.Fprint(stderr, groupUsage(table, ""))
		return 2
	}
	if isHelp(args[0]) {
		fmt.Fprint(stdout, groupUsage(table, ""))
		return 0
	}
	for _, c := range table {
		words := strings.Fields(c.name)
		if len(args) >= len(words) && slices.Equal(args[:len(words)], words) {
			return c.run(ctx, args[len(words):], stdout, stderr)
		}
	}
	group := args[0]
	if !slices.ContainsFunc(table, func(c command) bool { return strings.HasPrefix(c.name, group+" ") }) {
		fmt.Fprintf(stderr, "larder: unknown command %q\nRun 'larder --help' for usage.\n", group)
		return 2
	}
	switch {
	case len(args) == 1:
		fmt.Fprint(stderr, groupUsage(table, group))
		return 2
	case isHelp(args[1]):
		fmt.Fprint(stdout, groupUsage(table, group))
		return 0
	}
	fmt.Fprintf(stderr, "larder: unknown command %q\nRun 'larder %s --help' for its commands.\n", group+" "+args[1], group)
	return 2
}

func isHelp(arg string) bool { return arg == "-h" || arg == "--help" }

// groupUsage lists the commands under group, or every command when group is
// empty.
func groupUsage(table []command, group string) string {
	var b strings.Builder
	help := "larder <command> --help"
	if group == "" {
		b.WriteString(usageHeader)
	} else {
		fmt.Fprintf(&b, "Usage:\n  larder %s <command> [flags]\n\n", group)
		help = "larder " + group + " <command> --help"
	}
	b.WriteString("Commands:\n")
	for _, c := range table {
		if group == "" || strings.HasPrefix(c.name, group+" ") {
			fmt.Fprintf(&b, "  %-16s %s\n", c.name, c.summary)
		}
	}
	fmt.Fprintf(&b, "\nRun '%s' for a command's usage.\n", help)
	return b.String()
}

// flags returns the command's flag set and its runner.
func (c command) flags() (*flag.FlagSet, runner) {
	fs := flag.NewFlagSet("larder "+c.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs, c.setup(fs)
}

func (c command) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs, run := c.flags()
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, c.usage())
		return 0
	}
	if err == nil && fs.NArg() > 0 {
		err = fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if err != nil {
		fmt.Fprintf(stderr, "larder %s: %v\nRun 'larder %s --help' for usage.\n", c.name, err, c.name)
		return 2
	}
	return run(ctx, stdout, stderr)
}

// usage is the command's help, generated from its table entry and flags.
func (c command) usage() string {
	fs, _ := c.flags()
	var flags strings.Builder
	fs.VisitAll(func(f *flag.Flag) {
		arg, text := flag.UnquoteUsage(f)
		fmt.Fprintf(&flags, "  --%s %s\n      %s", f.Name, strings.ToUpper(arg), text)
		if f.DefValue != "" && f.DefValue != "false" {
			fmt.Fprintf(&flags, " (default %s)", f.DefValue)
		}
		flags.WriteByte('\n')
	})
	usage := "Usage:\n  larder " + c.name
	if flags.Len() == 0 {
		return usage + "\n\n" + c.about + "\n"
	}
	return usage + " [flags]\n\n" + c.about + "\n\nFlags:\n" + flags.String()
}

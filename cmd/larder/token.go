package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/jackc/pgx/v5/pgxpool"
)

func tokenCreateCommand() command {
	return command{
		name:    "token create",
		summary: "Create a token for a person or a cluster.",
		about: `Create a static token and print it. It is shown only once: larder does not store
it. Use it as the password of docker login, with any user name.

--read and --push take names separated by commas. A name is * for everything, a
prefix that ends in a slash such as docker.io/library/, or one repository.
Access to push includes access to read.

This needs the database and the root key, so run it where larder runs.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			name := fs.String("name", "", "`name` of who the token is for, shown in logs (required)")
			read := fs.String("read", "", "allow pulling these `names`")
			push := fs.String("push", "", "allow pushing these `names`")
			expires := fs.String("expires", "90d", "end the token after this `time`, such as 90d or 12h")
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				lifetime, err := config.ParseDuration(*expires)
				if err != nil {
					err = fmt.Errorf("--expires: %w", err)
				}
				if err == nil && *name == "" {
					err = errors.New("--name is required")
				}
				if err == nil && *read == "" && *push == "" {
					err = errors.New("the token would give no access; set --read or --push, for example --read '*'")
				}
				if err != nil {
					fmt.Fprintf(stderr, "larder token create: %v\nRun 'larder token create --help' for usage.\n", err)
					return 2
				}
				return withTokens(ctx, *path, stderr, func(tokens *auth.Tokens) error {
					secret, token, err := tokens.Create(ctx, *name, "", auth.Access{Read: split(*read), Push: split(*push)}, lifetime)
					if err != nil {
						return err
					}
					fmt.Fprintf(stderr, "Token %s for %s works until %s. It is not shown again:\n", token.ID, strconv.Quote(token.Name), token.Expires.Format(time.RFC3339))
					fmt.Fprintln(stdout, secret)
					return nil
				})
			}
		},
	}
}

func tokenListCommand() command {
	return command{
		name:    "token list",
		summary: "List the tokens that work.",
		about:   "List every token that has not expired, with what it gives access to. Tokens an\nissuer's login was exchanged for are included.",
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				return withTokens(ctx, *path, stderr, func(tokens *auth.Tokens) error {
					all, err := tokens.List(ctx)
					if err != nil {
						return err
					}
					for _, t := range all {
						issuer := t.Issuer
						if issuer == "" {
							issuer = "static"
						}
						fmt.Fprintf(stdout, "%s  %s  %s  %s  read=%s  push=%s\n", t.ID, t.Expires.Format(time.RFC3339), issuer,
							strconv.Quote(t.Name), strings.Join(t.Read, ","), strings.Join(t.Push, ","))
					}
					if len(all) == 0 {
						fmt.Fprintln(stderr, "There are no tokens. Create one with: larder token create --name NAME --read '*'")
					}
					return nil
				})
			}
		},
	}
}

func tokenRevokeCommand() command {
	return command{
		name:    "token revoke",
		summary: "End a token at once.",
		about:   "End a token. Every server refuses it from the next request on.\nlarder token list shows the ids.",
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			id := fs.String("id", "", "`id` of the token (required)")
			return func(ctx context.Context, stdout, stderr io.Writer) int {
				if *id == "" {
					fmt.Fprint(stderr, "larder token revoke: --id is required\nRun 'larder token list' for the ids.\n")
					return 2
				}
				return withTokens(ctx, *path, stderr, func(tokens *auth.Tokens) error {
					found, err := tokens.Revoke(ctx, *id)
					if err != nil {
						return err
					}
					if !found {
						return errors.New("there is no token with that id; larder token list shows them")
					}
					fmt.Fprintf(stdout, "revoked %s\n", *id)
					return nil
				})
			}
		},
	}
}

// withTokens runs do with the tokens of the configured database.
func withTokens(ctx context.Context, path string, stderr io.Writer, do func(*auth.Tokens) error) int {
	return withDatabase(ctx, path, "", stderr, func(cfg config.Config, pool *pgxpool.Pool, root *keys.Root) error {
		tokens, err := auth.Open(ctx, pool, root, cfg.Encryption.RecoveryRecipient)
		if err != nil {
			return err
		}
		return do(tokens)
	})
}

// withDatabase runs do with the configured database, whose schema must not be
// too old, and the root key. recoveryKey is a file, or empty.
func withDatabase(ctx context.Context, path, recoveryKey string, stderr io.Writer, do func(config.Config, *pgxpool.Pool, *keys.Root) error) int {
	return withKeys(ctx, path, recoveryKey, stderr, func(cfg config.Config, pool *pgxpool.Pool, root *keys.Root) error {
		if err := db.CheckSchema(ctx, pool); err != nil {
			return err
		}
		return do(cfg, pool, root)
	})
}

// withKeys is withDatabase for a database that may be empty.
func withKeys(ctx context.Context, path, recoveryKey string, stderr io.Writer, do func(config.Config, *pgxpool.Pool, *keys.Root) error) int {
	err := func() error {
		cfg, err := loadConfig(path)
		if err != nil {
			return err
		}
		root, err := keys.Load(cfg.Encryption.RootKeyFiles, cfg.Encryption.RecoveryRecipient)
		if err == nil && recoveryKey != "" {
			root, err = root.WithRecovery(recoveryKey)
		}
		if err != nil {
			return err
		}
		pool, err := db.Open(ctx, cfg.Database.URLFile)
		if err != nil {
			return err
		}
		defer pool.Close()
		return do(cfg, pool, root)
	}()
	if err != nil {
		fmt.Fprintf(stderr, "larder: %v\n", err)
		return 1
	}
	return 0
}

func split(names string) []string {
	return strings.FieldsFunc(names, func(r rune) bool { return r == ',' || r == ' ' })
}

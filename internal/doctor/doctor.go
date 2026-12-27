// Package doctor checks everything larder needs to run: the files the
// configuration names, the database, the buckets, login issuers, upstreams,
// telemetry and the other servers. Every check runs, whatever the others find,
// and each failure says how to fix it. It changes nothing but an object of its
// own in each bucket, which it deletes, and it prints nothing.
package doctor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/autobutler-org/larder/internal/agegate"
	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/replica"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
	"github.com/autobutler-org/larder/internal/upstream"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// checkTimeout bounds one check of something over the network, and
	// bucketTimeout one of a bucket, which takes several requests.
	checkTimeout  = 10 * time.Second
	bucketTimeout = 30 * time.Second
	// maxSkew is how far this machine's clock may be from Postgres's. The tokens
	// of issuers live for minutes and are checked with this machine's.
	maxSkew = 30 * time.Second
	// maxBackupAge is three of the intervals between backups.
	maxBackupAge = 3 * time.Hour
	// minPostgres is the oldest version, as server_version_num has it.
	minPostgres = 170000
)

// Result is what one check found. The text of Err has the problem in its first
// line and the fix after it.
type Result struct {
	// Name is what was checked, such as "database" or "upstream docker.io".
	Name string
	// Note is what a check found that did not fail, or why it was skipped.
	Note    string
	Skipped bool
	Err     error
}

// String is a line that starts with ok, skipped or failed. A failure has more,
// indented lines.
func (r Result) String() string {
	state, text := "ok", r.Note
	switch {
	case r.Err != nil:
		// Addresses in errors can carry signatures and passwords.
		state, text = "failed", strings.ReplaceAll(telemetry.Scrub(r.Err.Error()), "\n", "\n         ")
	case r.Skipped:
		state = "skipped"
	}
	return fmt.Sprintf("%-8s %s: %s", state, r.Name, text)
}

// Options changes how the running servers are checked.
type Options struct {
	// Wait is how long they get to use the configuration. Zero asks once.
	Wait time.Duration
	// Progress gets each change while they are waited for.
	Progress func(replica.Status)
}

// Run checks cfg and everything it names, and returns the results in a fixed
// order.
func Run(ctx context.Context, cfg config.Config, opts Options) []Result {
	groups := []func() []Result{
		func() []Result { return []Result{checkCertificate(cfg, time.Now())} },
		func() []Result { return checkDatabase(ctx, cfg, opts) },
		func() []Result { return []Result{checkBucket(ctx, "bucket", "storage", cfg.Storage)} },
	}
	if cfg.Backup != nil {
		groups = append(groups, func() []Result { return []Result{checkBucket(ctx, "backup bucket", "backup", *cfg.Backup)} })
	}
	for _, issuer := range cfg.Auth.Issuers {
		groups = append(groups, func() []Result { return []Result{checkIssuer(ctx, issuer)} })
	}
	groups = append(groups, checkUpstreams(ctx, cfg)...)
	groups = append(groups, func() []Result {
		ctx, cancel := context.WithTimeout(ctx, checkTimeout)
		defer cancel()
		note, err := telemetry.CheckExport(ctx)
		return []Result{{Name: "telemetry", Note: note, Err: err}}
	})
	found := make([][]Result, len(groups))
	var wg sync.WaitGroup
	for i, check := range groups {
		wg.Go(func() { found[i] = check() })
	}
	wg.Wait()
	return slices.Concat(found...)
}

// hint adds how to fix it to an error.
func hint(err error, format string, args ...any) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w\n%s", err, fmt.Sprintf(format, args...))
}

func checkCertificate(cfg config.Config, now time.Time) Result {
	r := Result{Name: "certificate"}
	if cfg.TLS == (config.TLS{}) {
		r.Skipped, r.Note = true, "tls is not set, so larder serves this machine only"
		return r
	}
	pair, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
	if err != nil {
		r.Err = hint(err, "Correct tls.cert_file and tls.key_file. They must be a PEM certificate chain and its key that this user can read")
		return r
	}
	public, err := url.Parse(cfg.PublicURL)
	if err != nil {
		r.Err = hint(errors.New("public_url is not an address"), "Set it to the https address clients use")
		return r
	}
	const fix = "Get a new certificate for the host in public_url and put it into tls.cert_file. Larder uses it without a restart"
	switch until := pair.Leaf.NotAfter; {
	case !now.Before(until):
		r.Err = hint(fmt.Errorf("the certificate expired at %s", until.UTC().Format(time.RFC3339)), fix)
	case pair.Leaf.VerifyHostname(public.Hostname()) != nil:
		r.Err = hint(fmt.Errorf("the certificate is not for %s", public.Hostname()), fix)
	default:
		r.Note = fmt.Sprintf("for %s until %s", public.Hostname(), until.UTC().Format(time.RFC3339))
	}
	return r
}

// checkDatabase makes the checks that need the database, or are better with it.
func checkDatabase(ctx context.Context, cfg config.Config, opts Options) []Result {
	within := func(do func(ctx context.Context) error) error {
		ctx, cancel := context.WithTimeout(ctx, checkTimeout)
		defer cancel()
		return do(ctx)
	}
	var pool *pgxpool.Pool
	// What needs the database and its tables is skipped without them.
	var missing string
	now, skew := time.Now(), time.Duration(0)
	var limits db.Limits
	reached := within(func(ctx context.Context) (err error) {
		if pool, err = db.Open(ctx, cfg.Database.URLFile); err != nil {
			return err
		}
		q := db.New(pool)
		if limits, err = db.ReadLimits(ctx, pool); err != nil {
			return hint(err, "Check that the user in database.url_file may connect and read the settings of the database")
		}
		before := time.Now()
		if now, err = q.Now(ctx); err != nil {
			return hint(err, "Check the database's log")
		}
		// The answer was given somewhere between the two.
		skew = before.Add(time.Since(before) / 2).Sub(now)
		return nil
	})
	if pool != nil {
		defer pool.Close()
	}
	database, schema, clock := Result{Name: "database"}, Result{Name: "schema"}, Result{Name: "clock"}
	if reached != nil {
		database.Err, missing, now = reached, "the database was not reached", time.Now()
		for _, r := range []*Result{&schema, &clock} {
			r.Skipped, r.Note = true, missing
		}
	} else {
		database.Note, database.Err = checkVersion(limits.Version)
		clock.Note, clock.Err = checkSkew(skew)
		schema.Note = "every migration is applied"
		if err := within(func(ctx context.Context) error { return db.CheckSchema(ctx, pool) }); err != nil {
			schema.Err, missing = hint(err, "Run larder migrate with this configuration"), "the schema is not ready"
		}
	}

	keysResult := Result{Name: "root key"}
	root, err := keys.Load(cfg.Encryption.RootKeyFiles, cfg.Encryption.RecoveryRecipient)
	switch {
	case err != nil:
		keysResult.Err = err
	case missing != "":
		keysResult.Skipped, keysResult.Note = true, "it is a valid key, but "+missing
	default:
		keysResult.Err = within(func(ctx context.Context) (err error) {
			keysResult.Note, err = checkDataKeys(ctx, pool, root)
			return err
		})
	}

	exceptions, err := agegate.LoadExceptions(cfg.AgeGate.ExceptionsFile, now)
	exceptionsResult := Result{
		Name: "exceptions", Note: fmt.Sprintf("%d allowed, %d denied", len(exceptions.Allow), len(exceptions.Deny)),
		Err: hint(err, "Correct age_gate.exceptions_file. Until then running servers keep their previous rules, and none can start"),
	}

	servers, connections := Result{Name: "servers"}, Result{Name: "connections"}
	switch {
	case missing != "":
		servers.Skipped, servers.Note = true, missing
	case err != nil:
		servers.Skipped, servers.Note = true, "the exceptions file is not valid, so there is nothing to compare"
	default:
		var status replica.Status
		status, servers.Err = checkServers(ctx, pool, cfg, exceptions, opts)
		servers.Note = status.String()
	}
	if reached != nil {
		connections.Skipped, connections.Note = true, missing
	} else {
		running := 0
		if missing == "" {
			_ = within(func(ctx context.Context) error {
				// Only to count them; the check of the servers reports an error.
				status, err := replica.Check(ctx, pool, "")
				running = status.Running
				return err
			})
		}
		own := pool.Config()
		connections.Note, connections.Err = checkConnections(limits.Connections, int(own.MaxConns), running,
			strings.Contains(own.ConnString(), "pool_max_conns"))
	}
	backups := Result{Name: "backups"}
	switch {
	case cfg.Backup == nil:
		backups.Skipped, backups.Note = true, "backup is not set, so a lost database takes the hosted images with it"
	case missing != "":
		backups.Skipped, backups.Note = true, missing
	default:
		_ = within(func(ctx context.Context) error {
			seconds, err := db.New(pool).BackupAge(ctx)
			backups.Note, backups.Err = checkBackupAge(time.Duration(seconds*float64(time.Second)), err)
			return nil
		})
	}
	return []Result{database, schema, clock, connections, keysResult, exceptionsResult, servers, backups}
}

func checkVersion(version int) (string, error) {
	if version < minPostgres {
		return "", hint(fmt.Errorf("it is Postgres %d, and larder needs %d or later", version/10000, minPostgres/10000), "Upgrade Postgres, or name another one in database.url_file")
	}
	return fmt.Sprintf("Postgres %d answers", version/10000), nil
}

// checkSkew judges how far this machine's clock is ahead of Postgres's.
func checkSkew(skew time.Duration) (string, error) {
	off := skew.Abs().Round(time.Millisecond)
	if off > maxSkew {
		word := map[bool]string{true: "ahead of", false: "behind"}[skew > 0]
		return "", hint(fmt.Errorf("this machine's clock is %s %s the database's", off, word), "Synchronize both with NTP, for example with systemd-timesyncd or chrony. Ages go by the database's clock, and logins from issuers by this machine's")
	}
	return fmt.Sprintf("%s from the database's", off), nil
}

// checkConnections compares the connections that running servers can open, each
// up to pool of them, with the most the database accepts. set says that the URL
// has the size of the pool.
func checkConnections(most, pool, running int, set bool) (string, error) {
	// During an upgrade every old server may still finish transfers while its
	// successor runs.
	servers := 2 * max(running, 1)
	text := fmt.Sprintf("%d of %d are enough for %d servers with up to %d each, twice those that run, as during an upgrade", servers*pool, most, servers, pool)
	if !set {
		text += "; each server has 4, or one per CPU if that is more, and this is the number for this machine"
	}
	if servers*pool <= most {
		return text, nil
	}
	return "", hint(fmt.Errorf("the database accepts %d, but %d servers with up to %d each, twice those that run, as during an upgrade, can need %d", most, servers, pool, servers*pool),
		"Add pool_max_conns=%d to the query of the URL in database.url_file, or raise max_connections of Postgres and the limits of the user and the database", max(most/servers, 1))
}

// checkDataKeys makes sure that root opens every data key.
func checkDataKeys(ctx context.Context, pool *pgxpool.Pool, root *keys.Root) (string, error) {
	stored, err := db.New(pool).DataKeys(ctx)
	if err != nil {
		return "", hint(fmt.Errorf("read the data keys: %w", err), "Check the database's log")
	}
	for _, key := range stored {
		if _, err := root.DataKey(keys.Wrapped{ID: key.ID, Sealed: key.Wrapped, MAC: key.Mac}); err != nil {
			return "", hint(fmt.Errorf("data key %d: %w", key.ID, err), "Check that encryption.root_key_files names the root key this database was created with")
		}
	}
	if len(stored) == 0 {
		return "it is valid, and the first server to start creates a data key", nil
	}
	return fmt.Sprintf("it opens all %d data keys", len(stored)), nil
}

// checkServers compares the running servers with cfg and exceptions.
func checkServers(ctx context.Context, pool *pgxpool.Pool, cfg config.Config, exceptions agegate.Exceptions, opts Options) (replica.Status, error) {
	const fix = "Start larder serve, or send SIGHUP to servers after a change to the exceptions file and restart them after any other; a server's log says if it refused the file"
	hash, err := replica.Hash(cfg, exceptions)
	if err != nil {
		return replica.Status{}, hint(err, fix)
	}
	if opts.Wait <= 0 {
		status, err := replica.Check(ctx, pool, hash)
		switch {
		case err != nil:
			return status, hint(err, "Check the database's log")
		case !status.Match():
			return status, hint(errors.New(status.String()), fix)
		}
		return status, nil
	}
	waiting, cancel := context.WithTimeout(ctx, opts.Wait)
	defer cancel()
	var last replica.Status
	err = replica.Wait(waiting, pool, hash, time.Second, func(s replica.Status) {
		last = s
		opts.Progress(s)
	})
	if errors.Is(err, context.DeadlineExceeded) {
		err = fmt.Errorf("after %s the running servers still do not all use this configuration: %s", opts.Wait, last)
	}
	return last, hint(err, fix)
}

func checkBackupAge(age time.Duration, err error) (string, error) {
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "none yet; the first server that runs with a backup bucket takes one", nil
	case err != nil:
		return "", hint(fmt.Errorf("ask when the last one was taken: %w", err), "Check the database's log")
	case age > maxBackupAge:
		return "", hint(fmt.Errorf("the last one was taken %s ago, and one is due every hour", age.Round(time.Minute)), "Find `the backup failed` in the servers' logs for the reason, correct it, and run larder backup")
	}
	return fmt.Sprintf("the last one was taken %s ago", age.Round(time.Minute)), nil
}

func checkBucket(ctx context.Context, name, section string, cfg config.Storage) Result {
	ctx, cancel := context.WithTimeout(ctx, bucketTimeout)
	defer cancel()
	return Result{Name: name, Note: "the bucket " + cfg.Bucket + " can be listed, written, read and deleted from", Err: store.CheckBucket(ctx, section, cfg)}
}

func checkIssuer(ctx context.Context, cfg config.Issuer) Result {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	r := Result{Name: "issuer " + cfg.Name, Note: "it gives its keys"}
	if cfg.KeysFile != "" {
		r.Note = "its keys_file is valid"
	}
	issuers, err := auth.NewIssuers(config.Auth{Issuers: []config.Issuer{cfg}}, func(_ string, next http.RoundTripper) http.RoundTripper { return next })
	if err == nil {
		err = issuers.Check(ctx)
	}
	r.Err = hint(err, "Check issuer, ca_file, token_file and keys_file of %s in auth.issuers, and that this machine may reach the issuer. If it cannot, save the issuer's keys and name them in keys_file", cfg.Name)
	return r
}

// checkUpstreams returns one check for each server that content comes from.
func checkUpstreams(ctx context.Context, cfg config.Config) []func() []Result {
	var checks []func() []Result
	add := func(name, setting, more string, ask func(ctx context.Context, tel *telemetry.Telemetry) error) {
		checks = append(checks, func() []Result {
			ctx, cancel := context.WithTimeout(ctx, checkTimeout)
			defer cancel()
			tel, err := telemetry.Off(ctx)
			if err == nil {
				err = ask(ctx, tel)
			}
			return []Result{{Name: "upstream " + name, Note: "it answers", Err: hint(err,
				"Check %s%s, and that this machine may reach it. Behind a proxy, set HTTPS_PROXY. What larder has cached is served meanwhile", setting, more)}}
		})
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.OCI.Upstreams)) {
		from, more := cfg.OCI.Upstreams[name], ""
		if from.CredentialsFile != "" {
			more = " and its credentials_file"
		}
		add(name, "oci.upstreams."+name, more, func(ctx context.Context, tel *telemetry.Telemetry) error {
			client, err := upstream.New(name, from, tel)
			if err != nil {
				return err
			}
			return client.Check(ctx)
		})
	}
	// Small answers that only the right kind of server gives.
	file := func(name, setting, address, path string, query url.Values) {
		if address == "" {
			return
		}
		add(name, setting, "", func(ctx context.Context, tel *telemetry.Telemetry) error {
			files, err := upstream.NewFiles(name, address, "doctor", tel)
			if err != nil {
				return err
			}
			resp, err := files.Get(ctx, path, query)
			if err != nil {
				return fmt.Errorf("ask for %s: %w", path, err)
			}
			return resp.Body.Close()
		})
	}
	file(config.NPMName, "npm.url", cfg.NPM.URL, "/-/ping", nil)
	file(config.PubName, "pub.url", cfg.Pub.URL, "/api/packages/path", nil)
	if cfg.Go != nil {
		_, sums := cfg.Go.Checksums()
		file(config.GoMirror, "go.url", cfg.Go.URL, "/golang.org/x/text/@v/list", nil)
		file(config.GoIndex, "go.index", cfg.Go.Index, "/index", url.Values{"limit": {"1"}})
		file(config.GoSumDB, "go.sumdb", sums, "/latest", nil)
	}
	return checks
}

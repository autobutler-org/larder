# `AGENTS.md`

These instructions tell coding agents and contributors how to work in this repository. [`CLAUDE.md`](CLAUDE.md) imports
this file, so this is the one place to edit.

larder is a small artifact registry: a pull-through cache with a minimum package age, and post-quantum encryption of
what it stores. The plan is in [the epic](https://github.com/autobutler-org/larder/issues/1) and
[docs/design.md](docs/design.md).

## Layout

```text
cmd/larder/       the binary: the command table (commands.go) that dispatch and all help come from, and exit codes
internal/config/  the configuration file: strict parsing and validation
internal/testenv/ a Postgres schema and an S3 bucket of its own for each test that asks
deploy/           image/, the Helm chart in chart/, the systemd unit and archives in linux/, dashboards and alerts in
                  observability/, the egress rule for CI runners in errand/; its tests install them as docs/ says
compose.yaml      the Postgres and the S3-compatible server the tests use
internal/server/  puts the parts below together; its tests run larder against a fake registry and OTLP collector
internal/auth/    who a caller is and what they may use: tokens, OpenID Connect issuers, access rules; no HTTP serving
internal/login/   the HTTP side of internal/auth: challenges, /token and /auth/oidc
internal/oci/     the HTTP handlers for the OCI distribution API, pulls and pushes; no caching rules
internal/goproxy/ the HTTP handlers for Go modules and the checksum database; no caching rules
internal/goindex/ reads the Go index, which says when each module version was released; one server at a time
internal/npm/     the HTTP handlers for the npm registry API; no caching rules
internal/pub/     the HTTP handlers for the pub repository API, for dart and flutter; no caching rules
internal/agegate/ the age decision, a pure function, and the exceptions file; no clock, no storage
internal/registry/ the pull-through cache: age gate, store, then upstream, verify, store, serve; packages.go does
                  it for packages, with npm.go, packument.go and pub.go for what differs; the hourly tag watch
                  (watch.go); layers sent while they are fetched (pending.go); also which names are hosted, and the rules for pushed manifests; no HTTP serving
internal/upstream/ requests to a remote registry, and its login (go-containerregistry), and to Docker Hub's API for push
                  times (tags.go); packages.go, npm.go and pub.go for packages; no digests, no storage
internal/store/   stored content: encrypted objects in the bucket and their rows in Postgres, and the order both are written in;
                  the bucket's limits, retries, uploads and doctor check (bucket.go); small objects in memory
                  (memory.go); eviction and cleanup (cleanup.go); the signed records of when a manifest was first seen (seen.go) and what the tag watch
                  noted (watch.go); blobs read while they are fetched (share.go); uploads that span requests, tags and referrers of hosted repositories; key rotation
                  (rotate.go)
internal/backup/  snapshots of the database and copies of hosted objects in a second bucket, and restoring them; a new table
                  goes into tables or leftOut in snapshot.go
internal/doctor/  every check of larder doctor, each with its fix; cmd/larder prints them
internal/replica/ which configuration each running server uses; no server acts on it, but key rotation asks it first
internal/keys/    the root key file, and the secrets in Postgres that are encrypted to it; no database access
internal/db/      the Postgres pool, migrations/ and the sqlc output of sql/queries/, some of it sent in
                  one round trip (batch.go); no rules
internal/telemetry/ OpenTelemetry providers, instruments, and the HTTP server and client instrumentation
docs/             design.md (the v1 plan), configuration.md (the settings that work today), observability.md (the
                  metric catalog, which a test checks, and the alerts), recovery.md (restoring and changing keys),
                  kubernetes.md and linux.md (deployment), clients.md (client setup)
```

## Make targets

Use the Makefile, not ad-hoc commands. `make help` lists the targets. Before pushing, run `make format`, `make tidy`,
`make check` and `make services/up test/services services/down`.

- The Go version is pinned once, on the `go` line of `go.mod`. The Makefile reads it into `GOTOOLCHAIN`.
- Dev tools are `tool` directives in `go.mod` and run as `go tool <name>`. Do not install them globally.

## Go conventions

- Handlers and `main` only parse input, call a function in `internal/`, and shape the output. Packages in `internal/`
  need no CLI context and are tested without it.
- Each command is an entry in the command table, with flags on a standard `flag` FlagSet. Exit codes are 0 for success,
  2 for a usage error and 1 for a runtime failure. Error text says what to do next.
- Every package has a doc comment that says what it does and what it does not do.
- Wrap errors with context: `fmt.Errorf("...: %w", err)`.
- No mutable package-level state. The version variables are `var` only because `-ldflags -X` needs it.
- Logs use `log/slog` with key-value pairs. Never log a credential, a token or a URL's query string.
- The server is stateless. Nothing may live only in memory or on disk if another server would need it.
- Cryptography comes from `filippo.io/age` and the standard library. Never print or log a private key.
  Public keys are not secrets, so a row that says who may read what, or holds a wrapped key, needs an HMAC that is
  checked before the row is used.
- Ages and expiries use Postgres's clock (`store.Now`), never `time.Now`. Every new way to get content asks the age gate.
- The binary builds with `CGO_ENABLED=0`.
- After changing `sql/queries` or a migration, run `make generate`. Never edit a merged migration; add one.
- A new metric or label needs a row in `docs/observability.md`. Label values come from fixed lists or the
  configuration, never from a client or an upstream.
- Every path needs a login unless `internal/server` lists it as open. Check access before looking anything up, so an
  answer never tells a caller without access what exists.
- `larder doctor` checks what a new setting names, and each failure says how to fix it.
- A new request path sets its route, operation and outcome through `telemetry.Describe`, and joins
  `TestSecretsAreNotExported`.

## Tests

Write the test first and watch it fail. Tests sit beside the code, use the standard `testing` package, and need nothing
beyond this machine. Use table-driven tests where a function has several input cases.

Database and storage code is tested against a real Postgres and a real S3-compatible server, never a fake.
`internal/testenv` reads `LARDER_TEST_DATABASE_URL` and `LARDER_TEST_S3_URL`, which `make test/services` sets. Without
them those tests are skipped, and in CI they fail.

`make test/kind`, `make test/debian` and `make test/alerts` test what is in `deploy/` for real. CI runs them.

## Releases

To release, raise `version` and `appVersion` in `deploy/chart/larder/Chart.yaml`, both to the same. Once that is on
`main`, the release workflow publishes the image, the chart, the archives and the tag.

## Pull requests and commits

- **Branch:** `<issue number>_short-description`.
- **Title:** `<issue number>: add null check`, lowercase and imperative. It becomes the commit subject on squash merge.
- **Body:** what changed, how it was tested, and `Closes #N`.
- **Commits:** signed off with `git commit -s`.
- **No AI attribution** and no agent session links in commits, pull requests, comments or issues.
- Docs change in the same pull request as the code they describe. Use American spelling.

## Scope

Build what the issue asks for. Never start, stop or restart a server yourself; prove a change with tests.

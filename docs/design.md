# Larder design

This is the plan for v1. Most of it is not built yet: the [issues](https://github.com/autobutler-org/larder/issues/1) hold the
build order, and [configuration.md](configuration.md) lists the settings that work today.

## Goals

- Cache images and packages from public registries, and keep serving them when a registry is down.
- Refuse any release younger than a set age, and steer clients to an older version where the protocol allows it.
- Host the org's own OCI images and charts.
- Encrypt every stored artifact before it reaches disk or object storage, with post-quantum key wrapping.
- Report the four golden signals through OpenTelemetry from the first running version.
- One binary, one config file, one SQLite file, one root key. The same binary on Kubernetes and Linux.

## Non-goals for v1

- More than one running replica, or automatic failover
- Hosting private npm, Go or pub packages
- PyPI, Cargo, Terraform, Maven, Nix, apt and other protocols
- A web UI, or an API for editing policy
- Vulnerability scanning, license policy, signature verification policy
- Virtual repositories that merge several upstreams under one name
- Replication, storage quotas per team, and serving outside customers
- An automatic bypass for releases that fix a CVE

## Architecture

```mermaid
flowchart LR
  subgraph clients [Clients]
    ci[Errand jobs]
    kube[Kubernetes nodes]
    dev[Developers]
  end
  subgraph larder [larder serve, one process]
    auth[Login and access rules]
    proto[Protocol handlers: OCI, npm, Go, pub]
    gate[Age gate]
    fetch[Fetcher: one fetch per item, verify digest]
    crypt[age encryption]
    jobs[Background: tag watch, Go index, cleanup, backup]
  end
  up[Public registries]
  db[(SQLite: names, digests, first seen, tokens)]
  blobs[(Encrypted objects: local disk or Spaces)]
  root[Root key file]
  otel[OpenTelemetry collector, optional]
  clients --> auth --> proto --> gate
  gate --> fetch --> up
  fetch --> crypt --> blobs
  proto --> crypt
  gate --> db
  jobs --> db
  jobs --> up
  root --> crypt
  larder --> otel
```

It is one Go program that follows the factory repo's conventions, with factory used as a code reference only: a `cmd/larder` command table on the standard `flag` package, business logic in `internal/`, handlers that only translate, sqlc queries, embedded migrations, a Makefile, and `larder doctor`.

Each protocol is a plain package with its own handlers. They share four functions: authorize a request, decide an age, fetch once, and open or store a blob. There is no plugin system.

### Names and addresses

| Protocol | Client setting |
| --- | --- |
| OCI | `larder.example.com/docker.io/library/caddy:2`. The first path segment names the upstream. Our own images use `larder.example.com/autobutler/…` |
| npm | `registry=https://larder.example.com/npm/` |
| Go | `GOPROXY=https://larder.example.com/go`, with no `,direct` |
| pub | `PUB_HOSTED_URL=https://larder.example.com/pub` |

Naming Larder in the image reference works on any cluster and cannot fall back to the original registry. A containerd mirror can be added later where nodes allow it.

## Configuration

```yaml
listen: ":8443"
public_url: https://larder.example.com
tls: {cert_file: /etc/larder/tls.crt, key_file: /etc/larder/tls.key}

data_dir: /var/lib/larder            # SQLite and encrypted temporary files
storage:
  kind: s3                           # or: filesystem, with a path
  endpoint: https://nyc3.digitaloceanspaces.com
  bucket: example-larder
  credentials_file: /etc/larder/s3
  max_cache_bytes: 500GiB            # hosted images do not count and are never evicted

encryption:
  root_key_file: /etc/larder/root.key
  recovery_recipient: age1pq1…       # optional; the private half stays offline

age_gate:
  mode: enforce                      # or: observe, which records and allows
  min_age: 7d
  exceptions_file: /etc/larder/exceptions.yaml

oci:
  upstreams:
    docker.io: {url: https://registry-1.docker.io, credentials_file: /etc/larder/dockerhub}
    ghcr.io:   {url: https://ghcr.io}
  trusted:                           # no age required
    - ghcr.io/autobutler-org/
  hosted: [autobutler/]              # never fetched from anywhere
npm:
  url: https://registry.npmjs.org
  private: ["@autobutler/*"]         # never asked for upstream
go:
  url: https://proxy.golang.org
  sumdb: sum.golang.org
  private: ["github.com/autobutler-org/private-*"]
pub:
  url: https://pub.dev
  private: ["autobutler_*"]

auth:
  issuers:
    - name: github
      issuer: https://token.actions.githubusercontent.com
      audience: https://larder.example.com
    - name: cluster
      issuer: https://kubernetes.default.svc
      audience: https://larder.example.com
      ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
      token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
  rules:
    - issuer: github
      match: {repository_id: "123456", ref: refs/heads/main}
      push: [autobutler/quark/]
    - issuer: cluster
      match: {sub: "system:serviceaccount:ci-runners:errand-runner"}
      read: ["*"]
```

Parsing is strict, and unknown keys are errors. `larder config check` validates the file. SIGHUP reloads exceptions only; other changes need a restart. OpenTelemetry has no section here because it uses the standard `OTEL_*` variables.

## Request flows

### Pull-through

1. Authenticate the caller and check access to the name.
2. Match the name to one source. Hosted and `private` names stop here if Larder does not have them. They never reach an upstream.
3. For a listing or tag, use the cached copy if it is fresh (5 minutes by default). Otherwise revalidate with the upstream. Docker Hub tags are checked with HEAD, which does not count as a pull.
4. Ask the age gate.
5. For a file, serve the stored object if present.
6. On a miss, start one fetch per item. Other callers wait for the same fetch. It continues if the first caller disconnects, up to a time limit.
7. Encrypt the stream into a temporary file while hashing the plaintext. Compare the digest or checksum with the metadata. Store the object, record it, then serve it. A mismatch is discarded and reported.

Serving only after verification means no client gets unverified bytes, and plaintext never touches the disk. The cost is a delay on the first pull of a large layer. A 2 GiB test decides whether v1 needs streaming.

**When an upstream fails:** stale listings are served for up to 7 days, with a `Warning` header and a log line, and stored files keep working. Upstream 429 responses are honored with `Retry-After`. A confirmed 404 is remembered for one minute.

**When a version disappears upstream** before it reached the minimum age, it never becomes available. This matters because removed malware is the case the gate exists for. A version already allowed stays available. A `deny` entry in the exceptions file removes one by hand.

### Age gate

```text
decide(protocol, name, version or digest):
  denied by the exceptions file             -> refuse
  allowed by an unexpired exception         -> allow, log its reason
  hosted here, or from a trusted prefix     -> allow
  released = trustworthy time for the protocol
  released unknown                          -> refuse
  now - released < min_age                  -> refuse, or allow and log in observe mode
  otherwise                                 -> allow
```

| Protocol | `released` | Listing | Exact version |
| --- | --- | --- | --- |
| OCI | First time Larder saw the digest. For Docker Hub, the push time when its digest matches, if earlier | A tag resolves to the newest digest it had that is old enough | 403 `DENIED` |
| npm | `time[version]` from the full document | Remove versions that are too new. Move `latest` to the highest allowed stable version, and drop other tags that point at removed versions | 403 on the version document and the tarball |
| Go | The later of the `.info` time and the Go index time | Filter `@v/list` and `@latest` | 403 on `.info` and `.zip`. `.mod` is allowed because it only describes the graph |
| pub | `published` | Remove versions and recompute `latest` | 403 on the archive |

Details that are easy to get wrong:

- **Every path is gated**, including files already in the cache, HEAD requests and digest pulls.
- **OCI children inherit.** Child manifests and layers are served only through a manifest that passed the gate. Signatures and attestations follow the image they describe.
- **OCI tag watch.** Hourly, Larder lists tags for image repositories used in the last 30 days and records new or moved ones. Their clock then starts at release instead of at first use. The first listing of a repository is a baseline and grants no age.
- **Go index.** Larder keeps the entries younger than `min_age`. A version seen for the first time is refused until the index has been read past that moment, so a brand-new version cannot slip through. Until the first read completes, which takes minutes, Go requests return 503. Go toolchain downloads are modules too, so an urgent Go release needs an exception.
- **Clock.** Age depends on the server's clock. `larder doctor` and a startup check compare it with an upstream's `Date` header.

A refusal says what to do:

```text
larder: npm left-pad 9.9.9 was published 2026-12-24T10:00:00Z and is available after
2026-12-31T10:00:00Z (minimum age 7d). For an urgent fix, add it to exceptions.yaml.
```

### Exceptions

```yaml
allow:
  - {protocol: npm, name: next, version: 16.2.1, reason: "CVE-2026-0000", approved_by: alice, expires: 2027-01-08}
  - {protocol: oci, name: docker.io/library/caddy, digest: "sha256:…", reason: first use, approved_by: alice, expires: 2027-01-08}
deny:
  - {protocol: npm, name: bad-package, version: "*", reason: malware report}
```

The file lives in a git repository, so review and history come for free. An allow entry needs an exact version or digest, a reason, an approver and an expiry of at most 30 days. Each use is logged with the caller. There is no API or command that changes policy, so a stolen token cannot open the gate.

## Encryption

### Keys

```text
root key        an age post-quantum identity, in a file outside the data
  -> data key   an age post-quantum identity, stored in SQLite,
                encrypted to the root key and to the optional recovery key
     -> object  an age file, encrypted to the current data key
```

- `larder key generate` writes the root key with mode 0600. Larder never creates one silently.
- **Rotate the root key:** decrypt the data keys, encrypt them to the new root key, and commit in one transaction. No object changes. Take a new backup, then destroy the old key and the old backups.
- **Rotate the data key:** new objects use a new key. Old objects stay readable under theirs. After a suspected leak, purge the cache and re-encrypt hosted objects. Changing only the root key does not help someone who already copied a data key.
- The recovery key is why public-key wrapping is useful at all. The server can encrypt to it and cannot read its private half.

### Object format

An object is a standard age v1 file with one `mlkem768x25519` recipient. The payload is a series of 64 KiB chunks sealed with ChaCha20-Poly1305. Any age 1.3 or later tool can read it with the data key. Larder adds no format of its own.

- **Names.** An object is called `o/<128 random bits>`. The database maps a plaintext digest to it. A bucket listing shows sizes and times but no digests.
- **Binding.** The database stores the plaintext size and a SHA-256 of the age header. On open, both must match. This stops someone with write access to the bucket from swapping one object for another.
- **Whole reads** decrypt as a stream. **Range reads** use `age.DecryptReaderAt` with `http.ServeContent`, reading storage in 4 MiB pieces. Only authenticated plaintext is ever sent.
- **No redirects.** Storage holds ciphertext, so Larder never hands out signed storage links. All traffic passes through the server, which makes its network link the throughput limit.
- **Deduplication** is one object per plaintext digest inside one Larder. Access is checked per repository first, so asking for a digest never reveals that another repository holds it.

### Post-quantum status, stated precisely

| Layer | v1 | Status |
| --- | --- | --- |
| Artifact bytes | ChaCha20-Poly1305, from age's 128-bit file key | Adequate against quantum attack according to NIST |
| Key wrapping | ML-KEM-768 with X25519, through HPKE | Post-quantum, and still safe if either half fails |
| Connections | TLS 1.3 with Go's defaults | Post-quantum when the client supports it. Larder terminates TLS itself, so a load balancer does not decide |
| Certificates and artifact signatures | Classical | Not post-quantum. This allows no later decryption of recorded data |
| Database | Not encrypted by Larder | Use an encrypted volume |

## Threat model

| Threat | Protected? |
| --- | --- |
| Bucket, disk or backup copied, now or stored for later quantum decryption | Yes for artifact contents |
| Someone alters, truncates or swaps stored objects | Detected. They can still delete them |
| Database file copied | Data keys stay wrapped. Package names, digests and access rules are exposed |
| Bucket listing read | Sizes, counts and times are exposed. Sizes can identify some public images |
| Recorded network traffic | Yes when the client negotiated the hybrid exchange |
| **Larder server or root key compromised** | **No.** The server can read everything and serve altered artifacts. Client lockfiles and image digests are the remaining defense |
| A new malicious release | Refused until it reaches the minimum age. Not detected after that |
| A backdated Go commit or image date | Yes. Neither date is trusted |
| Private name registered publicly | Yes. Private names are never looked up upstream |
| A CI job goes around Larder | Only if the network blocks direct access. Errand needs an egress rule |
| A CI job poisons the cache | Yes. Clients cannot write to cached names |
| Upstream registry itself compromised | No, beyond the delay |

Fetches go only to configured hosts. Redirects are followed with a limit, never to private addresses, and credentials are not sent to a different host.

## Authentication

Everything needs a login except `/healthz` and `/readyz`. There are two kinds of credential:

- **Static tokens** for people and for Kubernetes pull secrets. `larder token create --name alice --read '*' --expires 90d` prints it once. The database keeps a SHA-256 of the 256-bit random value.
- **OIDC tokens** from GitHub Actions or a Kubernetes service account. The caller posts one to `/auth/oidc` and gets a Larder token valid for one hour, limited by the first matching rule. Rules must match at least one identity claim in addition to the issuer and audience.

A single function accepts a Larder token as a bearer token or as a Basic password, which covers npm, Go (netrc), pub and Docker. For OCI, `/v2/` answers with the usual challenge, and `/token` returns a short-lived token limited to the requested repositories.

GitHub does not give OIDC tokens to workflows from forks in the usual setup. Errand's runner pods therefore read with their service account, and only trusted branches get push rights through GitHub's token.

Kubernetes nodes pull with a read-only static token in a pull secret. If the cluster's issuer keys cannot be fetched from where Larder runs, a rule can name a local key file.

**Fob is optional.** Larder reads its root key and credentials from files and never calls Fob. Fob may write those files or the Kubernetes Secret ahead of time. Neither needs the other to start: Larder's image is also published to GHCR, and a copy of the root or recovery key is kept outside both systems.

## Observability

OpenTelemetry is part of the walking skeleton. Factory's `internal/telemetry` is the reference for the package shape, the trace IDs on log lines, and the test that fails when the metric catalog and the code disagree. Larder differs in exporting metrics and logs over OTLP too.

### Setup

- Traces, metrics and logs go out over OTLP, configured only by the standard `OTEL_*` variables. The SDK's `autoexport` package reads them. `OTEL_METRICS_EXPORTER=prometheus` gives a scrape endpoint instead.
- **No collector is fine.** With no OTLP endpoint and no exporter set, nothing is exported, no connection is attempted and no warning appears. A collector that is down never blocks or fails a request.
- Logs are JSON on stderr through `slog` in every case, with `trace_id` and `span_id`, and are also sent over OTLP when it is on.
- Inbound W3C `traceparent` is continued. Baggage is ignored.
- Each upstream call has a client span. Trace headers are sent only to upstreams marked `trace: true`, meaning ones we run. Public registries get no trace IDs from us.
- HTTP and database telemetry use OpenTelemetry semantic conventions. Larder's own instruments start with `larder.`.

### Golden signals

| Signal | Instrument | Type | Labels |
| --- | --- | --- | --- |
| Latency | `http.server.request.duration` | histogram, s | method, status, route |
| | `larder.request.time_to_first_byte` | histogram, s | `protocol`, `cache`, `outcome` |
| | `http.client.request.duration` | histogram, s | `upstream`, method, status, `error.type` |
| | `larder.storage.operation.duration` | histogram, s | `operation`, `backend`, `result` |
| Traffic | `larder.requests` | counter | `protocol`, `operation`, `cache`, `outcome` |
| | `larder.transfer` | counter, bytes | `protocol`, `direction` (`to_client`, `from_client`, `from_upstream`) |
| Errors | `larder.requests` by `outcome` | counter | as above |
| | `larder.age_gate.decisions` | counter | `protocol`, `decision`, `mode` |
| | `larder.integrity.failures` | counter | `source` (`upstream`, `storage`) |
| Saturation | `larder.storage.usage`, `larder.storage.limit` | gauge, bytes | `kind` (`cache`, `hosted`, `data_dir`) |
| | `larder.fetches.active`, `larder.fetches.limit`, `larder.fetches.waiting` | gauge | `upstream` |
| | `larder.uploads.active` | gauge | |
| | `http.server.active_requests` | up-down counter | method |
| | `db.client.connection.count`, `.max`, `.wait_time` | gauge, histogram | state |
| | Go runtime memory and goroutines | standard | |
| Background work | `larder.job.last_success.age` | gauge, s | `job` (`tag_watch`, `go_index`, `cleanup`, `backup`) |

Time to first byte is separate because the total time of a large layer mostly measures the client's connection. Splitting it by `cache` keeps slow upstreams from hiding a slow Larder.

`outcome` separates whose fault a failure is:

| `outcome` | Meaning | Uses error budget? |
| --- | --- | --- |
| `ok` | Served, including stale copies | No |
| `policy_denied` | Age gate or deny list. HTTP 403 | **No. This is Larder working** |
| `client_error` | Bad request, login failure, not found, client disconnected | No |
| `upstream_error` | The upstream failed and Larder had no copy. HTTP 502, 503 or 504 | No, but it has its own alert |
| `server_error` | Larder's fault: storage, database, bad data, bug, own timeout, overload | **Yes** |

A stored object that fails authentication is a `server_error` and an integrity failure. An upstream digest mismatch is an `upstream_error` and an integrity failure.

### Label and privacy rules

- Labels take values from fixed lists or the config file. Package names, versions, image names, digests, users, tokens, raw paths, redirect hosts and client addresses are never metric labels. The largest custom counter has at most 4 protocols × 6 operations × 5 cache states × 5 outcomes, or 600 series.
- `cache` is `hit`, `miss`, `stale`, `hosted` or `none`. The upstream's config name replaces `server.address`, because redirect targets are unbounded. The server's own `server.address` is a constant, because clients choose the Host header.
- Names, versions and digests may appear on spans and in logs, where they are useful for tracing one failure.
- No credentials anywhere. `Authorization`, cookies, tokens, OIDC claims beyond the matched rule and subject, and key material are never recorded. Query strings are removed from every recorded URL, since registries put signatures in them. `otelhttp` already hides some known signature parameters, which is not enough. A test sends marked secrets through every path and searches all exported telemetry for them.

### Service level objectives

Proposed targets over 28 days:

1. **Availability, 99.9%.** Good requests are those whose outcome is not `server_error`, out of all requests except `client_error`. This allows about 40 minutes of total failure.
2. **Latency, 99% of cache hits start within 250 ms.** Measured by time to first byte with `cache="hit"`. The number is a guess until the first month of data.

A server that is down records nothing, so metrics from inside Larder overstate availability. An outside check pulls one small cached image every minute, and its failures count against the first objective. Deploys use the same budget, since one replica means a short gap.

Alerts: fast and slow budget burn, `upstream_error` rate by upstream, any integrity failure, storage above 85%, and a background job more than three intervals late.

## Storage and cleanup

### Metadata: SQLite

SQLite for v1, through `modernc.org/sqlite`, which quark already uses and which needs no C compiler.

- Larder must start before most other services, including a Postgres whose image it may cache.
- The Linux box needs nothing else installed.
- The load is small rows and one process. A single writer also makes cleanup simpler to get right.

The cost is one replica and a short gap during deploys. Move to Postgres when a second replica is needed. The database must be on a local or block volume, never a network filesystem.

### Objects

Two backends, filesystem and S3, behind one small interface: put, open at an offset, delete, list. Spaces needs no conditional writes, because random names never collide.

### Cleanup without breaking pushes

1. A push stores its blob, then records it with a lease of 24 hours. Checking for a blob with HEAD, or mounting it, renews the lease if the caller may read it.
2. Committing a manifest checks, in the same transaction, that every blob it names still exists. If not, it returns `MANIFEST_BLOB_UNKNOWN`, and the client uploads again.
3. Cleanup removes a record only if nothing refers to it and its lease has ended, in one transaction.
4. The object itself is deleted an hour later, so downloads in progress finish. A second push of the same content gets a new random name and cannot collide with the delete.
5. Objects in storage with no record are deleted after 48 hours, and only if the database is healthy and was not just restored.

Cached items are evicted least recently used first when the cache passes its limit. Hosted images are never evicted. If the data volume is nearly full, Larder refuses new fetches and uploads and keeps serving what it has.

Upload sessions live in memory with a temporary encrypted file. A restart ends them, and clients retry.

### Backup

Every 15 minutes, if anything changed, Larder snapshots SQLite with `VACUUM INTO`, encrypts it to the root and recovery keys, and writes it to storage. Restoring needs the bucket and one of those keys. Hosted images pushed after the last snapshot would need another push. Cached content refills itself, but first-seen times newer than the snapshot start again, which errs toward refusing.

## Deployment

**Kubernetes.** A Helm chart with one replica, the `Recreate` strategy, a block volume for `data_dir`, and Secrets for keys. A TCP load balancer passes TLS through to Larder. The container is distroless, non-root, with a read-only root filesystem. Certificates are reloaded when the file changes. The chart and image are published to GHCR, not only to Larder.

**Linux.** One static binary, a config file and a hardened systemd unit. The root key arrives through `LoadCredential`. Storage can be a local directory or any S3-compatible service.

Both use `larder doctor`, which checks the config, keys, clock, storage read and write, upstream reachability, login issuers, OTLP settings and backup age, and prints a fix for each failure.

**Order of rollout.** Run in `observe` mode for one full minimum-age period, so first-seen times exist for the images in use. Then switch to `enforce`. Then block direct registry access from Errand runners. Give Renovate the same minimum age plus one day.

## Milestones

1. **Skeleton.** Scaffolding, then one public image pulled through Larder with all four golden signals visible.
2. **Safe to run.** Encryption, login, and correct behavior when upstreams fail.
3. **Age gate.** OCI, npm and Go, in observe mode for Errand.
4. **Registry.** Hosted OCI pushes, Spaces storage, cleanup, backup and key rotation.
5. **Everywhere.** Chart and systemd unit, pub, enforce mode, objectives and alerts.

## Rejected options

| Option | Reason |
| --- | --- |
| Adopt NORA | It does not encrypt artifacts itself, and we decided to build |
| Adopt Artifact Keeper | Covers a great deal and needs PostgreSQL and a very large codebase. Fails "much simpler" |
| zot plus git-pkgs/proxy | Two services, two policies, and no artifact encryption in either |
| Embed zot | Large dependency tree, and its storage expects readable files |
| Our own chunked encryption | age already provides it |
| Tink streaming encryption with `crypto/hpke` | 256-bit keys, at the cost of assembling the key wrapping ourselves. The fallback if a 128-bit key is judged too short |
| Post-quantum wrapping only, without X25519 | A flaw in the newer algorithm would expose everything |
| Storage-provider encryption (SSE-C or the default) | The provider handles the key or the plaintext |
| Objects named by digest | A bucket listing would reveal what we use |
| Signed redirects to storage | Would deliver ciphertext to clients |
| Postgres | Another service to start first, for a scale we do not have |
| An API for exceptions | Git already records who approved what |
| Trusting an image's `created` date | The builder sets it |

## Open questions

1. **Minimum age.** 7 days is proposed for everything.
2. **age's 128-bit file key.** NIST considers that strength adequate. Recommendation: accept it.
3. **Exceptions.** Who may approve one, and which repository holds the file?
4. **New images wait up to 7 days** unless Docker Hub vouches for the push time or someone adds an exception. The
   alternative is to allow the first use of a repository and gate only later changes, which is weaker.
5. **Key custody.** Where do the root key and the offline recovery key live, and who holds the recovery key?
6. **Objectives.** 99.9% with one replica leaves about 40 minutes in 28 days for deploys and failures together.
7. **Direct registry access.** The age gate is advisory until CI runners cannot reach public registries themselves.

# Larder design

This is the plan for v1. Some of it is not built yet: the [issues](https://github.com/autobutler-org/larder/issues/1) hold the
build order, and [configuration.md](configuration.md) lists the settings that work today.

## Goals

- Cache images and packages from public registries, and keep serving them when a registry is down.
- Refuse any release younger than a set age, and steer clients to an older version where the protocol allows it.
- Host the org's own OCI images and charts.
- Encrypt every stored artifact before it reaches the bucket, with post-quantum key wrapping.
- Report the four golden signals through OpenTelemetry from the first running version.
- Keep no state in the server. Any number of identical replicas share one Postgres database and one bucket.
- One binary, one config file, one root key. The same binary on Kubernetes and Linux.

## Non-goals for v1

- A second database or a second kind of object storage, such as a local directory
- Hosting private npm, Go or pub packages
- PyPI, Cargo, Terraform, Maven, Nix, apt and other protocols
- A web UI, or an API for editing policy
- Vulnerability scanning, license policy, signature verification policy
- Virtual repositories that merge several upstreams under one name
- Replication between regions, storage quotas per team, and serving outside customers
- An automatic bypass for releases that fix a CVE

## Architecture

```mermaid
flowchart LR
  subgraph clients [Clients]
    ci[Errand jobs]
    kube[Kubernetes nodes]
    dev[Developers]
  end
  subgraph larder [larder serve, any number of replicas]
    auth[Login and access rules]
    proto[Protocol handlers: OCI, npm, Go, pub]
    gate[Age gate]
    fetch[Fetcher: one fetch per item, verify digest]
    crypt[age encryption]
    jobs[Background: tag watch, Go index, cleanup]
  end
  up[Public registries]
  db[(Postgres: names, digests, first seen, tokens)]
  blobs[(Encrypted objects: one S3-compatible bucket)]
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

### Stateless servers

Every replica runs the same binary with the same configuration, and any of them can answer any request. A load balancer needs no sticky sessions.

- **Postgres** holds all metadata. **The bucket** holds all artifacts. Nothing else survives a restart, and nothing else has to.
- **Local disk is not used.** Artifacts are streamed. A replica needs no volume and can be killed at any moment.
- **Work that must happen once** is decided in Postgres. Background jobs take a lease there, so one replica runs each job and another takes over when it stops.
- **In-memory state is only a shortcut**, such as an upstream login, an opened data key or a small object. Losing it costs a request and never correctness. What a request may see is still decided in Postgres each time.
- **When Postgres or the bucket is down**, every replica is affected, so requests get 503 with `Retry-After`, count as `server_error`, and work again as soon as it returns. `/readyz` stays true: taking all replicas out of the load balancer would turn a clear answer into a refused connection. `/v1/larder/health` reports both dependencies.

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

database:
  url_file: /etc/larder/database-url # one line, postgres://…
storage:
  endpoint: https://nyc3.digitaloceanspaces.com   # any S3-compatible service
  region: us-east-1                  # the default; some services check it
  bucket: example-larder
  credentials_file: /etc/larder/s3   # one line, access_key:secret_key
  max_cache_bytes: 500GiB            # hosted images do not count and are never evicted

encryption:
  root_key_files: [/etc/larder/root.key]   # all open, the first one encrypts
  recovery_recipient: age1pq1…       # optional; the private half stays offline

age_gate:
  mode: enforce                      # the default; or: observe, which records and allows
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

Parsing is strict, and unknown keys are errors. `larder config check` validates the file. Secrets are never in this file. It names files that the platform provides, such as a mounted Kubernetes Secret or a systemd credential. SIGHUP reloads exceptions only; other changes need a restart. OpenTelemetry has no section here because it uses the standard `OTEL_*` variables.

## Request flows

### Pull-through

1. Authenticate the caller and check access to the name.
2. Match the name to one source. Hosted and `private` names stop here if Larder does not have them. They never reach an upstream.
3. For a listing or tag, use the cached copy if it is fresh (5 minutes by default). Otherwise revalidate with the upstream. Docker Hub tags are checked with HEAD, which does not count as a pull.
4. Ask the age gate.
5. For a file, serve the stored object if present.
6. On a miss, start one fetch per item over all replicas. The one that fetches holds a claim in Postgres, as [Claims](#claims) describes. Other callers wait, and get a layer [while it is fetched](#layers-that-are-still-being-fetched) if that takes long. The fetch continues if the first caller disconnects, up to a time limit.
7. Encrypt the stream into the bucket while hashing the plaintext, in the order [Objects](#objects) describes. Compare the digest or checksum with the metadata. On a match, mark the object ready, then serve it, or the rest of it. A mismatch is discarded and reported.

Everything but a slow layer is served only after verification, so no client gets unverified bytes. Nothing touches the disk.

#### Layers that are still being fetched

containerd gives up when it gets no headers for 30 seconds, and its Kubernetes side by default when a pull makes no progress for 5 minutes. So a caller waits 10 seconds for a layer. If the fetch has ended by then, the answer has the right status and only verified bytes. Otherwise the caller gets headers, and then the bytes as they arrive:

1. S3 does not let anyone read a multipart upload before it is complete. The replica that fetches therefore also writes each encrypted part of 16 MiB but the last as an object of its own, `o/<name>.<number>`. The same bytes go to both, so this takes no more memory or encryption, but the layer is sent to the bucket twice.
2. The claim's row in `fetches` says which object is written, its size, the hash of its age header and how many parts are there. All but the count is signed. The parts are the beginning of one age file, so a part that was exchanged, changed or moved does not decrypt.
3. Every caller on every replica reads the parts from the bucket. A caller that comes late starts at the first one, a slow one holds nobody up, and the upstream is asked once.
4. Before the object becomes ready, its parts are deleted. The callers read the rest from the object. If a replica dies, cleanup deletes the parts together with the unfinished object, and callers wait for the next fetch to end.

**What a client can receive before verification** is every byte of the layer but the last. A caller that got such bytes gets the last one only if all of them together have the digest, whichever fetch they came from. Otherwise its connection is closed: with `Content-Length` the answer is too short, and without it, when the upstream did not give a size, the chunked answer has no end. Nothing is stored, and the mismatch counts as an integrity failure. The clients check the digest too. A range that starts later and goes to the end follows the same rule. The age gate and access are decided before any of this.

A client whose layer needs more than 5 minutes for 16 MiB still sees no progress in that time. So does one whose fetch waits that long for its turn.

`make test/large-pull` pulls an uncached 2 GiB layer from an upstream limited to 6 MB/s, and a smaller one that does not match its digest. Results from 2026-12-26:

| Client | Waiting for verification | Streaming | Wrong digest |
| --- | --- | --- | --- |
| Docker 29.4.2 | Finished after 6 minutes 28 seconds | Finished after 6 minutes 24 seconds | Failed with `short read`, 96 MiB of 114 received |
| containerd 2.4.3, with `ctr` | Failed after 32 seconds, without headers | Finished after 6 minutes 33 seconds | Failed with `short read`, 96 MiB of 114 received |

The Kubernetes side of containerd was not measured.

**When an upstream fails:** stale tags and listings are served for up to 7 days, with a `Warning` header and a log line, and stored files keep working. A caller waits at most 5 seconds when there is a stale copy. Upstream 429 responses are honored with `Retry-After`, by every replica and for the whole upstream. A confirmed 404 is remembered for one minute and ends a tag, and any other failure for 10 seconds.

#### Claims

A row in `fetches` says that one replica is fetching an item. It has a lease of 30 seconds, renewed every 10, and a fence: a number no other claim ever gets. Every later step names the fence and works only while the lease lasts, by the clock of Postgres. The transaction that makes an object ready also deletes the claim. A replica that was paused past its lease therefore cannot finish, whether or not another has taken over, and removes its object. The row of a failed fetch stays until the failure is forgotten.

What a tag points to is the latest entry of its history, which the age gate also uses and which carries an HMAC. When the upstream was last asked is a row of its own without one: someone who can write to the database can make larder ask too often, or serve an older entry of that history for longer, but cannot point a tag at anything it never pointed to.

**When a version disappears upstream** before it reached the minimum age, it never becomes available. This matters because removed malware is the case the gate exists for. A version already allowed stays available. A `deny` entry in the exceptions file removes one by hand.

### Age gate

```text
decide(protocol, name, version or digest):
  denied by the exceptions file             -> refuse
  allowed by an unexpired exception         -> allow, log its reason
  hosted here, or from a trusted prefix     -> allow
  released = trustworthy time for the protocol
  released unknown                          -> refuse, or allow and log in observe mode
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
- **OCI children inherit.** Child manifests and layers are served only through a manifest that passed the gate. Signatures and attestations follow the image they describe, if they hold nothing else: anyone can push an image that claims to describe an old one. What a denied manifest names is denied, unless an allowed one names it.
- **Refused content is not stored.** Only its digest, the digests it names and the time are recorded, each row with an HMAC. A release removed upstream before it is old enough is therefore gone.
- **npm and pub times count as of the last answer.** A stale document proves only that a version existed when the registry sent it.
  So a version must have been old enough then. Once one was, a signed record of its publish time and checksum lets larder
  serve its file without the document, also after the registry removes it. When the registry was last asked is not
  signed, as [Claims](#claims) says, so someone who can write to the database could hide such a removal.
- **OCI tag watch.** Hourly, Larder lists tags for image repositories used in the last 30 days and records new or moved ones with HEAD requests. Their clock then starts at release instead of at first use. The first listing of a repository is a baseline and grants no age. Afterwards new tags are checked first, then tags clients ask for, then the rest in turn, at most 100 per repository and run. The claim on a repository is a row in `fetches`, as in [Claims](#claims), so another replica takes over from one that dies.
- **Sightings.** What Larder learned from a HEAD request or from Docker Hub is a row of its own, with an HMAC: upstream, repository, digest and time. It lacks the children, so only reading the manifest creates the record that layers need. A decision uses the earlier of both times, and a sighting is only ever replaced by an earlier one.
- **Docker Hub push times** come from `tag_last_pushed` in Docker Hub's API, asked when a tag resolves to a digest that is still too young. The answer holds the digest too. If it is another one, or the API fails, the time Larder first saw the digest counts.
- **Go index.** Larder keeps the entries younger than `min_age`. A version seen for the first time is refused until the index has been read past that moment, so a brand-new version cannot slip through. "Seen" means the mirror answered a request for the version's `.info`: its lists can name versions it never had. "Past" includes a margin of one minute, and that last minute is read again each time, for entries that arrive late. Until the first read completes, which takes minutes, Go requests return 503. Go toolchain downloads are modules too, so an urgent Go release needs an exception. Lists name versions of which nothing is known yet, since the request for the version decides.
- **One reader of the Go index at a time.** A server reads a page while it holds a lock that belongs to a Postgres transaction, and the same transaction saves the page and the new position. A server that dies loses the lock with its connection, and another goes on from the saved position. Entries and position carry an HMAC. Measured on December 26, 2026, the seven days before held 672,262 versions. They take 202 MB in Postgres, half of it indexes, or about 300 bytes each. Reading them takes 337 requests of 2,000 lines, which took 18 minutes from a home connection. The size grows in proportion to `min_age`.
- **Clock.** Ages and expiries use the clock of Postgres, never a server's own, so all servers decide the same. This covers larder's own tokens. Only the expiry inside an outside issuer's token is compared with the server's clock, once, when it is exchanged. A decision is never stored.
- **Same rules everywhere.** Each server records a hash of its configuration and exceptions. `larder.replica.configs` counts the different ones, and `larder doctor --wait-config` returns when all servers use the files it reads.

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
  -> data key   an age post-quantum identity, stored in Postgres,
                encrypted to the root key and to the optional recovery key
     -> object  an age file, encrypted to the current data key
```

- `larder key generate` writes the root key with mode 0600. Larder never creates one silently.
- **The first data key** is created by the first server that starts, under a lock. Every server checks at startup that its root key opens all data keys. If the configured recovery key is not the one they are encrypted to, it encrypts them again. Which one that is stands inside the encrypted and signed secret. The column that repeats it is for people to read, and larder does not believe it.
- **Never cached.** A wrapped data key is read in the same query as the object it opens and unwrapped for that request, so rotation and removal take effect at once.
- **Signed, not only encrypted.** Anyone can encrypt to a public key, so a wrapped key counts only with a valid HMAC over its purpose, its ID and its bytes. The HMAC key is derived from the root key's private half with HKDF. It is checked before anything is decrypted.
- **Rows are signed too.** Each object's row (name, digest, size, header hash) and each repository's row (repository, kind, digest, object, media type) carries an HMAC under a key derived from the object's data key. Changing the root key therefore does not touch them.
- **Rotate the root key:** decrypt the data and token keys, encrypt them to the new root key, and commit in one transaction. No object changes. During the change servers accept two root keys, and the command refuses to run until each running one encrypts to the new key. Take a new backup, then destroy the old key and the old backups.
- **Rotate the data key:** new objects use a new key. Old objects stay readable under theirs. After a suspected leak, purge the cache and re-encrypt hosted objects with `larder key reencrypt`. It writes each one again under a new name and moves its rows in one transaction, so it can stop anywhere. The old object is marked as [cleanup](#cleanup-without-breaking-pushes) does, and deleted after 8 days. Cached objects and the signed records of the age gate keep their key. Changing only the root key does not help someone who already copied a data key.
- The recovery key is why public-key wrapping is useful at all. The server can encrypt to it and cannot read its private half. It cannot be used as the root key, whose signature it cannot make. Moving to a new root key with it takes an explicit offline command, `larder key rotate-root --recovery-key` or `larder restore --recovery-key`. Those cannot check the HMAC, which only the lost root key could, so they trust whoever could write to the database or the backup bucket.

### Object format

An object is a standard age v1 file with one `mlkem768x25519` recipient. The payload is a series of 64 KiB chunks sealed with ChaCha20-Poly1305. Any age 1.3 or later tool can read it with the data key. Larder adds no format of its own.

- **Names.** An object is called `o/<128 random bits>`. The database maps a plaintext digest to it. A bucket listing shows sizes and times but no digests.
- **Binding.** The database stores the plaintext size and a SHA-256 of the age header. On open, both must match. This stops someone with write access to the bucket from swapping one object for another.
- **Reads** compare the object's length with the size the signed row gives, and authenticate the header and one chunk before anything is sent: the first for a whole download, the last for a range. A whole download is one streaming request. For a range, the first request reads 256 KiB, which has the header, the second the last chunk, and the third exactly the chunks of the range. Only authenticated plaintext is ever sent. Damage further on ends the answer early, because the status has already gone out.
- **Speed.** `BenchmarkGiB` in `internal/store` measures 1 GiB. On an Apple M2 Pro one stream encrypts at about 900 MB/s and decrypts at about 550 MB/s. Whole writes and reads against the test S3 container run at about 77 and 101 MB/s, most of it spent waiting for the container.
- **No redirects.** Storage holds ciphertext, so Larder never hands out signed storage links. All traffic passes through the server, which makes its network link the throughput limit.
- **Deduplication** is one object per plaintext digest inside one Larder. Access is checked per repository first, so asking for a digest never reveals that another repository holds it.

### Post-quantum status, stated precisely

| Layer | v1 | Status |
| --- | --- | --- |
| Artifact bytes | ChaCha20-Poly1305, from age's 128-bit file key | Adequate against quantum attack according to NIST |
| Key wrapping | ML-KEM-768 with X25519, through HPKE | Post-quantum, and still safe if either half fails |
| Connections | TLS 1.3 with Go's defaults | Post-quantum when the client supports it. Larder terminates TLS itself, so a load balancer does not decide |
| Certificates and artifact signatures | Classical | Not post-quantum. This allows no later decryption of recorded data |
| Database | Not encrypted by Larder | Use a database service or volume that encrypts at rest, and TLS to reach it |

## Threat model

| Threat | Protected? |
| --- | --- |
| Bucket copied, now or stored for later quantum decryption | Yes for artifact contents |
| Someone alters, truncates or swaps stored objects | Detected. They can still delete them |
| Someone alters the database | They can delete rows, which includes the Go index entry that makes a new version too young, or put back rows larder wrote before. They cannot give a repository another one's contents, or plant keys or contents of their own |
| Database or its backup copied | Data keys stay wrapped. Package names, digests and access rules are exposed |
| Bucket listing read | Sizes, counts and times are exposed. Sizes can identify some public images |
| Recorded network traffic | Yes when the client negotiated the hybrid exchange |
| **Larder server or root key compromised** | **No.** The server can read everything and serve altered artifacts. Client lockfiles and image digests are the remaining defense |
| A new malicious release | Refused until it reaches the minimum age. Not detected after that |
| A backdated Go commit or image date | Yes. Neither date is trusted |
| Private name registered publicly | Yes. Private names are never looked up upstream |
| A CI job goes around Larder | Only if the network blocks direct access. Errand needs an egress rule |
| A CI job poisons the cache | Yes. Clients cannot write to cached names |
| Upstream registry itself compromised | No, beyond the delay |

Fetches go only to configured hosts. Redirects are followed with a limit, never to private addresses, and credentials do not follow one to a different host. A registry's login does go to the token endpoint the registry names, which for Docker Hub is another host. An upstream configured with an `https` address is never asked over `http`, which covers its token endpoint and every redirect. The address is checked after the name was resolved, at the moment of connecting, so DNS cannot get around it. Behind an HTTP proxy the proxy resolves names and has to do this.

## Authentication

Everything needs a login except `/healthz` and `/readyz`. There are two kinds of credential:

- **Static tokens** for people and for Kubernetes pull secrets. `larder token create --name alice --read '*' --expires 90d` prints it once. The database never holds the token. It keeps an HMAC over the 260-bit random secret, the name, the access and the expiry, under a key that is stored encrypted to the root key. Someone who can only write to the database can delete rows, or bring back a revoked one they had copied, until it expires. They cannot make or change one.
- **OIDC tokens** from GitHub Actions or a Kubernetes service account. The caller posts one to `/auth/oidc` and gets a Larder token valid for one hour, limited by the first matching rule. Rules must match at least one identity claim in addition to the issuer and audience. For GitHub it must be one that names the repository or its owner, because every GitHub user can get a token whose `ref` is `refs/heads/main`.

A single function accepts a Larder token as a bearer token or as a Basic password, which covers npm, Go (netrc), pub and Docker. For OCI, `/v2/` answers with the usual challenge, and `/token` returns a token for five minutes, limited to the requested repositories the caller may use. That token is signed and not stored. It names the login it came from, so revoking the login ends it too.

**Slow clients.** A client has 10 seconds to send its headers and 10 for a small body. One that sends a blob or a manifest may pause for 30 seconds, and one that reads an answer has 2 minutes to take each 32 KiB. So a client that stops cannot keep one of the few slots for uploads and downloads.

**One caller's share.** A client that trickles stays under those limits, so one caller may have at most half of a server's upload slots and half of its download slots. More of its transfers wait, and the others keep the rest. Larder does not require a minimum speed instead: any speed that stops an attacker early also cuts off a real client on a poor connection, and a client just above it would still hold every slot. A caller is a login's name, not a token, because one OIDC login can get many tokens. Fetches from an upstream count for nobody, since several callers may wait for the same one. Two callers who work together can still fill a server. They need two names, and the log names both.

**No access looks the same everywhere.** Access is checked before the upstream, the cache or the repository is looked up. A caller without it gets the same 403, or the same 401 with a scoped token, whatever exists.

**TLS.** Larder refuses to listen on anything but a loopback address without a certificate and an `https` `public_url`. The challenge sends clients to `public_url`, never to the Host header, once it is set.

**Issuers.** Their keys are fetched at the first login and asked for again after an hour, in the background, while logins go on with the ones Larder has. An issuer that hangs or fails is asked less and less often, up to once a minute. Keys older than a day are not used, so a withdrawn key stops working even when the issuer cannot be reached. A token with an unknown key makes Larder ask again, at most once in five seconds, so nobody can use it to flood an issuer. An answer may have 1 MiB, and the body of a failed one is dropped unread, since it could repeat larder's bearer token into the log.

GitHub does not give OIDC tokens to workflows from forks in the usual setup. Errand's runner pods therefore read with their service account, and only trusted branches get push rights through GitHub's token.

Kubernetes nodes pull with a read-only static token in a pull secret. If the cluster's issuer keys cannot be fetched from where Larder runs, the issuer's entry can name a local key file.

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
| | `larder.storage.operation.duration` | histogram, s | `operation`, `backend` (`postgres`, `bucket`), `result` |
| Traffic | `larder.requests` | counter | `protocol`, `operation`, `cache`, `outcome`, `upstream` |
| | `larder.transfer` | counter, bytes | `protocol`, `direction` (`to_client`, `from_client`, `from_upstream`) |
| Errors | `larder.requests` by `outcome` | counter | as above |
| | `larder.age_gate.decisions` | counter | `protocol`, `decision`, `mode` |
| | `larder.integrity.failures` | counter | `source` (`upstream`, `storage`) |
| Saturation | `larder.storage.usage` | gauge, bytes | `kind` (`cache`, `hosted`, `removed`) |
| | `larder.storage.limit` | gauge, bytes | `kind` (`cache`) |
| | `larder.storage.removed` | counter, bytes | `kind` (`cache`, `hosted`, `unknown`) |
| | `larder.storage.requests.active`, `.limit`, `.waiting` | up-down counter | |
| | `larder.storage.throttled` | counter | |
| | `larder.transfers.active`, `.limit` | up-down counter | `direction` (`upload`, `download`) |
| | `larder.fetches.active`, `larder.fetches.limit`, `larder.fetches.waiting` | gauge | `upstream` |
| | `larder.uploads.active` | up-down counter | |
| | `http.server.active_requests` | up-down counter | method |
| | `db.client.connection.count`, `.max` | up-down counter | state |
| | Go runtime memory and goroutines | standard | |
| Background work | `larder.job.last_success.age` | gauge, s | `job` (`tag_watch`, `go_index`, `cleanup`, `sweep`, `backup`) |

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

- Labels take values from fixed lists or the config file. Package names, versions, image names, digests, users, tokens, raw paths, redirect hosts and client addresses are never metric labels. The largest custom counter, `larder.requests`, has fewer than 40 pairs of protocol and operation × 5 cache states × 5 outcomes, or 1,000 series, and one more label only for `upstream_error`: the upstream's name from the config file.
- `cache` is `hit`, `miss`, `stale`, `hosted` or `none`. The upstream's config name replaces `server.address`, because redirect targets are unbounded. The server's own `server.address` is a constant, because clients choose the Host header.
- Names, versions and digests may appear on spans and in logs, where they are useful for tracing one failure.
- No credentials anywhere. `Authorization`, cookies, tokens, OIDC claims beyond the matched rule and subject, and key material are never recorded. Query strings are removed from every recorded URL, since registries put signatures in them. `otelhttp` already hides some known signature parameters, which is not enough. A test sends marked secrets through every path and searches all exported telemetry for them.

### Service level objectives

Proposed targets over 28 days:

1. **Availability, 99.9%.** Good requests are those whose outcome is not `server_error`, out of all requests except `client_error`. This allows about 40 minutes of total failure.
2. **Latency, 99% of cache hits start within 250 ms.** Measured by time to first byte with `cache="hit"`. The number is a guess until the first month of data.

A server that is down records nothing, so metrics from inside Larder overstate availability. An outside check pulls one small cached image every minute, and its failures count against the first objective. A rolling deploy has no gap. An outage of Postgres or the bucket does use the budget.

Alerts: fast and slow budget burn, `upstream_error` rate by upstream, any integrity failure, the cache above 85% of its limit, and a background job more than three intervals late.

## Storage and cleanup

### Metadata: Postgres

Postgres 17 or later, through `pgx` and sqlc. It is the only database Larder supports, and there is no interface for a second one.

- `larder migrate` applies the migrations built into the binary, in one transaction under an advisory lock. Several can run at once.
- `larder serve` changes no schema. It refuses to start on a schema older than it needs and names the command. It accepts a newer one, so old replicas keep working during a rollout. Migrations must therefore stay compatible with the previous release.
- A Postgres whose image comes from Larder cannot start before Larder does. Run a managed Postgres, or pull its image from its own registry.

### Objects

One S3-compatible bucket: DigitalOcean Spaces now, any other later. Larder uses only basic calls (put, multipart upload and its abort, get with a range, head, list, delete) and no conditional writes, because random names never collide.

An object is written in this order:

1. Insert a row in state `writing` with a new random object name.
2. Stream the object to that name while hashing it.
3. If the digest matches, mark the row `ready` in one transaction. If another replica finished the same digest first, use its object and delete this one.

Only `ready` objects are served or count as cached. A replica that dies on the way leaves a `writing` row and maybe an object with the name in that row. Nothing serves it, the next request for the content starts a new write, and cleanup can find it without listing the bucket. No `ready` row ever names an object that was not completely stored.

An object that does not fit in one part of 16 MiB is a multipart upload. Its ID is saved in the object's row, with the time of its last part. An hour after that, or after the start of a write without one, any replica takes it for abandoned: it locks the row, aborts the upload, and deletes the object and the row. A writer that was only slow then fails instead of marking the object ready, and deletes what it wrote. Set a lifecycle rule on the bucket that aborts unfinished multipart uploads after a day, for a replica killed before it saved the ID.

### Cleanup without breaking pushes

1. A push stores its blob, then records it with a lease of 24 hours. Checking for a blob with HEAD renews the lease, and mounting it gives the new repository its own, if the caller may read it.
2. Committing a manifest checks, in the same transaction, that every blob it names still exists, and takes a shared lock on their rows and objects. If one is missing, it returns `MANIFEST_BLOB_UNKNOWN`, and the client uploads again. The names of the blobs are recorded with the manifest.
3. Cleanup removes a blob's record only if no manifest of its repository names it and its lease has ended, in one transaction with an exclusive lock. It asks again once it has the lock, so exactly one of a commit and cleanup wins. Manifests are removed only when a client deletes them.
4. An object that no repository has is marked: its row moves from `objects` to `removed_objects` in one transaction, under the same kind of lock. Nothing can refer to it from then on, because the foreign key has no row to point to. A second push of the same content gets a new random name and cannot collide with the delete.
5. The object is deleted 6 hours after the mark. A download may take 5 hours, so those in progress finish. If a hosted repository ever had the object, it is deleted after 8 days, longer than snapshots are kept, so a restored database finds it.
6. A `writing` row older than any fetch may take is removed together with its object, and an upload without a chunk for 24 hours with its segments.
7. A daily listing notes objects that no row names, and deletes those it noted 48 hours ago.

Cached items are marked least recently used first when the cache passes its limit. Hosted images are never evicted. One replica at a time runs cleanup, under a lease in Postgres. The lease only saves work: every step is safe on several replicas at once.

**A restored or empty database** does not know objects that are worth keeping. Every minute cleanup records a random name in Postgres and then writes it to the bucket, to `larder/turn`. If the bucket has a name the database does not know, the database is another one, or an older state of the same one. Unknown objects are then kept for 8 days from the last time this was seen. They are also kept while the database has no object at all, and after `larder restore` until `larder cleanup allow`.

### Uploads

A push arrives in several requests, and each may reach a different replica. No digest or encrypted stream continues from one to the next:

1. The upload is a row in Postgres that says how many bytes it has.
2. The body of each request becomes an encrypted object of its own, a segment, with its own digest. Its row is signed together with the repository, the upload and the offset, so a segment cannot be moved to another upload.
3. A segment is recorded in one transaction that checks the offset under a lock. When two replicas get the same chunk, one is recorded. The other is deleted and its client gets 416 with the current offset.
4. At the end, a single segment whose digest matches becomes the blob as it is. This is what `docker push` causes, so its bytes are written once. Several segments are read back and joined into one new object, whose digest is checked like that of any other.

A replica that dies during a chunk loses that chunk. The upload keeps its offset, and the unrecorded object has a `writing` row for cleanup.

Tags are signed as well, with the data key of the manifest's object. The list of referrers is not: each manifest is read and asked for its subject before it is listed.

### Backup

- **Every hour,** the replica holding the lease copies the tables in one read-only `REPEATABLE READ` transaction, encrypts the copy to the root and recovery keys, and writes it to a separate backup bucket. Snapshots are kept for 7 days.
- **Before each snapshot is written,** new hosted objects are copied to the backup bucket as they are, already encrypted. A finished snapshot therefore names only hosted objects that the backup bucket has. Cached objects are not copied. If a hosted object is missing from the live bucket and from the backup, the backup fails and says so.
- **A snapshot is signed** with an HMAC under a key derived from the root key, since anyone can encrypt to a public key.
- **Every database has its own folder.** A restored database starts a new one. So a test restore, or a server started by mistake on an empty database, never deletes the backups of another.
- **A new table** is either in the snapshot or on a list of those left out, and a test fails when it is in neither.
- **Use another provider for the backup bucket.** In the same account it protects against mistakes, not against losing the account.

**Restoring** needs a database with no tables. The snapshot is loaded in one transaction, which ends after the hosted objects that the live bucket lacks were copied back, so a restore that fails leaves nothing. Its keys are encrypted to the first configured root key again. Rows of cached objects that the bucket lacks are dropped when someone asks for them. Objects that no row names are not deleted until `larder cleanup allow`.

Hosted images pushed after the last snapshot need another push. Cached content refills itself, but first-seen times newer than the snapshot start again, which errs toward refusing. The Go index is left out, since it would add about 200 MB to each snapshot and larder can read it again. When larder first saw each Go version is kept.

## Deployment

**Kubernetes.** A Helm chart with two or more replicas, rolling updates, no volume, and Secrets for the keys, the database URL and the bucket credentials. A job runs `larder migrate` before each upgrade. A TCP load balancer passes TLS through to Larder. The container is distroless, non-root, with a read-only root filesystem. Certificates are reloaded when the file changes. The chart and image are published to GHCR, not only to Larder.

**Linux.** One static binary, a config file and a hardened systemd unit. The root key and other secrets arrive through `LoadCredential`. It needs a Postgres and an S3-compatible service, like any other replica.

Both use `larder doctor`, which checks the config, certificate, keys, clock, the database with its version, schema and connection limit, the buckets, the age of the last backup, the running servers, upstreams, login issuers and telemetry, and prints a fix for each failure.

A server that is stopped takes no new requests and gives running transfers ten minutes. An upgrade can therefore run twice the usual number of servers for that long, which the database's connection limit has to allow.

**Order of rollout.** Run in `observe` mode for one full minimum-age period, so first-seen times exist for the images in use. Then switch to `enforce`. Then block direct registry access from Errand runners. Give Renovate the same minimum age plus one day.

## Milestones

1. **Skeleton.** Scaffolding, then one public image pulled through Larder with all four golden signals visible.
2. **Safe to run.** Encryption, login, and correct behavior when upstreams fail.
3. **Age gate.** OCI, npm and Go, in observe mode for Errand.
4. **Registry.** Hosted OCI pushes, cleanup, restore and key rotation.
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
| SQLite and a local disk | Ties the data to one server, so a deploy or a lost node means an outage |
| A filesystem backend beside S3 | A second code path to keep correct, and replicas could not share it |
| An API for exceptions | Git already records who approved what |
| Trusting an image's `created` date | The builder sets it |

## Open questions

1. **Minimum age.** 7 days is proposed for everything.
2. **age's 128-bit file key.** NIST considers that strength adequate. Recommendation: accept it.
3. **Exceptions.** Who may approve one, and which repository holds the file?
4. **New images wait up to 7 days** unless Docker Hub vouches for the push time or someone adds an exception. The
   alternative is to allow the first use of a repository and gate only later changes, which is weaker.
5. **Key custody.** Where do the root key and the offline recovery key live, and who holds the recovery key?
6. **Objectives.** 99.9% leaves about 40 minutes in 28 days. Larder cannot be more available than its Postgres and bucket.
7. **Direct registry access.** The age gate is advisory until CI runners cannot reach public registries themselves.

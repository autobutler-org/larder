# Configuration

larder reads one YAML file, `/etc/larder/larder.yaml` unless `--config` names another. A key larder does not know is an
error, and so is a duplicate key. Check a file with:

```sh
larder config check --config larder.yaml
```

```yaml
listen: 127.0.0.1:8080
database:
  url_file: /etc/larder/database-url
storage:
  endpoint: https://nyc3.digitaloceanspaces.com
  bucket: example-larder
  credentials_file: /etc/larder/s3
  max_cache_bytes: 500GiB
encryption:
  root_key_files: [/etc/larder/root.key]
age_gate:
  mode: observe # then enforce; see "Minimum age"
  min_age: 7d
  exceptions_file: /etc/larder/exceptions.yaml
oci:
  upstreams:
    docker.io: {url: https://registry-1.docker.io}
    ghcr.io: {url: https://ghcr.io}
  trusted: [ghcr.io/autobutler-org/]
  hosted: [autobutler/]
npm:
  url: https://registry.npmjs.org
  private: ["@autobutler/*"]
go:
  url: https://proxy.golang.org
  private: [github.com/autobutler-org/private-*]
pub:
  url: https://pub.dev
  private: ["autobutler_*"]
```

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `127.0.0.1:8080` | Address to serve on. Any address but a loopback one needs `tls` and `public_url`, since clients send their tokens to it |
| `public_url` | the address a request was sent to | The `https` address clients use. Required unless `listen` is a loopback address |
| `tls.cert_file`, `tls.key_file` | none | Absolute paths of a PEM certificate chain and its key. Larder uses renewed files without a restart, and speaks TLS 1.3 only |
| `database.url_file` | none, required | Absolute path of a file with one line, a `postgres://` URL. Postgres 17 or later |
| `storage.endpoint` | none, required | The `https` or `http` address of an S3-compatible service, with no path and no credentials |
| `storage.region` | `us-east-1` | The region to sign requests for |
| `storage.bucket` | none, required | The bucket. It must exist, and larder must be its only user |
| `storage.credentials_file` | none, required | Absolute path of a file with one line, `access_key:secret_key` |
| `storage.max_cache_bytes` | `100GiB` | How much cached content to keep, in `MiB`, `GiB` or `TiB`. Hosted content does not count; see [below](#what-larder-removes) |
| `backup` | none | A second bucket for [backups](#backups), with the keys of `storage`: `backup.endpoint`, `backup.region`, `backup.bucket` and `backup.credentials_file`. Without it there are none |
| `encryption.root_key_files` | none, at least one | Absolute paths of files with one root key each. Every key opens what is stored, and the first one encrypts new data keys |
| `encryption.recovery_recipient` | none | The public half of a key kept offline, which can open the data keys too. It starts with `age1pq1` |
| `age_gate.mode` | `enforce` | `enforce` refuses what is too young. `observe` serves it, and logs and counts what it would refuse |
| `age_gate.min_age` | `7d` | How old a release must be, such as `7d` or `12h`. For an image that counts from [when its clock starts](#when-the-clock-starts), and for a package or module from when it was published |
| `age_gate.exceptions_file` | none | Absolute path of the [exceptions file](#exceptions) |
| `oci.trusted` | none | Images that need no age: prefixes that end in a slash, or full names, each starting with a name from `oci.upstreams` |
| `oci.fresh_for` | `5m` | How long a tag is served before larder asks its upstream again, at most `7d` |
| `oci.upstreams` | none | Registries to cache, by the first path segment clients use. None can be called `npm` or `pub`. There must be an upstream, a hosted prefix, `npm.url`, `go.url` or `pub.url` |
| `oci.upstreams.<name>.url` | none, required | The registry's `https` or `http` address, with no path and no credentials |
| `oci.upstreams.<name>.credentials_file` | none | Absolute path of a file with one line, `username:password`. Without it larder pulls anonymously |
| `oci.upstreams.<name>.hub_url` | `https://hub.docker.com` if `url` is `https://registry-1.docker.io`, else none | Address of the API that says when a tag was pushed to Docker Hub. Set it for an upstream that mirrors Docker Hub. Larder believes what it says, so name nothing else. It gets no credentials |
| `oci.upstreams.<name>.trace` | `false` | Send the W3C `traceparent` header to this upstream. Only for registries you run |
| `oci.upstreams.<name>.max_fetches` | `16` | The most fetches from it at once, for each server. More wait |
| `oci.hosted` | none | Prefixes of the repositories clients push to, such as `autobutler/`. Each ends in a slash, and none may start with the name of an upstream, `npm`, `go` or `pub`; see [below](#pushing) |
| `npm.url` | none | The npm registry to cache, an `https` or `http` address with no path and no credentials. Without it larder serves no npm packages |
| `npm.private` | none | Packages larder never asks the registry for: scopes such as `@autobutler/*`, or full names. Capital letters make no difference |
| `npm.fresh_for` | `5m` | How long a package document is served before larder asks the registry again, at most `7d` |
| `npm.max_fetches` | `16` | As for `oci.upstreams`. A package document can take 128 MiB in memory |
| `go.url` | none, required under `go` | The module mirror to cache, such as `https://proxy.golang.org`; see [below](#go-modules). Without `go`, larder serves no modules |
| `go.index` | `https://index.golang.org` | The index that says when the mirror first had each version |
| `go.sumdb` | `sum.golang.org` | The checksum database to pass on: a name, and an address after a space if it is not `https://` and the name |
| `go.private` | none | Patterns, as in `GOPRIVATE`, of modules larder never asks anyone for |
| `pub.url` | none | The Dart package registry to cache, `https://pub.dev`, with no path and no credentials. Without it larder serves no Dart packages |
| `pub.private` | none | Packages larder never asks the registry for: full names, or the start of names and a `*`, such as `autobutler_*`. Capital letters make no difference |
| `pub.fresh_for` | `5m` | As for `npm` |
| `pub.max_fetches` | `16` | As for `oci.upstreams` |
| `auth.issuers`, `auth.rules` | none | Logins from GitHub Actions and Kubernetes; see [below](#logins-without-a-stored-token) |

## Checking everything

`larder doctor` checks the configuration and everything it names. Run it before the first start, after a change, and when
something is wrong:

```console
$ larder doctor --config larder.yaml
ok       config: larder.yaml is valid
ok       certificate: for larder.example.com until 2027-03-01T00:00:00Z
ok       database: Postgres 18 answers
failed   connections: the database accepts 22, but 4 servers with up to 10 each, twice those that run, as during an upgrade, can need 40
         Add pool_max_conns=5 to the query of the URL in database.url_file, or raise max_connections of Postgres and the limits of the user and the database
skipped  backups: backup is not set, so a lost database takes the hosted images with it
...
larder: 1 of 12 checks failed; the lines above say how to fix them
```

| Check | What it finds |
| --- | --- |
| `config`, `exceptions` | Files that are not valid |
| `certificate` | A certificate that expired, is for another host than `public_url`, or does not fit its key |
| `database`, `schema` | A Postgres that is down, too old or not migrated |
| `clock` | A clock more than 30 seconds away from the database's |
| `connections` | Fewer connections than twice the running servers can open. Each opens up to `pool_max_conns` of the database URL, or else 4, or one per CPU if that is more |
| `root key` | A key that is missing, or does not open what is stored |
| `servers` | No running server, or one with another configuration. Before the first start this is the one failure to expect |
| `bucket`, `backup bucket` | A bucket that is not there, or a permission that is missing |
| `backups` | A last backup more than 3 hours old |
| `issuer …` | A login issuer that does not give its keys |
| `upstream …` | A registry that does not answer, or refuses its credentials. The check pulls nothing |
| `telemetry` | `OTEL_*` variables larder does not understand, or a collector that does not answer |

Every check runs, whatever the others find. The exit code is 1 if one failed. Run doctor where larder runs and with the
same `OTEL_*` variables, since those are not in the file.

## Stopping

After SIGTERM or an interrupt, larder takes no new requests and gives running transfers ten minutes. A second signal ends
it at once. Whatever stops larder has to wait a little longer than that before it kills the process, 640 seconds for
example. A server that is stopping still counts as running for `larder doctor` until its last transfer ended. A client
whose transfer was cut tries again and reaches another server.

## Files

No secret goes in this file. Each `_file` setting names a file the platform provides, such as a mounted Kubernetes
Secret. Larder reads them at startup.

## Database and bucket

`larder migrate` creates and updates the database schema. Run it before the first start and before each upgrade. Several
can run at once. `larder serve` refuses a schema that is too old.

Larder keeps nothing on local disk. Any number of servers can share one database and one bucket, and each serves what
another cached. While the bucket is down, logins work, and pulls and pushes get 503 with `Retry-After`, except pulls
of what a server has [in memory](#limits-of-a-server). Larder works again as soon as the bucket does, without a restart.

### What larder removes

One server at a time cleans up, every minute:

| What | When it is removed |
| --- | --- |
| Cached content above `storage.max_cache_bytes` | The least recently used goes first. Its object is deleted from the bucket 6 hours later. The next pull fetches it again |
| Hosted content that a client deleted | Its object is deleted 8 days later, unless another repository uses it |
| A pushed blob that no manifest of its repository names | A day after it was last pushed or checked, at the next daily sweep. Its object goes 8 days later |
| What a killed server left of a write | An hour after its last sign of life |
| An upload that a client did not finish | A day after its last chunk |

Hosted images and their layers are never removed to make room. Use times are kept to within 10 minutes.

The limit counts bytes before encryption and is enforced once a minute. The bucket also holds what was evicted in the last
6 hours. `larder.storage.usage`, with `kind="removed"` for the part waiting to be deleted, and `larder.storage.limit` show
where the cache is. Every server needs the same limit, since any of them may clean up.

A download may take 5 hours at most, so that no object is deleted while it is read.

Once a day larder also lists the bucket and deletes objects under `o/` that no row names, once it has known of them for 48
hours. It does not do so when the database is empty, nor after a [restore](recovery.md) until `larder cleanup allow`, nor for 8 days after it notices that the bucket was last used with
another state of the database, or in a new installation. To notice that, it keeps a random name in
the object `larder/turn`, the only one that is not encrypted. If the log repeats that the bucket was last used with another
state of the database, two databases share the bucket: stop one of them.

Set a lifecycle rule on the bucket that aborts unfinished multipart uploads after a day as well. It covers a server killed
in the moment between starting an upload and recording it.

### Limits of a server

Each server limits what it does at once. More has to wait:

| What | Limit | When it is reached |
| --- | --- | --- |
| Layers being stored, both fetched and pushed | 16 | The next one waits: a fetch for up to 30 minutes, a push for as long as its client does |
| Layers one caller pushes | 8 | The caller's next one waits, for as long as its client does |
| Downloads | 200 | The next one waits for 10 seconds, then gets 503. A client that takes more than 2 minutes to read 32 KiB is cut off |
| Downloads of one caller | 100 | As above, for that caller only |
| Requests to the bucket | 256 | The next one waits as long as its operation may take |

A caller is a token's name, or the issuer and subject of an OpenID Connect login, however many tokens it has. So a slow
or hostile one leaves half of a server to the others. Give each cluster, team or CI system a token with its own name:
those that share a name share its part. A layer larder fetches from an upstream counts for no caller.

While a layer larger than 16 MiB is fetched, larder writes it to the bucket twice: once as the object it keeps, and once in
parts that all servers can read at once. The parts are deleted when the layer is complete.

Objects of up to 64 KiB, such as manifests and `.mod` files, stay in memory after they are read, those used last. A
request for one takes no trip to the bucket. Postgres is still asked each time whether the caller may have it.

**Memory:** plan 640 MiB for a server, 256 MiB of it for 16 uploads that hold one part of 16 MiB each. The rest is for
the garbage collector and everything else, such as up to 32 MiB of small objects. Package
documents come on top, up to 128 MiB each. Setting `GOMEMLIMIT=576MiB` makes the collector work harder before it gets there. An object can have 156 GiB.

A request that the bucket refuses with 503 or 429, or that fails on the way, is tried up to five times within a few
seconds. Refusals count in `larder.storage.throttled`.

### Permissions

The key needs `s3:ListBucket` on the bucket, and `s3:PutObject`, `s3:GetObject`, `s3:DeleteObject` and
`s3:AbortMultipartUpload` on its objects. On DigitalOcean Spaces that is a key with read, write and delete access to
this one bucket. [`larder doctor`](#checking-everything) tries each of them on an object of its own and names the one that is missing:

```sh
larder doctor --config larder.yaml
```

### Trying a real bucket

The automated tests use a local S3-compatible server. Before the first use of another service, such as DigitalOcean
Spaces, check it by hand:

1. Create a private bucket and a key limited to it. Put them in `storage`, and set `age_gate.mode: observe`.
2. Run `larder migrate` and then `larder doctor`. Doctor must say that the bucket can be listed, written, read and deleted
   from. It also says that no server is running, which is right at this point.
3. Run `larder serve`, and create a token with `larder token create --name test --read '*' --expires 1d`.
4. Fetch a layer of more than 16 MiB, so that it is stored in parts. The digests are in the image's manifest:

   ```sh
   name=http://localhost:8080/v2/docker.io/library/python
   get() { curl -fsS --oauth2-bearer "$TOKEN" "$@"; }
   accept='Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json'
   image=$(get -H "$accept" $name/manifests/3.14 | jq -r '.manifests[0].digest')
   layer=$(get -H "$accept" $name/manifests/$image | jq -r '.layers | max_by(.size).digest')
   get -o first $name/blobs/$layer    # from the upstream, through the bucket
   get -o second $name/blobs/$layer   # from the bucket
   sha256sum first second             # both are the digest
   ```

5. Read a range across the end of a 64 KiB chunk, deep in the object, and compare it with the same bytes of the whole:

   ```sh
   get -r 10000000-10199999 -o range $name/blobs/$layer
   tail -c +10000001 first | head -c 200000 | cmp - range && echo same
   ```

6. In the provider's console, look at the bucket. It has objects named `o/` and random letters, no unfinished uploads, and
   nothing readable in them. `larder/turn` holds a random name in clear.
7. Take the key's write access away and run `larder doctor` again. It must name `s3:PutObject`.
8. Delete the bucket's objects and the key.

## Encryption keys

Everything larder stores is encrypted before it reaches the bucket. Create the root key once and give the same file to every server:

```sh
larder key generate --out /etc/larder/root.key
```

The command never overwrites a file. **Keep a copy of the root key outside larder.** Without it, or the recovery key,
nothing in the bucket can be read again.

A recovery key opens the same data keys by hand, as shown below. It cannot stand in for the root key: a server refuses to
start with it, because larder signs what it stores with the root key. If the root key is lost, [recovery.md](recovery.md#when-the-root-key-is-lost) says how to move
everything to a new one with the recovery key. Create it with `age-keygen -pq` (age 1.3 or later) on a machine that is not a larder
server, keep the file offline, and set `encryption.recovery_recipient` to the public key it prints. The next start of a
server encrypts the existing data keys to it as well.

On its first start larder creates a data key in the database. Objects are encrypted to it, and it is encrypted to the
root key. A server whose root key does not open every data key refuses to start.

An object that was changed in the bucket is refused with status 500, and `larder.integrity.failures{source="storage"}`
rises. The log names the object. Remove a cached one from the bucket and larder fetches the content again. A hosted one
has no other source: restore it, or delete its row in `objects` and push it again. Larder reports a hosted object that is
missing from the bucket the same way.

To read an object without larder, save the `wrapped` column of its `data_keys` row to a file, then use the `age` tool:

```sh
age -d -i root.key -o data.key wrapped.age
age -d -i data.key object.age
```

[recovery.md](recovery.md#changing-the-root-key) says how to change the root key and the data key while servers run.

## Backups

Without the database nobody can tell which object is which, and without the bucket the hosted images are gone. Name a
second bucket, best at another provider, and larder backs up both:

```yaml
backup:
  endpoint: https://s3.example.net
  bucket: example-larder-backup
  credentials_file: /etc/larder/backup-s3
```

- Every hour one of the servers copies the new hosted objects, and then writes a snapshot of the database. A snapshot
  names only objects that the backup bucket has. Cached content is not copied.
- Snapshots are kept for 7 days, and an object for a day longer than the last snapshot that names it. Larder deletes old
  ones only after a new one was written.
- Snapshots are encrypted to the root key and to the recovery key.
- Each database writes to a folder of its own. A restored one starts a new folder and leaves the old one alone, so
  delete that by hand once you do not need it.
- `larder backup` takes one at once, and `larder restore --list` lists them.
- Watch `larder.job.last_success.age{job="backup"}`.

The key needs the same permissions on this bucket as on the other one, and `larder doctor` checks them. Without
`s3:DeleteObject` backups still work, and larder logs that it could not delete old ones. Set a lifecycle rule that aborts
unfinished multipart uploads after a day. A backup takes 32 MiB of memory on the server that makes it.

[recovery.md](recovery.md) has the procedure for restoring. Try it before you need it.

## Logins

Every request needs a token, except `/healthz` and `/readyz`. Clients send it as a bearer token or as the password of a
Basic login, with any user name.

```sh
larder token create --name alice --read '*' --expires 90d
larder token list
larder token revoke --id <id>
```

`create` prints the token once; larder does not store it. A revoked token stops working on every server at the next
request. These commands need the database and the root key, so run them where larder runs.

A name in `--read`, `--push` or a rule is one of:

- `*` for everything
- a prefix that ends in a slash, such as `docker.io/library/`
- one full name, such as `docker.io/library/alpine`

Names of npm packages start with `npm/`: `npm/` for all, `npm/@babel/` for a scope, `npm/left-pad` for one. The name of
a Go module is `go/` and its path, such as `go/github.com/autobutler-org/`. Names of Dart packages start with `pub/`:
`pub/` for all, `pub/path` for one.

Access to push includes access to read and to delete. Packages and modules can only be read.

### Logins without a stored token

A CI job or a pod can trade the token its platform gives it for a larder token that works for one hour:

```yaml
auth:
  issuers:
    - name: github
      issuer: https://token.actions.githubusercontent.com
      audience: https://larder.example.com
    - name: cluster
      issuer: https://kubernetes.default.svc.cluster.local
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

```sh
curl -sS https://larder.example.com/auth/oidc -H 'Content-Type: application/json' -d '{"token": "<the platform's token>"}'
```

The answer is `{"token": "...", "expires_in": 3600}`. The first rule whose claims all match decides. A value is compared
exactly; there are no wildcards. A rule needs a claim that says who the token is for. For GitHub that is `sub`,
`repository`, `repository_id`, `repository_owner` or `repository_owner_id`, because anyone can get a GitHub token with
any other claim. Prefer the `_id` claims: a name can be taken by someone else after a rename.

| Key of an issuer | Meaning |
| --- | --- |
| `name` | What logs and metrics call it: lowercase letters, digits and dashes |
| `issuer` | The `iss` claim of its tokens, exactly. An `https` address |
| `audience` | The `aud` claim a token must have |
| `ca_file` | The only certificate authority to trust for the issuer. Without it, the system's |
| `token_file` | A bearer token to send when asking for the keys, as a Kubernetes API server wants. It needs `ca_file` |
| `keys_file` | A JSON Web Key Set to use instead of asking. For an issuer larder cannot reach. Restart larder after changing it |

Larder asks an issuer for its keys at the first login. If the issuer is down, keys larder already has work for up
to a day. Without them, logins through it get 503. Everything else works. Signatures must be RS256, ES256 or ES384.

## Minimum age

Larder refuses an image until `age_gate.min_age` has passed since it first saw the digest in that repository, because
most registries give images no publish time that can be trusted. The answer is 403 `DENIED` and says when the image was first
seen and when it becomes available.

- **Everything is checked**: tags and digests, GET and HEAD, and what is already cached.
- **A tag** resolves to the newest digest it was seen to point to that is old enough. When a tag moves, the previous
  image is served until the new one is old enough.
- **Layers, configs and the images of an index** are served when an allowed manifest names them. Pull an image by its
  tag or manifest digest before asking for a layer.
- **Signatures, attestations and SBOMs** follow the image they describe, when their layers are of nothing but such types.
- **A refused image is not stored.** If its registry removes it before it is old enough, larder never serves it.
- **Ages and expiries use the clock of Postgres**, so all servers agree.
- **A lost record** starts the clock again. A record that something else than larder changed is ignored, which refuses the
  image and logs an error, until someone deletes the row.

- **npm and Dart packages** go by the time the registry says a version was published; see [npm packages](#npm-packages)
  and [Dart and Flutter packages](#dart-and-flutter-packages).
- **Go modules** go by the time the public Go index has for a version; see [Go modules](#go-modules).

Larder starts with no records of images, so under `enforce` every image is refused at first. Run with `mode: observe` for one
`min_age` first. Then set `enforce` and restart the servers.

### When the clock starts

The clock of an image starts at the earliest of these times:

- **A client asked for it** and larder read its manifest.
- **The tag watch saw it.** Once an hour larder lists the tags of every repository clients used in the last 30 days, and
  asks what new and known tags point to. A tag published meanwhile is therefore available one `min_age` after its
  release, give or take that hour, without anyone having asked for it.
- **Docker Hub says it was pushed.** When a client asks for a tag from Docker Hub that is too young, larder asks Docker
  Hub's API when the tag was last pushed. The time counts only if the API names the same digest. A pull by digest alone
  has no tag to ask about.

The first listing of a repository grants no age: larder cannot know how long those tags have been there, so their clock
starts when it checks them.

The watch sends HEAD requests, which Docker Hub does not count as pulls. For each repository it reads at most 10,000 tags
and checks at most 100 of them an hour: new ones first, then those clients ask for, then the ones it has not checked for
the longest time. An image it misses starts its clock at the first use. If an upstream fails, larder logs it and tries
again an hour later. All servers share the work, and each repository is listed by one of them.

### Exceptions

```yaml
allow:
  - protocol: oci
    name: docker.io/library/caddy
    digest: "sha256:…"
    reason: CVE-2026-0000
    approved_by: alice
    expires: 2027-01-08
  - protocol: npm
    name: next
    version: 16.2.1
    reason: CVE-2026-0000
    approved_by: alice
    expires: 2027-01-08
  - protocol: go
    name: golang.org/x/crypto
    version: v0.99.1
    reason: CVE-2026-0001
    approved_by: alice
    expires: 2027-01-08
deny:
  - {protocol: npm, name: bad-package, version: "*", reason: malware report}
  - {protocol: pub, name: bad_package, version: 1.2.0+3, reason: malware report}
  - {protocol: oci, name: docker.io/evil/app, version: "*", reason: malware report}
  - {protocol: oci, name: docker.io/evil/other, digest: "sha256:…", reason: malware report}
  - {protocol: go, name: example.com/evil, version: v1.2.3, reason: malware report}
```

An allow entry needs every key shown: an exact `digest` for an image, an exact `version` for a package or a Go module.
`expires` is a date, meaning its first moment in UTC, or a time such as `2027-01-08T15:00:00Z`, at most 30 days away.
The entry stops working then without a restart, and may stay in the file. A deny entry names one digest or version, or
everything of a name with `version: "*"`. It beats an allow entry and `oci.trusted`, and holds in `observe` mode too. What a denied index or image names is denied as well, unless an allowed one names it.

`larder config check` checks this file too. After a change, send SIGHUP to every server, which reloads this file and
nothing else. If it is not valid, the server keeps its previous rules and logs an error. Then wait until all servers use it:

```sh
larder doctor --config larder.yaml --wait-config
```

`doctor` compares the two files it reads with what the running servers use, so it needs the same configuration file as
they have. A server that was killed counts as running for one more minute, and one that is stopping until its last
transfer ended.

## Pushing

Clients push images, charts and other OCI artifacts to repositories under a prefix from `oci.hosted`:

```sh
larder token create --config larder.yaml --name alice --push autobutler/
docker login larder.example.com
docker push larder.example.com/autobutler/quark/runner:v1
helm push quark-1.0.0.tgz oci://larder.example.com/autobutler/charts
cosign sign larder.example.com/autobutler/quark/runner@sha256:...
```

- The minimum age does not apply to hosted names.
- Larder never looks a hosted name up anywhere else. One that does not exist is a 404.
- A name under an upstream cannot be pushed to, whatever the token allows.
- A manifest is accepted once its repository has every blob and manifest it names.
- A tag can be moved at any time. Deleting a tag keeps its manifest, and deleting a manifest removes its tags.
- Digests must be SHA-256.

Each request of an upload may reach another server. When one fails, only that request's bytes are lost, and the client
sends them again. A blob has to be named by a manifest within a day, or it is [removed](#what-larder-removes). The manifest
then gets `MANIFEST_BLOB_UNKNOWN`, and the client pushes the blob again.

## Pulling

Pull through larder by putting the upstream's name in front of the repository:

```sh
larder migrate --config larder.yaml
larder token create --config larder.yaml --name alice --read '*'
larder serve --config larder.yaml
docker login localhost:8080   # any user name, and the token as the password
docker pull localhost:8080/docker.io/library/alpine:3.22
```

With `age_gate.mode: enforce` the first pull of an image is refused; see [Minimum age](#minimum-age).

Docker Hub's official images need the `library/` prefix. An `http` upstream is not protected in transit: a digest
protects a pull by digest, and nothing protects a tag.

## npm packages

Set `npm.url`, and put this into the `.npmrc` of each user or CI job:

```ini
registry=https://larder.example.com/npm/
//larder.example.com/npm/:_authToken=${LARDER_TOKEN}
```

- **Lockfiles do not change.** They keep naming `registry.npmjs.org`, and npm downloads those files through larder. This
  is npm's default, `replace-registry-host=npmjs`. A lockfile that names another host goes around larder.
- **A version that is too new is left out** of the package's document, so `npm install` picks an older one. If `latest`
  points at one, it moves to the highest stable version left. Other tags that do are dropped.
- **Asking for exactly such a version**, or for its tarball, gets 403. The message says when it was published, when it
  becomes available, and to use the exceptions file. `npm ci` shows it for a pinned version. `npm install pkg@version`
  reads the document, so npm says that there is no matching version.
- **A version without a publish time is refused**, and so is one the registry has not confirmed since it became old
  enough. If the registry removes a version before that, larder never serves it. One that was served as old enough stays
  available; add a deny entry to stop it.
- **Tarballs are checked** against the checksum in the package's document before larder stores or serves them. Checksums
  and signatures reach clients as the registry sent them.
- **Private names** get 404 without a request to the registry.

Larder serves packages, single versions, tags and tarballs. Publishing, `npm login`, `npm search` and `npm audit` get
an error that says what to do instead. The audit that `npm install` runs by itself does not make it fail.

## Dart and Flutter packages

Set `pub.url`. Then give `dart` a token and point it at larder:

```sh
export PUB_HOSTED_URL=https://larder.example.com/pub
export LARDER_TOKEN=...   # from larder token create, or /auth/oidc in CI
dart pub token add "$PUB_HOSTED_URL" --env-var LARDER_TOKEN
```

`dart` reads `LARDER_TOKEN` each time, so both variables must stay set. It sends tokens only over `https`, or to this
machine. When larder answers that a token does not work, `dart` forgets it, and the last command is needed again.

### In CI

`pubspec.lock` names the host of each package. **The committed file must keep naming `https://pub.dev`**: larder's
address is of no use to anyone outside, and does not belong in a public repository. Change the job's own copy instead,
after the three lines above and before anything that gets packages:

```sh
sed -i.orig "s|\"https://pub.dev\"|\"$PUB_HOSTED_URL\"|" pubspec.lock
flutter pub get --enforce-lockfile   # or dart pub get
```

The checksums in the file stay as they are, and `dart` checks each archive against them. A job that commits files must
first put the lockfile back, with `mv pubspec.lock.orig pubspec.lock`.

`dart pub add`, `upgrade` and `get` with `PUB_HOSTED_URL` set write larder's address into the lockfile. Before
committing such a file, reverse the change:

```sh
sed -i.orig "s|\"$PUB_HOSTED_URL/*\"|\"https://pub.dev\"|" pubspec.lock && rm pubspec.lock.orig
```

### What larder changes

- **A version that is too new is left out** of the package's listing, so `dart pub add` picks an older one. If `latest`
  is one, it moves to the highest stable version left that is not retracted.
- **Asking for the archive of such a version** gets 403. The message says when it was published, when it becomes
  available, and to use the exceptions file. `dart` shows it for a package that has no version old enough. If there are
  other versions, `dart` decides from the listing before it asks for an archive. It then says that `pkg 1.2.0` doesn't
  match any versions, or that the package has no such version. The line `age gate held versions back` in larder's log has the reason.
- **A version without a publish time is refused**, and so is one the registry has not confirmed since it became old
  enough, as for npm.
- **Archives** have the bytes and the `archive_sha256` of the registry, which larder checks before it stores or serves
  them. Only their addresses change, to larder's.
- **Private names** get 404 without a request to the registry.

Larder serves listings, archives and security advisories. It does not accept `dart pub publish`.

`make test/pub PROJECT=<directory>` gets the packages of a real project from pub.dev through a larder of its own. It
restores the lockfile afterwards.

## When an upstream is slow, limited or down

- **What is cached keeps working.** A digest never needs the upstream again. A tag or a package document the upstream does
  not confirm is served as it last was, for up to 7 days, with a `Warning` header. Clients wait at most 5 seconds for that. This
  includes an upstream that refuses larder's credentials. Only "not found" ends a tag at once.
- **What is not cached** gets 502 when the upstream fails, 504 when it takes too long, or 503 with `Retry-After` when
  it limits requests.
- **All servers fetch an item once.** Other requests for it wait, on every server. If the server that fetches it dies,
  another one starts over within 30 seconds. The fetch goes on when the client that caused it leaves.
- **Failures are shared.** No server asks again for 10 seconds after a failure and for a minute after "not found". After
  a 429, or a 503 with `Retry-After`, no server asks that upstream for anything until the time is over: what
  `Retry-After` says, up to a day, or a minute without one.
- **A layer that takes more than 10 seconds to fetch is sent meanwhile,** in steps of 16 MiB, to every client that waits
  for it on any server. This is the only content that clients can get before larder has verified it. The last byte
  follows once the digest matched. If it does not match, larder closes the connection, stores nothing and counts an integrity
  failure. The client then has fewer bytes than `Content-Length` says, or, if the upstream gave no length, an answer without an
  end. Docker and containerd also check the digest. A script that saves a layer must do so, or at least heed the error.
- **A range of such a layer** is sent early only if it goes to the end, as when a client resumes. Any other waits until the
  layer is stored. So does the rest of a layer when the server that fetches it dies.
- Manifests, packages and modules are always verified first.

An upstream may only redirect larder, or send it to a token endpoint, at a public address or at its own host and port.
The upstream's own address in this file may be private. Credentials do not follow a redirect to another host.

Larder reaches upstreams through `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` when they are set. The proxy
then resolves the names, so it has to refuse redirects to private addresses itself. Telemetry has no settings
here; see [observability.md](observability.md).

## Go modules

With a `go` section in the configuration, point the `go` command at larder:

```sh
go env -w GOPROXY=https://larder.example.com/go
echo 'machine larder.example.com login me password <token>' >>~/.netrc
```

- **Do not add `,direct`.** Larder refuses with 403, which does not make `go` try the next entry. But it answers 404 for
  what the mirror does not have, and with `,direct` the `go` command would then ask the module's own repository.
- **Leave `GOSUMDB` on.** Larder passes the checksum database on, and `go` checks what larder sends against it. Larder
  itself does not check a module's contents.
- **Private modules** come from their own repositories, not from larder. Set `GOPRIVATE` on the clients. List them in
  `go.private` as well: larder then refuses them with 403 and tells no upstream their names, also when a client lacks
  `GOPRIVATE`.
- `go` sends the password in `.netrc` only over `https`.

A version's age counts from when the mirror first had it, according to the Go index, or from its commit if that is later.
A tag with an old commit date gains nothing. A version that is too new is left out of version lists, `@latest` answers with
the newest one that is old enough, and `.info` and `.zip` are refused. `.mod` files are not, since they only say what a
module needs.

- **The first read of the index** takes about 20 minutes with the default `min_age` of 7 days, and fills about 200 MB in
  Postgres. Until then every module request gets 503 with `Retry-After`, in `observe` mode too. The same happens after
  `min_age` was raised.
- **A version larder never saw** is refused until larder has read the index past that moment, which takes one to three
  minutes. So the first download of a project may need to be repeated.
- **When the index is down,** versions larder already allowed keep working and new ones are refused.
  `larder.job.last_success.age{job="go_index"}` shows for how long.

### An urgent Go release

The `go` command downloads toolchains as versions of the module `golang.org/toolchain`, so the minimum age holds back a
security release of Go too. To let one in, add an entry to the [exceptions file](#exceptions) for each platform that
needs it. The version is `v0.0.1-go<release>.<os>-<arch>`:

```yaml
allow:
  - protocol: go
    name: golang.org/toolchain
    version: v0.0.1-go1.99.1.linux-amd64
    reason: CVE-2026-0002
    approved_by: alice
    expires: 2027-01-08
```

Then send SIGHUP to every server and wait with `larder doctor --wait-config`, as [above](#exceptions). Go installed from
an archive or a container image does not come through here; allow an image by its digest.

[design.md](design.md) shows the settings planned for v1. They are rejected as unknown keys until the feature exists.

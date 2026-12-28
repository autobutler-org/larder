# Observability

larder exports traces, metrics and logs through OpenTelemetry, set up only by the
[standard `OTEL_*` variables](https://opentelemetry.io/docs/languages/sdk-configuration/). There are no larder settings
for it.

| To | Set |
| --- | --- |
| Send everything to a collector | `OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318` |
| Use gRPC instead of HTTP | also `OTEL_EXPORTER_OTLP_PROTOCOL=grpc` |
| Offer metrics for Prometheus to scrape | `OTEL_METRICS_EXPORTER=prometheus`, with `OTEL_EXPORTER_PROMETHEUS_HOST` and `_PORT` |
| Turn one signal off | `OTEL_TRACES_EXPORTER=none`, or `METRICS` or `LOGS` |

A signal with no endpoint and no exporter set is not exported: no connection, no warning. A collector that is slow or
down never delays a request; larder drops data and logs a warning. JSON logs go to standard error in every case, with
`trace_id` and `span_id`.

The trace of a request has a span for each step in Postgres and the bucket, such as `postgres find` or `bucket open`,
named as in `larder.storage.operation.duration` below. They show where a slow answer spends its time.

## Metrics

`internal/server`'s `TestCatalog` fails when this table and the code disagree.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `http.server.request.duration` | histogram | `http.request.method`, `http.response.status_code`, `http.route`, `url.scheme` | Latency: whole requests, in seconds |
| `larder.request.time_to_first_byte` | histogram | `protocol`, `cache`, `outcome` | Latency: until the answer starts, in seconds |
| `http.client.request.duration` | histogram | `upstream`, `http.request.method`, `http.response.status_code`, `error.type`, `job` | Latency: requests to upstreams with their bodies, in seconds. Logins count too, and so do questions to Docker Hub's API about push times. `job` is `tag_watch` for the requests of the [tag watch](configuration.md#when-the-clock-starts), and absent for those a client waits for. Requests to an issuer of `auth.issuers` carry its name as `upstream` |
| `larder.storage.operation.duration` | histogram | `backend`, `operation`, `result` | Latency: `backend` is `postgres` (`login`, `now`, `remember`, `tag`, `point`, `lineage`, `find`, `find_pause`, `claim`, `renew`, `share`, `find_shared`, `release`, `fail`, `confirm`, `pause`, `sight`, `use`, `watch_due`, `watch_tags`, `watched`, `begin`, `finish`, `upload`, `forget`, `measure`, `mount`, `list`, `remove`, `reencrypt`, `touch`, `job`, `clean`, `sweep`, `turn`, `go_index`, `go_versions`, `go_remember`, and `upload_begin`, `upload_find`, `upload_append`, `upload_segments`, `upload_end`) or `bucket` (`open`, `check`, `write`, `delete`, `turn`). A small object served from [memory](configuration.md#limits-of-a-server) has no `open`. `write` includes waiting for the upstream or the client, and `delete` aborting a multipart upload. `result` is `ok`, `error` or `canceled`, in seconds |
| `larder.requests` | counter | `protocol`, `operation`, `cache`, `outcome`, `upstream` | Traffic and errors: registry requests by how they ended. `upstream` is there only with the outcome `upstream_error`, to tell which one fails |
| `larder.transfer` | counter | `protocol`, `direction` | Traffic: bytes `to_client`, `from_client` and `from_upstream` |
| `larder.integrity.failures` | counter | `source` | Errors: content from `upstream` that did not match its digest, or an object from `storage` or its database row that is not what larder wrote |
| `larder.age_gate.decisions` | counter | `protocol`, `decision`, `mode` | Errors: one per request the age gate decided about. `decision` is `allow`, `exception` (allowed by the exceptions file), `refuse` (too young, or released at an unknown time) or `deny` (by the exceptions file). `mode` is `enforce` or `observe`, and `observe` serves what it would `refuse` |
| `larder.replica.configs` | gauge | | Saturation: different configurations, with their exceptions, that the running servers use. More than 1 for longer than a rollout means a server missed a change. Every server reports the same number, so take the maximum |
| `larder.login.failures` | counter | `issuer`, `reason` | Errors: refused logins. `issuer` is `larder` for its own tokens, a name from `auth.issuers`, or `unknown`. `reason` is `malformed`, `unknown` (revoked or never made), `invalid` (a wrong secret or a changed row), `expired`, `issuer`, `audience`, `algorithm`, `signature`, `no_rule`, or `unavailable` (the issuer did not give its keys) |
| `http.server.active_requests` | updowncounter | `http.request.method`, `url.scheme` | Saturation: requests in progress |
| `larder.fetches.active` | updowncounter | `upstream` | Saturation: fetches in progress |
| `larder.fetches.limit` | updowncounter | `upstream` | Saturation: the most fetches one server runs at once, from `max_fetches`. More than this wait |
| `larder.fetches.waiting` | updowncounter | `upstream` | Saturation: fetches waiting for one of those to end. Requests that share a fetch are one |
| `larder.lease.lost` | counter | `upstream` | Errors: fetches whose lease ran out before they were done, because the server was paused or cut off from Postgres. The result is dropped and the item is looked up again |
| `larder.job.failures` | counter | `job` | Errors: runs of a background job that failed, and for `tag_watch` also each repository it could not get through. The log line has the reason. Larder tries a failed backup again after 5 minutes, `cleanup` after 1 minute, `sweep` after 10 minutes, the Go index after 1 minute or more, and a repository after an hour |
| `larder.uploads.active` | updowncounter | | Saturation: blobs and chunks being received from clients |
| `larder.storage.usage` | gauge | `kind` | Saturation: bytes in the bucket before encryption. `hosted` is what hosted repositories and unfinished uploads need, `cache` is the rest, and `removed` is what cleanup took out of use and deletes hours or days later. Every server reports the same number, so take the maximum and never the sum |
| `larder.storage.limit` | gauge | `kind` | Saturation: `storage.max_cache_bytes`. `kind` is always `cache`, to compare it with `larder.storage.usage`. Cleanup evicts what is above it, so the cache stays just below when it is full |
| `larder.storage.removed` | counter | `kind` | Bytes cleanup deleted from the bucket: `cache` after an eviction, `hosted` once no repository needed them, and `unknown` for objects no row named, which should stay at 0. What unfinished writes and uploads left is not counted |
| `larder.job.last_success.age` | gauge | `job` | Background work: seconds since a job last succeeded on any server, or since the first start. `cleanup` and `go_index`, the reading of the Go index, run every minute, and `sweep` every day. `tag_watch` looks for new image tags, once an hour for each repository. It is done when it got through one repository without its upstream failing, and is 0 while no repository is in use. After a server was killed another one waits up to 5 minutes, or an hour for `sweep`. `backup` runs every hour when a backup bucket is configured. Alert when it is older than 3 hours. Every server reports the same number |
| `larder.storage.requests.active` | updowncounter | | Saturation: requests to the bucket in progress |
| `larder.storage.requests.waiting` | updowncounter | | Saturation: requests to the bucket that wait for others to end |
| `larder.storage.requests.limit` | updowncounter | | Saturation: the most requests to the bucket at once |
| `larder.storage.throttled` | counter | | Errors: requests the bucket refused with 503 or 429. Larder tries them again, so a few cause no failed request |
| `larder.transfers.active` | updowncounter | `direction` | Saturation: objects being stored (`upload`, without manifests) or served (`download`) |
| `larder.transfers.limit` | updowncounter | `direction` | Saturation: the most of them at once |
| `db.client.connection.count` | updowncounter | `db.client.connection.pool.name`, `db.client.connection.state` | Saturation: database connections, `used` or `idle` |
| `db.client.connection.max` | updowncounter | `db.client.connection.pool.name` | Saturation: the most connections allowed |
| `go.memory.used` | updowncounter | `go.memory.type` | Saturation: memory the Go runtime uses |
| `go.memory.allocated` | counter | | Bytes allocated on the heap |
| `go.memory.allocations` | counter | | Heap allocations |
| `go.memory.gc.goal` | updowncounter | | Heap size the garbage collector aims for |
| `go.goroutine.count` | updowncounter | | Saturation: live goroutines |
| `go.processor.limit` | updowncounter | | Threads that can run Go code at once |
| `go.config.gogc` | updowncounter | | The garbage collector's `GOGC` setting |

`go.memory.limit` appears as well when `GOMEMLIMIT` is set.

`protocol` is `oci`, `npm`, `go`, `pub`, or `auth` for the token endpoints, whose `operation` is `token` or `oidc`. The
operations of `npm` are `package` (a document), `version`, `dist_tags`, `tarball`, `ping` and `other`. Those of `pub` are
`package` (a listing), `advisories`, `archive` and `other`. A registry request without
a working login has the operation `login`. Container clients send one first to learn how to log in, so those are normal.
For hosted repositories, `upload` is every request that sends a blob, `push` stores a manifest, and `delete`, `tags` and
`referrers` are what they say. `manifest` and `blob` are pulls.
For Go modules the operations are `list`, `latest`, `info`, `mod`, `zip` and `sumdb`, the last for the checksum database.
Their upstreams are called `go` (the module mirror), `go-index` and `go-sumdb`. Until the Go index was read once, module
requests get 503 and count as `upstream_error` of `go-index`.

`cache` is `hit`, `miss` when larder asked the upstream first, `stale` when the upstream did not confirm a tag and
larder served its last known image, `hosted` for repositories that have no upstream, or `none`. A stale answer has a
`Warning` header, and its log line has the reason in `err`. It counts as `ok`, so watch the rate of `cache="stale"` as
well.

`outcome` says whose fault a failure is:

| `outcome` | Meaning | Uses error budget |
| --- | --- | --- |
| `ok` | Served, also a stale copy | No |
| `policy_denied` | Refused by the age gate, with status 403 | No |
| `client_error` | Bad request, refused login, no access, not found, a push that does not match its digest, or the client left | No |
| `upstream_error` | The upstream failed, limits larder's requests or sent content that does not match its digest, or an issuer is down | No |
| `server_error` | larder's fault: Postgres or the bucket is down, damaged data or a bug | Yes |

An answer that larder cut short, such as a [layer that failed its check](configuration.md#when-an-upstream-is-slow-limited-or-down)
after its first bytes were sent, has the status 200 or 206. Its `outcome` says what went wrong.

While Postgres or the bucket is down, requests get 503 with `Retry-After` and count as `server_error`.

Health checks are in `http.server.request.duration` only.

A package document without its versions that are too new counts as one `allow`. The line `age gate held versions back`
says how many it lacks.

Each refusal by the age gate, and each use of an exception, is a log line `age gate` with the name, the digest or
version, the caller and the reason. In `observe` mode it has `served: true`. The line `age gate held a tag back` says that a tag still
resolves to an older digest, and `age gate left versions out of a list` that a list of Go versions is shorter than the
mirror's.

The tag watch logs a warning with the name of a repository whose upstream failed, and tries it again an hour later.

Label values come from fixed lists or the configuration file. Image and package names, versions, tags, digests, paths and
client addresses are never labels. They are on spans and log lines, where they help to trace one failure. So is the caller: the name of
a static token, or an issuer's name and the subject it vouched for.

## What is never recorded

Credentials, tokens, their other claims, cookies, any other request header, query strings, and the caller's baggage and
tracestate. Upstream
redirects carry signatures in their query strings, so those are removed from spans and from error texts. The body of an
upstream's error is dropped unread, since a redirect can lead anywhere. An upstream
gets `traceparent` only when its `trace` setting is on.

## Objectives

Proposed, over 28 days:

1. **Availability, 99.9%.** `1 - server_error / (all - client_error)`, counted in `larder.requests`.
2. **Latency, 99% of cache hits start within 250 ms.** `larder.request.time_to_first_byte` with `cache="hit"`.

A server that is down counts nothing, so the [outside check](#the-outside-check) covers that, and its failures count
against the first objective. `/healthz` and `/readyz` answer while the process serves, also when Postgres or the bucket
is down: every server shares those, so taking servers out of rotation would help nobody. `/v1/larder/health` makes one
round trip to each and answers 200 or 503, with `{"bucket":"unavailable","database":"ok"}` as the body. It needs a
token, and checking one needs Postgres, so while Postgres is down it answers 503 with an error that says so. Point an
alert at it, never a liveness or readiness probe.

## Dashboard and alerts

[deploy/observability](../deploy/observability) has files for Prometheus 3 and Grafana:

| File | What it is |
| --- | --- |
| `larder.rules.yml` | Recording rules for both objectives, and the alerts below |
| `prometheus.yml` | An example configuration with larder's metrics, the outside check and the rules |
| `blackbox.yml` | The outside check, for [blackbox_exporter](https://github.com/prometheus/blackbox_exporter) |
| `dashboard.json` | A Grafana dashboard: objectives, the four golden signals and background work. Import it and choose the data source |

Let every server offer its metrics with `OTEL_METRICS_EXPORTER=prometheus`, and scrape each server by itself, not
through the load balancer. The rules and the dashboard expect the names Prometheus gives such metrics: `larder.requests`
is `larder_requests_total`, and the label `job` of a larder metric becomes `exported_job`. If your metrics take another
way, such as OTLP to a backend, compare the names first, and that label above all.

Send `severity: page` to whoever is on call, `ticket` to a queue, and `info` nowhere that wakes someone.

`make test/alerts` runs the rules' unit tests, and checks that stopping larder raises the alert while a burst of
refusals by the age gate does not.

### The outside check

Once a minute blackbox_exporter pulls a small cached image: its manifest, which takes a login, Postgres and the bucket,
and its layer. It also fails when larder's certificate is not valid.

**Run it outside the cluster and the network larder runs in**, best together with the Prometheus that alerts. A check
that goes down with larder reports nothing.

1. Choose the image. The example has `registry.k8s.io/pause:3.10`, with a layer of 300 KB. Any small image works, a
   hosted one too. Name the manifest of one platform and one of its layers by digest, so that no tag can move. Being
   pulled every minute keeps it in the cache, and a cached digest never needs its upstream again.
2. Let the age gate serve it from the first day, with the registry in `oci.upstreams` and the image in `oci.trusted`:

   ```yaml
   oci:
     upstreams:
       registry.k8s.io: {url: https://registry.k8s.io}
     trusted: [registry.k8s.io/pause]
   ```

3. Create a token that can read this image and nothing else:

   ```sh
   larder token create --name outside-check --read registry.k8s.io/pause
   ```

   Put it in a file that only blackbox_exporter can read, `/etc/blackbox_exporter/larder-token` in the example. If you
   give it an expiry, replace it before then: a refused login fails the check.
4. Start blackbox_exporter with `blackbox.yml`. Put your address into `prometheus.yml`, and keep the job name
   `larder-outside`, which the rules look for.
5. Try it. `probe_success 1` is right:

   ```sh
   curl -sG http://127.0.0.1:9115/probe -d module=larder_pull --data-urlencode target=https://larder.example.com/v2/...
   ```

   With `-d debug=true` it says why it failed.

One failed probe in each window is forgiven, so larder has to be gone for two minutes before someone is paged.

## What to do about an alert

### LarderAvailabilityFastBurn

Two days of failures like this use the whole budget of 28 days, or five days for the slower of its two conditions.

1. Is it the outside check? Look at "Outside check" on the dashboard. If it fails while larder's own metrics show no
   `server_error`, clients cannot reach larder: check DNS, the load balancer, the certificate, whether the servers run,
   and the check's token.
2. Otherwise larder answers with errors. Ask `/v1/larder/health` which of Postgres and the bucket is down, or run
   `larder doctor`, which names a fix.
3. If both work, the log lines of the failed requests have the reason in `err`.

### LarderAvailabilitySlowBurn

The same causes, in a small share of requests over hours or days. Compare the times with releases and with the restarts
of Postgres, and look for `larder.storage.throttled`.

### LarderLatencyFastBurn

Compare "Postgres and bucket, p95" with "Transfers against the limit" on the dashboard. If the bucket or Postgres is
slow, look there. If transfers or requests to the bucket wait for their limit, add a server.

### LarderLatencySlowBurn

As above, with more time. If a normal week looks like this, the bucket is too far away for the objective, or the
objective is wrong for it.

### LarderOutsideCheckMissing

Prometheus gets no results from blackbox_exporter, whatever larder does. Check that it runs, that Prometheus reaches it,
and that the scrape job is called `larder-outside`.

### LarderMetricsMissing

No server's metrics reach Prometheus. If [LarderAvailabilityFastBurn](#larderavailabilityfastburn) fires as well, larder
is down: begin there. Otherwise check `OTEL_METRICS_EXPORTER`, the host and port of the endpoint, and network policies.

### LarderUpstreamErrors

The upstream in the alert fails or limits requests, and larder had no copy to serve. What is cached keeps working. Look
at the status page of that registry. For 429 answers set `credentials_file` for it, which raises the limit at most
registries. If it refuses larder's credentials, renew them. The upstream `go-index` is normal in the first 20 minutes of
a new installation, while larder reads the Go index.

### LarderIntegrityFailure

Larder refused content and served none of it. The log names it.

- **`storage`:** an object or its database row is not what larder wrote. Someone or something changed the bucket or the
  database, so find out who has access. [Encryption keys](configuration.md#encryption-keys) says how to replace the
  object.
- **`upstream`:** a registry sent bytes that do not match their digest. Once is a broken transfer. If it repeats for one
  item, do not allow it, and report it to the registry.

### LarderCacheNearlyFull

Larder removes what was not used for the longest time once the cache reaches its limit, so a full cache is normal and
this alert may stay. If the share of `cache="miss"` rises too, raise `storage.max_cache_bytes`. If not, silence it.

### LarderJobLate

No server finished the job for more than three intervals. The log has the reason of each failed run.

| Job | What happens meanwhile |
| --- | --- |
| `backup` | A lost database loses more. Check the backup bucket with `larder doctor` |
| `cleanup`, `sweep` | The bucket grows |
| `go_index` | New Go versions are refused. Normal during the first 20 minutes, but not after 35 |
| `tag_watch` | The minimum age of new images starts at their first use |

### LarderConfigsDiffer

A server missed a change, so clients get different answers. Run `larder doctor --wait-config` with the current files.
Then restart the servers that are behind, or send them SIGHUP if only the exceptions changed.

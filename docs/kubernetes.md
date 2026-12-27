# Larder on Kubernetes

The Helm chart runs two or more servers that keep nothing on disk. It needs Kubernetes 1.30 or later, and a Postgres and
an S3-compatible bucket from somewhere else.

| | |
| --- | --- |
| Chart | `oci://ghcr.io/autobutler-org/charts/larder` |
| Image | `ghcr.io/autobutler-org/larder`, for amd64 and arm64 |
| Values | [values.yaml](../deploy/chart/larder/values.yaml) |

## First start

Nothing here needs a running larder or Fob, so either can be rebuilt without the other. Follow the order: each step uses
the one before.

1. **Postgres 17 or later**, such as a managed one. If it runs in the cluster, take its image from its own registry and
   not through larder, since larder cannot start before Postgres.
2. **A bucket** that only larder uses, and a key with [these permissions](configuration.md#permissions). For
   [backups](configuration.md#backups), a second one at another provider.
3. **The root key.** Create it once, with the binary from a release or with the image:

   ```sh
   docker run --rm --user "$(id -u):$(id -g)" --volume "$PWD:/out" ghcr.io/autobutler-org/larder:0.1.0 \
     key generate --out /out/root.key
   ```

   **Keep a copy outside the cluster and outside Fob.** Without it nothing larder stored can be read.
4. **A Secret with the credentials.** Each key of it becomes a file:

   ```sh
   kubectl create namespace larder
   # database-url: one line, postgres://…    s3: one line, access_key:secret_key
   kubectl --namespace larder create secret generic larder \
     --from-file=root.key --from-file=database-url --from-file=s3
   ```

   Fob, External Secrets or anything else that writes Secrets can do this instead. The chart never creates one.
5. **A certificate** for larder's host name, as a Secret of the type `kubernetes.io/tls` called `larder-tls`.
   cert-manager makes such a Secret. Use a DNS challenge, since larder does not answer on port 80.
6. **The values**, in a file `values.yaml`:

   ```yaml
   config:
     public_url: https://larder.example.com
     storage:
       endpoint: https://nyc3.digitaloceanspaces.com
       bucket: example-larder
       max_cache_bytes: 500GiB
     age_gate:
       mode: observe # for one min_age, then enforce
     oci:
       upstreams:
         docker.io: {url: https://registry-1.docker.io}
         ghcr.io: {url: https://ghcr.io}
       hosted: [autobutler/]
   ```

7. **Install it.** A Job runs `larder migrate` first:

   ```sh
   helm install larder oci://ghcr.io/autobutler-org/charts/larder --version 0.1.0 \
     --namespace larder --values values.yaml --wait
   ```

8. **Point the host name** at the address of the Service, check the installation, and create a token:

   ```sh
   kubectl --namespace larder get service larder
   kubectl --namespace larder exec deploy/larder -- larder doctor
   kubectl --namespace larder exec deploy/larder -- larder token create --name me --read '*' --expires 90d
   ```

If the installation fails, `kubectl --namespace larder logs job/larder-migrate` has the reason when the migration was
the cause, and `kubectl --namespace larder describe pods` names a missing Secret.

The cluster's nodes have to pull larder's own image from GHCR, never through larder.

## Settings

`config` is the [configuration file](configuration.md). The chart sets `listen`, `tls` and `age_gate.exceptions_file`
itself. The migration reads the file first, so a mistake in it stops an upgrade before a pod is replaced.

**Secrets.** `secrets` is a list of Secrets, and each key of them is the file `/etc/larder/secrets/<Secret>/<key>`. If
your platform provides separate ones, list them and name their files:

```yaml
secrets: [larder-root, larder-postgres, larder-bucket, dockerhub]
config:
  database: {url_file: /etc/larder/secrets/larder-postgres/uri}
  storage: {credentials_file: /etc/larder/secrets/larder-bucket/s3}
  encryption: {root_key_files: [/etc/larder/secrets/larder-root/root.key]}
  oci:
    upstreams:
      docker.io: {url: https://registry-1.docker.io, credentials_file: /etc/larder/secrets/dockerhub/login}
```

Larder reads them when it starts. After changing one, run `kubectl --namespace larder rollout restart
deployment/larder`. A renewed certificate needs no restart: Kubernetes updates the file within about a minute, and
larder uses it.

**Exceptions.** Put the entries of the [exceptions file](configuration.md#exceptions) in `exceptions`. `helm upgrade`
then replaces the pods one after the other, so there is no signal to send. `helm upgrade --wait` returns when all use
them.

**Telemetry.** `env` takes the [`OTEL_*` variables](observability.md). None is needed, and neither is a collector.

```yaml
env:
  OTEL_EXPORTER_OTLP_ENDPOINT: http://collector.monitoring:4318
envFrom:
  - secretRef: {name: otlp} # with the key OTEL_EXPORTER_OTLP_HEADERS
```

With `OTEL_METRICS_EXPORTER: prometheus` each pod offers metrics on port 9464 to the pods of the cluster. The chart adds
the name of the pod to `OTEL_RESOURCE_ATTRIBUTES`, so that the metrics of two servers do not overwrite each other.

**Logins from this cluster.** For an [issuer](configuration.md#logins-without-a-stored-token) that is the cluster
itself, set `serviceAccount.mountToken: true`, which provides the `ca_file` and the `token_file`.

**Network.** The network policy lets everyone connect to port 8443. Larder may connect to the ports in
`networkPolicy.egressPorts` anywhere but at the cloud's metadata service. Add the port of your Postgres, bucket or HTTP
proxy if it is not there. On the first installation the migration runs before the policy exists.

## Load balancer

Larder ends TLS itself, which is what makes connections post-quantum. A load balancer must pass TCP through: no
certificate on it, no HTTP mode and no proxy protocol. The Service does this on DigitalOcean without annotations. Do not
put an Ingress in front, unless it passes TLS through.

## Scaling

Set `replicas`. Any number of servers can share the database and the bucket.

- **Memory.** A server needs [640 MiB](configuration.md#limits-of-a-server), which is the chart's request.
- **Database connections.** Each server opens at most 4, or one for each processor of its node if that is more. Set
  another limit at the end of the database URL, such as `?sslmode=require&pool_max_conns=10`. Postgres must allow that
  number for every server, one more during an upgrade, and the ones that are still ending transfers.
- **Nodes.** The pods spread over the nodes evenly. With fewer free nodes than the spread needs, a pod waits. A
  disruption budget lets one pod at a time leave when nodes are drained.

## Upgrades

```sh
helm upgrade larder oci://ghcr.io/autobutler-org/charts/larder --version <new version> \
  --namespace larder --values values.yaml --wait
```

The migration runs first, while the old servers go on working. Then the pods are replaced one at a time, each once the
new one is ready. A pod that leaves takes new connections for 15 more seconds, until every load balancer has stopped
sending them, and then gives transfers ten minutes to end. So an old pod can show as `Terminating` for a while.

`helm rollback` works too: an older server accepts the newer schema of the next release.

`make test/kind` does all of this in a local cluster: it scales, kills a pod and upgrades while clients pull and push.

## Recovery

[recovery.md](recovery.md) needs the servers stopped: `kubectl --namespace larder scale deployment/larder --replicas=0`.
Then run its commands with the binary from a release, on a machine that has the configuration, the files of the Secret
and access to the database and the bucket. Do not run `helm upgrade` before the restore is done, since its migration
creates the tables that a restore wants to be absent. Afterwards scale up again.

## Errand runners

The minimum age protects a CI job only if the job cannot go around larder. [deploy/errand/egress.yaml] allows the
runners of
[Errand](https://github.com/autobutler-org/errand) DNS, larder and GitHub, and nothing else:

```sh
# Change larder.example.com and the namespaces in the file first.
kubectl apply --filename deploy/errand/egress.yaml
```

- **It needs Cilium**, which DigitalOcean's clusters have. A plain NetworkPolicy knows only addresses, and those of
  GitHub and of public registries change too often to list.
- **Jobs then have to use larder** for images, npm, Go and Dart packages; [clients.md](clients.md) has the settings. A
  job that needs another host fails until you add the host to the file.
- **GitHub's own registries are blocked too**: `ghcr.io`, `*.pkg.github.com` and `pkg-containers.githubusercontent.com`.
  Give larder an upstream `ghcr.io` instead. Git LFS does not work, because it shares addresses with the last one.
- **Files from GitHub releases and repositories are not covered.** A job can still download those, and larder does not
  check their age.
- **Errand's runners are privileged**, so a job that takes over its node is not held by the policy. It stops mistakes
  and malicious packages that call a registry, not an attacker with root on the node.
- The nodes pull the image of the runner themselves, which the policy does not affect.

Switch it on last: first run larder in `observe` mode for one `min_age`, then set `enforce`, then apply the policy.

Check it from a pod with the label of a runner:

```sh
kubectl --namespace errand run check --rm --stdin --tty --restart=Never --image=busybox \
  --labels=app.kubernetes.io/component=runner -- nc -z -v -w 5 registry-1.docker.io 443   # must time out
```

[deploy/errand/egress.yaml]: ../deploy/errand/egress.yaml

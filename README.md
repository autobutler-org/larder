# larder

A small, self-hosted artifact registry, meant to replace JFrog Artifactory.

- Pull-through caching of remote registries
- A minimum age for packages, so a release published an hour ago does not reach a build
- OCI images and artifacts, npm packages, Go modules, and Dart and Flutter packages
- Post-quantum encryption of stored artifacts

Larder is at the start of development. Today it pulls container images, npm packages, Go modules and Dart packages
through and caches them, and hosts the images and charts you push. All of it goes into an S3-compatible bucket,
encrypted, with the metadata in Postgres. Any number of servers can share both. Every request needs a token, and CI jobs
and pods can trade their own for one. Upstream images, packages and modules younger than a minimum age are refused. Do not deploy it yet. The
[issues](https://github.com/autobutler-org/larder/issues) hold the build order, and [docs/design.md](docs/design.md) has
the plan.

```sh
make setup build
./build/larder key generate --out root.key # name its absolute path in larder.yaml
./build/larder migrate --config larder.yaml
./build/larder token create --config larder.yaml --name me --read '*'
./build/larder serve --config larder.yaml
docker login localhost:8080
# Refused until a week after its release, unless age_gate.mode is observe.
docker pull localhost:8080/docker.io/library/alpine:3.22
```

To run it, see [docs/kubernetes.md](docs/kubernetes.md) for the Helm chart or [docs/linux.md](docs/linux.md) for the systemd
unit. [docs/clients.md](docs/clients.md) sets up Docker, containerd, npm, Go and Errand.

[docs/configuration.md](docs/configuration.md) has an example configuration, and
[docs/observability.md](docs/observability.md) covers metrics, traces and logs. [docs/recovery.md](docs/recovery.md) is for
backups, lost databases and changing keys. [CONTRIBUTING.md](CONTRIBUTING.md) says
how to work on it.

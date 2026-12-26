# larder

A small, self-hosted artifact registry, meant to replace JFrog Artifactory.

- Pull-through caching of remote registries
- A minimum age for packages, so a release published an hour ago does not reach a build
- OCI images and artifacts
- Post-quantum encryption of stored artifacts

Larder is at the start of development and cannot serve anything yet. The
[issues](https://github.com/autobutler-org/larder/issues) hold the build order, and [docs/design.md](docs/design.md) has
the plan.

```sh
make setup build
./build/larder --help
```

[CONTRIBUTING.md](CONTRIBUTING.md) says how to work on it.

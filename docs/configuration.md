# Configuration

larder reads one YAML file, `/etc/larder/larder.yaml` unless `--config` names another. A key larder does not know is an
error, and so is a duplicate key. Check a file with:

```sh
larder config check --config larder.yaml
```

```yaml
listen: 127.0.0.1:8080
data_dir: /var/lib/larder
oci:
  upstreams:
    docker.io: {url: https://registry-1.docker.io}
    ghcr.io: {url: https://ghcr.io}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `127.0.0.1:8080` | Address to serve on |
| `data_dir` | none, required | Absolute path of the directory for the database and stored objects |
| `oci.upstreams` | none, at least one | Registries to cache, by the first path segment clients use |
| `oci.upstreams.<name>.url` | none, required | The registry's `https` or `http` address, with no path and no credentials |

[design.md](design.md) shows the settings planned for v1. They are rejected as unknown keys until the feature exists.

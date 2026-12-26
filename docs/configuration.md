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
oci:
  upstreams:
    docker.io: {url: https://registry-1.docker.io}
    ghcr.io: {url: https://ghcr.io}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `127.0.0.1:8080` | Address to serve on. It must be a loopback address until larder has a login |
| `database.url_file` | none, required | Absolute path of a file with one line, a `postgres://` URL. Postgres 17 or later |
| `storage.endpoint` | none, required | The `https` or `http` address of an S3-compatible service, with no path and no credentials |
| `storage.region` | `us-east-1` | The region to sign requests for |
| `storage.bucket` | none, required | The bucket. It must exist, and larder must be its only user |
| `storage.credentials_file` | none, required | Absolute path of a file with one line, `access_key:secret_key` |
| `oci.upstreams` | none, at least one | Registries to cache, by the first path segment clients use |
| `oci.upstreams.<name>.url` | none, required | The registry's `https` or `http` address, with no path and no credentials |
| `oci.upstreams.<name>.credentials_file` | none | Absolute path of a file with one line, `username:password`. Without it larder pulls anonymously |
| `oci.upstreams.<name>.trace` | `false` | Send the W3C `traceparent` header to this upstream. Only for registries you run |

No secret goes in this file. Each `_file` setting names a file the platform provides, such as a mounted Kubernetes
Secret. Larder reads them at startup.

## Database and bucket

`larder migrate` creates and updates the database schema. Run it before the first start and before each upgrade. Several
can run at once. `larder serve` refuses a schema that is too old.

Larder keeps nothing on local disk. Any number of servers can share one database and one bucket, and each serves what
another cached. A server that is killed while it stores something can leave an object nothing uses; larder does not
remove those yet. Set a lifecycle rule on the bucket that aborts unfinished multipart uploads after a day.

**Until larder encrypts what it stores, use a test bucket.** Each upload holds up to 16 MiB in memory.

## Pulling

Pull through larder by putting the upstream's name in front of the repository:

```sh
larder migrate --config larder.yaml
larder serve --config larder.yaml
docker pull localhost:8080/docker.io/library/alpine:3.22
```

Docker Hub's official images need the `library/` prefix. An `http` upstream is not protected in transit: a digest
protects a pull by digest, and nothing protects a tag.

Larder reaches upstreams through `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` when they are set. Telemetry has no settings
here; see [observability.md](observability.md).

[design.md](design.md) shows the settings planned for v1. They are rejected as unknown keys until the feature exists.

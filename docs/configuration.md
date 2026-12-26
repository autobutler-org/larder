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
encryption:
  root_key_files: [/etc/larder/root.key]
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
| `encryption.root_key_files` | none, at least one | Absolute paths of files with one root key each. Every key opens what is stored, and the first one encrypts new data keys |
| `encryption.recovery_recipient` | none | The public half of a key kept offline, which can open the data keys too. It starts with `age1pq1` |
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

Each upload holds up to 16 MiB in memory.

## Encryption keys

Everything larder puts in the bucket is encrypted first. Create the root key once and give the same file to every server:

```sh
larder key generate --out /etc/larder/root.key
```

The command never overwrites a file. **Keep a copy of the root key outside larder.** Without it, or the recovery key,
nothing in the bucket can be read again.

A recovery key opens the same data keys by hand, as shown below. It cannot stand in for the root key: a server refuses to
start with it, because larder signs what it stores with the root key. A command that moves everything to a new root key
with the recovery key comes with [issue 14](https://github.com/autobutler-org/larder/issues/14). Create it with `age-keygen -pq` (age 1.3 or later) on a machine that is not a larder
server, keep the file offline, and set `encryption.recovery_recipient` to the public key it prints. The next start of a
server encrypts the existing data keys to it as well.

On its first start larder creates a data key in the database. Objects are encrypted to it, and it is encrypted to the
root key. A server whose root key does not open every data key refuses to start.

An object that was changed in the bucket is refused with status 500, and `larder.integrity.failures{source="storage"}`
rises. The log names the object. Remove it from the bucket and larder fetches the content again.

To read an object without larder, save the `wrapped` column of its `data_keys` row to a file, then use the `age` tool:

```sh
age -d -i root.key -o data.key wrapped.age
age -d -i data.key object.age
```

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

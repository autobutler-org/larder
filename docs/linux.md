# Larder on Linux

One static binary and a systemd unit. A test installs it on Debian 13 with the commands on this page.

You need:

- systemd 254 or later, as in Debian 13
- Postgres 17 or later, and an S3-compatible bucket that larder has for itself
- a DNS name and a certificate for it. Clients connect to larder directly on port 443, or through a load balancer that
  passes TLS on
- 640 MiB of memory

Larder keeps nothing on the machine's disk. Install it on several machines with the same configuration and the same
secrets, and they share the work.

## Start order

Nothing here needs another larder, or Fob:

1. Postgres and the bucket. If you run them in containers, pull those images from their own registries, never through
   this larder: it cannot start before them.
2. The secrets, as files. Fob may write them, but only the files have to be there.
3. The certificate. Its issuer must not depend on larder either.
4. Larder, from the archive of a GitHub release.

## Install

Download the archive for the machine, `amd64` or `arm64`, and `SHA256SUMS` from the
[releases](https://github.com/autobutler-org/larder/releases). Then, as root and in that directory:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf larder_*_linux_*.tar.gz
cd larder_*_linux_*/
install -m 0755 larder /usr/local/bin/larder
install -D -m 0644 larder.sysusers.conf /etc/sysusers.d/larder.conf
systemd-sysusers
install -d -m 0755 /etc/larder
install -d -m 0700 /etc/larder/secrets
install -d -m 0750 -g larder /etc/larder/tls
install -m 0644 larder.yaml /etc/larder/larder.yaml
install -m 0600 larder.env /etc/larder/larder.env
touch /etc/larder/exceptions.yaml
install -m 0644 larder.service /etc/systemd/system/larder.service
systemctl daemon-reload
```

Edit `/etc/larder/larder.yaml`: at least `public_url`, `storage` and `oci.upstreams`.
[configuration.md](https://github.com/autobutler-org/larder/blob/main/docs/configuration.md) explains all settings.

### Secrets

Put each one in a file of its own in `/etc/larder/secrets`, which only root can read:

| File | Content |
| --- | --- |
| `database-url` | `postgres://user:password@host/database` |
| `s3` | `access_key:secret_key` |
| `root.key` | The root key |

Create the root key once, and copy the same file to every machine:

```sh
larder key generate --out /etc/larder/secrets/root.key
```

**Keep a copy of the root key outside larder.** Without it nothing in the bucket can be read again.

When larder starts, systemd copies the files to `/run/credentials/larder.service/`, with `larder_` before each name.
That is why `larder.yaml` names `larder_root.key` there. A further file, such as `backup-s3` or `dockerhub`, needs no
change to the unit: add it, name `/run/credentials/larder.service/larder_backup-s3` in `larder.yaml`, and restart
larder. Symbolic links in the directory are ignored.

### Certificate

Put the certificate chain and its key where the group `larder` can read them:

```sh
install -m 0640 -g larder tls.crt tls.key /etc/larder/tls/
```

Do the same after each renewal, for example in the deploy hook of your ACME client. Larder uses the new files at the
next connection, without a restart. The two are not in `secrets`, because systemd copies those only when larder starts.

## Start

```sh
systemctl enable --now larder
larder doctor
```

The unit creates or updates the database schema before each start. While the database cannot be reached it tries again
every 5 seconds. `journalctl -u larder` has the reason. `larder doctor` checks everything larder needs and prints a fix
for what is wrong. If it says that no server is running, larder is still starting: run it again.

Create a token, which is printed once, and pull something:

```sh
larder token create --name me --read '*'
```

```sh
docker login larder.example.com   # any user name, and the token as the password
docker pull larder.example.com/registry.k8s.io/pause:3.10
```

Run these commands as root while the service runs, since the secrets are in `/run/credentials/larder.service` only then.
For a command that needs larder stopped, such as `larder restore`, use a copy of the configuration that names the
original files:

```sh
sed 's|/run/credentials/larder.service/larder_|/etc/larder/secrets/|' /etc/larder/larder.yaml >/root/larder-stopped.yaml
```

## Change the exceptions

Edit `/etc/larder/exceptions.yaml` on every machine and reload larder there. The last command returns when all of them
use the new file:

```sh
larder config check
systemctl reload larder
larder doctor --wait-config
```

Every other change needs `systemctl restart larder`.

## Upgrade

Unpack the new archive, install `larder` and `larder.service` as above, and run:

```sh
systemctl daemon-reload
systemctl restart larder
```

A stopping larder takes no new connections and gives transfers in progress 10 minutes, so a restart can take that long.
With several machines, upgrade one after the other. The older version works with the newer schema meanwhile.

## Telemetry

Set the standard `OTEL_*` variables in `/etc/larder/larder.env` and restart larder. Without them it exports nothing and
needs no collector. [observability.md](https://github.com/autobutler-org/larder/blob/main/docs/observability.md) lists
the variables and the metrics.

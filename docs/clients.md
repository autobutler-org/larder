# Client setup

How to point each client at a larder on `https://larder.example.com`. Every request needs a token. Create one for each
person or machine, with access to what it needs:

```sh
larder token create --name alice --read '*' --expires 90d
```

CI jobs and pods can [trade their own token](configuration.md#logins-without-a-stored-token) for one that works for an
hour, so nothing has to be stored. A refusal by the [minimum age](configuration.md#minimum-age) is a 403 whose message
says when the release becomes available.

## Docker

Put larder's host and the name of the upstream before the repository. Docker Hub's official images need `library/`:

```sh
docker login larder.example.com   # any user name, and the token as the password
docker pull larder.example.com/docker.io/library/caddy:2
docker pull larder.example.com/ghcr.io/owner/image:v1
```

Use the same names in Dockerfiles and compose files:

```dockerfile
FROM larder.example.com/docker.io/library/golang:1.27
```

Such a name cannot fall back to the original registry. Do not use `registry-mirrors` in `daemon.json`: Docker asks
Docker Hub itself when a mirror refuses.

## Kubernetes and containerd

Name images as for Docker, and give the pods a pull secret with a token that can only read:

```sh
kubectl create secret docker-registry larder --docker-server=larder.example.com \
  --docker-username=larder --docker-password="$TOKEN"
```

```yaml
spec:
  imagePullSecrets: [{name: larder}]
  containers:
    - {name: caddy, image: larder.example.com/docker.io/library/caddy:2}
```

This works on every cluster. Where you manage the nodes, containerd can instead send the original names to larder, so
manifests stay as they are. For each upstream write `/etc/containerd/certs.d/<registry>/hosts.toml`, here for
`docker.io`:

```toml
server = "https://larder.example.com/v2/docker.io"
capabilities = ["pull", "resolve"]
override_path = true

[header]
  authorization = "Bearer <token>"
```

- `server` is larder too, so containerd never falls back to the registry.
- `config_path` in containerd's own configuration has to name `/etc/containerd/certs.d`. A change of `hosts.toml` needs
  no restart.
- The file holds the token, so make it readable by root only.
- Never send the images that larder itself and its Postgres need through larder.

The first pull of a large layer gets its bytes while larder still fetches them, before their digest is verified. Docker and
containerd check the digest themselves;
[configuration.md](configuration.md#when-an-upstream-is-slow-limited-or-down) says what other clients have to know.

## npm

In `.npmrc`, for a user or a job. A lockfile needs no change:

```ini
registry=https://larder.example.com/npm/
//larder.example.com/npm/:_authToken=${LARDER_TOKEN}
```

[npm packages](configuration.md#npm-packages) has the details.

## Go

```sh
go env -w GOPROXY=https://larder.example.com/go
echo "machine larder.example.com login me password $LARDER_TOKEN" >>~/.netrc
```

Do not add `,direct`, leave `GOSUMDB` on, and set `GOPRIVATE` for your own modules.
[Go modules](configuration.md#go-modules) has the reasons.

## Dart and Flutter

See [Dart and Flutter packages](configuration.md#dart-and-flutter-packages).

## Errand

Jobs on [Errand](https://github.com/autobutler-org/errand)'s runners need three things: a login, the settings above, and
no other way out.

**A login.** Let Kubernetes give each runner pod a token for larder. In Errand's values:

```yaml
defaults:
  pod:
    volumes:
      - name: larder
        projected:
          sources:
            - serviceAccountToken: {audience: https://larder.example.com, expirationSeconds: 3600, path: token}
  container:
    volumeMounts:
      - {name: larder, mountPath: /var/run/larder, readOnly: true}
    env:
      - {name: GOPROXY, value: https://larder.example.com/go}
      - {name: NPM_CONFIG_REGISTRY, value: https://larder.example.com/npm/}
```

Larder needs an issuer for the cluster and a rule for the runners' service account; [the
example](configuration.md#logins-without-a-stored-token) has both. Each job then starts with:

```yaml
- name: Log in to larder
  run: |
    token="$(jq -n --rawfile token /var/run/larder/token '{token: ($token | rtrimstr("\n"))}' |
      curl -fsS -H 'Content-Type: application/json' -d @- https://larder.example.com/auth/oidc | jq -r .token)"
    echo "::add-mask::$token"
    echo "$token" | docker login larder.example.com --username errand --password-stdin
    echo "machine larder.example.com login errand password $token" >>~/.netrc
    npm config set --location=user //larder.example.com/npm/:_authToken "$token"
```

Such a login should only read. To push, use the token GitHub gives a job with `id-token: write`, and a rule that names
the repository and its branch.

**No other way out.** Otherwise a job, or a package it installs, can ask a public registry itself, and the minimum age
protects nothing. Apply [the egress rule](kubernetes.md#errand-runners), which leaves a runner only DNS, larder and
GitHub.

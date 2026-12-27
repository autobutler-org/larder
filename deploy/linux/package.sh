#!/usr/bin/env bash
# Packs the binaries of `make build/linux` with what a Linux machine needs, one
# archive for each architecture, and writes their checksums to SHA256SUMS.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "Usage: deploy/linux/package.sh <version> <output directory>" >&2
  exit 2
fi
version=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$(dirname "$0")/../.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Otherwise tar on macOS adds files with extended attributes.
export COPYFILE_DISABLE=1

archives=()
for arch in amd64 arm64; do
  binary=build/larder-linux-$arch
  if [ ! -f "$binary" ]; then
    echo "$binary does not exist. Run \`make build/linux\` first." >&2
    exit 1
  fi
  name=larder_${version}_linux_$arch
  mkdir "$work/$name"
  install -m 0755 "$binary" "$work/$name/larder"
  install -m 0644 LICENSE docs/linux.md deploy/linux/larder.{service,sysusers.conf,yaml,env} "$work/$name/"
  tar -czf "$out/$name.tar.gz" -C "$work" "$name"
  archives+=("$name.tar.gz")
done

cd "$out"
if command -v sha256sum >/dev/null; then
  sha256sum "${archives[@]}" >SHA256SUMS
else
  shasum -a 256 "${archives[@]}" >SHA256SUMS
fi
echo "wrote ${archives[*]} and SHA256SUMS to $out"

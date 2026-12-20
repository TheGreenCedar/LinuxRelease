#!/usr/bin/env bash
# Run only in fresh Docker containers. No host package sources are touched.
set -euo pipefail
image=$1 version=$2 sums=$(realpath "$3")
case "$image" in
  debian:bookworm|debian:trixie|ubuntu:noble|ubuntu:resolute) ;;
  *) exit 2 ;;
esac
root=$(cd "$(dirname "$0")/.." && pwd)
docker run --rm -i -e DEBIAN_FRONTEND=noninteractive -e VERSION="$version" \
  -v "$root/apt:/lr/apt:ro" -v "$root/policy:/lr/policy:ro" -v "$sums:/checksums:ro" \
  "$image" bash -euo pipefail <<'CHECK'
apt-get update -qq
apt-get install -y --no-install-recommends python3 gnupg gpgv curl ca-certificates apt-utils appstream
python3 /lr/apt/archive.py public --app batcave --version "$VERSION" --checksums /checksums --disposable
CHECK

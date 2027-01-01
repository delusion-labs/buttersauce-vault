#!/bin/sh
set -eu

checksums=${1:-SHA256SUMS}
public_key=${2:-}
if [ ! -f "$checksums" ] || [ ! -f "${checksums}.asc" ]; then
    echo "usage: $0 SHA256SUMS [PUBLIC-KEY.asc]" >&2
    exit 1
fi
if [ -n "$public_key" ]; then
    gpg --batch --import "$public_key"
fi
gpg --verify "${checksums}.asc" "$checksums"
sha256sum --check "$checksums"

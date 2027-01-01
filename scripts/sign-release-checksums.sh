#!/bin/sh
set -eu

checksums=${1:-SHA256SUMS}
if [ ! -f "$checksums" ]; then
    echo "checksums file not found: $checksums" >&2
    exit 1
fi
if [ -z "${GPG_SIGNING_FPR:-}" ]; then
    echo "GPG_SIGNING_FPR must contain the detached-signing key fingerprint" >&2
    exit 1
fi
gpg --batch --yes --armor \
    --local-user "$GPG_SIGNING_FPR" \
    --detach-sign \
    --output "${checksums}.asc" \
    "$checksums"
echo "signed $checksums as ${checksums}.asc"

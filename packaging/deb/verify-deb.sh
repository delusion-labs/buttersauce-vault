#!/bin/sh
# Verify a built .deb on a clean Debian 13 / Ubuntu 24.04 host with Bubblewrap >= 0.12.0.
# This script expects root or passwordless sudo. It is the M2 exit-gate helper.
set -eu
export DEBIAN_FRONTEND=noninteractive

deb=${1:-}
if [ -z "$deb" ] || [ ! -f "$deb" ]; then
    echo "usage: $0 path/to/buttersauce-vault_1.0.0_amd64.deb" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "verify-deb.sh must run as root" >&2
    exit 1
fi

version=$(bwrap --version | awk '{print $2}')
echo "bubblewrap $version"
major=$(echo "$version" | cut -d. -f1)
minor=$(echo "$version" | cut -d. -f2)
if [ "$major" -eq 0 ] && [ "$minor" -lt 12 ]; then
    echo "refusing to verify below bubblewrap 0.12.0" >&2
    exit 1
fi

apt-get install -y "$deb"
systemctl is-active --quiet buttersauce-vaultd.service

useradd -m -s /bin/bash bsvtest || true
usermod -aG bsv-users bsvtest
install -d -o bsvtest -g bsvtest /tmp/bsv-m2
export BSV_PASSPHRASE=m2-verify-pass
export BSV_IMPORT_VALUE=ghp_m2VerifyCanaryToken0001

uid=$(id -u bsvtest)
loginctl enable-linger bsvtest || true
systemctl start "user@${uid}.service" || true
session_env="XDG_RUNTIME_DIR=/run/user/${uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${uid}/bus"
runuser -u bsvtest -- env BSV_PASSPHRASE="$BSV_PASSPHRASE" bsv init
runuser -u bsvtest -- env BSV_PASSPHRASE="$BSV_PASSPHRASE" BSV_IMPORT_VALUE="$BSV_IMPORT_VALUE" bsv import key --name gh --yes
runuser -u bsvtest -- env BSV_PASSPHRASE="$BSV_PASSPHRASE" $session_env bsv drill
runuser -u bsvtest -- bsv status

apt-get install -y --reinstall "$deb"
systemctl is-active --quiet buttersauce-vaultd.service

apt-get remove -y buttersauce-vault
if [ -e /run/buttersauce-vault/vaultd.sock ]; then
    echo "stale socket left after remove" >&2
    exit 1
fi
if systemctl is-enabled buttersauce-vaultd.service >/dev/null 2>&1; then
    echo "unit still enabled after remove" >&2
    exit 1
fi

apt-get purge -y buttersauce-vault || true
echo "verify-deb: PASS"

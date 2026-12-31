#!/bin/sh
# Verify built .deb packages on a clean Debian 13 amd64 host with Bubblewrap >= 0.12.0.
# This script expects root or passwordless sudo. It is the M2 exit-gate helper.
set -eu
export DEBIAN_FRONTEND=noninteractive

usage() {
    echo "usage: $0 /absolute/path/to/buttersauce-vault_1.0.1_amd64.deb [/absolute/path/to/buttersauce-vault-desktop_1.0.1_amd64.deb]" >&2
    exit 1
}

abs_existing_file() {
    path=$1
    case "$path" in
        /*) ;;
        *)
            echo "deb path must be absolute: $path" >&2
            exit 1
            ;;
    esac
    if [ ! -f "$path" ]; then
        echo "deb not found: $path" >&2
        exit 1
    fi
    printf '%s\n' "$path"
}

headless_deb=${1:-}
desktop_deb=${2:-}
if [ -z "$headless_deb" ]; then
    usage
fi
headless_deb=$(abs_existing_file "$headless_deb")
if [ -n "$desktop_deb" ]; then
    desktop_deb=$(abs_existing_file "$desktop_deb")
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "verify-deb.sh must run as root" >&2
    exit 1
fi

if ! command -v lintian >/dev/null 2>&1; then
    echo "lintian is required to verify packages" >&2
    exit 1
fi

echo "inspecting $headless_deb"
dpkg-deb -I "$headless_deb"
lintian --fail-on error "$headless_deb"

if [ -n "$desktop_deb" ]; then
    if ! command -v desktop-file-validate >/dev/null 2>&1; then
        echo "desktop-file-validate is required to verify the desktop package" >&2
        exit 1
    fi
    echo "inspecting $desktop_deb"
    dpkg-deb -I "$desktop_deb"
    lintian --fail-on error "$desktop_deb"
    desktop_extract=$(mktemp -d)
    dpkg-deb -x "$desktop_deb" "$desktop_extract"
    desktop-file-validate \
        "$desktop_extract/usr/share/applications/buttersauce-vault-desktop.desktop"
    rm -rf "$desktop_extract"
fi

version=$(bwrap --version | awk '{print $2}')
echo "bubblewrap $version"
major=$(echo "$version" | cut -d. -f1)
minor=$(echo "$version" | cut -d. -f2)
if [ "$major" -eq 0 ] && [ "$minor" -lt 12 ]; then
    echo "refusing to verify below bubblewrap 0.12.0" >&2
    exit 1
fi

apt-get install -y "$headless_deb"
if [ -n "$desktop_deb" ]; then
    apt-get install -y "$desktop_deb"
fi
systemctl is-active --quiet buttersauce-vaultd.service

if ! dpkg -L buttersauce-vault | grep -qx '/usr/bin/bsv-approver'; then
    echo "dpkg -L buttersauce-vault does not list /usr/bin/bsv-approver" >&2
    exit 1
fi
approver_owner=$(stat -c '%U' /usr/bin/bsv-approver)
approver_mode=$(stat -c '%a' /usr/bin/bsv-approver)
if [ "$approver_owner" != "root" ] || [ "$approver_mode" != "755" ]; then
    echo "/usr/bin/bsv-approver must be owned by root with mode 755 (got $approver_owner $approver_mode)" >&2
    exit 1
fi
bsv --version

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

reinstall_log=$(mktemp)
if ! SUDO_USER=bsvtest apt-get install -y --reinstall "$headless_deb" >"$reinstall_log" 2>&1; then
    cat "$reinstall_log" >&2
    rm -f "$reinstall_log"
    echo "idempotent reinstall failed" >&2
    exit 1
fi
if grep -q 'added bsvtest to group bsv-users' "$reinstall_log"; then
    cat "$reinstall_log" >&2
    rm -f "$reinstall_log"
    echo "reinstall was not silent for a user already in bsv-users" >&2
    exit 1
fi
cat "$reinstall_log"
rm -f "$reinstall_log"
if ! id -nG bsvtest | grep -qw bsv-users; then
    echo "bsvtest lost bsv-users membership after reinstall" >&2
    exit 1
fi
systemctl is-active --quiet buttersauce-vaultd.service

if [ -n "$desktop_deb" ]; then
    apt-get remove -y buttersauce-vault-desktop
fi
apt-get remove -y buttersauce-vault
if [ -e /run/buttersauce-vault/vaultd.sock ]; then
    echo "stale socket left after remove" >&2
    exit 1
fi
if systemctl is-enabled buttersauce-vaultd.service >/dev/null 2>&1; then
    echo "unit still enabled after remove" >&2
    exit 1
fi
if [ -e /etc/apparmor.d/buttersauce-vault-bwrap ]; then
    echo "AppArmor profile left after remove" >&2
    exit 1
fi

if [ ! -e /var/lib/buttersauce-vault/vault.sqlite ]; then
    echo "remove deleted the vault database" >&2
    exit 1
fi

# dpkg forgets a removed package that has no conffiles, so apt cannot purge it by name.
if [ -n "$desktop_deb" ] && dpkg-query -W buttersauce-vault-desktop >/dev/null 2>&1; then
    apt-get purge -y buttersauce-vault-desktop
fi
apt-get purge -y buttersauce-vault
for leftover in \
    /var/lib/buttersauce-vault \
    /etc/buttersauce-vault \
    /var/log/buttersauce-vault \
    /run/buttersauce-vault \
    /etc/apparmor.d/buttersauce-vault-bwrap \
    /usr/bin/bsv \
    /usr/bin/bsv-approver \
    /usr/bin/buttersauce-vaultd \
    /usr/bin/buttersauce-vault-desktop
do
    if [ -e "$leftover" ]; then
        echo "purge left state behind: $leftover" >&2
        exit 1
    fi
done
echo "verify-deb: PASS"

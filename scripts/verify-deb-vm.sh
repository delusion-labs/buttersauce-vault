#!/bin/sh
# Debian 13 VM pass for packaged Buttersauce Vault.
# Run as root on a clean Debian 13 host with bubblewrap >= 0.12.0.
# Covers the M2 install gate plus M3 second-UID socket rejection and M4 enroll/status.
set -eu

deb=${1:-}
if [ -z "$deb" ] || [ ! -f "$deb" ]; then
    echo "usage: $0 path/to/buttersauce-vault_1.0.1_amd64.deb" >&2
    exit 1
fi
case "$deb" in
    /*) ;;
    *) deb=$(CDPATH= cd -- "$(dirname "$deb")" && pwd)/$(basename "$deb") ;;
esac

workdir=/tmp/bsv-m4
if [ ! -f "$workdir/org-pubkey" ] || [ ! -f "$workdir/org-policy.bsvpolicy" ]; then
    echo "usage: place org-pubkey and org-policy.bsvpolicy in $workdir before running $0" >&2
    exit 1
fi
for command in python3 ssh-keygen; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "required VM tool not found: $command" >&2
        exit 1
    fi
done

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
"$root/packaging/deb/verify-deb.sh" "$deb"

if [ "$(id -u)" -ne 0 ]; then
    echo "verify-deb-vm.sh must run as root" >&2
    exit 1
fi

apt-get install -y "$deb"
systemctl is-active --quiet buttersauce-vaultd.service

useradd -m -s /bin/bash bsvuser1 || true
useradd -m -s /bin/bash bsvuser2 || true
usermod -aG bsv-users bsvuser1
usermod -aG bsv-users bsvuser2

export BSV_PASSPHRASE=m3-vm-passphrase
runuser -u bsvuser1 -- env BSV_PASSPHRASE="$BSV_PASSPHRASE" bsv init
runuser -u bsvuser1 -- env BSV_PASSPHRASE="$BSV_PASSPHRASE" bsv unlock

key_dir=$(mktemp -d)
session_pid=""
cleanup() {
    if [ -n "$session_pid" ]; then
        kill "$session_pid" 2>/dev/null || true
        wait "$session_pid" 2>/dev/null || true
    fi
    rm -f "$key_dir/id_ed25519" "$key_dir/id_ed25519.pub"
    rmdir "$key_dir"
}
trap cleanup EXIT
chown bsvuser1:bsvuser1 "$key_dir"
runuser -u bsvuser1 -- ssh-keygen -q -t ed25519 -N '' -f "$key_dir/id_ed25519"
runuser -u bsvuser1 -- env BSV_PASSPHRASE="$BSV_PASSPHRASE" \
    bsv import ssh "$key_dir/id_ed25519" --yes --allow-ssh-host github.com:22

# Start a short SSH-capable session owned by the first account, then prove the
# second bsv-users UID cannot speak to those session sockets.
session_dir=""
(
    cd /tmp
    runuser -u bsvuser1 -- env BSV_PASSPHRASE="$BSV_PASSPHRASE" \
        bsv run --profile ssh --allow-ssh-host github.com:22 -- sleep 20
) &
session_pid=$!
sleep 2
session_dir=$(find /run/buttersauce-vault/sessions -mindepth 1 -maxdepth 1 -type d | head -n 1 || true)
if [ -z "$session_dir" ]; then
    echo "no live session directory for second-UID socket check" >&2
    exit 1
fi
for sock in proxy.sock ssh-agent.sock ssh-tunnel.sock; do
    if [ ! -S "$session_dir/$sock" ]; then
        echo "expected session socket missing: $session_dir/$sock" >&2
        exit 1
    fi
    if runuser -u bsvuser2 -- python3 - "$session_dir/$sock" <<'PY'
import socket, sys
path = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(path)
    s.sendall(b"\x00\x00\x00\x01\x0b")
    data = s.recv(128)
except (PermissionError, ConnectionResetError, BrokenPipeError):
    sys.exit(0)
except OSError as error:
    print("socket check failed:", path, error, file=sys.stderr)
    sys.exit(1)
if b"DENIED_PEER" in data or data == b"":
    sys.exit(0)
print("second UID was not denied on", path, data)
sys.exit(1)
PY
    then
        echo "second UID denied on $sock"
    else
        echo "second UID reached $sock" >&2
        exit 1
    fi
done
wait "$session_pid"
session_pid=""

# M3 follow-up: tunnel resolves inside buttersauce-vaultd and pins the connect IP.
# A restricted/loopback answer must be denied unless the test override is set.
echo "tunnel DNS pin: daemon resolves and connects to the selected IP in source;"
echo "on this VM, confirm 'bsv run --profile ssh --allow-ssh-host github.com:22' never connects"
echo "to a rebound private/loopback address after the allowlist check."

bsv enroll --non-interactive \
    --org-pubkey "$workdir/org-pubkey" \
    --policy "$workdir/org-policy.bsvpolicy"

status=$(bsv status --json)
printf '%s\n' "$status" | python3 -c '
import json, sys
raw = sys.stdin.read()
doc = json.loads(raw)
assert doc["daemon"] == "buttersauce-vaultd"
assert doc["status"] == "running"
assert all(key in doc for key in ("initialized", "unlocked", "org_policy", "license", "audit", "siem", "bubblewrap"))
assert isinstance(doc["org_policy"], dict) and all(key in doc["org_policy"] for key in ("org_id", "policy_seq"))
def check_keys(value):
    if isinstance(value, dict):
        for key, item in value.items():
            assert not any(word in key.casefold() for word in ("secret", "token", "passphrase", "private")), "status JSON contains a secret or token key"
            check_keys(item)
    elif isinstance(value, list):
        for item in value:
            check_keys(item)
check_keys(doc)
assert "webhook_hmac_secret" not in raw.casefold(), "status JSON contains a sink secret"
'
printf '%s\n' "$status"

echo "verify-deb-vm: PASS"

#!/usr/bin/env bash
set -u

deb_path=${1:?usage: ci-guard-runner-gate.sh PACKAGE.deb OUTPUT_DIR}
output_dir=${2:?usage: ci-guard-runner-gate.sh PACKAGE.deb OUTPUT_DIR}
deb_path=$(realpath "$deb_path")
mkdir -p "$output_dir"

results="$output_dir/results.tsv"
log="$output_dir/gate.log"
: >"$results"
: >"$log"

record() {
    local name=$1
    shift
    {
        printf '\n===== %s =====\n' "$name"
        printf '+'
        printf ' %q' "$@"
        printf '\n'
        "$@"
        rc=$?
        printf '===== %s exit=%s =====\n' "$name" "$rc"
    } >>"$log" 2>&1
    printf '%s\t%s\n' "$name" "$rc" >>"$results"
}

snapshot() {
    {
        printf 'RUNNER=%s\n' "${RUNNER_NAME:-unknown}"
        printf 'IMAGE_OS=%s\n' "${ImageOS:-unknown}"
        printf 'IMAGE_VERSION=%s\n' "${ImageVersion:-unknown}"
        printf '\n--- /etc/os-release ---\n'
        cat /etc/os-release
        printf '\n--- kernel ---\n'
        uname -a
        printf '\n--- systemd ---\n'
        systemd --version || systemctl --version
        printf '\n--- sudo ---\n'
        sudo --version
        printf '\n--- bubblewrap package ---\n'
        apt-cache policy bubblewrap
        printf '\n--- bubblewrap binary ---\n'
        bwrap --version
        printf '\n--- AppArmor sysctl ---\n'
        sysctl kernel.apparmor_restrict_unprivileged_userns
        printf '\n--- AppArmor status ---\n'
        sudo aa-status
        printf '\n--- bwrap-related AppArmor profiles ---\n'
        sudo find /etc/apparmor.d -maxdepth 1 -type f \
            \( -name '*bwrap*' -o -name '*glycin*' \) -print -exec sed -n '1,160p' {} \;
    } >>"$log" 2>&1
}

snapshot
snapshot_exit=$?
printf 'environment_snapshot\t%s\n' "$snapshot_exit" >>"$results"

record package_dependencies dpkg-deb -f "$deb_path" Depends
record package_simulation sudo apt-get --simulate install -y "$deb_path"

record package_install sudo env SUDO_USER="${USER:-runner}" \
    apt-get install -y "$deb_path"
install_rc=$(tail -n 1 "$results" | cut -f2)

record daemon_active systemctl is-active buttersauce-vaultd.service

record stock_bwrap_namespace bwrap \
    --ro-bind / / \
    --proc /proc \
    --dev /dev \
    --unshare-user \
    --unshare-pid \
    --unshare-net \
    --cap-drop ALL \
    /bin/true

record apparmor_audit sudo journalctl -k --no-pager \
    --since '10 minutes ago' -g 'apparmor=.*DENIED|audit:.*apparmor'

if [[ "$install_rc" -eq 0 ]]; then
    record service_start sudo systemctl restart buttersauce-vaultd.service
    record daemon_after_restart systemctl is-active buttersauce-vaultd.service
    record packaged_vault_init sudo -u "${USER:-runner}" -g bsv-users env \
        BSV_PASSPHRASE='ci-guard-runner-gate' bsv init
    record bsv_drill sudo -u "${USER:-runner}" -g bsv-users env \
        BSV_PASSPHRASE='ci-guard-runner-gate' bsv drill
    record tripwire_pid_tree sudo -u "${USER:-runner}" -g bsv-users env \
        BSV_PASSPHRASE='ci-guard-runner-gate' \
        bsv drill 2>&1
else
    printf 'service_start\tNOT RUN (package install failed)\n' >>"$results"
    printf 'daemon_after_restart\tNOT RUN (package install failed)\n' >>"$results"
    printf 'packaged_vault_init\tNOT RUN (package install failed)\n' >>"$results"
    printf 'bsv_drill\tNOT RUN (package install failed)\n' >>"$results"
    printf 'tripwire_pid_tree\tNOT RUN (package install failed)\n' >>"$results"
fi

extract_dir="$output_dir/extracted"
rm -rf "$extract_dir"
dpkg-deb -x "$deb_path" "$extract_dir"
mkdir -p "$output_dir/fail-closed-home" "$output_dir/fail-closed-runtime"

record fail_closed_below_floor env \
    BSV_REQUIRE_BWRAP_FLOOR=1 \
    BSV_HOME="$output_dir/fail-closed-home" \
    BSV_RUNTIME_DIR="$output_dir/fail-closed-runtime" \
    BSV_KDF_FAST=1 \
    "$extract_dir/usr/bin/bsv" drill

{
    printf '\n--- final package state ---\n'
    dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' \
        buttersauce-vault bubblewrap 2>&1
    printf '\n--- final AppArmor audit ---\n'
    sudo journalctl -k --no-pager --since '10 minutes ago' \
        -g 'apparmor=.*DENIED|audit:.*apparmor' 2>&1
    printf '\n--- result summary ---\n'
    cat "$results"
} >>"$log" 2>&1

exit 0

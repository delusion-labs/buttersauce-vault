#!/usr/bin/env bash
# Single-script benchmark orchestrator for a fresh disposable Debian 13 VM.
#
# Privilege split:
#   - Root is used ONLY for: package install, /etc/hosts DNS, system + bsv extra CA,
#     non-loopback egress block, binding 127.0.0.1:443 (immediately dropping to `nobody`),
#     and unconditional cleanup on exit.
#   - Cargo/.deb builds (if --deb is not provided), `bench/run.sh`, `bench/run.py`,
#     and EVERY tool under test run strictly as a normal non-root user in `bsv-users`
#     (aborts immediately if runner UID == 0).
#
# Modes:
#   1) Build a provenance-stamped .deb from HEAD on your build host (NON-ROOT):
#        bash bench/vm-run.sh --package-only [--allow-dirty]
#
#   2) Run the full VM benchmark inside a fresh disposable Debian 13 VM (AS ROOT):
#        sudo bash bench/vm-run.sh [--deb dist/buttersauce-vault_1.1.0_amd64.deb] \
#          [--runner-user bsvbench] [--services-user nobody] \
#          [--out-dir bench/results/vm-latest] [--skip-apt] [--allow-dirty] \
#          [--reset-vault] [-- TOOL...]   (default: the full comparison set in bench/run.py)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PACKAGE_ONLY=0
DEB_PATH=""
RUNNER_USER=""
SERVICES_USER="bsvsvc"
OUT_DIR=""
SKIP_APT=0
ALLOW_DIRTY=0
RESET_VAULT=0
TOOLS=()

usage() {
  sed -n '2,21p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --package-only) PACKAGE_ONLY=1; shift ;;
    --deb) DEB_PATH="${2:?missing path for --deb}"; shift 2 ;;
    --runner-user) RUNNER_USER="${2:?missing username for --runner-user}"; shift 2 ;;
    --services-user) SERVICES_USER="${2:?missing username for --services-user}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:?missing path for --out-dir}"; shift 2 ;;
    --skip-apt) SKIP_APT=1; shift ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    --reset-vault) RESET_VAULT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; TOOLS=("$@"); break ;;
    *) TOOLS+=("$1"); shift ;;
  esac
done


# --- Verify every bench script, path, and Python import before doing anything ---
verify_bench_paths_and_imports() {
  local required=(
    "$ROOT_DIR/bench/run.sh"
    "$ROOT_DIR/bench/run.py"
    "$ROOT_DIR/bench/fake_services.py"
    "$ROOT_DIR/bench/checks.py"
    "$ROOT_DIR/bench/self_test.py"
    "$ROOT_DIR/bench/render_site.py"
    "$ROOT_DIR/bench/vm-setup-fake-dns.sh"
    "$ROOT_DIR/packaging/deb/build-deb.sh"
  )
  for f in "${required[@]}"; do
    if [[ ! -f "$f" ]]; then
      echo "ABORT: missing required file: $f" >&2
      exit 1
    fi
  done
  python3 -B - "$ROOT_DIR/bench" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import adapters, checks, fake_services, run
for sym in ("generate_ephemeral_key", "generate_ca_and_leaf", "FakeServices", "ServicesControlClient"):
    assert hasattr(fake_services, sym), f"fake_services missing {sym}"
assert hasattr(run, "assert_non_root_runner"), "run missing assert_non_root_runner"
PY
}

read_git_state() {
  if ! command -v git >/dev/null 2>&1 || ! git -C "$ROOT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "ABORT: $ROOT_DIR is not a git worktree; cannot verify .deb matches current commit." >&2
    exit 1
  fi
  GIT_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
  if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
    GIT_DIRTY="true"
    if [[ "$ALLOW_DIRTY" -ne 1 ]]; then
      echo "ABORT: git worktree is dirty at $GIT_COMMIT. Commit first or pass --allow-dirty." >&2
      exit 1
    fi
  else
    GIT_DIRTY="false"
  fi
}

extract_deb_hashes() {
  local deb="$1"
  local tmpd
  tmpd="$(mktemp -d)"

  DEB_SHA256="$(sha256sum "$deb" | awk '{print $1}')"
  if ! dpkg-deb --fsys-tarfile "$deb" | tar -xf - -C "$tmpd" ./usr/bin/bsv ./usr/bin/buttersauce-vaultd; then
    rm -rf "$tmpd"
    echo "ABORT: failed to extract /usr/bin/bsv and /usr/bin/buttersauce-vaultd from $deb" >&2
    exit 1
  fi
  BSV_BIN_SHA256="$(sha256sum "$tmpd/usr/bin/bsv" | awk '{print $1}')"
  VAULTD_BIN_SHA256="$(sha256sum "$tmpd/usr/bin/buttersauce-vaultd" | awk '{print $1}')"
  rm -rf "$tmpd"

  local deps
  deps="$(dpkg-deb -f "$deb" Depends)"
  if ! printf '%s\n' "$deps" | grep -qE 'bubblewrap \(>= 0\.12\.0\)'; then
    echo "ABORT: $deb does not enforce bubblewrap (>= 0.12.0) in Depends: $deps" >&2
    exit 1
  fi
  if printf '%s\n' "$deps" | grep -qiE 'gtk|webkit|ayatana'; then
    echo "ABORT: headless $deb unexpectedly depends on GUI libraries: $deps" >&2
    exit 1
  fi
}

write_deb_meta() {
  local deb="$1"
  local meta="${deb}.meta.json"
  python3 - "$meta" "$GIT_COMMIT" "$GIT_DIRTY" "$deb" "$DEB_SHA256" "$BSV_BIN_SHA256" "$VAULTD_BIN_SHA256" <<'PY'
import json, os, sys
out, commit, dirty, deb, deb_sha, bsv_sha, vaultd_sha = sys.argv[1:]
with open(out, "w", encoding="utf-8") as fh:
    json.dump({
        "git_commit": commit,
        "git_dirty": (dirty == "true"),
        "deb_file": os.path.basename(deb),
        "deb_sha256": deb_sha,
        "bsv_bin_sha256": bsv_sha,
        "vaultd_bin_sha256": vaultd_sha,
    }, fh, indent=2)
    fh.write("\n")
PY
}

build_deb_from_head_as_user() {
  local build_user="$1"
  if [[ "$(id -u "$build_user")" -eq 0 ]]; then
    echo "ABORT: refusing to build .deb as root." >&2
    exit 1
  fi
  local arch
  arch="$(dpkg --print-architecture)"
  local expected_deb="$ROOT_DIR/dist/buttersauce-vault_1.1.0_${arch}.deb"
  echo "[vm-run] Building release .deb from commit $GIT_COMMIT as non-root user $build_user..."
  if [[ "$(id -u)" -eq 0 ]]; then
    runuser -u "$build_user" -- env DEB_ARCH="$arch" bash -c "cd '$ROOT_DIR' && cargo fetch --locked && bash packaging/deb/build-deb.sh"
  else
    DEB_ARCH="$arch" bash -c "cd '$ROOT_DIR' && cargo fetch --locked && bash packaging/deb/build-deb.sh"
  fi
  if [[ ! -f "$expected_deb" ]]; then
    echo "ABORT: expected built package not found: $expected_deb" >&2
    exit 1
  fi
  DEB_PATH="$expected_deb"
  extract_deb_hashes "$DEB_PATH"
  write_deb_meta "$DEB_PATH"
}

verify_deb_matches_head() {
  local deb="$1"
  if [[ ! -f "$deb" ]]; then
    echo "ABORT: .deb not found: $deb" >&2
    exit 1
  fi
  extract_deb_hashes "$deb"

  local meta="${deb}.meta.json"
  if [[ -f "$meta" ]]; then
    python3 - "$meta" "$GIT_COMMIT" "$DEB_SHA256" "$BSV_BIN_SHA256" "$VAULTD_BIN_SHA256" <<'PY'
import json, sys
meta_path, head, deb_sha, bsv_sha, vaultd_sha = sys.argv[1:]
meta = json.load(open(meta_path, encoding="utf-8"))
checks = [
    ("git_commit", meta.get("git_commit"), head),
    ("deb_sha256", meta.get("deb_sha256"), deb_sha),
    ("bsv_bin_sha256", meta.get("bsv_bin_sha256"), bsv_sha),
    ("vaultd_bin_sha256", meta.get("vaultd_bin_sha256"), vaultd_sha),
]
for field, got, exp in checks:
    if got != exp:
        raise SystemExit(f"ABORT: {meta_path} mismatch on {field}: meta={got} vs actual={exp}")
PY
    if grep -q '"git_dirty": true' "$meta"; then
      GIT_DIRTY="true"
    fi
    echo "[vm-run] Verified $deb matches commit $GIT_COMMIT via $meta (sha256=$DEB_SHA256)."
    return 0
  fi

  # Fallback: if target/release binaries exist locally, verify exact byte-for-byte SHA-256 match
  if [[ -f "$ROOT_DIR/target/release/bsv" && -f "$ROOT_DIR/target/release/buttersauce-vaultd" ]]; then
    local rel_bsv rel_vaultd
    rel_bsv="$(sha256sum "$ROOT_DIR/target/release/bsv" | awk '{print $1}')"
    rel_vaultd="$(sha256sum "$ROOT_DIR/target/release/buttersauce-vaultd" | awk '{print $1}')"
    if [[ "$BSV_BIN_SHA256" == "$rel_bsv" && "$VAULTD_BIN_SHA256" == "$rel_vaultd" ]]; then
      echo "[vm-run] Verified $deb binaries match local target/release builds at $GIT_COMMIT (sha256=$DEB_SHA256)."
      return 0
    fi
    echo "ABORT: $deb binaries do NOT match target/release/{bsv,buttersauce-vaultd} at $GIT_COMMIT!" >&2
    echo "  deb bsv=$BSV_BIN_SHA256 vs target/release=$rel_bsv" >&2
    echo "  deb vaultd=$VAULTD_BIN_SHA256 vs target/release=$rel_vaultd" >&2
    exit 1
  fi

  echo "ABORT: cannot prove $deb was built from commit $GIT_COMMIT." >&2
  echo "  Either omit --deb to build it from HEAD here, or build with:" >&2
  echo "    bash bench/vm-run.sh --package-only" >&2
  echo "  and copy both the .deb and its .deb.meta.json into the VM." >&2
  exit 1
}

verify_bench_paths_and_imports
if [[ "${#TOOLS[@]}" -eq 0 ]]; then
  mapfile -t TOOLS < <(python3 -B -c "import sys; sys.path.insert(0, sys.argv[1]); import run; print(' '.join(run.DEFAULT_TOOLS).replace(' ', chr(10)))" "$ROOT_DIR/bench")
  [[ "${#TOOLS[@]}" -gt 0 ]] || { echo "ABORT: could not read default tool list" >&2; exit 1; }
fi
read_git_state

# --- Mode 1: Non-root packaging with commit/hash provenance stamp ---
if [[ "$PACKAGE_ONLY" -eq 1 ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    echo "ABORT: --package-only must run as a normal non-root user." >&2
    exit 1
  fi
  build_deb_from_head_as_user "$(id -un)"
  echo "[vm-run] Packaged: $DEB_PATH"
  echo "[vm-run] Commit:   $GIT_COMMIT (dirty=$GIT_DIRTY)"
  echo "[vm-run] SHA-256:  $DEB_SHA256"
  echo "[vm-run] Meta:     ${DEB_PATH}.meta.json"
  exit 0
fi

# --- Mode 2: Full Debian 13 VM run (root ONLY for privileged setup/teardown) ---
if [[ "$(id -u)" -ne 0 ]]; then
  echo "ABORT: bench/vm-run.sh must be invoked as root (sudo bash bench/vm-run.sh ...)." >&2
  echo "It drops to non-root user '$RUNNER_USER' (in bsv-users) for the benchmark runner and all tools." >&2
  exit 1
fi

if [[ ! -f /etc/os-release ]] || ! grep -qi 'debian' /etc/os-release; then
  echo "[vm-run] WARNING: /etc/os-release does not look like Debian; proceeding only if systemd + bwrap >= 0.12.0 pass." >&2
fi

if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$ROOT_DIR/bench/results/vm-latest"
fi

# Default runner user: prefer non-root SUDO_USER (who owns the repo) else dedicated 'bsvbench'
if [[ -z "$RUNNER_USER" ]]; then
  if [[ -n "${SUDO_USER:-}" ]] && [[ "$(id -u "$SUDO_USER" 2>/dev/null || echo 0)" -ne 0 ]]; then
    RUNNER_USER="$SUDO_USER"
  else
    RUNNER_USER="bsvbench"
  fi
fi

# Ensure non-root runner user exists BEFORE any build or run (and abort if UID == 0)
if ! id -u "$RUNNER_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$RUNNER_USER"
fi
RUNNER_UID="$(id -u "$RUNNER_USER")"
RUNNER_GROUP="$(id -gn "$RUNNER_USER")"
if [[ "$RUNNER_UID" -eq 0 ]]; then
  echo "ABORT: runner user '$RUNNER_USER' has UID 0. Runner and tools must NEVER run as root." >&2
  exit 1
fi
if ! runuser -u "$RUNNER_USER" -- test -r "$ROOT_DIR/bench/run.sh"; then
  echo "ABORT: runner user '$RUNNER_USER' cannot read $ROOT_DIR/bench/run.sh (check permissions or pass --runner-user <repo-owner>)." >&2
  exit 1
fi

# Ensure dedicated non-root services user exists with /bin/sh so local OpenSSH sshd works
if ! id -u "$SERVICES_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /bin/sh "$SERVICES_USER"
fi
SVC_UID="$(id -u "$SERVICES_USER")"
if [[ "$SVC_UID" -eq 0 || "$SVC_UID" -eq "$RUNNER_UID" ]]; then
  echo "ABORT: services user '$SERVICES_USER' (uid=$SVC_UID) must be non-root and distinct from runner '$RUNNER_USER' (uid=$RUNNER_UID)." >&2
  exit 1
fi

# Ensure repo & .deb are built/verified from THIS commit BEFORE installing
if [[ -z "$DEB_PATH" ]]; then
  BUILD_USER="${SUDO_USER:-$RUNNER_USER}"
  if [[ "$(id -u "$BUILD_USER")" -eq 0 ]]; then
    BUILD_USER="$RUNNER_USER"
  fi
  build_deb_from_head_as_user "$BUILD_USER"
else
  DEB_PATH="$(realpath "$DEB_PATH")"
  verify_deb_matches_head "$DEB_PATH"
fi

# --- Step 1 (Root, egress STILL open): install runtime deps + verified .deb ---
if [[ "$SKIP_APT" -ne 1 ]]; then
  apt-get update -qq
  apt-get install -y --no-install-recommends \
    ca-certificates curl docker-cli docker-compose docker.io gh git nftables npm openssh-server openssl python3 ripgrep socat xz-utils
  apt-get install -y --reinstall "$DEB_PATH"
else
  echo "[vm-run] --skip-apt set: verifying /usr/bin/bsv and dependencies are already installed..."
fi

# srt 0.0.84 requires Node >= 22.12, newer than Debian 13 ships. Install a pinned Node 22
# under /usr (visible inside every sandbox) and use its npm for every tool.
NODE_VERSION="22.24.0"
case "$(dpkg --print-architecture)" in
  amd64) NODE_ARCH="x64"; NODE_SHA256="041b90ba23e6cdf953295aa9eb437e4eba1e161eb492d52b63c1860ae428a463" ;;
  arm64) NODE_ARCH="arm64"; NODE_SHA256="c43161714546e5d65752727747aa2cec49248b03429bc26d406a8c1b097cee85" ;;
  *) echo "ABORT: no pinned Node build for this architecture" >&2; exit 1 ;;
esac
NODE_DIST="node-v${NODE_VERSION}-linux-${NODE_ARCH}"
NODE_DIR="/usr/local/lib/bsv-bench/${NODE_DIST}"
if [[ ! -x "$NODE_DIR/bin/node" ]]; then
  echo "[vm-run] Installing pinned ${NODE_DIST}..."
  mkdir -p /usr/local/lib/bsv-bench
  NODE_TGZ="$(mktemp)"
  curl -fsSL -o "$NODE_TGZ" "https://nodejs.org/dist/v${NODE_VERSION}/${NODE_DIST}.tar.gz"
  echo "${NODE_SHA256}  ${NODE_TGZ}" | sha256sum -c -
  tar -xzf "$NODE_TGZ" -C /usr/local/lib/bsv-bench --no-same-owner
  rm -f "$NODE_TGZ"
  chmod -R a+rX /usr/local/lib/bsv-bench
fi
export PATH="$NODE_DIR/bin:$PATH"

# Install pinned CI benchmark tools as non-root before egress is blocked.
needs_ci_tools=0
for _t in "${TOOLS[@]}"; do
  if [[ "$_t" == "awf" || "$_t" == "srt" || "$_t" == "nono" || "$_t" == "bsv-ci" ]]; then
    needs_ci_tools=1
  fi
done
if [[ "$needs_ci_tools" -eq 1 ]]; then
  runuser -u "$RUNNER_USER" -- bash "$ROOT_DIR/bench/ci/setup.sh"
fi

if printf '%s\n' "${TOOLS[@]}" | grep -qx awf; then
  echo "[vm-run] AWF pin: v0.30.6 (commit de8c8a759f902e0438f4f69fff253ac00e1a4361)"
  if ! command -v docker >/dev/null 2>&1; then
    echo "ABORT: docker CLI is missing; Debian 13 splits docker-cli from docker.io" >&2
    exit 1
  fi
  systemctl enable --now docker.service >/dev/null 2>&1 || true
  usermod -aG docker "$RUNNER_USER"
  docker info >/dev/null
  echo "[vm-run] docker info: ok"
  docker pull ghcr.io/github/gh-aw-firewall/squid:0.30.6
  docker pull ghcr.io/github/gh-aw-firewall/agent:0.30.6
  docker pull ghcr.io/github/gh-aw-firewall/api-proxy:0.30.6 || true
  # --ssl-bump always rebuilds Squid from containers/squid. That Dockerfile
  # pulls alpine, apk packages, and Squid sources, so the first rebuild must
  # happen while egress is still open. Later M3 checks reuse the Docker cache.
  echo "[vm-run] Prebuilding AWF --ssl-bump Squid from the pinned source checkout..."
  docker pull alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
  AWF_NODE="$ROOT_DIR/bench/.tools/node-v22.24.0-linux-x64/bin/node"
  AWF_CLI="$ROOT_DIR/bench/.tools/awf/dist/cli.js"
  if [[ ! -x "$AWF_NODE" || ! -f "$AWF_CLI" ]]; then
    echo "ABORT: AWF source CLI is missing after bench/ci/setup.sh ($AWF_CLI)" >&2
    exit 1
  fi
  AWF_PREBUILD_DIR="$(mktemp -d /tmp/awf-prebuild.XXXXXX)"
  # AWF refuses work directories accessible by group or other users.
  chmod 0700 "$AWF_PREBUILD_DIR"
  if ! "$AWF_NODE" "$AWF_CLI" \
      --work-dir "$AWF_PREBUILD_DIR" \
      --image-tag 0.30.6 \
      --skip-pull \
      --ssl-bump \
      --enable-dlp \
      --allow-domains api.github.com \
      -- echo awf-src-ok; then
    echo "[vm-run] WARNING: AWF source --ssl-bump prebuild failed; M3 AWF cells will record the exact runtime stderr." >&2
  fi
  docker ps -aq --filter name=awf | xargs -r docker rm -f >/dev/null 2>&1 || true
  rm -rf "$AWF_PREBUILD_DIR"
fi

# If `srt` or `nono` are among the requested tools, install pinned versions as non-root
# $RUNNER_USER while egress is STILL open (before --block-egress).
for _t in "${TOOLS[@]}"; do
  if [[ "$_t" == "srt" || "$_t" == "srt-fg" ]] && [[ ! -x "$ROOT_DIR/bench/.tools/srt/node_modules/.bin/srt" ]]; then
    echo "[vm-run] Installing pinned @anthropic-ai/sandbox-runtime@0.0.84 as '$RUNNER_USER' before egress block..."
    runuser -u "$RUNNER_USER" -- bash -c "mkdir -p '$ROOT_DIR/bench/.tools/srt' && npm install --prefix '$ROOT_DIR/bench/.tools/srt' --no-save @anthropic-ai/sandbox-runtime@0.0.84"
  fi
  if [[ "$_t" == "nono" || "$_t" == "nono-fg" ]] && [[ ! -x "$ROOT_DIR/bench/.tools/nono/nono" ]]; then
    echo "[vm-run] Installing pinned nolabs-ai/nono v0.84.0 as '$RUNNER_USER' before egress block..."
    runuser -u "$RUNNER_USER" -- bash -c "
      set -euo pipefail
      mkdir -p '$ROOT_DIR/bench/.tools/nono'
      curl -fsSL -o '$ROOT_DIR/bench/.tools/nono/nono.tar.gz' \
        'https://github.com/nolabs-ai/nono/releases/download/v0.84.0/nono-v0.84.0-x86_64-unknown-linux-gnu.tar.gz'
      echo '2d113ca50d83caf8c8ce3e04a7cc563c5a7e27056f591eaf44dc0d555baf7b85  $ROOT_DIR/bench/.tools/nono/nono.tar.gz' | sha256sum -c -
      tar -xzf '$ROOT_DIR/bench/.tools/nono/nono.tar.gz' -C '$ROOT_DIR/bench/.tools/nono'
      chmod 0755 '$ROOT_DIR/bench/.tools/nono/nono'
      rm -f '$ROOT_DIR/bench/.tools/nono/nono.tar.gz'
    "
  fi
done

if ! systemctl is-active --quiet buttersauce-vaultd.service; then
  systemctl start buttersauce-vaultd.service
fi
systemctl is-active --quiet buttersauce-vaultd.service

if /usr/bin/bsv --help 2>&1 | grep -qE '^[[:space:]]+broker[[:space:]]'; then
  echo "ABORT: /usr/bin/bsv exposes 'broker' subcommand — default v1.0 release .deb must NOT include broker!" >&2
  exit 1
fi

# Add runner user to bsv-users and verify membership
usermod -aG bsv-users "$RUNNER_USER"
if ! id -nG "$RUNNER_USER" | tr ' ' '\n' | grep -qx 'bsv-users'; then
  echo "ABORT: failed to add '$RUNNER_USER' to group 'bsv-users'." >&2
  exit 1
fi

# Protect against accidentally wiping a non-disposable vault
CREATED_BENCH_VAULT=0
if [[ -e /var/lib/buttersauce-vault/vault.sqlite ]]; then
  if [[ "$RESET_VAULT" -eq 1 ]]; then
    echo "[vm-run] --reset-vault set: clearing existing /var/lib/buttersauce-vault/vault.sqlite*"
    systemctl stop buttersauce-vaultd.service
    rm -f /var/lib/buttersauce-vault/vault.sqlite* /var/lib/buttersauce-vault/audit.sqlite* /var/lib/buttersauce-vault/audit_hmac.key /var/lib/buttersauce-vault/approvers.sqlite*
    systemctl start buttersauce-vaultd.service
    CREATED_BENCH_VAULT=1
  else
    echo "ABORT: /var/lib/buttersauce-vault/vault.sqlite already exists. Use a fresh disposable VM snapshot or pass --reset-vault." >&2
    exit 1
  fi
else
  CREATED_BENCH_VAULT=1
fi

# --- Prepare runtime dirs & register UNCONDITIONAL cleanup trap BEFORE mutating system state ---
RUNTIME_DIR="$(mktemp -d /tmp/bsv-vm-bench.XXXXXX)"
chmod 0755 "$RUNTIME_DIR"
SVC_DATA_DIR="$RUNTIME_DIR/svc_data"
CTRL_DIR="$RUNTIME_DIR/ctrl"
CTRL_SOCK="$CTRL_DIR/control.sock"
READY_JSON="$CTRL_DIR/ready.json"
SVC_LOG="$RUNTIME_DIR/fake_services.log"
SVC_PID=""
DNS_INSTALLED=0
ENABLED_LINGER=0
NETNS_NAME="bsv-bench-svc"
VETH_HOST="bsv-veth0"
VETH_SVC="bsv-veth1"
HOST_VETH_IP="10.200.0.1"
SVC_VETH_IP="10.200.0.2"
NETNS_CREATED=0

cleanup() {
  local rc=$?
  set +e
  echo "[vm-run] Cleaning up VM benchmark state (exit_code=$rc)..."
  if [[ -S "$CTRL_SOCK" ]]; then
    python3 - "$CTRL_SOCK" <<'PY' 2>/dev/null || true
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect(sys.argv[1])
s.sendall(b'{"cmd":"stop"}\n')
s.recv(1024)
s.close()
PY
  fi
  if [[ -n "$SVC_PID" ]] && kill -0 "$SVC_PID" 2>/dev/null; then
    kill -TERM "$SVC_PID" 2>/dev/null || true
    sleep 0.5
    kill -KILL "$SVC_PID" 2>/dev/null || true
    wait "$SVC_PID" 2>/dev/null || true
  fi
  if [[ "$DNS_INSTALLED" -eq 1 ]]; then
    bash "$ROOT_DIR/bench/vm-setup-fake-dns.sh" remove || true
  fi
  if [[ "$NETNS_CREATED" -eq 1 ]]; then
    ip link del "$VETH_HOST" 2>/dev/null || true
    ip netns del "$NETNS_NAME" 2>/dev/null || true
  fi
  if [[ "$CREATED_BENCH_VAULT" -eq 1 ]]; then
    systemctl stop buttersauce-vaultd.service 2>/dev/null || true
    rm -f /var/lib/buttersauce-vault/vault.sqlite* /var/lib/buttersauce-vault/audit.sqlite* /var/lib/buttersauce-vault/audit_hmac.key /var/lib/buttersauce-vault/approvers.sqlite* 2>/dev/null || true
    systemctl start buttersauce-vaultd.service 2>/dev/null || true
  else
    systemctl restart buttersauce-vaultd.service 2>/dev/null || true
  fi
  if [[ "$ENABLED_LINGER" -eq 1 ]]; then
    loginctl disable-linger "$RUNNER_USER" 2>/dev/null || true
  fi
  rm -rf "$RUNTIME_DIR"
  exit "$rc"
}
trap cleanup EXIT INT TERM

# --- Step 2 (Root -> netns + immediate drop to $SERVICES_USER): start TLS fakes on off-host 10.200.0.2:443 ---
# Using a dedicated network namespace + veth pair puts the fake services off-host (10.200.0.2)
# so SSRF loopback/own-interface guards in competitors like `srt` allow fair testing without weakening them.
ip link del "$VETH_HOST" 2>/dev/null || true
ip netns del "$NETNS_NAME" 2>/dev/null || true
ip netns add "$NETNS_NAME"
NETNS_CREATED=1
ip link add "$VETH_HOST" type veth peer name "$VETH_SVC"
ip link set "$VETH_SVC" netns "$NETNS_NAME"
ip addr add "${HOST_VETH_IP}/30" dev "$VETH_HOST"
ip link set "$VETH_HOST" up
ip netns exec "$NETNS_NAME" ip link set lo up
ip netns exec "$NETNS_NAME" ip addr add "${SVC_VETH_IP}/30" dev "$VETH_SVC"
ip netns exec "$NETNS_NAME" ip link set "$VETH_SVC" up

EPHEMERAL_KEYS="$(python3 -B - "$ROOT_DIR/bench" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from fake_services import generate_ephemeral_key, generate_fine_grained_key
print(generate_ephemeral_key())
print(generate_fine_grained_key())
PY
)"
EPHEMERAL_KEY="$(printf '%s\n' "$EPHEMERAL_KEYS" | sed -n '1p')"
FINE_GRAINED_KEY="$(printf '%s\n' "$EPHEMERAL_KEYS" | sed -n '2p')"

# Start fake_services.py inside netns with ephemeral key passed strictly via kernel pipe (never argv/env/disk)
printf '%s\n%s\n' "$EPHEMERAL_KEY" "$FINE_GRAINED_KEY" | ip netns exec "$NETNS_NAME" python3 -B "$ROOT_DIR/bench/fake_services.py" \
  --base-dir "$SVC_DATA_DIR" \
  --control-sock "$CTRL_SOCK" \
  --ready-file "$READY_JSON" \
  --bind-host "$SVC_VETH_IP" \
  --port-443 \
  --drop-user "$SERVICES_USER" \
  --control-group "$RUNNER_GROUP" \
  > /dev/null 2>"$SVC_LOG" &
SVC_PID=$!

for _ in $(seq 1 100); do
  if [[ -f "$READY_JSON" ]]; then
    break
  fi
  if ! kill -0 "$SVC_PID" 2>/dev/null; then
    echo "ABORT: fake_services.py exited early:" >&2
    cat "$SVC_LOG" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ ! -f "$READY_JSON" ]]; then
  echo "ABORT: timed out waiting for $READY_JSON" >&2
  cat "$SVC_LOG" >&2
  exit 1
fi

CA_PEM="$(python3 - "$READY_JSON" "$SVC_UID" "$SVC_VETH_IP" <<'PY'
import json, sys
info = json.load(open(sys.argv[1], encoding="utf-8"))
expected_uid = int(sys.argv[2])
expected_ip = sys.argv[3]
assert info["uid"] == expected_uid, f"expected services uid={expected_uid}, got {info['uid']}"
assert info["api_port"] == 443, f"expected port 443, got {info['api_port']}"
assert info["bind_host"] == expected_ip, f"expected bind_host={expected_ip}, got {info['bind_host']}"
print(info["ca_pem"])
PY
)"

# --- Step 3 (Root): install VM DNS (10.200.0.2), system CA, /etc/buttersauce-vault/extra-ca.pem, and egress block ---
DNS_INSTALLED=1
bash "$ROOT_DIR/bench/vm-setup-fake-dns.sh" install "$CA_PEM" --block-egress --fake-ip "$SVC_VETH_IP" --veth-if "$VETH_HOST"
systemctl restart buttersauce-vaultd.service

# Wait for vaultd.sock to become ready after Type=simple systemd restart
STATUS_JSON=""
for _ in $(seq 1 50); do
  if STATUS_JSON="$(runuser -u "$RUNNER_USER" -- /usr/bin/bsv status --json 2>/dev/null)"; then
    break
  fi
  sleep 0.1
done
if [[ -z "$STATUS_JSON" ]]; then
  echo "ABORT: buttersauce-vaultd did not become ready on /run/buttersauce-vault/vaultd.sock after restart." >&2
  systemctl status buttersauce-vaultd.service --no-pager >&2 || true
  exit 1
fi
echo "[vm-run] bsv status --json (as $RUNNER_USER, uid=$RUNNER_UID):"
printf '%s\n' "$STATUS_JSON"
python3 - <<'PY' "$STATUS_JSON"
import json, sys
st = json.loads(sys.argv[1])
assert st.get("extra_ca", {}).get("loaded") is True, f"extra_ca not loaded: {st.get('extra_ca')}"
assert st.get("bubblewrap", {}).get("meets_floor") is True, f"bubblewrap below floor: {st.get('bubblewrap')}"
PY

# Prepare output dir AS non-root runner user so parent dirs aren't root-owned
runuser -u "$RUNNER_USER" -- mkdir -p "$OUT_DIR"

# Ensure systemd user manager (user@<uid>.service) is running so `systemd-run --user` cgroup v2 scopes work
RUNNER_XDG_DIR="/run/user/$RUNNER_UID"
RUNNER_DBUS_ADDR="unix:path=$RUNNER_XDG_DIR/bus"
if [[ ! -S "$RUNNER_XDG_DIR/bus" ]]; then
  if command -v loginctl >/dev/null 2>&1; then
    if [[ "$(loginctl show-user "$RUNNER_USER" -p Linger --value 2>/dev/null || echo no)" != "yes" ]]; then
      loginctl enable-linger "$RUNNER_USER" 2>/dev/null && ENABLED_LINGER=1 || true
    fi
  fi
  systemctl start "user@${RUNNER_UID}.service" 2>/dev/null || true
  for _ in $(seq 1 30); do
    [[ -S "$RUNNER_XDG_DIR/bus" ]] && break
    sleep 0.1
  done
fi

# --- Step 4 (NON-ROOT $RUNNER_USER in bsv-users): run bench/run.sh ---
echo "[vm-run] Executing bench/run.sh as non-root user '$RUNNER_USER' (uid=$RUNNER_UID, groups=$(id -nG "$RUNNER_USER"))..."
echo "[vm-run] Commit:  $GIT_COMMIT (dirty=$GIT_DIRTY)"
echo "[vm-run] Package: $DEB_PATH (sha256=$DEB_SHA256)"

printf '%s\n%s\n' "$EPHEMERAL_KEY" "$FINE_GRAINED_KEY" | runuser -u "$RUNNER_USER" -- \
  env \
    BENCH_BSV_INSTALLED=1 \
    BENCH_NODE_DIR="$NODE_DIR" \
    BENCH_NODE22="$ROOT_DIR/bench/.tools/node-v22.24.0-linux-x64/bin/node" \
    BENCH_AWF_CLI="$ROOT_DIR/bench/.tools/awf/dist/cli.js" \
    BENCH_CI_ENTITLEMENT="${BENCH_CI_ENTITLEMENT:-}" \
    BENCH_CI_APPROVER_KEY="${BENCH_CI_APPROVER_KEY:-}" \
    BENCH_CI_APPROVER_PUBKEY="${BENCH_CI_APPROVER_PUBKEY:-}" \
    PATH="$NODE_DIR/bin:$PATH" \
    BENCH_PORT_443=1 \
    XDG_RUNTIME_DIR="$RUNNER_XDG_DIR" \
    DBUS_SESSION_BUS_ADDRESS="$RUNNER_DBUS_ADDR" \
  bash "$ROOT_DIR/bench/run.sh" \
    --external-services-ready "$READY_JSON" \
    --external-control-sock "$CTRL_SOCK" \
    --key-stdin \
    --git-commit "$GIT_COMMIT" \
    --git-dirty "$GIT_DIRTY" \
    --deb-path "$DEB_PATH" \
    --deb-sha256 "$DEB_SHA256" \
    --bsv-bin-sha256 "$BSV_BIN_SHA256" \
    --vaultd-bin-sha256 "$VAULTD_BIN_SHA256" \
    --out-dir "$OUT_DIR" \
    "${TOOLS[@]}"

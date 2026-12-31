#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -eq 0 ]]; then
  echo "ABORT: bench/run.sh must run as a non-root user (UID != 0, in bsv-users), never root." >&2
  echo "For a fresh Debian 13 VM, run: sudo bash bench/vm-run.sh ..." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "${1:-}" == "--self-test" ]]; then
  exec python3 bench/self_test.py
fi

# 1. Determine which tools are requested so baseline/other-only runs don't trigger unnecessary builds.
NEED_BSV=0
NEED_SRT=0
HAS_TOOL_ARG=0
for arg in "$@"; do
  case "$arg" in
    bsv|bsv-fg|bsv-app) NEED_BSV=1; HAS_TOOL_ARG=1 ;;
    srt|srt-fg) NEED_SRT=1; HAS_TOOL_ARG=1 ;;
    baseline|blocked-net|nono|nono-fg|agentbox|docker-sandboxes|infisical) HAS_TOOL_ARG=1 ;;
  esac
done
if [[ "$HAS_TOOL_ARG" -eq 0 ]]; then
  NEED_BSV=1
  NEED_SRT=1
fi

# 2. Build RELEASE bsv + buttersauce-vaultd (zero dev-issuer, zero test-hooks) unless using installed .deb.
if [[ "$NEED_BSV" -eq 1 && "${BENCH_BSV_INSTALLED:-0}" != "1" ]]; then
  if [[ ! -x target/release/bsv || ! -x target/release/buttersauce-vaultd ]]; then
    echo "[bench] Building RELEASE bsv and buttersauce-vaultd (NO dev-issuer, NO test-hooks)..."
    cargo build --release --locked -p bsv -p buttersauce-vaultd
  fi
fi

# 3. If srt is explicitly requested (or no tool args at all), ensure pinned srt@0.0.84 is present.
if [[ "$NEED_SRT" -eq 1 && ! -x bench/.tools/srt/node_modules/.bin/srt ]]; then
  echo "[bench] Installing pinned @anthropic-ai/sandbox-runtime@0.0.84..."
  mkdir -p bench/.tools/srt
  npm install --prefix bench/.tools/srt --no-save @anthropic-ai/sandbox-runtime@0.0.84
fi

exec python3 bench/run.py "$@"

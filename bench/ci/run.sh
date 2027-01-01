#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
out=${1:-/home/crystal/bsv-launch-evidence/ci-guard/bench-ci}
mkdir -p "$out"

export BENCH_NODE22="$root/bench/.tools/node-v22.24.0-linux-x64/bin/node"
export BENCH_AWF_CLI="$root/bench/.tools/awf/dist/cli.js"
cd "$root"
exec "$root/bench/run.sh" \
    --out-dir "$out" \
    baseline awf srt nono bsv-ci

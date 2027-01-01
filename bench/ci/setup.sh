#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
tools="$root/bench/.tools"
mkdir -p "$tools"

node_dir="$tools/node-v22.24.0-linux-x64"
if [ ! -x "$node_dir/bin/node" ]; then
    curl -fsSL https://nodejs.org/dist/v22.24.0/node-v22.24.0-linux-x64.tar.xz \
        -o "$tools/node.tar.xz"
    echo 'd97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2  node.tar.xz' \
        | (cd "$tools" && sha256sum -c -)
    tar -xJf "$tools/node.tar.xz" -C "$tools"
fi

# The v0.30.6 linux-x64 snapshot binary cannot run --ssl-bump: it looks for
# /snapshot/gh-aw-firewall/containers/squid, which the packaged snapshot omits.
# Execute the exact same tag from a pinned source checkout instead.
awf_commit=de8c8a759f902e0438f4f69fff253ac00e1a4361
awf_src="$tools/awf"
awf_cli="$awf_src/dist/cli.js"
need_awf_src=0
if [ ! -f "$awf_cli" ] || [ ! -d "$awf_src/containers/squid" ]; then
    need_awf_src=1
elif [ ! -d "$awf_src/.git" ]; then
    need_awf_src=1
elif [ "$(git -C "$awf_src" rev-parse HEAD 2>/dev/null || true)" != "$awf_commit" ]; then
    need_awf_src=1
fi
if [ "$need_awf_src" -eq 1 ]; then
    rm -rf "$awf_src"
    git clone --filter=blob:none https://github.com/github/gh-aw-firewall.git "$awf_src"
    git -C "$awf_src" checkout --detach "$awf_commit"
fi
got_commit=$(git -C "$awf_src" rev-parse HEAD)
if [ "$got_commit" != "$awf_commit" ]; then
    echo "AWF source checkout is $got_commit, expected $awf_commit" >&2
    exit 1
fi
if [ ! -d "$awf_src/containers/squid" ]; then
    echo "AWF source checkout is missing containers/squid" >&2
    exit 1
fi
if [ ! -f "$awf_cli" ]; then
    PATH="$node_dir/bin:$PATH" HUSKY=0 npm ci --prefix "$awf_src"
    PATH="$node_dir/bin:$PATH" npm run build --prefix "$awf_src"
fi
if [ ! -f "$awf_cli" ]; then
    echo "AWF source build did not produce $awf_cli" >&2
    exit 1
fi

srt_dir="$tools/srt"
mkdir -p "$srt_dir"
PATH="$node_dir/bin:$PATH" npm install --prefix "$srt_dir" --save-exact --no-save \
    @anthropic-ai/sandbox-runtime@0.0.84

nono_dir="$tools/nono"
mkdir -p "$nono_dir"
if [ ! -x "$nono_dir/nono" ]; then
    curl -fsSL \
        https://github.com/nolabs-ai/nono/releases/download/v0.84.0/nono-v0.84.0-x86_64-unknown-linux-gnu.tar.gz \
        -o "$tools/nono.tar.gz"
    echo '2d113ca50d83caf8c8ce3e04a7cc563c5a7e27056f591eaf44dc0d555baf7b85  nono.tar.gz' \
        | (cd "$tools" && sha256sum -c -)
    tar -xzf "$tools/nono.tar.gz" -C "$nono_dir"
fi

printf 'BENCH_NODE22=%s/bin/node\n' "$node_dir"
printf 'BENCH_AWF_CLI=%s\n' "$awf_cli"
printf 'BENCH_SRT=%s/node_modules/.bin/srt\n' "$srt_dir"
printf 'BENCH_NONO=%s/nono\n' "$nono_dir"

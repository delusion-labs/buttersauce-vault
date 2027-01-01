# CI Guard Side-by-Side Benchmark

This benchmark is intentionally run on a fresh Debian 13.8 KVM VM because
the compared runtimes use Docker, Bubblewrap, AppArmor, credentials, and
127.0.0.1:443 test services differently.

Pinned tools:

- `github/gh-aw-firewall` at
  `de8c8a759f902e0438f4f69fff253ac00e1a4361` (tag `v0.30.6`)
  executed from the source checkout as `node dist/cli.js` with
  `--ssl-bump --enable-dlp --enable-api-proxy --no-rate-limit --image-tag 0.30.6 --skip-pull`
- `@anthropic-ai/sandbox-runtime` `0.0.84`
- `nono` `0.84.0`
- `bsv ci` from the current `feat/ci-guard` 1.1.0 build
- unprotected baseline

The matching AWF `v0.30.6` linux-x64 snapshot binary
(`awf-linux-x64`, sha256
`2225ab7f78761f2e189b52059f7b21ab63e2152b4b7409442be66b54cf366ed4`)
fails `--ssl-bump` with:

```
unable to prepare context: path "/snapshot/gh-aw-firewall/containers/squid" not found
docker compose up -d --pull never exit 17
```

`awf --help` documents `--ssl-bump`, `--build-local`, `--skip-pull`, and
`--image-tag`. No flag skips the Squid rebuild for that prebuilt snapshot
binary, and `--ssl-bump` stays enabled. The M3 AWF column therefore runs the
pinned source checkout of the exact same tag, which contains
`containers/squid`. `--ssl-bump` still rebuilds Squid locally.

Install exact artifacts and record checksums:

```bash
sudo apt-get install -y docker.io docker-compose git curl xz-utils
./bench/ci/setup.sh
```

`bench/ci/setup.sh` clones the pinned AWF commit, runs `npm ci` and
`npm run build` with Node 22.24.0, and prints `BENCH_AWF_CLI` pointing at
`bench/.tools/awf/dist/cli.js`. `bench/vm-run.sh` performs that setup while
guest egress is still open, pulls the GHCR `agent`/`api-proxy`/`squid:0.30.6`
images, and prebuilds the `--ssl-bump` Squid image from `containers/squid`
before the egress block.

Run:

```bash
sudo bash bench/vm-run.sh --deb dist/buttersauce-vault_1.1.0_amd64.deb \
  --out-dir /home/crystal/bsv-launch-evidence/ci-guard/bench-ci \
  -- baseline awf srt nono bsv-ci
```

The benchmark records tool versions, setup steps/time, Docker requirement,
raw logs, and the shared defensive checks from `bench/checks.py`. CI-specific
VM receipts for encrypted/encoded exfiltration, hook poisoning, compressed
reflection, missing metering, daemon kill, and proof verification live beside
the matrix in the evidence directory.

Footnote: `bsv-ci` Check 4d and the Brokered SSH probe: CI Guard blocks Check 4d via `--unshare-net` + localhost-only `/etc/hosts` + missing resolver + `allow_ssh_host=[]` (no SSH leaves the sandbox; no daemon SSH audit event; CI leases do not broker SSH).

StepSecurity Harden-Runner is included as an architecture reference only
until a paid/self-hosted trial is run; no score is fabricated for it.

The public reproducibility target is `delusion-labs/buttersauce-vault`. The
development origin is `delusion-labs/buttersauce-vault-internal`; logged-out
benchmark and release links must not point to the internal repository.

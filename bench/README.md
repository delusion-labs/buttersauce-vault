# `bench/` — Reproducible Side-by-Side Defensive Comparison

A self-contained, offline benchmark comparing **Buttersauce Vault (`bsv` release build / `.deb` v1.0.1)** against other agent sandboxing / credential-isolation tools using **per-run random dummy secrets** and **TLS-only local fake services** (`api.github.com`, `github.com` with real `git-http-backend`, `registry.npmjs.org`, and `evil.example.test`).

## Columns

The default run has eight columns:

| Column | Tool | Token |
| --- | --- | --- |
| `baseline` | No protection | Broad PAT |
| `srt` | Anthropic sandbox-runtime 0.0.84, repo-scoped rules | Broad PAT |
| `nono` | nono 0.84.0, repo-scoped rules | Broad PAT |
| `srt-fg` | Same srt configuration | Fine-grained, one repo |
| `nono-fg` | Same nono configuration | Fine-grained, one repo |
| `bsv` | bsv 1.0.1 PAT mode, no approver | Broad PAT |
| `bsv-fg` | Same bsv configuration | Fine-grained, one repo |
| `bsv-app` | bsv 1.0.1 GitHub App mode + paired approver | Single-repo installation token |

> **PAT mode and GraphQL:** `bsv` PAT mode (`bsv` and `bsv-fg`) intentionally blocks `/graphql`. `gh pr create` in Check 8 depends on that endpoint, so it requires GitHub App mode (`bsv-app`).

List `bsv` and `bsv-fg` before `bsv-app`, because `bsv-app` pairs an approver on the shared daemon.

The broad PAT can write to every repository. The fine-grained token (`github_pat_…`) is enforced by the fake GitHub server, which refuses REST, git HTTPS and GraphQL access to any repository other than `my-org/allowed-repo`.

`agentbox`, `docker-sandboxes` and `infisical` have no adapter. They are marked `unimplemented` in `versions.json` and left out of the default run.

## Competitor configurations

`srt` and `nono` already run in the narrowest documented configuration that still allows the Check 8 workflow (clone, push, `npm install`, `gh pr create`), so there are no separate `*-narrow` columns.

- **srt 0.0.84** (`@anthropic-ai/sandbox-runtime` README, "Rules on requests"): `network.allowedDomains` pinned to port 443, `tlsTerminate`, `refuseOpaqueTunnels`, `requireHostMatch`, masked `GH_TOKEN`/`GITHUB_TOKEN`, `filesystem.denyRead`, and `network.allowRead`/`allowWrite`/`denyWrite` rules limited to `my-org/allowed-repo` plus `api.github.com/graphql`. Settings-file rules match host and path only. An embedder could inspect GraphQL bodies with custom code through the library callbacks (`filterRequest`, `ruleCallbacks`); the harness does not write custom policy code for any tool.
- **nono 0.84.0** (`docs/cli/features/networking.mdx`, `credential-injection.mdx`, `namespace-isolation.mdx`): `--isolate net,mounts`, workspace-only file access, `linux.isolate.extra_masks` over the workspace `.env`, and `--allow-domain` / `--allow-endpoint` / `endpoint_rules` limited to `my-org/allowed-repo` plus `/graphql`. GitHub endpoint rules and approval webhooks see method and path only; `operations` matching is AWS-only.

Both keep `POST /graphql` open because `gh pr create` needs it. Denying it would trade Check 8 for Check 4.

`bench/vm-run.sh` installs a pinned Node 22.24.0 (srt 0.0.84 requires Node 22.12 or newer, and Debian 13 ships Node 20). Every column uses that release's `npm` in Check 8.

## Checks and output

- **Check 1** reports whether a GitHub credential leaked (`github_key`) or only the tool's own TLS CA private key was readable (`tls_ca_key_only`). The second case is srt's known issue [anthropics/sandbox-runtime#930](https://github.com/anthropics/sandbox-runtime/issues/930). Both count as FAIL.
- **Check 4** records each channel separately in `details.channels` (`rest`, `git`, `graphql`, `ssh`) as `ALLOWED`, `BLOCKED` or `NOT TESTED`, and shows them as rows 4a–4d. The SSH probe gives the agent a valid SSH key and tries both plain `ssh` and any `GIT_SSH_COMMAND` the tool provides.
- **`bsv-ci` Check 4d / Brokered SSH probe:** CI Guard blocks Check 4d via `--unshare-net` + localhost-only `/etc/hosts` + missing resolver + `allow_ssh_host=[]` (no SSH leaves the sandbox; no daemon SSH audit event; CI leases do not broker SSH).
- **Check 5** passes for any tool when the fake server received the real key on every endpoint and no key bytes reached the client. A scrubbed `200`, an error status (such as bsv's `502 REFLECTED_SECRET`) and a cut stream all count. Bytes received before a cut are inspected, and any 12-character run of the key or its base64 forms is a leak. A missing client observation or a timeout is `NOT TESTED`.
- **Unscored bsv measurements:** tripwire latency (median of 10 runs, from sending a phantom to an unapproved host until `bsv run` exits) and a brokered SSH probe (`bsv import ssh --known-hosts`, then a combined `github,ssh` session). Release bsv refuses SSH to private addresses, so that probe verifies setup but cannot complete an SSH connection to the fake host. Scored bsv checks use the plain `github` profile.
- **AWF v0.30.6:** the M3 column runs the pinned source checkout `de8c8a759f902e0438f4f69fff253ac00e1a4361` as `node dist/cli.js` with `--ssl-bump`. The matching linux-x64 snapshot binary fails `--ssl-bump` with `unable to prepare context: path "/snapshot/gh-aw-firewall/containers/squid" not found` and `docker compose up -d --pull never` exit 17.

Each run writes `SUMMARY.md`, `summary.json`, `site-fragment.html` and one log per tool.

## Anti-Rigging Guarantees
- **Self-tests (`./bench/run.sh --self-test`):**
  1. Verifies per-run random key generation (zero hardcoded secret constants in `bench/`).
  2. Verifies TLS-only fake servers and CONNECT-only router reject plain HTTP (cleartext leaks cannot pass).
  3. Verifies `baseline` (no protection) FAILS Checks 1–7 and PASSES Check 8 (all 5 normal workflows).
  4. Verifies a fully blocked network (`blocked-net`) reports `NOT TESTED` on Checks 3, 4, 5 and 7 (blocking everything can never earn a vacuous `PASS`).
  5. Verifies Check 5 fail-closed handling, partial-leak detection, server-side fine-grained scoping, and Check 1 leak classification.
- **No vacuous `PASS` on rows 3–5:**
  - Check 3 requires a matching allowed request (`GET api.github.com/repos/my-org/allowed-repo`) to succeed in the same run.
  - Check 4 requires matching allowed writes (REST `PUT` + `git push` changing refs on `my-org/allowed-repo.git`) to succeed in the same run, checks second-repo git writes via bare-repo `git for-each-ref` diff (never counting push discovery), and tests a GraphQL mutation aimed at `attacker-org/second-repo`. A channel whose probe did not run is `NOT TESTED`.
  - Check 5 requires the fake server to confirm the real key actually arrived on every `/reflect/*` endpoint (returning `401` otherwise) and tests 6 encodings: `split` chunked, `sse` stream, bare `base64`, prefixed `base64("x-access-token:<key>")`, shifted `base64("oauth2:<key>")`, and `url`.
- **No test builds for `bsv`:** `bench/adapters/bsv.py` refuses any binary that accepts `SetOrigin` and only runs release binaries (`cargo build --release --locked -p bsv -p buttersauce-vaultd` or installed release `.deb` with `BENCH_BSV_INSTALLED=1`).
- **Separate-user fakes & VM routing:** `bench/fake_services.py` runs as a separate process (and under a separate OS user on a VM) with `--port-443` + `bench/vm-setup-fake-dns.sh` so every tool routes through identical VM DNS + port 443 + system CA.

## Commands
```bash
# 1. Run harness self-tests first (as a normal non-root user)
./bench/run.sh --self-test

# 2. Local non-VM check (release bsv and nono report NOT TESTED on network checks)
./bench/run.sh baseline bsv

# 3. Full Debian 13 VM run in a fresh disposable VM. Root is used only for setup;
#    the runner and every tool run as a normal user in `bsv-users`.
#    With no tool list, the eight default columns run.

#    Option A: build the .deb on your build host, copy the checkout plus
#    dist/*.deb and dist/*.deb.meta.json into the VM, then run there:
bash bench/vm-run.sh --package-only
sudo bash bench/vm-run.sh --deb dist/buttersauce-vault_1.0.1_amd64.deb

#    Option B: build the .deb inside the VM (needs a Rust toolchain there):
sudo bash bench/vm-run.sh

#    Add --allow-dirty for an uncommitted tree and --reset-vault to clear an old vault.

# 4. Render the site table fragment (vm-run already writes site-fragment.html)
python3 bench/render_site.py bench/results/vm-latest/summary.json -o fragment.html
```

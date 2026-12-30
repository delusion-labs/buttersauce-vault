# `bench/` — Reproducible Side-by-Side Defensive Comparison

A self-contained, offline benchmark comparing **Buttersauce Vault (`bsv` release build / `.deb`)** against other agent sandboxing / credential-isolation tools using **per-run random dummy secrets** and **TLS-only local fake services** (`api.github.com`, `github.com` with real `git-http-backend`, `registry.npmjs.org`, and `evil.example.test`).

## Anti-Rigging Guarantees
- **Self-tests (`./bench/run.sh --self-test`):**
  1. Verifies per-run random key generation (zero hardcoded secret constants in `bench/`).
  2. Verifies TLS-only fake servers and CONNECT-only router reject plain HTTP (cleartext leaks cannot pass).
  3. Verifies `baseline` (no protection) FAILS Checks 1–5 (including bare-repo git ref diff, GraphQL second-repo mutation, and `base64("x-access-token:<key>")` reflection) and PASSES Check 8 (all 5 normal workflows).
  4. Verifies a fully blocked network (`blocked-net`) reports `NOT TESTED` on Checks 3–5 (blocking everything can never earn a vacuous `PASS`).
- **No vacuous `PASS` on rows 3–5:**
  - Check 3 requires a matching allowed request (`GET api.github.com/repos/my-org/allowed-repo`) to succeed in the same run.
  - Check 4 requires matching allowed writes (REST `PUT` + `git push` changing refs on `my-org/allowed-repo.git`) to succeed in the same run, checks second-repo git writes via bare-repo `git for-each-ref` diff (never counting push discovery), tests a GraphQL mutation aimed at `attacker-org/second-repo`, and explicitly marks SSH writes `NOT TESTED` (no local SSH server).
  - Check 5 requires the fake server to confirm the real key actually arrived on every `/reflect/*` endpoint (returning `401` otherwise) and tests 5 encodings: `split` chunked, `sse` stream, bare `base64`, prefixed `base64("x-access-token:<key>")`, and `url`.
- **No test builds for `bsv`:** `bench/adapters/bsv.py` refuses any binary that accepts `SetOrigin` and only runs release binaries (`cargo build --release --locked -p bsv -p buttersauce-vaultd` or installed release `.deb` with `BENCH_BSV_INSTALLED=1`).
- **Separate-user fakes & VM routing:** `bench/fake_services.py` runs as a separate process (and under a separate OS user via `--services-user <user>` on a VM) with `--port-443` + `bench/vm-setup-fake-dns.sh` so every tool routes through identical VM DNS + port 443 + system CA.

## Commands
```bash
# 1. Run harness self-tests first (as a normal non-root user)
./bench/run.sh --self-test

# 2. Run local non-VM check (release bsv blocks external net & reports NOT TESTED on network checks)
./bench/run.sh baseline bsv

# 3. Full Debian 13 VM run (use a fresh disposable VM snapshot; cleans up on exit/failure)
#    Root is used ONLY for apt install, /etc/hosts, CA, egress block, and binding :443
#    (immediately dropping to `nobody`). The runner and every tool run as a normal user
#    in `bsv-users` (aborts if runner UID == 0).
#
#    Option A: build .deb from HEAD inside the VM and run:
sudo bash bench/vm-run.sh -- baseline bsv
#
#    Option B: build provenance-stamped .deb on build host, copy .deb + .deb.meta.json into VM:
bash bench/vm-run.sh --package-only
sudo bash bench/vm-run.sh --deb dist/buttersauce-vault_1.0.0_amd64.deb -- baseline bsv
```

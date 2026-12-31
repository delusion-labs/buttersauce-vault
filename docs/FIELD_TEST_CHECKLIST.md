# Pre-release field test checklist

Complete this checklist before each public release. Record the date, commit,
package checksums, OS and desktop versions, commands, results, and any failures
in a separate test report. Use disposable VMs, test-only credentials, and
controlled endpoints; do not put secret values, phantom tokens, signing keys, or
SIEM tokens in evidence. A failed or untested item remains open.

Unless noted, results below are from 2026-12-31 on Debian 13.8 KVM (kernel
6.12.122, Bubblewrap 0.12.0) with the installed v1.0.1 release candidate
(headless `.deb` SHA-256 `94e21f32...`). The released build differs from that
candidate only in documentation and tests. The scripts are in `scripts/repro/`.

## Debian 13 installation and isolation

- [x] On a fresh Debian 13+ VM with systemd as PID 1 and Bubblewrap >= 0.12.0,
  install matching headless and desktop packages and verify their dependencies.
  *(`packaging/deb/verify-deb.sh` with both packages: lintian, install, drill,
  reinstall, remove, purge.)*
- [x] On a separate headless-only VM, install the headless package and verify
  that it does not install GTK, WebKitGTK, or Ayatana as dependencies.
  *(No WebKitGTK or Ayatana packages installed; `ldd` links only `libgcc_s`,
  `libm`, `libc`.)*
- [x] Add `dev1` and `dev2` to `bsv-users` and leave `dev3` outside the group.
  Verify `dev3` cannot connect to `vaultd.sock`. *(`live.py`)*
- [x] Start a session as `dev1`; verify `dev2` is refused by `proxy.sock`,
  `ssh-agent.sock`, and `ssh-tunnel.sock`. Verify neither user can read
  `/var/lib/buttersauce-vault/vault.sqlite` or
  `/etc/buttersauce-vault/siem.toml`. *(`live.py`, `enterprise.py`)*
- [x] Verify SSH tunnel DNS resolution and connection-time IP pinning, including
  restricted-address and rebinding cases. *(`live.py`: a reachable control host
  connected; loopback, IPv6 loopback, IPv4-mapped loopback, link-local, private
  and rebound addresses were refused.)*

## Desktop runtime

- [x] Launch the installed desktop app against an unlocked daemon and confirm
  that it renders and keeps running. *(`desktop-smoke.sh` under Xvfb.)*
- [ ] Test separate X11 and Wayland graphical sessions as `dev1`. Check for CSP
  errors and verify tray Open, Lock Vault, Run Drill, and Quit actions.
  *(NEEDS_HUMAN_CHECK. Published v1.0.1 desktop `.deb` rendered on X11 and
  Wayland; process-log CSP greps found no matches. On X11 the tray menu showed
  Open, Lock Vault, Run Drill, and Quit. Tray Open restored the hidden window,
  tray Lock showed Locked, tray Run Drill produced a tripwire badge, and tray
  Quit closed the window and removed the tray icon. Headless Weston showed the
  Wayland window but no tray, so Wayland tray actions still need a real
  desktop session. Evidence:
  `~/bsv-launch-evidence/vault-v1.0.1/field-checks/item1-*`.)*
- [x] Exercise unlock and lock over the daemon socket, tripwire notification,
  and opt-in approval, denial, and unanswered timeout. A timeout must deny.
  *(PASS on the published v1.0.1 packages. Socket lock/unlock, CLI lock/unlock,
  tripwire desktop notification, approval allow, denial, and unanswered timeout
  all completed. Timeout returned `DENIED_POLICY`. Evidence:
  `~/bsv-launch-evidence/vault-v1.0.1/field-checks/item2-*`.)*
- [x] Run the drill and confirm the pass/kill/receipt result and complete hash
  fit inside the card in Graphite, Light, and High Contrast themes.
  *(PASS. The product themes are Obsidian, Light, and High Contrast. Each
  screenshot shows `PASS — tripwire killed the session`, the receipt number,
  and the full hash inside the card. Evidence:
  `~/bsv-launch-evidence/vault-v1.0.1/field-checks/item3-theme-*`.)*

## Adversarial proxy and sandbox checks

Use controlled endpoints and test secrets. Record observed behavior and confirm
no prohibited destination receives a phantom or real secret.

- [x] An allowlisted HTTP endpoint redirects to a forbidden host with a phantom
  token; verify the forbidden destination receives no token.
  *(`adversarial.py`, `repro.py r7`)*
- [x] Exercise DNS rebinding, IPv6 loopback, and IPv4-mapped loopback literals
  against the relevant host and private-address restrictions.
  *(`adversarial.py` for literals on the proxy; `live.py` for rebinding on the
  SSH tunnel. The proxy connects only to fixed allowlisted hostnames.)*
- [x] Exercise `/%2e%2e/`, double slashes, and uppercase hostnames against
  host and path rules. Verify normalized requests cannot bypass policy.
  *(`adversarial.py`)*
- [x] Exercise `x-api-key` and `x-goog-api-key` headers and a reflected test
  secret split across TLS/HTTP chunks; verify the intended injection and
  response-scrubbing boundaries without leaking values.
  *(`adversarial.py`, `repro.py r1 r2`)*
- [x] Send `SIGKILL` to the daemon during a live sandboxed run; verify the child
  process group dies and session sockets are removed or unusable.
  *(`live.py`: the session ended and systemd restarted the daemon.)*

## Real-world dogfooding

- [ ] Over 48–72 hours, use authorized test accounts for `gh` operations and
  `git push` over the SSH profile.
  *(Still open. A 12-minute drill soak on the published v1.0.1 packages is not
  a substitute: 132 drills passed, RSS rose from 71128 KiB to 71528 KiB, and
  `bsv audit --verify` reported `audit chain ok rows=1380`. Evidence:
  `~/bsv-launch-evidence/vault-v1.0.1/field-checks/item4-short-soak.log` and
  `item4-audit-verify-after-soak.log`.)*
- [x] With a real GitHub App installed across two throwaway repositories, import
  the App scoped to repo A only (`bsv import-github-app --repo <owner>/<repo-a>`)
  and verify that a live `POST /graphql` mutation against repo B fails (confirming
  GitHub enforces installation-token scope on GraphQL; local mocks cannot prove this).
  *(Verified 2026-12-29 on a v1.0.0 build against real `github.com`/`api.github.com`: `gh repo view`, HTTPS `git clone`/`git push` via HTTP Basic Auth, and `gh pr create` passed on `bsv-proof-a`; REST `PUT`, `git push`, GraphQL query, and GraphQL `createRef` mutation failed on `bsv-proof-b` even though the installation granted both repos. Not repeated on v1.0.1.)*
- [x] Exercise real LLM streaming/SSE calls, watching chunked transfers,
  timeouts, scrubbing, and credential handling.
  *(PASS on the published v1.0.1 packages, using the Gemini and OpenRouter
  keys from the Buttersauce hive EnvironmentFile. The hive Key Vault list
  was empty. Inside the llm sandbox the process held phantoms, not the real
  keys. Gemini `streamGenerateContent?alt=sse` returned HTTP 200
  `text/event-stream` with `Transfer-Encoding: chunked` and 7 SSE events
  across 13 chunks from 0.607s to 1.060s. OpenRouter
  `google/gemma-4-26b-a4b-it:free` returned HTTP 200 SSE with `pong`.
  A request with no credential header returned 403. `bsv run --timeout 3`
  killed a 20-second sleep at 3.222s. Response bodies, run output, and
  `bsv audit` contained neither real key. Evidence:
  `~/bsv-launch-evidence/vault-v1.0.1/field-checks/item5-*`.)*
- [x] Exercise npm, pip, and cargo workflows under the package profile; verify
  credentials are not exposed and TLS CA environment settings work.
  *(`live.py` against the public registries, including 30 MiB of npm metadata.)*

## Enterprise lifecycle

- [x] Run the Ansible playbook twice; verify the second run is idempotent and
  makes no unintended changes. *(`enterprise.py --ansible`)*
- [x] Enroll a signed policy, reject a downgrade, and verify expiry warnings
  without degrading core vault access. *(`enterprise.py` for policy expiry; the
  `expired_license_warns_without_locking_vault` integration test for licenses.)*
- [x] Test SIEM webhook failure, rate limiting, and a blackholed endpoint;
  verify tripwire teardown remains prompt and sink health is reported.
  *(`enterprise.py`: HTTP 500, 429 and a blackholed endpoint were reported and
  the tripwire still fired promptly.)*
- [x] Upgrade from the prior package with existing vault data; verify the
  secrets, policy sequence, and audit chain remain intact.
  *(`upgrade.py` from v1.0.0, on the production build and on a test-key build
  with a Pro license.)*
- [x] Verify `apt remove` retains the database and removes stale sockets; on a
  disposable VM verify `apt purge` cleans the package-managed state.
  *(`packaging/deb/verify-deb.sh`)*

## Supply chain

- [x] Run current `cargo audit` and `cargo deny check` for both the root
  workspace and the separate desktop manifest. Record advisories, licenses,
  bans, sources, database freshness, and any unresolved upstream findings.
  *(Both passed against 1,712 RustSec advisories fetched that day. Only
  duplicate-version warnings remain.)*
- [x] Verify `ldd` and package dependency resolution in a clean Debian 13
  environment rather than relying on the development host's library versions.
  *(All four installed binaries resolved with no missing libraries.)*

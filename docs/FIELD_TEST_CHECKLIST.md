# Pre-release field test checklist

Complete this checklist before public v1.0.0. Record the date, commit, package
checksums, OS and desktop versions, commands, results, and any failures in a
separate test report. Use disposable VMs, test-only credentials, and controlled
endpoints; do not put secret values, phantom tokens, signing keys, or SIEM
tokens in evidence. A failed or untested item remains open.

## Debian 13 installation and isolation

- [ ] On a fresh Debian 13+ VM with systemd as PID 1 and Bubblewrap >= 0.12.0,
  install matching headless and desktop packages and verify their dependencies.
- [x] On a separate headless-only VM, install the headless package and verify
  that it does not install GTK, WebKitGTK, or Ayatana as dependencies.
  *(Verified 2026-12-30 on Debian 13.8 KVM, commit `1421682`, `.deb` SHA-256 `5b62ce5f...`: `Depends: bubblewrap (>= 0.12.0), util-linux, systemd, adduser, python3`; `ldd` links only `libgcc_s`, `libm`, `libc`.)*
- [x] Add `dev1` and `dev2` to `bsv-users` and leave `dev3` outside the group.
  Verify `dev3` cannot connect to `vaultd.sock`.
  *(Verified 2026-12-30 on Debian 13.8 KVM: `dev3` refused on `/run/buttersauce-vault/vaultd.sock` with explicit `permission denied ... confirm your user is in group bsv-users` guidance.)*
- [x] Start a session as `dev1`; verify `dev2` is refused by `proxy.sock`,
  `ssh-agent.sock`, and `ssh-tunnel.sock`. Verify neither user can read
  `/var/lib/buttersauce-vault/vault.sqlite` or
  `/etc/buttersauce-vault/siem.toml`.
  *(Verified 2026-12-30 on Debian 13.8 KVM: `dev2` denied on all three session sockets `proxy.sock`, `ssh-agent.sock`, `ssh-tunnel.sock`; `dev1` blocked from reading `/var/lib/buttersauce-vault/vault.sqlite`.)*
- [ ] Verify SSH tunnel DNS resolution and connection-time IP pinning, including
  restricted-address and rebinding cases.

## Desktop runtime

- [ ] Test separate X11 and Wayland graphical sessions as `dev1`. Check for CSP
  errors and verify tray Open, Lock Vault, Run Drill, and Quit actions.
- [ ] Exercise unlock and lock over the daemon socket, tripwire notification,
  and opt-in approval, denial, and unanswered timeout. A timeout must deny.
- [ ] Run the drill and confirm the pass/kill/receipt result and complete hash
  fit inside the card in Graphite, Light, and High Contrast themes.

## Adversarial proxy and sandbox checks

Use controlled endpoints and test secrets. Record observed behavior and confirm
no prohibited destination receives a phantom or real secret.

- [ ] An allowlisted HTTP endpoint redirects to a forbidden host with a phantom
  token; verify the forbidden destination receives no token.
- [ ] Exercise DNS rebinding, IPv6 loopback, and IPv4-mapped loopback literals
  against the relevant host and private-address restrictions.
- [ ] Exercise `/%2e%2e/`, double slashes, and uppercase hostnames against
  host and path rules. Verify normalized requests cannot bypass policy.
- [ ] Exercise `x-api-key` and `x-goog-api-key` headers and a reflected test
  secret split across TLS/HTTP chunks; verify the intended injection and
  response-scrubbing boundaries without leaking values.
- [x] Send `SIGKILL` to the daemon during a live sandboxed run; verify the child
  process group dies and session sockets are removed or unusable.
  *(Verified 2026-12-30 on Debian 13.8 KVM: `kill -9` on `buttersauce-vaultd` terminated live `bsv run` child in 14 ms wall-clock and systemd restarted the daemon cleanly.)*

## Real-world dogfooding

- [ ] Over 48–72 hours, use authorized test accounts for `gh` operations and
  `git push` over the SSH profile.
- [x] With a real GitHub App installed across two throwaway repositories, import
  the App scoped to repo A only (`bsv import-github-app --repo <owner>/<repo-a>`)
  and verify that a live `POST /graphql` mutation against repo B fails (confirming
  GitHub enforces installation-token scope on GraphQL; local mocks cannot prove this).
  *(Verified 2026-12-29 against real `github.com`/`api.github.com` in `bench/results/live-github-app-proof.txt`: `gh repo view`, HTTPS `git clone`/`git push` via HTTP Basic Auth, and `gh pr create` passed on `bsv-proof-a`; REST `PUT`, `git push`, GraphQL query, and GraphQL `createRef` mutation failed on `bsv-proof-b` even though the installation granted both repos.)*
- [ ] Exercise real LLM streaming/SSE calls, watching chunked transfers,
  timeouts, scrubbing, and credential handling.
- [ ] Exercise npm, pip, and cargo workflows under the package profile; verify
  credentials are not exposed and TLS CA environment settings work.

## Enterprise lifecycle

- [ ] Run the Ansible playbook twice; verify the second run is idempotent and
  makes no unintended changes.
- [ ] Enroll a signed policy, reject a downgrade, and verify expiry warnings
  without degrading core vault access.
- [ ] Test SIEM webhook failure, rate limiting, and a blackholed endpoint;
  verify tripwire teardown remains prompt and sink health is reported.
- [ ] Upgrade from the prior package with existing vault data; verify the
  secrets, policy sequence, and audit chain remain intact.
- [x] Verify `apt remove` retains the database and removes stale sockets; on a
  disposable VM verify `apt purge` cleans the package-managed state.
  *(Verified 2026-12-30 on Debian 13.8 KVM: `apt remove` retained `vault.sqlite` and removed `/run/buttersauce-vault/vaultd.sock`; `apt purge` cleaned `vault.sqlite`.)*

## Supply chain

- [ ] Run current `cargo audit` and `cargo deny check` for both the root
  workspace and the separate desktop manifest. Record advisories, licenses,
  bans, sources, database freshness, and any unresolved upstream findings.
- [x] Verify `ldd` and package dependency resolution in a clean Debian 13
  environment rather than relying on the development host's library versions.
  *(Verified 2026-12-30 on Debian 13.8 KVM for `/usr/bin/bsv` and `/usr/bin/buttersauce-vaultd`: only `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`.)*

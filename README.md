# Buttersauce Vault

**Run AI coding agents, MCP servers, and CLIs with real GitHub and LLM authority — without ever putting your real keys in their process, shell, or user account.**

Linux-first local credential broker. Separate `_bsvault` OS-user custody. Bubblewrap `--unshare-net` isolation. Single-repository GitHub App tokens. Instant tripwire process-tree kill. **Zero cloud account. Zero SaaS backend.**

---

## See It Work in 60 Seconds

```bash
# Install the release package (Debian 13+ or Linux with bubblewrap >= 0.12.0)
sudo apt-get install ./buttersauce-vault_1.0.0_amd64.deb
sudo usermod -aG bsv-users "$USER"   # log out and back in once

# Initialize your encrypted vault and run the offline self-test drill
bsv init
bsv drill
```

`bsv drill` runs completely offline against local built-in test hosts (`drill.bsv.test` and `evil.bsv.test`):
1. Verifies the sandboxed child holds **zero** real secret bytes in `/proc/self/environ`, `env`, or `/work` — only a format-preserving phantom token.
2. Executes an authorized HTTPS request where `buttersauce-vaultd` swaps phantom → real on the outbound wire and scrubs reflected bytes from the response.
3. Fires a simulated exfiltration `POST` of the phantom to `evil.bsv.test` — the daemon drops the request, unlinks the session proxy socket, records a SHA-256 hash-chained audit entry, and `bsv` kills the child process tree.
4. Prints a verifiable audit chain receipt.

---

## How It Works

```text
  Developer UID                                   _bsvault System UID (0700 vault)
  ┌─────────────────────────────────────┐         ┌──────────────────────────────────────┐
  │ Wrapped agent / gh / npm / CLI      │         │ buttersauce-vaultd (systemd)         │
  │  • bwrap >= 0.12.0 (--unshare-net)  │  Unix   │  • vault.sqlite + audit.sqlite (0600)│
  │  • ~/.ssh ~/.aws ~/.config unmounted│  socket │  • real secrets + GitHub App RSA key │
  │  • working-tree .env* masked (0000) │ ──────► │  • ephemeral per-session TLS MITM CA │
  │  • holds PHANTOM tokens only        │  PEER-  │  • host/method/path/repo enforcement │
  │  • no external NIC                  │  CRED   │  • response scrubber + tripwire kill │
  └─────────────────────────────────────┘         └──────────────────┬───────────────────┘
                                                                     │ real token only on
                                                                     ▼ allowed HTTPS wire
                                                       api.github.com / api.openai.com / ...
```

### Why Separate-UID Custody Matters

| Property | Plaintext `.env` / `~/.config/gh` | Same-UID wrapper / sandbox | Buttersauce Vault (`_bsvault`) |
| --- | --- | --- | --- |
| Agent reads real key from env or files | Exposed | Hidden from child | **Hidden from child** (phantoms only) |
| Unwrapped same-UID process reads stored key | Exposed | Exposed in host env / files | **Blocked** (`vault.sqlite` is `0600` `_bsvault`) |
| Agent pushes to an unintended GitHub repo | Allowed (broad PAT) | Allowed via `/graphql` or host PAT | **Blocked in GitHub App mode** (single-repo `ghs_` token + repo path check) |
| Upstream echoes real key (split/SSE/Base64) | Exposed | Varies | **Scrubbed in stream** (raw, URL-encoded, 3-alignment Base64 interior) |
| Agent sends phantom to unapproved host | Silent exfil | Blocked request | **Tripwire**: drops request, unlinks socket, kills PID tree, writes chained audit row |
| Account / SaaS server required | No | No | **No** — 100% local, offline Ed25519 licenses; backup/restore always free |

---

## Recommended Production Workflow (GitHub App Single-Repo Mode)

For GitHub and `gh` CLI workflows, **GitHub App mode is the recommended path**:

```bash
# 1. Import a GitHub App private key (PKCS#1 or PKCS#8 PEM) scoped to one repo
bsv import-github-app \
  --name work-repo \
  --app-id 123456 \
  --installation-id 7890123 \
  --repo my-org/allowed-repo \
  --permissions contents:write,pull_requests:write \
  --key-file ./my-app.private-key.pem

# 2. (Optional, recommended) Enroll a paired Ed25519 approver key so write mints,
#    vault exports, secret deletions, and opt-in runs require out-of-band approval
bsv approver pair --label offline-signer --pubkey <64-hex-ed25519-pubkey>

# 3. Run your agent or gh CLI inside the sandbox
bsv run --profile github --github-app work-repo -- gh pr create --fill
```

In GitHub App mode, `buttersauce-vaultd` mints a short-lived, single-repository `ghs_` installation token strictly in daemon RAM, swaps it behind the session phantom token, enforces repo-path matching on REST and HTTPS git pushes, permits `POST /graphql` on `api.github.com` (relying on GitHub's single-repo token for GraphQL scope), and zeroizes the token on session end, lock, or tripwire.

> **PAT mode note:** Running `bsv run --profile github` with a static PAT blocks `/graphql` outright (no GraphQL parser in v1), so `gh` commands that depend on GraphQL (`gh pr create/view/list/checks/merge`, `gh issue list`, `gh repo view`) will fail. Use GitHub App mode for `gh` CLI workflows.

---

## CLI Reference

| Task | Command |
| --- | --- |
| Initialize / unlock / lock | `bsv init` · `bsv unlock` · `bsv lock` · `bsv status [--json]` |
| Import secrets | `bsv import gh\|env\|key` · `bsv import ssh <path> [--allow-ssh-host HOST]` · `bsv import-github-app ...` |
| Run isolated workload | `bsv run --profile github\|llm\|pkg\|ssh [--github-app NAME] [--allow HOST] [--require-approval] -- <cmd...>` |
| Self-test tripwire | `bsv drill [--no-unlock]` |
| Manage secrets | `bsv list` · `bsv rm <name>` |
| Paired-device approvals | `bsv approver pair\|list\|remove` · `bsv approve <challenge-id> --key-id <id> --signature <hex>` |
| Audit & checkpoints | `bsv audit [--verify] [--checkpoint]` · `bsv audit export --out <file>` · `bsv audit verify-bundle <file> --pubkey <key>` |
| Encrypted backup (always Free) | `bsv vault export --out <file>` · `bsv vault restore --in <file> [--overwrite]` |
| Org policy & offline license | `bsv policy keygen\|sign\|verify\|show` · `bsv enroll ...` · `bsv license status\|set <file>` |

---

## Requirements

- **Linux with `bubblewrap >= 0.12.0`** — mandatory security floor for `CVE-2026-87766` (older Bubblewrap can follow parent symlinks during mount setup). Debian 13 ships `0.12.0`; Ubuntu 24.04 (`0.9.0`) and 22.04 (`0.6.1`) require installing Bubblewrap `>= 0.12.0` first. See [docs/INSTALL_LINUX.md](docs/INSTALL_LINUX.md).
- **`util-linux` (`prlimit`)** and **`systemd` (cgroup v2 `MemoryMax`, `MemorySwapMax=0`)**.
- **AppArmor 4.x:** The `.deb` installs an unconfined `/usr/bin/bwrap` userns profile (`packaging/apparmor/buttersauce-vault-bwrap`) and unloads it cleanly on package removal. If namespaces cannot be created, `bsv` fails closed and never runs unsandboxed.
- **Certificate-pinned CLIs:** Tools that ignore `SSL_CERT_FILE` and standard CA env vars have no external NIC inside `--unshare-net` and fail closed. `buttersauce-vault` never modifies `/etc/ssl`.

---

## Threat Model & Honest Boundaries

Security tools earn trust by stating exact boundaries, not claiming magic.

### What `buttersauce-vault` Defends
- **Daemon memory & storage custody:** Real secrets, SSH private keys, and minted `ghs_` tokens stay in `_bsvault`-owned storage (`0700`/`0600`) and daemon RAM — never in child env, cwd, `/proc/self/environ`, or desktop WebView responses.
- **Host credential & `.env` isolation:** `~/.ssh`, `~/.config`, `~/.aws`, `~/.gnupg`, `$CARGO_HOME` credentials, and the vault directory are never mounted into `bsv run`. Working-tree `.env*` files are masked read-only `0000` (failing closed if scan limits are hit), while `.env.example`/`.sample`/`.template` remain readable.
- **Streaming response scrubbing:** `StreamScrubber` redacts raw secrets, URL-encoded secrets, and 3-alignment standard/URL-safe Base64 interior matches across split HTTP chunks and SSE drops.
- **Out-of-band intent approval:** With a paired Ed25519 approver enrolled, same-UID self-approval is disabled; opt-in runs (`run_session` binding profile, hosts, command, repo, and full intent SHA-256), SSH sessions, GitHub App write mints, secret edits/deletions, and vault export/restore require a single-use signed approval.
- **Tamper-evident ledger & loud SIEM status:** Every decision is appended to a SHA-256 hash chain with optional external chain-head checkpoints. Malformed `siem.toml` configs and non-`2xx` webhook failures surface loudly in `bsv status` and the desktop companion without leaking webhook secrets.

### What `buttersauce-vault` Does NOT Defend
- **Leftover plaintext or git history:** Secrets left unimported on disk, or `.env` files already committed to `.git/objects/` (`git show HEAD:.env` can still read git history).
- **Compromised `root`, `_bsvault`, passwordless `sudo`, or `docker` group:** Local root-equivalent privileges sit outside Unix UID separation.
- **Shared multi-developer hosts:** v1.0 supports **one human developer per host** (`bsv-users` shares one daemon vault).
- **Repository scoping over raw `SSH_AUTH_SOCK`:** OpenSSH agent signing carries no repo/commit metadata and stays host/session-scoped. For repo-scoped GitHub writes, use GitHub App HTTPS mode and set `forbid_github_ssh = true` in org policy.
- **Arbitrary encodings & Base64 boundary bytes:** Shifted Base64 interior matching scrubs the pure-secret payload and can leave up to 1–2 mixed boundary bytes; hex, JSON `\uXXXX` escapes, or custom encodings are outside literal scrubbing.
- **Zero-approver same-UID session starts:** If zero paired approvers are enrolled while the vault is unlocked, another same-UID process can call `RunStart` (still without reading raw secret bytes). Enrolling a paired approver closes same-UID mutation and write-session abuse.
- **Desktop transient passphrase input:** Stored secrets never enter WebView or IPC responses; user-entered passphrases (`unlock`, `export_backup`, `remove_secret`, manual import) travel one-way over local Tauri IPC, cleared immediately in JS and zeroized in Rust.

---

## Documentation

| Guide | Contents |
| --- | --- |
| [docs/INSTALL_LINUX.md](docs/INSTALL_LINUX.md) | Debian 13 / Ubuntu prerequisites, `.deb` install, `bsv-users`, AppArmor, upgrade & purge |
| [docs/ENTERPRISE_DEPLOY.md](docs/ENTERPRISE_DEPLOY.md) | Signed `.bsvpolicy` rollout, Ansible/MDM `bsv enroll`, SIEM + audit checkpoints, offline licensing |
| [docs/AUTHZ_MODEL.md](docs/AUTHZ_MODEL.md) | Full IPC matrix, canonical `bsv-approval-v1` Ed25519 payload schema, lost-device recovery |
| [apps/bsv-desktop/README.md](apps/bsv-desktop/README.md) | Optional Tauri 2 desktop companion (`buttersauce-vault-desktop`), approval/backup UX, build steps |
| [docs/BROKER_INTEGRATION.md](docs/BROKER_INTEGRATION.md) | Optional `bsv broker` feature (non-default) for pairing behind `nono`, `srt`, or Docker Sandboxes |
| [SECURITY.md](SECURITY.md) & [LICENSE-NOTES.md](LICENSE-NOTES.md) | Vulnerability disclosure policy, Core (Free, including vault backup/restore) vs Pro/Team licensing |
| [bench/README.md](bench/README.md) | Reproducible Debian 13.8 KVM security & workflow benchmark harness |

---

## License

Dual-licensed under **MIT OR Apache-2.0**. Publisher: **Delusion Labs**. See [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), [NOTICE](NOTICE), and [LICENSE-NOTES.md](LICENSE-NOTES.md).

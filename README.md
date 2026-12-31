# Buttersauce Vault

**Run AI coding agents, MCP servers, and CLIs with real GitHub and LLM authority — without ever putting your real keys in their process, shell, or user account.**

Linux-first local credential broker. Separate `_bsvault` OS-user custody. Bubblewrap `--unshare-net` isolation. Single-repository GitHub App tokens. Instant tripwire process-tree kill. **Zero cloud account. Zero SaaS backend.**

---

## See It Work in 60 Seconds

```bash
# Install the release package on Debian 13 (amd64)
sudo apt install ./buttersauce-vault_1.0.1_amd64.deb
# Log out and back in once so your bsv-users membership takes effect

# Initialize your encrypted vault and run the offline self-test drill
bsv init
bsv drill
```

`bsv drill` runs completely offline against local built-in test hosts (`drill.bsv.test` and `evil.bsv.test`):
1. Verifies the sandboxed child holds **zero** real secret bytes in `/proc/self/environ`, `env`, or `/work` — only a format-preserving phantom token.
2. Executes an authorized HTTPS request where `buttersauce-vaultd` swaps phantom → real on the outbound wire and checks the response for reflected bytes.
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
  │  • no external NIC                  │  CRED   │  • response scanner + tripwire kill  │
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
| Agent pushes to an unintended GitHub repo | Allowed (broad PAT) | Depends on the tool and token | **Blocked in GitHub App mode** (single-repo `ghs_` token + repo path check) |
| Upstream echoes real key (split/SSE/encoded) | Exposed | Varies | **Blocked** (raw, URL-encoded, hex, JSON-escaped, Base64 including line-wrapped) |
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
bsv import key --name anthropic

# 2. (Optional) Pair an approver so every session and every vault change needs
#    a signature from a separate device. Read docs/APPROVALS.md first.
bsv-approver keygen        # on the separate device
bsv approver pair --label offline-signer --pubkey <64-hex-ed25519-pubkey>

# 3. Run your agent or gh CLI inside the sandbox
bsv run --profile github,llm --github-app work-repo --timeout 3600 -- my-agent
```

In GitHub App mode, `buttersauce-vaultd` mints a short-lived, single-repository `ghs_` installation token strictly in daemon RAM, swaps it behind the session phantom token, enforces repo-path matching on REST and HTTPS git pushes, permits `POST /graphql` on `api.github.com` (relying on GitHub's single-repo token for GraphQL scope), and zeroizes the token on session end, lock, or tripwire.

> **PAT mode note:** A session using a personal access token can reach every repository that token can reach, including writes. Use a fine-grained token or GitHub App mode to limit it. Running `bsv run --profile github` with a static PAT intentionally blocks `/graphql` outright (no GraphQL parser in v1), so `gh` commands that depend on GraphQL (`gh pr create/view/list/checks/merge`, `gh issue list`, `gh repo view`) will fail. `gh pr create` requires GitHub App mode (`--github-app NAME`, the `bsv-app` column in the benchmark).

---

## Sessions

`--profile` takes one profile or a comma-separated mix. `agent` is shorthand for `github,llm`.

| Profile | Reachable hosts | Credentials |
| --- | --- | --- |
| `github` | `api.github.com`, `github.com`, `uploads.github.com` | GitHub token or GitHub App |
| `llm` | OpenAI, Anthropic, Gemini, OpenRouter APIs | One key per provider |
| `pkg` | npm, Yarn, PyPI, crates.io, `github.com` | None |
| `ssh` | Hosts given with `--allow-ssh-host` or stored on the key | Ed25519 SSH key |

A session holds only the credentials for its profiles. Each credential is inserted only on its own provider's host, for expected methods and API paths, and in the expected place (for example `Authorization: Bearer` on `api.openai.com/v1/…`). A phantom token anywhere else in a request gets `403 CREDENTIAL_BINDING` and an audit entry. Sending one to a host outside the session fires the tripwire. Phantom tokens change with every session. Use `--secret NAME` to choose between several credentials of one kind.

`bsv run` connects your terminal to the command, including window resizes, and restores the terminal when the command ends for any reason. Without a terminal it forwards stdin, stdout and stderr as pipes. Inside the sandbox, `git` uses your configured author identity and a credential helper for `https://github.com`.

> **Git config note:** `.git/config` is intentionally read-only inside the sandbox, so a sandboxed program cannot plant settings that run code on your host. `git push -u` and `git remote add` therefore cannot save config there. Push with `git push origin HEAD`, or set up remotes and upstream tracking before you start `bsv run`.

| Limit | Value |
| --- | --- |
| Session length | `--timeout`, default 600 s, maximum 14400 s |
| Vault auto-lock | 15 minutes after unlock; running sessions continue until their own timeout |
| Request body | 64 MiB, larger uploads get `413 REQUEST_TOO_LARGE` |
| Response body | Unlimited, streamed |
| Redirects | GET and HEAD followed inside the proxy, up to 10 hops, allowlist checked on each |
| Connections | 128 per session, 32 sessions |
| Sandbox | 4 GiB memory, 4096 open files, 1 GiB `/tmp`, 512 MiB home (discarded on exit) |

Unsupported: WebSockets, HTTP/2 and gRPC, GitHub `DELETE` requests, responses a server compresses despite `Accept-Encoding: identity`, and redirects to hosts outside the profile (such as GitHub release assets on `githubusercontent.com`). Node's built-in `fetch` goes through the proxy on Node 18 and later: newer versions use `NODE_USE_ENV_PROXY`, and older ones (such as Debian 13's Node 20) load a small preload script through `NODE_OPTIONS`. Code that calls `node:https` directly on those older versions still needs its own proxy agent.

## CLI Reference

| Task | Command |
| --- | --- |
| Initialize / unlock / lock | `bsv init` · `bsv unlock` · `bsv lock` · `bsv status [--json]` · `bsv --version` |
| Import secrets | `bsv import gh\|env` · `bsv import key --name NAME [--kind KIND]` · `bsv import ssh <path> [--allow-ssh-host HOST] [--known-hosts FILE]` · `bsv import-github-app ...` |
| Run isolated workload | `bsv run --profile LIST [--secret NAME] [--github-app NAME] [--allow HOST] [--timeout SECS] -- <cmd...>` |
| Self-test tripwire | `bsv drill [--no-unlock]` |
| Manage secrets | `bsv list` · `bsv rm <name>` |
| Paired approvals | `bsv-approver keygen\|sign\|inspect` · `bsv approver pair\|list\|remove` · `bsv pending` · `bsv approve <signature>` |
| Audit log | `bsv audit` · `bsv audit --verify` · `bsv audit checkpoint` · `bsv audit pubkey` |
| Signed audit export (Pro) | `bsv audit export --out <dir> [--since DATE] [--until DATE]` · `bsv audit --verify <dir> [--pubkey KEY]` |
| Encrypted backup (always Free) | `bsv vault export --out <file>` · `bsv vault restore --in <file> [--overwrite]` |
| Org policy & offline license | `bsv policy keygen\|sign\|verify\|show` · `bsv enroll ...` · `bsv license status\|set <file>` |

`bsv import env` takes only recognized provider variables. Credentials must be at least 12 characters, and new passphrases at least 12. For SSH hosts other than `github.com`, pin the host key with `--known-hosts FILE` (plain `host keytype key` lines). `ssh`, `scp` and `git` inside the session all use the tunnel, which refuses loopback, private and link-local addresses.

`bsv lock` immediately closes every open connection, wipes session credentials and kills the sandboxed processes.

---

## Requirements

- **Debian 13 (amd64)** is the supported platform. `bubblewrap >= 0.12.0` is mandatory because of `CVE-2026-87766`. Ubuntu releases ship older versions and are not supported. See [docs/INSTALL_LINUX.md](docs/INSTALL_LINUX.md).
- **`util-linux` (`prlimit`)** and **`systemd` (cgroup v2 `MemoryMax`, `MemorySwapMax=0`)**.
- **AppArmor:** Only on hosts that restrict unprivileged user namespaces and have no `bwrap` profile of their own does the `.deb` load an unconfined `/usr/bin/bwrap` profile. Removal unloads it. If namespaces cannot be created, `bsv` fails closed and never runs unsandboxed.
- **Certificate-pinned CLIs:** Tools that ignore `SSL_CERT_FILE` and standard CA env vars have no external NIC inside `--unshare-net` and fail closed. Inside the sandbox, `/etc/ssl/certs/ca-certificates.crt` holds the session CA. The host's `/etc/ssl` is never modified.

---

## Threat Model & Honest Boundaries

Security tools earn trust by stating exact boundaries, not claiming magic.

### What `buttersauce-vault` Defends
- **Daemon memory & storage custody:** Real secrets, SSH private keys, and minted `ghs_` tokens stay in `_bsvault`-owned storage (`0700`/`0600`) and daemon RAM — never in child env, cwd, `/proc/self/environ`, or desktop WebView responses.
- **Host credential & `.env` isolation:** `~/.ssh`, `~/.config`, `~/.aws`, `~/.gnupg`, `$CARGO_HOME` credentials, and the vault directory are never mounted into `bsv run`. Working-tree `.env*` files are masked read-only `0000` (failing closed if scan limits are hit), while `.env.example`/`.sample`/`.template` remain readable.
- **Credential binding:** Credentials go only into the auth slot of their own provider, so a sandboxed program cannot have a real key written into an issue, file or prompt.
- **Reflected secrets:** Responses are scanned as they stream for raw, URL-encoded (once or twice), hex, JSON-escaped and Base64 forms, including line-wrapped Base64 and matches split across chunks. On a match the proxy answers `502 REFLECTED_SECRET`, or cuts the connection if the response had already started, and records a `reflected-secret` audit entry. No bytes of a detected secret are forwarded.
- **Git persistence:** `.git/hooks` and `.git/config` in the working tree are read-only inside the sandbox.
- **Paired approval:** With an approver paired, every session and every vault change requires a single-use signed approval, and a session's sockets accept only the process tree that opened it. See [docs/APPROVALS.md](docs/APPROVALS.md).
- **Tamper-evident ledger & loud SIEM status:** Every decision is appended to a SHA-256 hash chain with optional external chain-head checkpoints. Malformed `siem.toml` configs and non-`2xx` webhook failures surface loudly in `bsv status` and the desktop companion without leaking webhook secrets.

### What `buttersauce-vault` Does NOT Defend
- **Leftover plaintext or git history:** Secrets left unimported on disk, or `.env` files already committed to `.git/objects/` (`git show HEAD:.env` can still read git history).
- **Compromised `root`, `_bsvault`, passwordless `sudo`, or `docker` group:** Local root-equivalent privileges sit outside Unix UID separation.
- **Shared multi-developer hosts:** v1.0 supports **one human developer per host** (`bsv-users` shares one daemon vault).
- **Repository scoping over raw `SSH_AUTH_SOCK`:** OpenSSH agent signing carries no repo/commit metadata and stays host/session-scoped. For repo-scoped GitHub writes, use GitHub App HTTPS mode and set `forbid_github_ssh = true` in org policy.
- **Other encodings:** A provider that returns a key reversed, encrypted, split into fragments or inside an archive is outside what the scanner detects.
- **Actions within scope:** A sandboxed program can do anything its session's credentials and profiles allow, including sending project files to an allowed host.
- **Changes to the working tree:** The project directory is writable. Review changes to build scripts, `.envrc`, editor tasks and newly created repositories before running them on the host.
- **Other processes running as you:** Without an approver, any process under your user can start a session while the vault is unlocked. With an approver on a separate device it cannot, but malware that controls your shell, terminal or processes can still interfere with sessions you approve. [docs/APPROVALS.md](docs/APPROVALS.md) lists the limits.
- **Desktop transient passphrase input:** Stored secrets never enter WebView or IPC responses; user-entered passphrases (`unlock`, `export_backup`, `remove_secret`, manual import) travel one-way over local Tauri IPC, cleared immediately in JS and zeroized in Rust.

---

## Documentation

| Guide | Contents |
| --- | --- |
| [docs/APPROVALS.md](docs/APPROVALS.md) | Pairing an approver, signing requests, recovery and limits |
| [docs/INSTALL_LINUX.md](docs/INSTALL_LINUX.md) | Debian 13 prerequisites, `.deb` install, `bsv-users`, AppArmor, upgrade & purge |
| [docs/ENTERPRISE_DEPLOY.md](docs/ENTERPRISE_DEPLOY.md) | Signed `.bsvpolicy` rollout, Ansible/MDM `bsv enroll`, SIEM + audit checkpoints, offline licensing |
| [docs/AUTHZ_MODEL.md](docs/AUTHZ_MODEL.md) | Full IPC matrix, canonical `bsv-approval-v1` Ed25519 payload schema, lost-device recovery |
| [apps/bsv-desktop/README.md](apps/bsv-desktop/README.md) | Optional Tauri 2 desktop companion (`buttersauce-vault-desktop`), approval/backup UX, build steps |
| [docs/BROKER_INTEGRATION.md](docs/BROKER_INTEGRATION.md) | Optional `bsv broker` feature (non-default) for pairing behind `nono`, `srt`, or Docker Sandboxes |
| [SECURITY.md](SECURITY.md) & [LICENSE-NOTES.md](LICENSE-NOTES.md) | Vulnerability disclosure policy, Core (Free, including vault backup/restore) vs Pro/Team licensing |
| [bench/README.md](bench/README.md) | Reproducible Debian 13.8 KVM security & workflow benchmark harness |

---

## License

Dual-licensed under **MIT OR Apache-2.0**. Publisher: **Delusion Labs**. See [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), [NOTICE](NOTICE), and [LICENSE-NOTES.md](LICENSE-NOTES.md).

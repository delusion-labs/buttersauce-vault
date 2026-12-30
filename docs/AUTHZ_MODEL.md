# Buttersauce Vault — Authorization Model (`docs/AUTHZ_MODEL.md`)

**Scope:** Local IPC control plane (`vaultd.sock`), per-session data planes (`proxy.sock`, `ssh-agent.sock`, `ssh-tunnel.sock`), target operation-scoped authorization contract (Path B), host trust boundaries, and next implementation slices.

---

## 1. Current IPC Operations Matrix

All control calls arrive over `vaultd.sock` (`0660`, `_bsvault:bsv-users`) and pass `SO_PEERCRED` (`peer_allowed(uid)`: `root`, explicit `--allow-uid`, `bsv-users` group members, or daemon UID in unpackaged mode). Session sockets check `cred.uid == session.owner_uid`.

### Control Plane (`vaultd.sock`)

| Operation | Socket / Caller Check | State / Secret / Signing Impact | Gate Currently Enforced |
| --- | --- | --- | --- |
| `Ping` | `vaultd.sock` / `SO_PEERCRED` | None (liveness + version) | Peer UID check only |
| `Status` | `vaultd.sock` / `SO_PEERCRED` | Reads initialized/unlocked/license state | Peer UID check only |
| `StatusJson` | `vaultd.sock` / `SO_PEERCRED` | Reads daemon/org/license/audit tip/SIEM status | Peer UID check only |
| `DesktopStatus` | `vaultd.sock` / `SO_PEERCRED` | Redacted `StatusJson` (`org_id` hidden when locked) | Peer UID check only |
| `ProfileList` | `vaultd.sock` / `SO_PEERCRED` | Reads built-in profiles + org constraints (redacted when locked) | Peer UID check only |
| `PolicyShow` | `vaultd.sock` / `SO_PEERCRED` | Reads active `OrgPolicy` + policy/pubkey paths | Peer UID check only |
| `LicenseStatus` | `vaultd.sock` / `SO_PEERCRED` | Reads installed license status | Peer UID check only |
| `AuditList` | `vaultd.sock` / `SO_PEERCRED` | Reads schema-v1 audit rows (legacy withheld) | Peer UID check only |
| `DesktopAuditList` | `vaultd.sock` / `SO_PEERCRED` | Reads strictly redacted audit rows | Peer UID check only |
| `AuditVerify` | `vaultd.sock` / `SO_PEERCRED` | Verifies SHA-256 ledger chain, returns tip | Peer UID check only |
| `Init` | `vaultd.sock` / `SO_PEERCRED` | Creates `vault.sqlite` + audit `init` row | Non-empty `passphrase`; fails if vault exists |
| `Unlock` | `vaultd.sock` / `SO_PEERCRED` | Decrypts DEK & all secrets into daemon RAM (TTL 900s) | Vault `passphrase` |
| `Lock` | `vaultd.sock` / `SO_PEERCRED` | Zeroizes RAM secrets and stops all live sessions | Peer UID check only |
| `List` | `vaultd.sock` / `SO_PEERCRED` | Returns secret names, kinds, SSH metadata, and **phantoms** | Unlocked vault |
| `ListMetadata` | `vaultd.sock` / `SO_PEERCRED` | Returns scrubbed names/kinds/SSH metadata (no phantoms) | Unlocked vault |
| `Import` | `vaultd.sock` / `SO_PEERCRED` | Writes encrypted API/token secrets (<=16 KiB) to vault | Unlocked vault + current `vault_passphrase` on overwrite or `allowed_hosts` + paired-device approval when `>= 1` approver enrolled |
| `ImportSsh` | `vaultd.sock` / `SO_PEERCRED` | Parses + stores encrypted SSH private key + host list | Unlocked vault (+ key passphrase if encrypted) + current `vault_passphrase` on overwrite or `allowed_hosts` + paired-device approval when `>= 1` approver enrolled |
| `ImportGithubApp` | `vaultd.sock` / `SO_PEERCRED` | Stores encrypted PKCS#1/PKCS#8 GitHub App RSA key + repo/permissions | Unlocked vault + current `vault_passphrase` on overwrite + paired-device approval when `>= 1` approver enrolled |
| `Rm` | `vaultd.sock` / `SO_PEERCRED` | Deletes a secret from `vault.sqlite` | Unlocked vault + current `vault_passphrase` + paired-device approval when `>= 1` approver enrolled |
| `VaultExport` | `vaultd.sock` / `SO_PEERCRED` | Exports all vault secrets re-encrypted under caller `export_passphrase` | Unlocked vault + current `vault_passphrase` + `export_passphrase` + paired-device `approval_grant` when `>= 1` approver enrolled (Core/Free on all tiers) |
| `VaultRestore` | `vaultd.sock` / `SO_PEERCRED` | Decrypts backup and writes secrets into vault | Unlocked vault + current `vault_passphrase` + backup `export_passphrase` + paired-device `approval_grant` when `>= 1` approver enrolled (Core/Free on all tiers) |
| `AuditCheckpoint` | `vaultd.sock` / `SO_PEERCRED` | Emits chain-head checkpoint (`vault_id`, `seq`, `tip_hash`) to SIEM / checkpoint file | Peer UID check only (zero secret fields) |
| `AuditExportSigned` | `vaultd.sock` / `SO_PEERCRED` | Ed25519-signs full schema-v1 audit bundle | Valid non-expired **Pro/Team license**; rejects legacy rows (`AUDIT_SENSITIVE`) |
| `DesktopAuditExportSigned` | `vaultd.sock` / `SO_PEERCRED` | Same signed bundle + secret-byte scrub check | Valid non-expired **Pro/Team license** + unlocked vault |
| `LicenseSet` | `vaultd.sock` / `SO_PEERCRED` | Installs signed offline license file | Ed25519 signature by `BSV_LICENSE_ISSUER_PUBKEY` (fail-closed in `--release`) + non-expired |
| `ConfigReload` | `vaultd.sock` / `SO_PEERCRED` | Reloads `/etc/.../org-policy.bsvpolicy` and SIEM config (surfaces sanitized `config_error` on malformed `siem.toml`) | Ed25519 org signature + monotonic `policy_seq` |
| `PolicyInstallCheck` | `vaultd.sock` / `SO_PEERCRED` | Dry-run validates signed org policy + anti-downgrade | Ed25519 org signature + `policy_seq >= accepted` |
| `SetOrigin` | `vaultd.sock` / `SO_PEERCRED` | Registers test mock `host -> SocketAddr` override | Compiled out of release builds (`bsv-core/test-hooks` feature + `BSV_ALLOW_TEST_ORIGINS=1`) |
| `DrillStart` | `vaultd.sock` / `SO_PEERCRED` | Creates memory-only drill decoy + local mock origins | Unlocked vault (auto-inits temp vault if missing) |
| `ApproverPair` | `vaultd.sock` / `SO_PEERCRED` | Enrolls an Ed25519 paired-device verifying key | Current `vault_passphrase` (when 0 enrolled) or signed paired-device `approval_grant` (when `>= 1` enrolled) |
| `ApproverList` | `vaultd.sock` / `SO_PEERCRED` | Lists enrolled approvers (`key_id`, `label`, `readonly`) | Peer UID check only |
| `ApproverRemove` | `vaultd.sock` / `SO_PEERCRED` | Removes a mutable approver from `approvers.sqlite` | Signed paired-device `approval_grant`; rejects read-only `/etc/.../approvers.toml` entries (`DENIED_POLICY`) |
| `ApprovalChallenge` | `vaultd.sock` / `SO_PEERCRED` | Mints a single-use in-memory canonical challenge (`ttl <= 60s`) | Peer UID check (`requester_uid = cred.uid`) |
| `ApprovalSubmit` | `vaultd.sock` / `SO_PEERCRED` | Verifies Ed25519 signature over canonical challenge and mints single-use `approval_grant` | Valid enrolled key signature; challenge burned on first attempt (pass or fail) |
| `ApprovalList` | `vaultd.sock` / `SO_PEERCRED` | Lists pending opt-in approvals (with canonical fields) for caller UID | `pending.owner_uid == cred.uid` |
| `ApprovalDecide` | `vaultd.sock` / `SO_PEERCRED` | Approves/denies a pending `RunStart` for caller UID | `deny`: `pending.owner_uid == cred.uid`; `allow`: **paired-device Ed25519 signature required** (same-UID self-approval disabled) |
| `RunStart` | `vaultd.sock` / `SO_PEERCRED` | Spawns session sockets, CA, proxy, optional GitHub App mint / SSH agent & tunnel | Unlocked vault + org policy narrowing (`--allow` narrow-only) + paired-device approval for `ssh_session`, write/admin `github_mint`, or `require_approval` |
| `RunSubscribe` | `vaultd.sock` / `SO_PEERCRED` | Streams `inject`/`deny`/`tripwire`/`end` session events | `session.owner_uid == cred.uid` |
| `RunKill` / `RunEnd` | `vaultd.sock` / `SO_PEERCRED` | Tears down session sockets and ephemeral CA/keys | `session.owner_uid == cred.uid` |

### Per-Session Data Plane (`<session_dir>/*`)

| Socket / Protocol | Caller Check | State / Secret / Signing Impact | Gate Currently Enforced |
| --- | --- | --- | --- |
| `proxy.sock` (`CONNECT` + TLS MITM) | `cred.uid == owner_uid` | Swaps phantom -> real token on outbound wire; scrubs response (raw, URL-encoded, 3-alignment Base64 interior) | Port 443 only + `Host:` == `CONNECT` + percent-decoded path normalization + PAT `/graphql` block + GitHub App single-repo scope + `StreamScrubber` chunked/SSE redaction + org policy + tripwire |
| `ssh-agent.sock` (OpenSSH agent) | `cred.uid == owner_uid` | Lists scoped pubkeys; Ed25519-signs caller payload | Session live + key `allowed_hosts` check + `session-bind@openssh.com` required; mutating ops rejected (host/session-scoped, not repo-scoped) |
| `ssh-tunnel.sock` (framed `{host,port}`) | `cred.uid == owner_uid` | Opens raw TCP relay to resolved upstream host | Host/port allowlist + org policy (`forbid_github_ssh`) + restricted-IP block (`BSV_ALLOW_TEST_SSH` compiled out without `test-hooks`) |

---

## 2. Target Operation-Scoped Authorization Contract

### Tiered Operation Classes

- **Routine reads (no step-up):** `Ping`, `Status`, `StatusJson`, `DesktopStatus`, `ProfileList`, `PolicyShow`, `LicenseStatus`, `AuditList`, `DesktopAuditList`, `AuditVerify`, `ListMetadata`, `Lock`, `RunEnd`.
- **High-impact operations (require unforgeable approval or fresh re-auth):**
  - `VaultExport` and `VaultRestore` — remain **Core (Free, ungated by license)** so users never pay to recover or leave their own vault, but require **fresh vault passphrase verification** or a **paired-device signed approval**.
  - Policy/trust mutations (`ConfigReload` policy changes, adding/widening `--allow` or `--allow-ssh-host` beyond built-in/org defaults, `Import`/`ImportSsh`/`Rm`).
  - Session capability grants: SSH session unlock (`profile=ssh`), GitHub write token minting, and any unapproved write/mutation outside pre-approved read-only scopes.

### Canonical Paired-Device Ed25519 Approval Payload

`buttersauce-vaultd` generates and persists a 128-bit random `vault_id` in `vault.sqlite` on `Init` (lazily assigned once for pre-existing DBs), mints a single-use random `challenge_nonce` (128-bit hex, short TTL `<= 60s`, stored strictly in daemon RAM and burned on the first verification attempt — pass or fail), and verifies an Ed25519 signature from a **paired secondary device with a display** (e.g., phone or dedicated companion device) that renders these exact canonical fields to the human before signing:

```json
{
  "action": "vault_export | vault_restore | approver_pair | approver_remove | import | import_ssh | rm | run_session | ssh_session | github_mint | host_grant | write_op | policy_change",
  "branch": "main",
  "challenge_nonce": "<32-char lowercase hex>",
  "expires_at": 1798488060,
  "host": "api.github.com",
  "issued_at": 1798488000,
  "key_id": "<16-char lowercase hex SHA-256 prefix of pubkey>",
  "method": "POST",
  "path_or_ref": "refs/heads/main",
  "payload_sha256": "<64-char lowercase hex>",
  "repo": "my-org/allowed-repo",
  "requester_uid": 1000,
  "session_id": "<optional session UUID; omitted when absent>",
  "vault_id": "<32-char lowercase hex>",
  "version": 1
}
```

- **Canonical signing bytes:** constructed strictly inside `buttersauce-vaultd` from its stored pending challenge record — domain prefix `"bsv-approval-v1\n"` followed by deterministic sorted-key UTF-8 JSON with no insignificant whitespace (`session_id` omitted when `None`).
- **Enrollment bootstrap rule:**
  - When **0 approvers** are enrolled, `ApproverPair` (`bsv approver pair`) requires valid verification of the **current `vault_passphrase`** against `vault.sqlite`.
  - When **`>= 1` approver** is already enrolled (in `_bsvault`-owned `approvers.sqlite` or `root`-owned `/etc/buttersauce-vault/approvers.toml`), pairing an additional approver (`ApproverPair`) or removing a mutable approver (`ApproverRemove`) requires a valid Ed25519 approval challenge signed by an already-enrolled key. Read-only approvers in `/etc/buttersauce-vault/approvers.toml` cannot be removed via IPC.
- **Lost-device recovery procedure:** Recovery from losing all paired approvers is **never** performed silently over same-UID IPC. A local **`root` administrator** must stop `buttersauce-vaultd`, inspect/backup `/var/lib/buttersauce-vault/approvers.sqlite` (and `/etc/buttersauce-vault/approvers.toml` if configured), remove or reset the approver database on disk, restart `buttersauce-vaultd`, and re-enroll a new device using the vault passphrase.
- **Role of screenless FIDO2 keys:** A screenless CTAP2/FIDO2 security key proves **physical presence (`UP`) / user verification (`UV`)**, *not* what operation, host, or repository is being authorized (a compromised dev UID can submit a malicious scope to a screenless key and trick the user into touching it). Reserve screenless FIDO2 strictly for **vault unlock** or **optional step-up physical presence**, never as a substitute for a display-backed transaction approval.

### GitHub Write Scoping, `/graphql` Policy & `SSH_AUTH_SOCK` Limits

- **GitHub App mode (preferred Path B path, Slice 3a):** Use HTTPS + short-lived, **single-repository GitHub App installation tokens** minted by `buttersauce-vaultd` via `POST /app/installations/{installation_id}/access_tokens` with explicit `repositories` and least-privilege `permissions` (write/admin mints require a paired-device `github_mint` approval when an approver is enrolled). Tokens are variable-length opaque `ghs_` strings (~520+ chars; verified safe up to >=2048 chars in `r7_long_ghs_token_length_safety`), cached in daemon RAM per session, refreshed before expiry, and swapped only for the approved repo on REST and HTTPS `git-receive-pack` (closing **R1a/R1b**).
- **`/graphql` policy (PAT vs. GitHub App mode):**
  - **PAT mode (`Profile::Github` without `--github-app`):** `/graphql` stays **blocked** (no GraphQL parser in v1). Documented limitation: many `gh` CLI commands (`gh pr create/view/list/checks/merge`, `gh issue list`, `gh repo view`) send `POST /graphql` and will fail under PAT mode.
  - **GitHub App mode (`--github-app <name>`):** `POST /graphql` on `api.github.com` is **allowed** (`GET /graphql` and non-`api.github.com` hosts remain blocked), relying on GitHub's single-repo `ghs_` installation token to enforce repo and permission scope across both REST and GraphQL.
  - **Pre-release live verification gate:** Local mock tests cannot prove GitHub's server-side GraphQL scope enforcement. Before release, run a live check with a real GitHub App and two throwaway repositories confirming that GraphQL mutations against the second repository fail.
- **Standard `SSH_AUTH_SOCK` agent signing limits:** The OpenSSH agent signing protocol (`SSH2_AGENTC_SIGN_REQUEST`) transmits only the SSH userauth session hash (or an opaque `SSHSIG` blob) — it carries **no repository path, branch, or `git-receive-pack` command metadata**. Even with Slice 2 paired-device approval on `ssh_session` start and `session-bind@openssh.com` enforcement, standard `ssh-agent.sock` signing remains **host/session-scoped rather than repo/commit-scoped**. Strict org deployments can set `forbid_github_ssh = true` in `OrgPolicy` to force all GitHub writes through repo-scoped HTTPS App tokens while keeping SSH available for non-GitHub hosts.

### Org Policy Custody

- In packaged deployments, `/etc/buttersauce-vault/org-pubkey` and `/etc/buttersauce-vault/org-policy.bsvpolicy` are **`root`-owned and read-only (`0644`)**, outside both developer UID (`bsv-users`) and `_bsvault` write paths. Monotonic `policy_seq` state lives inside `_bsvault`-owned `0600` storage so neither developer processes nor rollback files can downgrade an active policy.

---

## 3. Host Trust Boundaries & Test Harness Notes

Unix UID separation (`developer` UID vs `_bsvault` system UID) **does not** defend against:
- **Passwordless `sudo`** or other privilege escalation from the developer account to `root` or `_bsvault`.
- **`docker` group membership** (host-root equivalent).
- **Compromised `root` or compromised `_bsvault`** daemon binary/memory.
- **Same-UID `ptrace` / memory reads on interactive CLI processes** (`bsv` during passphrase entry or before Bubblewrap spawn) when `kernel.yama.ptrace_scope = 0` or same-UID malware wraps shell aliases/TTY. Moving high-impact intent approval to a paired display device limits what a compromised same-UID process can authorize even when the vault is unlocked.
- **Desktop companion passphrase boundary (`apps/bsv-desktop`):** Stored vault secrets, tokens, private keys, phantoms, and SIEM secrets never enter WebView or IPC responses. User-entered passphrases (`unlock`, `export_backup`, manual secret import) traverse local Tauri IPC one-way from the WebView form to Rust, where JS clears the DOM inputs immediately and Rust wraps values in `zeroize::Zeroizing` before sending them over `vaultd.sock`.
- **Single-vault-per-host boundary (`bsv-users`):** `buttersauce-vaultd` currently hosts one shared `vault.sqlite` and one in-memory `UnlockState` for all UIDs in `bsv-users`. While session sockets (`proxy.sock`, `ssh-agent.sock`, `ssh-tunnel.sock`), `RunSubscribe`/`RunKill`/`RunEnd`, and paired-device challenges are bound to `owner_uid` — and `Rm`, `VaultExport`, `VaultRestore`, and overwriting `Import`/`ImportSsh` require the current `vault_passphrase` (plus paired-device approval when enrolled) — another `bsv-users` member on a shared host can still call `List` or start sessions using the shared unlocked vault. **v1.0 supports one human developer per host**; shared multi-developer hosts require future per-UID vault partitioning.
- **Additional honest limits:**
  - `.env` masking (`bsv-sandbox`) hides untracked working-tree `.env*` files (failing closed if scan depth > 16 or entries > 50,000), but cannot hide secrets already committed to `.git/objects/` (`git show HEAD:.env`) or nested inside skipped build directories (`target`, `node_modules`, `dist`, `build`, `.venv`, `venv`, `.git`).
  - `StreamScrubber` catches raw, URL-encoded, and 3-alignment standard/URL-safe Base64 interior reflections across chunk/SSE splits (leaving at most 1–2 mixed boundary bytes on shifted Base64); arbitrary custom encodings (hex, JSON `\uXXXX` escapes, multi-part substring exfiltration) remain outside literal scrubbing.
  - SIEM delivery is bounded and best-effort; malformed `siem.toml` configs and delivery errors now surface loudly in `bsv status`, `bsv status --json`, and the desktop sidebar without leaking webhook secrets.

**Workspace test requirements:**
- Integration tests in `crates/bsv/tests/` spawn the sibling `target/debug/buttersauce-vaultd` binary via `locate_sibling_bin`, which `cargo test --workspace` does not automatically rebuild when `bsv-core` changes. Always build the daemon first (with `--features bsv-core/dev-issuer,bsv-core/test-hooks` when fixtures inject test licenses, mock origins, or test SSH loopback):
  ```bash
  cargo build -p buttersauce-vaultd -p bsv --features bsv-core/dev-issuer,bsv-core/test-hooks
  cargo test --workspace -- --test-threads=1
  ```
- `--test-threads=1` is mandatory because integration fixtures mutate process-wide `BSV_HOME`, `BSV_RUNTIME_DIR`, and `BSV_ETC_DIR` environment variables.

---

## 4. Implementation Status (Slices 1–3b + Desktop Sweep B)

1. **Slice 1 & 1b (Landed — Proxy, Sandbox & Session Hardening):**
   - Percent-decoding path normalization, PAT `/graphql` block, strict `Host:` == `CONNECT`, `Content-Length`/`Transfer-Encoding` smuggling rejection, `StreamScrubber` chunked/SSE + URL-encoded + 3-alignment Base64 interior scrubbing, `$CARGO_HOME`/`.env` sandbox hardening, `session_dir` `0750`, SSH `allowed_hosts` + `session-bind@openssh.com`, and `test-hooks` feature gating.
2. **Slice 2 (Landed — Paired-Device Approval Registry & Single-Use Challenge Verifier):**
   - `_bsvault`-owned `approvers.sqlite` + optional `root`-owned read-only `/etc/buttersauce-vault/approvers.toml`, in-memory single-use `bsv-approval-v1\n` challenges (`ttl <= 60s`), same-UID self-approval disabled, wired into `ApprovalDecide`, `VaultExport`, `VaultRestore`, `Import`, `ImportSsh`, `ImportGithubApp`, `Rm`, `ApproverPair`/`Remove`, and `RunStart` (`ssh_session`, write/admin `github_mint`).
3. **Slice 3a (Landed — GitHub App Installation Tokens & Audit Checkpointing):**
   - PKCS#1/PKCS#8 RSA key import (`ring` RS256 JWT + `tokio-rustls`), short-lived single-repo `ghs_` token minting & refresh, proxy repo-path enforcement, GitHub App `POST /graphql` allowance on `api.github.com`, `forbid_github_ssh = true` org policy, external audit chain-head checkpointing (`AuditCheckpoint` + SIEM webhook/syslog/file), and loud SIEM config/delivery error surfacing.
4. **Slice 3b (Landed Behind Non-Default `broker` Feature):**
   - Standalone `bsv broker` mode (`crates/bsv/src/broker.rs`, `docs/BROKER_INTEGRATION.md`) is gated behind non-default Cargo feature `broker` so the v1.0 release `.deb` stays focused on `bsv run` with `bubblewrap >= 0.12.0`.
5. **Desktop Sweep B (Landed in `apps/bsv-desktop/`):**
   - Replaced unsigned Approve with canonical challenge display, copyable bundle, and `key_id` + Ed25519 `signature` submission; wired `vault_passphrase` + paired-device `approval_grant` into `export_backup`; added loud SIEM error display in sidebar status; added end-to-end Rust + JS tests.


# Buttersauce Vault Desktop (`buttersauce-vault-desktop`) 1.1.0

An optional, zero-bundler Tauri 2 companion for Linux desktops that gives you visual visibility and control over your local `buttersauce-vaultd` daemon — without turning the vault into a web dashboard or pulling GUI libraries into the headless server package.

Connects exclusively to `/run/buttersauce-vault/vaultd.sock` (`BSV_SOCKET` overrides for development/tests). Never opens `vault.sqlite` or `audit.sqlite`. Zero browser storage. Zero external network requests. Requires `buttersauce-vaultd` 1.1.0.

---

## Views & Capabilities

- **Vault:** Search and filter secret metadata (`All`, `SSH`, `API`). Inspect the hosts each API credential is bound to, SSH hosts and fingerprints, and GitHub App repositories and permissions. Import API credentials one-way or delete secrets with passphrase verification.
- **Profiles:** Inspect every profile the daemon reports (`github`, `llm`, `pkg`, `ssh` today) and active signed organization policy constraints. Profiles added by a later daemon appear automatically.
- **Live Ledger:** Filter audit events, verify the SHA-256 hash chain, copy the audit public key, export Pro/Team signed audit directories, and export or restore **Core/Free** encrypted vault backups.
- **Tripwire & Approvals:** Run the offline `bsv drill`, review live security activity, and approve or deny sessions queued by `bsv run --require-approval`.
- **System Status & Themes:** Live license, org policy, Bubblewrap `>= 0.12.0` floor, loud sanitized SIEM health (`Config error` / `Degraded`), and `Obsidian`, `Light`, and `High contrast` themes (in-memory only).

Errors from the daemon are shown as `CODE: message`, the same form the CLI prints, for example `WEAK_PASSPHRASE: passphrase must be at least 12 characters` or `RATE_LIMITED: too many failed passphrase attempts; retry in 30s`.

---

## WebView & IPC Secret Boundary

- **Stored vault material never enters WebView or IPC responses:** stored secrets, real tokens, private keys, wrapped DEKs, and SIEM webhook HMAC secrets are never returned by `buttersauce-vaultd` to the desktop. Phantom tokens exist only inside a session; the desktop neither requests nor displays them.
- **Transient user-entered inputs are one-way:** passphrases and imported secret values travel one-way over local Tauri IPC to Rust. JS clears the inputs before any `await`, and Rust wraps the values in `zeroize::Zeroizing` before sending them over `vaultd.sock` (`0660`, `SO_PEERCRED`). No secrets or passphrases are written to browser storage, cookies, or logs.
- **Secrets waiting for approval stay in Rust:** while a gated action waits for a signature, the request is held only in the Rust process. It is erased after the signed retry, on cancel, when the challenge expires (60 seconds at most), and when the vault locks.

---

## Importing Credentials

The import form accepts the kinds `github`, `openai`, `anthropic`, `gemini` and `openrouter`. Names are 1–64 letters, digits, `.`, `_` or `-`. Values are at least 12 printable ASCII characters without spaces. Entering the name of an existing secret asks for the vault passphrase so it can be replaced. Use `bsv import ssh` and `bsv import-github-app` for SSH keys and GitHub Apps.

---

## Approvals

Once an approver is paired, importing, deleting, exporting a backup and restoring a backup all need a signature. The desktop sends the request, and when the daemon answers `APPROVAL_REQUIRED` it opens an approval panel:

1. Review what is being approved. The panel lists every field the signature covers: action, host, repository, branch, method, path or ref, payload SHA-256, requester UID, expiry, issue time, vault ID, challenge nonce, and session ID when present. The fields are decoded from the same challenge that `bsv-approver` signs.
2. Copy the `bsv-approver sign <encoded>` command and run it on the device that holds your approver key.
3. Paste the `bsvs1.<challenge_id>.<key_id>.<signature>` line it prints. Rust then retries the identical request with `approval: {challenge_id, key_id, signature}` attached.

A malformed signature, or one for a different request, is refused locally and the request keeps waiting. The daemon accepts only one attempt per challenge, so a signature it rejects ends the request and you start again. One gated action can wait at a time.

**Queued sessions** (`bsv run --require-approval`) appear under Tripwire & Approvals with the same fields and command. Paste the `bsvs1.…` line to allow the session, or open the raw input to enter a key ID and 128-hex signature. **Deny** needs no signature. Same-user approval is disabled, requests expire closed, and approvals never override tripwire kills.

---

## Backups

Backup export and restore stay **Core/Free on all license tiers, including Free and expired licenses**. Both require the current vault passphrase.

- New passphrases must be at least 12 characters. Older, shorter passphrases still unlock existing vaults and backups.
- Restore reads the backup file in Rust, so its contents never pass through the WebView. If the vault already holds secrets, tick **Overwrite existing secrets**.

---

## Signed Audit Export

With a Pro or Team license, **Export signed audit** streams the ledger through `AuditExportBegin` and `AuditExportPage` into a new directory:

```
buttersauce-audit-<timestamp>/   (0700)
├── manifest.json                (0600)
├── segments.index
└── segment-000001.jsonl …
```

The files are byte-identical to those written by `bsv audit export`. Before the directory is put in place, the desktop checks the Ed25519 signature against the vault's audit key, every segment hash, the index hash and the full hash chain. A failed export leaves nothing behind.

The ledger view shows the audit public key (`AuditPubkey`, available on every tier). Verify an export anywhere with:

```bash
bsv audit --verify DIR --pubkey HEX
```

---

## Usability

- **Keyboard & accessibility:** `Skip to content` link, `Escape` closes drawers and forms (restoring focus to the triggering control) or cancels a pending approval, `Enter` opens secret details and moves focus cleanly into the drawer, and live status regions announce verification/copy outcomes.
- **Offline Preview Mode:** Opening `ui/index.html` outside Tauri displays sample data with a clear amber `Preview` indicator and disables all daemon actions and sensitive inputs.

---

## Redaction & Legacy Ledger Rules

Ledger rows show the five fields the daemon releases to the desktop: `host`, `method`, `profile`, `reason` and `path`. Known hosts and path segments are shown; other hosts appear as `[redacted]` and other path segments as `*`. Query strings are always removed. Reflected secrets now appear as a denial with reason `reflected-secret`.

Metadata matching a known secret is redacted and managed via the CLI. Organization IDs and custom constraints are redacted while locked. Older audit rows are listed as `Legacy event` with their details withheld, and they block signed export (their hash chain remains verifiable).

---

## Build & Test Locally

Build the workspace `buttersauce-vaultd`, `bsv` and `bsv-approver` binaries first (used by the integration tests), then run the frontend, design-system guard, and Rust tests:

```bash
cargo build -p buttersauce-vaultd -p bsv --offline
npm run build --prefix apps/bsv-desktop
npm test --prefix apps/bsv-desktop
npm run check:design --prefix apps/bsv-desktop
cargo test --manifest-path apps/bsv-desktop/src-tauri/Cargo.toml --offline
```

Build and package a matching release `.deb` (builds the release binary with local paths remapped; requires `dpkg-shlibdeps`; refuses to overwrite an existing `.deb`):

```bash
apps/bsv-desktop/packaging/build-deb.sh
```

Native tray, desktop notifications, and file-dialog flows require a live graphical Linux session with `bubblewrap >= 0.12.0`.

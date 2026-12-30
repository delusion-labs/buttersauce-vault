# Buttersauce Vault Desktop (`buttersauce-vault-desktop`)

An optional, zero-bundler Tauri 2 companion for Linux desktops that gives you visual visibility and control over your local `buttersauce-vaultd` daemon — without turning the vault into a web dashboard or pulling GUI libraries into the headless server package.

Connects exclusively to `/run/buttersauce-vault/vaultd.sock` (`BSV_SOCKET` overrides for development/tests). Never opens `vault.sqlite` or `audit.sqlite`. Zero browser storage. Zero external network requests.

---

## Views & Capabilities

- **Vault:** Search and filter secret metadata (`All`, `SSH`, `API`), inspect allowed scopes and SSH fingerprints, import API tokens one-way, or delete secrets with passphrase verification (and paired Ed25519 approval when enrolled).
- **Profiles:** Inspect built-in daemon profiles (`github`, `llm`, `pkg`, `ssh`) and active signed organization policy constraints.
- **Live Ledger:** Filter redacted audit decisions (`Tripwire`, `Denied`, `Injected`, `Scrubbed`), verify the SHA-256 hash chain, export Pro/Team signed compliance bundles, and export **Core/Free** encrypted vault backups.
- **Tripwire & Approvals:** Run the offline `bsv drill`, review live security activity, and approve or deny opt-in `bsv run --require-approval` sessions using independent Ed25519 verification.
- **System Status & Themes:** Live license, org policy, Bubblewrap `>= 0.12.0` floor, loud sanitized SIEM health (`Config error` / `Degraded`), and `Obsidian`, `Light`, and `High contrast` themes (in-memory only).

---

## WebView & IPC Secret Boundary

- **Stored vault material never enters WebView or IPC responses:** stored secrets, real tokens, private keys, phantom tokens, wrapped DEKs, and SIEM webhook HMAC secrets are never returned by `buttersauce-vaultd` to the desktop.
- **Transient user-entered inputs are one-way:** passphrases entered for unlock, `export_backup`, `remove_secret`, and manual secret import values travel one-way over local Tauri IPC to Rust, where JS clears DOM inputs immediately before any `await` and Rust wraps values in `zeroize::Zeroizing` before sending them over `vaultd.sock` (`0660`, `SO_PEERCRED`). No secrets or passphrases are written to browser storage, cookies, or logs.

---

## Paired-Device Approvals, Backups & Secret Deletion

- **Opt-in session approvals (`bsv run --require-approval`):** Same-user auto-approval is disabled in both the desktop client and daemon. Pending requests display every bound scope field (`Action`, `Command`, `Allowed hosts`, `Repository`, `Scope reference`, `Requester UID`, `Vault ID`, `Challenge nonce`, full `Intent SHA-256`, live TTL countdown). Copy the canonical `bsv-approval-v1` challenge, verify and sign it with your paired Ed25519 key, and paste the key ID and 128-hex signature to allow — or click **Deny** locally. Approvals expire closed and never override tripwire kills.
- **Encrypted backups (`export_backup`) & secret deletion (`remove_secret`):** Backup export stays **Core/Free on all license tiers including Free and expired licenses**. Both backup export and deletion require the current vault passphrase; when one or more paired approvers are enrolled, both flows request an action-bound challenge (`vault_export` or `rm`), verify the paired Ed25519 signature via `ApprovalSubmit`, and submit the single-use `approval_grant` to `VaultExport` or `Rm`.
- **Keyboard & accessibility:** `Skip to content` link, `Escape` closes drawers and restores focus to the triggering control, `Enter` opens secret details and moves focus cleanly into the drawer, and live status regions announce verification/copy outcomes.
- **Offline Preview Mode:** Opening `ui/index.html` outside Tauri displays sample data with a clear amber `Preview` indicator and disables all daemon actions and sensitive inputs.

---

## Redaction & Legacy Ledger Rules

Dynamic ledger hosts and paths are redacted in the desktop so request URLs cannot echo credential-bearing strings. Metadata matching a known secret is redacted and managed via the CLI. Organization IDs and custom constraints are redacted while locked. Older pre-schema-v1 audit rows are withheld from listings and block signed compliance export (their hash chain remains verifiable).

---

## Build & Test Locally

Build the workspace `buttersauce-vaultd` and `bsv` binaries first (used by the real-daemon integration tests), then run the frontend, design-system guard, and Rust tests:

```bash
cargo build -p buttersauce-vaultd -p bsv --offline
npm run build --prefix apps/bsv-desktop
npm test --prefix apps/bsv-desktop
npm run check:design --prefix apps/bsv-desktop
cargo test --manifest-path apps/bsv-desktop/src-tauri/Cargo.toml --offline
```

Package a matching release `.deb` (requires `dpkg-shlibdeps`; refuses to overwrite an existing `.deb`):

```bash
cargo build --manifest-path apps/bsv-desktop/src-tauri/Cargo.toml --release --offline
apps/bsv-desktop/packaging/build-deb.sh
```

Native tray, desktop notifications, and file-dialog flows require a live graphical Linux session with `bubblewrap >= 0.12.0`.

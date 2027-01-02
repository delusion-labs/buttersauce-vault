# Install Buttersauce Vault on Linux

Buttersauce Vault ships as two matching Debian packages so servers and headless workstations stay lean:

- **`buttersauce-vault`** — `_bsvault` system user, `buttersauce-vaultd.service`, `bsv` CLI, `bsv-approver`, and an AppArmor `/usr/bin/bwrap` profile fragment (zero GUI dependencies).
- **`buttersauce-vault-desktop`** *(optional)* — native Tauri 2 tray and inspector companion talking only to `/run/buttersauce-vault/vaultd.sock`.

---

## Platform Support & Bubblewrap Floor

**Debian 13 (amd64) is the supported packaged platform.**

**`bubblewrap >= 0.12.0` is mandatory for packaged installs.** Older versions are exposed to `CVE-2026-87766` (mount setup symlink traversal). `buttersauce-vault` refuses to run below `0.12.0` and never silently falls back to unsandboxed execution.

| Distribution | Stock Bubblewrap | Status |
| --- | --- | --- |
| **Debian 13 (trixie) amd64** | `0.12.0` | **Supported** |
| **Ubuntu 22.04** | `< 0.12.0` | **Not supported** |
| **Ubuntu 24.04** | `< 0.12.0` | **Not supported** |
| **Ubuntu 26.04** | `< 0.12.0` | **Not supported** |

A systemd user session is required for packaged `bsv drill` and other user-session workflows. Plain containers and devcontainers without a systemd user session are unsupported.

> **Deployment model (v1.0):** One human developer per host. All members of `bsv-users` share the host's `_bsvault` daemon vault.

---

## 1. Install the Headless Package

```bash
sudo apt-get update
sudo apt-get install ./buttersauce-vault_1.1.1_amd64.deb
```

What the package configures:
- Creates locked system account `_bsvault` and access group `bsv-users` (`sysusers.d`). `_bsvault` is a member of `bsv-users`.
- Installs `/usr/bin/bsv`, `/usr/bin/buttersauce-vaultd`, and `/usr/bin/bsv-approver` (`root`, mode `0755`).
- Enables and starts `buttersauce-vaultd.service` (`ProtectSystem=strict`, `NoNewPrivileges=true`, `LogsDirectory=buttersauce-vault`).
- Creates `/var/lib/buttersauce-vault` (`0700`, `_bsvault:bsv-users`), `/run/buttersauce-vault` (`0750`, `_bsvault:bsv-users`), `/run/buttersauce-vault/vaultd.sock` (`0660`, `_bsvault:bsv-users`), and `/var/log/buttersauce-vault` (`0750`).
- Ships `/usr/share/buttersauce-vault/buttersauce-vault-bwrap` and copies it to `/etc/apparmor.d/` only when the host restricts unprivileged user namespaces and no other profile already attaches to `/usr/bin/bwrap`.
- Installs operator notes at `/usr/share/doc/buttersauce-vault/APPROVALS.md`. See also [`docs/APPROVALS.md`](APPROVALS.md) for paired-device approval with `bsv-approver`.

---

## 2. Grant Your Developer Account Access

Add your user to `bsv-users`, then **log out and back in** (or start a fresh login shell) so group membership applies to `SO_PEERCRED`:

```bash
sudo usermod -aG bsv-users "$USER"
```

Verify the daemon is reachable and Bubblewrap meets the floor:

```bash
bsv status --json
```

*(If `bsv` reports permission denied on `vaultd.sock`, confirm `id -Gn` includes `bsv-users`.)*

---

## 3. Initialize & Verify in 60 Seconds

```bash
bsv init
bsv drill
```

`bsv drill` proves end-to-end that the sandbox holds zero real secret bytes, swaps a decoy phantom through the daemon proxy, and kills the process tree immediately on an exfiltration attempt.

Next, import a single-repo GitHub App (recommended) or API keys:

```bash
bsv import-github-app \
  --name my-repo \
  --app-id <APP_ID> \
  --installation-id <INSTALLATION_ID> \
  --repo <OWNER/REPO> \
  --permissions contents:write,pull_requests:write \
  --key-file ./app.private-key.pem
```

Paired-device approval uses `bsv-approver`. Read [`docs/APPROVALS.md`](APPROVALS.md) before enrolling an approver.

---

## 4. Optional: Install the Desktop Companion

On a graphical Linux desktop session (matching version required):

```bash
sudo apt-get install ./buttersauce-vault-desktop_1.1.1_amd64.deb
```

See [apps/bsv-desktop/README.md](../apps/bsv-desktop/README.md) for desktop workflows and security boundaries.

On Debian 13 GNOME, StatusNotifier/AppIndicator tray icons stay hidden until `gnome-shell-extension-appindicator` is installed and enabled (`sudo apt install gnome-shell-extension-appindicator` and `gnome-extensions enable appindicatorsupport@rgcjonas.gmail.com`). KDE Plasma, Xfce 4.16+, Cinnamon, MATE, and LXQt show the tray without that extra package.

---

## Troubleshooting Git and `gh` in a Session

- **`git push -u` or `git remote add` cannot save config.** `.git/config` is intentionally read-only inside the sandbox. Use `git push origin HEAD`, or add remotes and set upstream tracking on the host before `bsv run`.
- **`gh pr create` fails with HTTP 403 on `/graphql`.** PAT mode intentionally blocks `/graphql`. Run the session in GitHub App mode with `--github-app NAME`.

---

## Troubleshooting AppArmor

If `bwrap` fails with `No permissions to create a new namespace` or `Can't read /proc/sys/kernel/overflowuid: Permission denied`, check whether the packaged profile was installed:

```bash
ls /etc/apparmor.d/buttersauce-vault-bwrap
sudo apparmor_parser -r /etc/apparmor.d/buttersauce-vault-bwrap
```

The package copies that profile only when AppArmor restricts unprivileged user namespaces and no other `/etc/apparmor.d` profile already attaches to `/usr/bin/bwrap`. See [packaging/apparmor/README.md](../packaging/apparmor/README.md) for details.

---

## Upgrade & Uninstall

Install the newer packages over the old ones with `sudo apt install ./buttersauce-vault_1.1.1_amd64.deb` (add the matching desktop package if you use it). Credentials, backups, the audit chain, approvers and licenses carry over.

Changes to expect when upgrading from 1.0.0:

- With an approver paired, every session needs approval. See [APPROVALS.md](APPROVALS.md).
- Org policy, SIEM settings and pinned approvers in `/etc/buttersauce-vault` take effect. Version 1.0.0 ignored them, so check that any enrolled policy is still valid.
- Rotate any SIEM webhook secret enrolled under 1.0.0. That release left `siem.toml` readable by every `bsv-users` member.
- Credentials of unrecognized kinds, such as unrelated `.env` entries, stay stored but are no longer used. Remove them with `bsv rm`.
- `bsv audit export` writes a directory. Bundles exported by 1.0.0 still verify.

```bash
# Remove binaries & unload AppArmor profile (preserves /var/lib/buttersauce-vault)
sudo apt-get remove buttersauce-vault

# Full purge (deletes /var/lib/buttersauce-vault, /etc/buttersauce-vault,
# /var/log/buttersauce-vault, and runtime sockets)
sudo apt-get purge buttersauce-vault
```

Always export an encrypted backup before purging (`bsv vault export --out vault-backup.json` — free on all license tiers).

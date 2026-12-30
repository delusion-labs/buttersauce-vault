# Install Buttersauce Vault on Linux

Buttersauce Vault ships as two matching Debian packages so servers and headless workstations stay lean:

- **`buttersauce-vault`** — `_bsvault` system user, `buttersauce-vaultd.service`, `bsv` CLI, AppArmor `/usr/bin/bwrap` profile (zero GUI dependencies).
- **`buttersauce-vault-desktop`** *(optional)* — native Tauri 2 tray and inspector companion talking only to `/run/buttersauce-vault/vaultd.sock`.

---

## Platform Support & Bubblewrap Floor

**`bubblewrap >= 0.12.0` is mandatory for packaged installs.** Older versions are exposed to `CVE-2026-87766` (mount setup symlink traversal). `buttersauce-vault` refuses to run below `0.12.0` and never silently falls back to unsandboxed execution.

| Distribution | Stock Bubblewrap | Status |
| --- | --- | --- |
| **Debian 13 (trixie)** | `0.12.0` | **Supported out of the box** |
| **Ubuntu 24.04 LTS** | `0.9.0` | Install Bubblewrap `>= 0.12.0` first |
| **Ubuntu 22.04 / Pop!_OS 22.04** | `0.6.1` | Install Bubblewrap `>= 0.12.0` first |

> **Deployment model (v1.0):** One human developer per host. All members of `bsv-users` share the host's `_bsvault` daemon vault.

---

## 1. Install the Headless Package

```bash
sudo apt-get update
sudo apt-get install ./buttersauce-vault_1.0.0_amd64.deb
```

What the package configures:
- Creates locked system account `_bsvault` and access group `bsv-users` (`sysusers.d`).
- Installs `/usr/bin/bsv` and `/usr/bin/buttersauce-vaultd`.
- Enables and starts `buttersauce-vaultd.service` (`ProtectSystem=strict`, `NoNewPrivileges=true`).
- Creates `/var/lib/buttersauce-vault` (`0700`, `_bsvault:_bsvault`) and `/run/buttersauce-vault/vaultd.sock` (`0660`, `_bsvault:bsv-users`).
- Loads `/etc/apparmor.d/buttersauce-vault-bwrap` (unconfined userns profile so AppArmor 4.x does not block `bwrap`).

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

---

## 4. Optional: Install the Desktop Companion

On a graphical Linux desktop session (matching version required):

```bash
sudo apt-get install ./buttersauce-vault-desktop_1.0.0_amd64.deb
```

See [apps/bsv-desktop/README.md](../apps/bsv-desktop/README.md) for desktop workflows and security boundaries.

---

## Troubleshooting AppArmor

If `bwrap` fails with `No permissions to create a new namespace` or `Can't read /proc/sys/kernel/overflowuid: Permission denied`, reload the packaged profile:

```bash
sudo apparmor_parser -r /etc/apparmor.d/buttersauce-vault-bwrap
```

See [packaging/apparmor/README.md](../packaging/apparmor/README.md) for details.

---

## Upgrade & Uninstall

```bash
# Remove binaries & unload AppArmor profile (preserves /var/lib/buttersauce-vault)
sudo apt-get remove buttersauce-vault

# Full purge (deletes /var/lib/buttersauce-vault and runtime sockets)
sudo apt-get purge buttersauce-vault
```

Always export an encrypted backup before purging (`bsv vault export --out vault-backup.json` — free on all license tiers).

# Enterprise & Team Deployment Guide

Buttersauce Vault brings centralized policy enforcement, tamper-evident compliance exports, and SIEM alerting to Linux developer workstations — **with zero SaaS backend, zero hosted secret custody, and zero per-request phone-home.**

> **v1.0 Host Boundary:** Deploy **one human developer per workstation**. All local members of `bsv-users` share the host's `_bsvault` daemon vault (`docs/AUTHZ_MODEL.md`).

---

## 1. Architecture Overview

| Component | Path on Workstation | Owner & Mode | Custody |
| --- | --- | --- | --- |
| Encrypted vault & audit DB | `/var/lib/buttersauce-vault/` | `_bsvault:_bsvault` (`0700` / `0600`) | Unreadable by developer UID |
| Daemon IPC socket | `/run/buttersauce-vault/vaultd.sock` | `_bsvault:bsv-users` (`0660`) | `SO_PEERCRED`-enforced |
| Org policy & verifying key | `/etc/buttersauce-vault/org-policy.bsvpolicy`, `org-pubkey` | `root:root` (`0644`) | Read-only to both dev & `_bsvault` |
| Read-only paired approvers *(optional)* | `/etc/buttersauce-vault/approvers.toml` | `root:root` (`0644`) | Cannot be removed via IPC |
| SIEM & checkpoint sink *(optional)* | `/etc/buttersauce-vault/siem.toml` | `root:_bsvault` (`0640`) | Protects `webhook_hmac_secret` |
| Extra corporate CA *(optional)* | `/etc/buttersauce-vault/extra-ca.pem` | `root:root` (`0644`) | Refused if non-root or writable |

---

## 2. Generate & Sign an Organization Policy Pack

On an admin workstation (keep the signing private key offline or in your HSM/secret manager):

```bash
# 1. Generate an Ed25519 org policy signing keypair
bsv policy keygen --out-dir ./org-keys

# 2. Write a policy TOML (increment `policy_seq` on every revision to prevent local rollback)
cat > org-policy.toml <<'EOF'
org_id = "acme-eng"
policy_seq = 1
max_session_ttl_secs = 900
forbid_github_ssh = true
allowed_hosts = ["api.github.com", "github.com", "api.openai.com", "registry.npmjs.org"]
denied_path_prefixes = ["/user/keys", "/admin"]
EOF

# 3. Sign and verify offline
bsv policy sign --input org-policy.toml --key ./org-keys/org-privkey --out org-policy.bsvpolicy
bsv policy verify org-policy.bsvpolicy --pubkey ./org-keys/org-pubkey
```

- **Anti-downgrade:** `buttersauce-vaultd` persists the highest accepted `policy_seq` inside `_bsvault`-owned `0600` storage and rejects any older or forged policy file.
- **GitHub write hardening:** Setting `forbid_github_ssh = true` forces GitHub writes through single-repo HTTPS GitHub App tokens (`bsv import-github-app`) while keeping SSH available for approved non-GitHub hosts.

---

## 3. Configure SIEM Alerting & External Audit Checkpoints

Create `siem.toml` (`0640`, `root:_bsvault`) to forward tripwires, policy violations, and SHA-256 chain-head checkpoints (`vault_id`, `seq`, `tip_hash`, `ts`):

```toml
webhook_url = "https://siem.internal.example/v1/bsv-events"
webhook_hmac_secret = "<high-entropy-hmac-secret>"
# Optional: syslog_unix = "/dev/log"
# Optional: checkpoint_file = "/var/log/buttersauce-vault/checkpoints.jsonl"
```

- **Delivery guarantees & loud health:** SIEM delivery is bounded and non-blocking (never delays a tripwire process-tree kill). Non-`2xx` webhook responses, timeouts, and malformed `siem.toml` files increment `drop_count` and surface sanitized errors loudly in `bsv status`, `bsv status --json`, and the desktop companion — without ever echoing `webhook_hmac_secret`.
- **Tamper detection:** Compare the external checkpoint tip (`bsv audit checkpoint`) against local `bsv audit --verify` to detect post-hoc local SQLite truncation or replacement.

---

## 4. Non-Interactive Workstation Rollout (Ansible / MDM)

Roll out via the included playbook in [deploy/ansible/](../deploy/ansible/README.md):

```bash
ansible-playbook -i deploy/ansible/inventory.ini deploy/ansible/buttersauce-vault.yml \
  -e bsv_deb_src=/path/to/buttersauce-vault_1.0.0_amd64.deb \
  -e bsv_org_pubkey_src=/secure/org-pubkey \
  -e bsv_policy_src=/secure/org-policy.bsvpolicy \
  -e bsv_license_src=/secure/team.license.json \
  -e bsv_siem_config_src=/secure/siem.toml
```

Or enroll directly on a workstation as `root`:

```bash
sudo bsv enroll \
  --org-pubkey /secure/org-pubkey \
  --policy /secure/org-policy.bsvpolicy \
  --license /secure/team.license.json \
  --siem-config /secure/siem.toml \
  --non-interactive

bsv status --json
```

---

## 5. Offline Licensing & Compliance Exports

- **Pro / Team offline Ed25519 licenses:** Verified completely offline inside `buttersauce-vaultd` against the compile-time `BSV_LICENSE_ISSUER_PUBKEY` (fail-closed on unsigned/tampered keys).
- **Signed compliance bundles:** Export with `bsv audit export --out compliance-bundle.json` and verify offline on any auditor machine with `bsv audit verify-bundle compliance-bundle.json --pubkey <audit-pubkey>`.
- **Zero lock-in on expiry:** An expired license warns and disables new signed compliance exports, while keeping core vault unlock, sandbox runs, `bsv drill`, and **encrypted vault backup/restore (`bsv vault export` / `restore`) permanently free and accessible**.


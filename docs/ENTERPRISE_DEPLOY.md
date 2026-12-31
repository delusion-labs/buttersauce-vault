# Enterprise & Team Deployment Guide

Buttersauce Vault brings centralized policy enforcement, tamper-evident compliance exports, and SIEM alerting to Linux developer workstations — **with zero SaaS backend, zero hosted secret custody, and zero per-request phone-home.**

> **v1.0 Host Boundary:** Deploy **one human developer per workstation**. All local members of `bsv-users` share the host's `_bsvault` daemon vault (`docs/AUTHZ_MODEL.md`).

---

## 1. Architecture Overview

| Component | Path on Workstation | Owner & Mode | Custody |
| --- | --- | --- | --- |
| Encrypted vault & audit DB | `/var/lib/buttersauce-vault/` | `_bsvault:bsv-users` (`0700` directory; vault files `0600`) | Directory is not world-readable; files stay `0600` |
| Daemon IPC socket | `/run/buttersauce-vault/vaultd.sock` | `_bsvault:bsv-users` (`0660`) | `SO_PEERCRED`-enforced |
| Org policy & verifying key | `/etc/buttersauce-vault/org-policy.bsvpolicy`, `org-pubkey` | written `0644` by `bsv enroll` as root (`root:root` after a root enroll) | Read-only to both developer and `_bsvault` |
| Read-only paired approvers *(optional)* | `/etc/buttersauce-vault/approvers.toml` | administrator-installed `root:root` (`0644`) | Cannot be removed via IPC |
| SIEM & checkpoint sink *(optional)* | `/etc/buttersauce-vault/siem.toml` | `0640` `root:_bsvault` | Only root and the daemon can read the webhook URL and HMAC secret |
| Extra corporate CA *(optional)* | `/etc/buttersauce-vault/extra-ca.pem` | `root` owned, not group- or world-writable (`0644` typical) | Refused if non-root or writable |
| Daemon logs | `/var/log/buttersauce-vault/` | created by systemd `LogsDirectory` (`0750`) | Writable by the daemon unit |

`bsv enroll` must run as root on a packaged host so the files land under `/etc/buttersauce-vault`. It writes `org-pubkey` and `org-policy.bsvpolicy` with mode `0644`. On packaged installs it writes `siem.toml` as `0640` `root:_bsvault`, and upgrading the package applies the same ownership to an existing file. v1.0.0 left that file readable by `bsv-users`, so rotate any webhook secret enrolled with that release.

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
bsv policy sign --input org-policy.toml --key ./org-keys/org.ed25519 --out org-policy.bsvpolicy
bsv policy verify org-policy.bsvpolicy --pubkey ./org-keys/org-pubkey
```

`bsv policy sign` sets `issued_at` to the current time when it is omitted and refuses unknown fields. `bsv policy keygen` writes `org.ed25519` (`0600`) and `org-pubkey` (`0644`).

- **Taking effect:** `bsv enroll` activates the policy immediately and ends running sessions when the active policy changes. If the policy expires or becomes invalid, new sessions are refused while vault unlock and backup keep working.
- **Anti-downgrade:** `buttersauce-vaultd` persists the highest accepted `policy_seq` inside `_bsvault`-owned `0600` storage and rejects any older or forged policy file.
- **GitHub write hardening:** Setting `forbid_github_ssh = true` forces GitHub writes through single-repo HTTPS GitHub App tokens (`bsv import-github-app`) while keeping SSH available for approved non-GitHub hosts.

### Administrator-managed approvers

`root` can pin approver keys that users cannot remove. Write `/etc/buttersauce-vault/approvers.toml` (`root:root`, `0644`) using the public key printed by `bsv-approver keygen`:

```toml
[[approver]]
label = "security-team"
pubkey_hex = "<64 hex characters>"
```

---

## 3. Configure SIEM Alerting & External Audit Checkpoints

Create `siem.toml` to forward tripwires, policy violations, and SHA-256 chain-head checkpoints (`vault_id`, `seq`, `tip_hash`, `ts`). After `bsv enroll --siem-config`, the file is `0640` `root:_bsvault`:

```toml
webhook_url = "https://siem.internal.example/v1/bsv-events"
webhook_hmac_secret = "<high-entropy-hmac-secret>"
# Optional: syslog_unix = "/dev/log"
# Optional: checkpoint_file = "/var/log/buttersauce-vault/checkpoints.jsonl"
```

- **Delivery guarantees & loud health:** SIEM delivery is bounded and non-blocking (never delays a tripwire process-tree kill). Non-`2xx` webhook responses, timeouts, and malformed `siem.toml` files increment `drop_count` and surface sanitized errors loudly in `bsv status`, `bsv status --json`, and the desktop companion — without ever echoing `webhook_hmac_secret`.
- **Tamper detection:** Compare the external checkpoint tip (`bsv audit checkpoint`) against local `bsv audit --verify` to detect post-hoc local SQLite truncation or replacement.
- **Core availability:** Organization policy and SIEM sinks work in Core. A Pro or Team license is required only for signed audit export.

---

## 4. Non-Interactive Workstation Rollout (Ansible / MDM)

Roll out via the included playbook in [deploy/ansible/](../deploy/ansible/README.md):

```bash
ansible-playbook -i deploy/ansible/inventory.ini deploy/ansible/buttersauce-vault.yml \
  -e bsv_deb_src=/path/to/buttersauce-vault_1.0.1_amd64.deb \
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

`--license` and `--siem-config` are optional. Omit either flag when that artifact is not part of the rollout.

---

## 5. Offline Licensing & Compliance Exports

- **Pro / Team offline Ed25519 licenses:** Verified completely offline inside `buttersauce-vaultd` against the compile-time `BSV_LICENSE_ISSUER_PUBKEY` (fail-closed on unsigned/tampered keys). Official `.deb` builds embed the production issuer public key.
- **Signed compliance bundles:** Export with `bsv audit export --out compliance-bundle` (optionally `--since` and `--until`), which writes a directory of segments and a signed manifest. Record the signing key with `bsv audit pubkey` and verify offline on any auditor machine with `bsv audit --verify compliance-bundle --pubkey <audit-pubkey>`. This signed export is the license-gated operation.
- **Zero lock-in on expiry:** An expired license warns and disables new signed compliance exports, while keeping core vault unlock, sandbox runs, `bsv drill`, organization policy, SIEM, and **encrypted vault backup/restore (`bsv vault export` / `restore`) permanently free and accessible**.
- **Custom enterprise scope:** Contact `enterprise@buttersauce.dev` for custom deployment scope.

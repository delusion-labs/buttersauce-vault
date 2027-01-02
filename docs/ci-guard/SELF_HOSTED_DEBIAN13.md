# Self-Hosted CI Guard on Debian 13

CI Guard requires self-hosted Debian 13 for the first release target. The
packaged `bubblewrap >= 0.12.0` floor is not optional.

## 1. Install and preflight

```bash
sudo apt-get update
sudo apt-get install -y ./buttersauce-vault_1.1.1_amd64.deb
bsv ci preflight
```

The output must identify different daemon and runner UIDs, socket mode `660`,
Bubblewrap `>= 0.12.0`, and a successful cgroup/PID cleanup probe.

## 2. Import credentials and unlock

Keep the vault passphrase in the runner secret store. It is supplied through
`BSV_PASSPHRASE`, never argv:

```bash
BSV_PASSPHRASE=... bsv init
BSV_PASSPHRASE=... bsv unlock
BSV_IMPORT_VALUE=... BSV_PASSPHRASE=... \
  bsv import key --name gh --yes
```

The agent child receives phantom values only. Production automation should
unlock and import in a private pre-job, then remove the passphrase from the
runner process environment before starting the agent.

## 3. Enroll an external approver

Pair the Ed25519 approver whose private key remains outside the agent process:

```bash
bsv approver pair --label ci-release --pubkey <hex>
```

Record the returned short `key_id`; place that value in the lease.

## 4. Generate and sign a lease

```bash
bsv ci init-policy \
  --preset agent-strict-hooks \
  --out lease.json \
  --repo owner/repository \
  --branch refs/heads/main \
  --job-id "$CI_JOB_ID" \
  --approval-key-id <enrolled-approver-key-id> \
  --agent-config ci-agent.sh \
  --max-duration-secs 900 \
  --max-requests 1000 \
  --max-usd-cents 100 \
  -- ./ci-agent.sh

bsv ci sign-lease \
  --lease lease.json \
  --key-file /secure/device/approver.seed \
  --out signed-lease.json
```

The signer reads the private key only from the file. The signed lease contains
the exact command, agent/config hash, repository, branch, routes, immutable
paths, request limit, duration, budget, expiry, and approval key ID.

## 5. Run and verify

```bash
bsv ci run \
  --lease signed-lease.json \
  --entitlement ci-guard.bsvlic \
  --proof-out bsv-ci.bsvproof \
  -- ./ci-agent.sh

bsv ci verify-proof bsv-ci.bsvproof \
  --pubkey "$(bsv ci pubkey)"
```

## 6. Runner service hardening

- Run the GitHub/GitLab runner as an unprivileged UID in `bsv-users`.
- Do not grant that UID Docker, passwordless arbitrary `sudo`, or direct access
  to `/var/lib/buttersauce-vault`.
- Keep `/var/lib/buttersauce-vault` `_bsvault:0600/0700`.
- Keep `/run/buttersauce-vault/vaultd.sock` mode `0660`.
- Do not disable AppArmor or lower the packaged Bubblewrap dependency.
- Archive `.bsvproof` artifacts, not vault state or imported secret files.

GitHub Actions and GitLab templates are available under [integrations/](../../integrations/).

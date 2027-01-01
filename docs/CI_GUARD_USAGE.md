# Buttersauce CI Guard

CI Guard runs paid unattended jobs on self-hosted Debian 13. It reuses the
packaged `_bsvault` daemon and does not change `bsv run`.

## Prerequisites

- Debian 13 with Bubblewrap `>= 0.12.0`
- the headless `buttersauce-vault` package
- a separate `_bsvault` daemon UID
- an unlocked vault containing the required API credentials
- a signed Team organization entitlement or signed 14-day evaluation entitlement
- an enrolled Ed25519 approver

Run the host gate before every rollout:

```bash
bsv ci preflight
```

The command fails closed if the Bubblewrap floor, daemon UID separation, socket
permissions, cgroup/PID cleanup, or stock namespace/AppArmor probe is not ready.

## External Approval

Create a strict `lease.json` with the schema described in
`CI_GUARD_DESIGN.md`. Security fields have no implicit defaults. Sign it outside
the agent process:

```bash
bsv ci sign-lease \
  --lease lease.json \
  --key-file approver-seed \
  --out signed-lease.json
```

`approver-seed` is read from a file and never accepted on argv. The resulting
`approval.key_id` must match an enrolled approver. If the lease already contains
that enrolled key ID, `sign-lease` preserves it.

## Run

Use an exact argv array. The command below binds the lease to the exact
`python3 agent.py` arguments:

```bash
bsv ci run \
  --lease signed-lease.json \
  --entitlement ci-guard-license.json \
  --proof-out job.bsvproof \
  -- python3 agent.py
```

The daemon refuses the run before spawning if the command hash, agent/config
hash, entitlement, approval, repository target, or current policy does not
match. CI Guard also over-mounts existing `.github/` paths read-only, inspects
Git receive-pack bodies for immutable workflow paths, validates GraphQL
repository targets, binds GitHub CLI `repositoryId` values from leased-repo
lookups, and removes inherited real secret environment values from the child.

`bsv ci run` exit status is not a passthrough of the child status. A successful
job with a clean proof exits `0`. Ordinary nonzero child exit, tripwire kill,
timeout, and other proof-rejected endings exit `2`. The signed proof still
records the real `child_exit_code`. Pre-spawn denials and daemon loss usually
exit `1`.

## Verify Evidence

The public Ed25519 key is available from:

```bash
bsv ci pubkey
```

Recipients verify independently without connecting to the daemon:

```bash
bsv ci verify-proof job.bsvproof \
  --pubkey <hex> \
  --expect-repo owner/repo \
  --expect-policy policy-version \
  --expect-command-sha256 <hex> \
  --expect-lease-sha256 <hex>
```

Proofs contain no prompt, phantom, or real secret bytes. Verification uses
distinct exit codes for malformed JSON, missing/unknown fields, invalid schema,
invalid public key, invalid signature, and expectation mismatch.

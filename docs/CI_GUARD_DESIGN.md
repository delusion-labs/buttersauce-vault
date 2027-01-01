# CI Guard Architecture and ADR

## Decision

Buttersauce CI Guard extends the existing `_bsvault` daemon. It does not create a
second daemon, custody boundary, proxy, or audit implementation. The existing
`bsv run`, Vault licenses, and single-user v1.0.0 behavior remain unchanged.

The CI entry point will be explicit and entitlement-gated. CI jobs call one CI
Guard command; the daemon validates a lease, holds real credentials, starts the
brokered session, and emits signed evidence. The agent process receives phantom
credentials and never reads the vault.

## Reused Trust Engine

CI Guard reuses:

- `_bsvault` as the separate-UID custody boundary
- Bubblewrap for local command confinement when the packaged runtime floor is
  met
- the daemon-held proxy and credential substitution path
- tripwire detection and CLI-controlled PID-tree termination
- `ApprovalPayload` canonicalization and external Ed25519 signing
- the SHA-256 hash-chained local audit ledger

The CI path must fail closed on daemon loss, unsupported Bubblewrap, lease drift,
budget exhaustion, or sandbox failure. It must never fall back to launching an
unsandboxed child.

The first release target is self-hosted Debian 13 with Bubblewrap `>= 0.12.0`.
GitHub-hosted Ubuntu support is pending proof on an image with a non-reverted
fix for `CVE-2026-87766`; CI Guard does not lower the package floor or install
an AppArmor workaround that weakens isolation.

## Core Schemas

### Ephemeral Job Lease

```json
{
  "version": 1,
  "lease_id": "uuid",
  "repo": "owner/repository",
  "branch": "refs/heads/name",
  "job_id": "ci-job-id",
  "command_sha256": "hex-sha256",
  "agent_config_sha256": "hex-sha256",
  "allowed_hosts": ["api.example.invalid"],
  "allowed_methods_paths": [
    {"method": "GET", "path": "/v1/resource"}
  ],
  "workflow_write_deny": true,
  "max_duration_secs": 900,
  "max_requests": 1000,
  "max_usd_cents": 500,
  "issued_at": 0,
  "expires_at": 0
}
```

Required lease revocation triggers are:

- expiry or duration exhaustion
- request or budget limit exhaustion
- tripwire
- command or agent-configuration hash change
- policy version change
- daemon connection loss
- explicit operator or approval revocation

The verifier rejects unknown versions, malformed hashes, expired leases,
contradictory repository policy, zero or unbounded limits, and any widening of a
locked organization policy.

### Exact-Action Approval

An approval is signed outside the agent process. Its canonical payload binds the
lease and intended operation, including action, repository, branch, command and
agent hashes, hosts, method/path or ref, policy version, requester identity,
nonce, issue time, and expiry.

The grant is single-use and valid only for the original lease. Any changed bound
parameter, payload hash, repository state target, or expiry invalidates it.

### Signed Execution Receipt

CI Guard emits a `.bsvproof` document signed by an isolated `_bsvault` Ed25519
key. Verification is offline and uses an explicitly supplied public key.

The unsigned receipt records:

- schema and policy versions
- lease and job identifiers
- grants and denials
- touched hosts, methods, and sanitized paths
- changed file path set and workflow-tamper flags
- repository before/after state hashes
- command and agent-configuration hashes
- exit code
- tripwire, expiry, request-limit, and budget status
- kill latency in exact microseconds and ceiling milliseconds

Raw secrets, phantom tokens, prompts, request bodies, and response bodies are
excluded by default. File metadata must be allowlisted before serialization.

## Enforcement Threat Model

Ordinary outbound-domain allowlists do not address all of the following:

- exfiltration of a phantom credential to an otherwise permitted domain
- cross-repository reads or writes through REST, Git HTTP, GraphQL, or SSH
- modification of `.github/workflows/**` to persist a future action
- raw, URL-encoded, Base64, fragmented, log, or PR-comment secret reflection
- command or agent-configuration hash drift during an active lease
- loop, request-count, duration, or monetary-budget overrun

CI Guard therefore combines destination policy with credential leases, content
scrubbing, repository state checks, hash-bound execution, and process-tree
termination.

For CI sessions, a detected real-secret reflection in response headers, bodies,
or SSE-fragmented data is not merely redacted. The daemon suppresses the response
and revokes the lease with `secret-reflection` before the child can receive it.
Budgeted provider routes require metering from a recognized response header or
JSON body field; a missing value revokes the lease as `budget-meter-missing`.

## License Boundary

CI Guard modules are designed behind an explicit feature and entitlement
boundary in this repository. The v1.0.0 `LICENSE` remains unchanged:
Buttersauce source is currently available under the user's choice of MIT or
Apache-2.0, and commercial rights are enforced today by the separate offline
license mechanism.

This ADR does not relicense existing files, add a proprietary source archive, or
change v1.0.0 rights. Before CI Guard release, the project must record whether
the added modules use the same license or a separately stated commercial license
and must test that the chosen boundary does not contradict the checked-in
license, packaging, notices, or entitlement behavior.

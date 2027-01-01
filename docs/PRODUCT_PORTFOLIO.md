# Product Portfolio

## Products

### Buttersauce Vault

Buttersauce Vault v1.0.0 is the shipped local-custody product. It keeps:

- **Free Core:** local single-user custody, phantom credentials, per-session
  host and path rules, basic tripwire and PID-tree termination, the desktop
  companion, a local ledger, and the individual paired-device use shipped in
  v1.0.0.
- **Pro ($99/year):** the existing offline signed audit export capability.

Core security controls remain available to establish trust in the local vault.
Launch pricing and rights for v1.0.0 remain governed by `LICENSE-NOTES.md`.

### Buttersauce CI Guard

Buttersauce CI Guard is the next paid product for unattended agents in private
repositories and self-hosted organization runners. It includes a 14-day
evaluation and does not change the shipped Vault tiers.

Exact-action approvals, secretless job leases and budgets, and signed execution
receipts are CI Guard capabilities and commercial tiers. They are not separate
products:

- **Control:** exact-action approval binding and job lease enforcement.
- **Evidence:** portable signed execution receipts and retention.

## Free and Paid Boundary

Free Vault capabilities:

- Local custody
- Personal sandboxing
- Basic host and path scoping
- Basic tripwire and process termination
- Local audit
- Individual paired-device usage already shipped

Paid CI Guard capabilities:

- Unattended CI operation
- Private repository and self-hosted organization runner support
- Organization-managed policy
- Job, command, and agent-configuration-hash-bound leases
- `.github/workflows/**` immutability
- Cross-repository write enforcement
- Team approval controls
- Fleet duration and spend limits
- Retained, portable signed execution evidence

## Distribution Gate

CI Guard targets **self-hosted Debian 13 first**. GitHub-hosted support remains
explicitly pending until the target image provides a non-reverted Bubblewrap
`>= 0.12.0` fix for `CVE-2026-87766` and the complete runner gate passes without
weakening isolation.

When hosted compatibility is proven, a narrow free tier for public
GitHub-hosted repositories may be considered. Private repositories and
self-hosted organization runners remain paid.

No website, pricing, licensing, or public-claim changes are part of this boundary.

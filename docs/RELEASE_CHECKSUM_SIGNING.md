# Detached Release Checksum Signing

Release checksum signing is separate from the offline Ed25519 license issuer.
Do not reuse the license issuer key for GPG signatures.

Create `SHA256SUMS`, then sign it from a release workstation:

```bash
export GPG_SIGNING_FPR=<release-signing-fingerprint>
scripts/sign-release-checksums.sh SHA256SUMS
```

The result is the detached ASCII-armored signature `SHA256SUMS.asc`. Export
and publish the public verification key alongside the release assets.

Verify without trusting network-provided checksums:

```bash
scripts/verify-release-checksums.sh SHA256SUMS RELEASE-SIGNING-KEY.asc
```

The script verifies the detached signature before checking every artifact hash.
CI release jobs must fail closed on either signature or checksum failure.

# Security Policy

## Supported versions

| Version | Status |
| --- | --- |
| `1.0.x` | Supported |
| Pre-release / development branches | Best-effort; upgrade to the latest `1.0.x` release |

Official releases publish `SHA256SUMS` checksums. The v1.0.1 checksums are for integrity checking only and carry no GPG signature.

## Private vulnerability reports

Please do **not** open a public GitHub issue for an unpatched vulnerability,
active exploit, private key exposure, or any report containing customer data.

Report privately by either channel:

- **Email:** `security@buttersauce.dev`
- **GitHub:** **Security -> Advisories -> Report a vulnerability**, when private
  vulnerability reporting is enabled on this repository.

If GitHub private reporting is unavailable, or `security@` does not reach us,
use the fallback address **`support@buttersauce.dev`** with "SECURITY" in the
subject.

We aim to acknowledge private reports within **72 hours** and coordinate a fix
and advisory prior to public disclosure.

Include:

- affected version, commit hash, and package type (`.deb` headless, `.deb` desktop, or source build);
- operating system, kernel, Bubblewrap version (`bwrap --version`), and architecture;
- a minimal, safe reproduction;
- expected and observed boundary behavior;
- impact and exploit prerequisites;
- any relevant logs with secrets, tokens, paths, and personal data redacted;
- whether active exploitation is known or suspected.

Please allow a reasonable coordinated-disclosure window. If the report
involves a third-party dependency, identify the upstream project and current
advisory, if one exists.

## Security boundaries

Review the current threat model and explicit limitations in
[`README.md`](README.md), [`docs/AUTHZ_MODEL.md`](docs/AUTHZ_MODEL.md) and
[`docs/APPROVALS.md`](docs/APPROVALS.md) before testing. Reports should
distinguish real boundary bypasses from documented platform limits (such as
host root/passwordless `sudo`, `docker` group membership, secrets already
committed to `.git/objects/`, raw `SSH_AUTH_SOCK` lacking repository metadata,
or `bubblewrap < 0.12.0`).

Use test credentials and disposable repositories or hosts. Never send a real
production secret, private key, customer vault, or payment information in a
report.

## EU CRA triage

Delusion Labs (EU) treats Cyber Resilience Act (EU) 2024/2847 reporting
readiness as an operational baseline. For a qualifying actively exploited
vulnerability or severe incident, the 24-hour early-warning clock starts when
awareness begins; do not wait for certainty. A qualifying incident may also
require notification within 72 hours.

Use this offline intake note immediately:

```text
Incident ID:
Awareness time and timezone:
Reporter/evidence:
Affected version/component:
Active exploitation: yes / no / unknown
Impact and potentially affected users:
Containment performed:
Evidence location:
24-hour deadline:
72-hour deadline:
Regulatory owner and decision:
Next internal review:
```

Keep exploit details in an access-controlled location until containment and
the disclosure decision are complete.

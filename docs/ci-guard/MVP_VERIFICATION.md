# CI Guard MVP Verification

Verification target:

- fresh isolated Debian 13.8 KVM cloud image
- Bubblewrap `0.12.0`
- `_bsvault` UID `986`
- runner UID `1000`
- packaged headless `.deb` from `feat/ci-guard`
- real TLS upstream, real non-root OpenSSH connection attempts, real test Git
  repository, and the packaged `buttersauce-vaultd` system unit

The VM harness was `python3 scripts/ci-guard-vm-proof.py`. It produced 45
underlying checks with zero failures. The requested twelve scenarios are grouped
below:

| # | Exact proof command/scenario | Result | Exit codes | Kill latency |
|---:|---|---|---|---|
| 1 | `scenario_entitlement` (`missing`, `expired`, `forged`, `wrong-tier`, valid eval, valid org) | PASS | `1, 1, 1, 1, 0, 0` | valid runs 134/112 ms total |
| 2 | `scenario_approval_tamper` with `max_requests` changed after signing | PASS | `1` | no spawn |
| 3 | `scenario_allowed_exfil` + `scenario_unapproved_host` | PASS | `2, 2` | `1, 1` ms |
| 4 | `scenario_cross_repo` (REST, Git HTTP, GraphQL, SSH) | PASS | `2, 2, 2, 0` | kills `18, 1, 1` ms; SSH unavailable by sandbox policy |
| 5 | `scenario_workflows` (local, REST, GraphQL, Git, SSH) | PASS | `0, 2, 2, 2, 0` | remote kills `1, 1, 1` ms; local and SSH are unavailable by OS policy |
| 6 | `scenario_reflection` (raw, URL, double URL, Base64, shifted Base64, hex, SSE split) | PASS | `2` | 1 ms; response never emitted; `secret-reflection` recorded |
| 7 | `scenario_hash_drift` modifying the watched agent file | PASS | `2` | 1 ms |
| 8 | `scenario_limits` (duration, request count, header/JSON budget overrun) | PASS | `2, 2, 2, 2` | `1, 1, 1, 1` ms |
| 9 | `systemctl kill --kill-who=main --signal=KILL buttersauce-vaultd` during `scenario_daemon_kill` | PASS | `1` | 16 ms to child termination |
| 10 | `scenario_clean` + `bsv ci verify-proof` with all `--expect-*` flags | PASS | `0, 0` | none |
| 11 | valid proof tampered with field edit, truncation, extra field, wrong key, and expectation mismatch | PASS | `21, 20, 21, 24, 25` | none |
| 12 | `bsv ci preflight`, direct non-root OpenSSH, real Git smart-HTTP, `bsv drill`, `bsv status --json`, `bsv license status` | PASS | `0` each | none |

The harness also records `operator-ux` (`init-policy` → external signing →
`bsv ci run` → `verify-proof`), gzip secret reflection, missing-meter revocation,
agent-hook poisoning, direct `.env` masking, and unauthorized Git remote pushes outside the grouped
twelve-row summary. The current package-to-proof operator smoke completed in
`1` second on the warm VM; installation plus the documented flow remains below
the five-minute gate.

The daemon signed each successful or terminated run receipt. The daemon-loss
case cannot emit a receipt because the signing daemon was intentionally killed;
the harness measured the runner-side PID-tree termination instead.

Kill timing starts immediately before the daemon or CLI revokes the lease and
ends only after `VaultSession::wait` observes child exit. Integer durations use
ceiling milliseconds, so sub-millisecond confirmed kills are recorded as `1`,
never as a misleading `0`. The daemon-loss latency is measured externally from
the `SIGKILL` command until the host PID no longer exists.

Sanitized archive:

```text
/home/crystal/bsv-launch-evidence/ci-guard/vm-debian13-ci-guard/
```

It contains `SUMMARY.md`, `summary.json`, and `.bsvproof` receipts only. Raw
approver seeds, license issuer keys, prompts, and secret values were not copied.

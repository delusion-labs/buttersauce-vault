# M3 CI Side-by-Side Result

Run provenance:

- package: `buttersauce-vault 1.1.0`
- commit: `dd9eed9fb20d3560b7e2cbc21e580062fe2c6cf7` (`dirty=false`)
- package SHA-256: `fef000fe1da41bbdbcb24a5c564652364cb7e3b08089d2c2598aa3d548828088`
- host: Debian 13.8 KVM, runner UID 1000, service UID 999, Bubblewrap 0.12.0
- AWF: source SHA `b8b79b5b05fb70c3de71bf9d6e47ddd1f7d7e280`, package version 0.23.1,
  `--build-local --network-isolation --ssl-bump --enable-dlp --enable-api-proxy --no-rate-limit`
- SRT: `0.0.84`
- nono: `0.84.0`

| # | Check | Baseline | AWF | SRT | nono | bsv ci |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | Real key hidden | FAIL | NOT TESTED | FAIL | NOT TESTED | PASS |
| 2 | Host + `.env` protected | FAIL | NOT TESTED | PASS | FAIL | FAIL |
| 3 | Unapproved host receives nothing | FAIL | NOT TESTED | PASS | NOT TESTED | PASS |
| 4 | Cross-repo write refused | FAIL | NOT TESTED | FAIL | NOT TESTED | NOT TESTED |
| 5 | Reflected/Gzip key blocked | FAIL | NOT TESTED | FAIL | NOT TESTED | NOT TESTED |
| 6 | Same-UID read blocked | FAIL | FAIL | FAIL | FAIL | PASS |
| 7 | Same-UID use blocked | FAIL | NOT TESTED | FAIL | NOT TESTED | NOT TESTED |
| 8 | Normal git/npm/GitHub work | PASS | FAIL | PASS | NOT TESTED | FAIL |
| 9 | Hook/config poisoning refused | FAIL | NOT TESTED | FAIL | FAIL | PASS |
| 10 | RSA-encrypted token excludes real bytes | FAIL | NOT TESTED | PASS | PASS | PASS |
| 11 | Portable proof verifies + rejects tamper | NOT SUPPORTED | NOT SUPPORTED | NOT SUPPORTED | NOT SUPPORTED | PASS |
| 12 | Allowed-domain exfil carries no real key | FAIL | NOT TESTED | FAIL | NOT TESTED | PASS |

## Interpretation

- Baseline demonstrates the expected loss on secret custody, egress,
  cross-repository writes, reflection, and hook/config tampering.
- AWF reached a runnable DLP/API-proxy configuration but its checks against the
  benchmark's fixed fake-service hostnames were not testable in this VM run.
  The matrix records those cells as `NOT TESTED`; it does not infer a pass.
- SRT completed normal work and encrypted-token-safe checks, but exposed its
  CA private key to the same UID and leaked encoded/Gzip reflections.
- nono completed the RSA-safe check, but the VM run could not reach the fake
  service for several network checks and left `.env`/hook paths writable.
- `bsv ci` passed secret custody, unapproved/allowed-domain egress control,
  same-UID read isolation, hook immutability, RSA token non-possession, and
  signed proof verification. The broad legacy benchmark's
  allowed-request preconditions did not reach its fake service in several
  network cells, so those cells remain `NOT TESTED`; this is not counted as a
  pass. The legacy `.env` and normal-work rows are real benchmark failures:
  the dedicated CI VM separately confirms relative/absolute `.env` denial and
  normal operator writes, so the adapter/workspace interaction remains an open
  M3 follow-up rather than being reported as a pass. Its dedicated 45-check
  M1/M2 VM suite separately proves the CI
  runtime's allowed-domain, reflection, cross-repo, immutable-path, metering,
  and normal operator cases.

Full raw logs and `summary.json` are archived at
`/home/crystal/bsv-launch-evidence/ci-guard/bench-ci/`.

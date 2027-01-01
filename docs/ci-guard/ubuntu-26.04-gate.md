# Ubuntu Runner Gate

## Run

- Workflow: `.github/workflows/ci-guard-runner-gate.yml`
- GitHub Actions run: 52783824436
- Head commit: `ed01ffae0ea3`
- Trigger: temporary feature-branch push while the workflow was not yet visible
  as a `workflow_dispatch` workflow on the default branch
- Final workflow trigger: manual `workflow_dispatch` only

The published `v1.0.0` headless package was downloaded from the release and
checked against the published `SHA256SUMS`. Both matrix jobs reported:

```text
buttersauce-vault_1.0.0_amd64.deb: OK
```

## Environment

| Check | `ubuntu-26.04` | `ubuntu-24.04` |
| --- | --- | --- |
| Image | `20261214.36.1` | `20261129.29.1` |
| OS | Ubuntu 26.04.1 LTS, `resolute` | Ubuntu 24.04.5 LTS, `noble` |
| Kernel | `7.0.0-1024-azure` | `7.0.0-1020-azure` |
| systemd | `259.9-0ubuntu0.1` | `255.4-1ubuntu8.19` |
| sudo | `sudo-rs 0.2.13-0ubuntu1.3` | sudo `1.9.15p5` |
| bubblewrap package | `0.11.1-1ubuntu0.3` | `0.9.0-1ubuntu0.3` |
| `apparmor_restrict_unprivileged_userns` | `1` | `1` |

On Ubuntu 26.04 the `systemd` executable was absent from `PATH`; the gate then
used `systemctl --version` to capture the systemd build shown above.

## Result Table

| Gate check | `ubuntu-26.04` | `ubuntu-24.04` |
| --- | --- | --- |
| Release SHA-256 | PASS | PASS |
| Dependency declaration has `bubblewrap (>= 0.12.0)` | PASS | PASS |
| Headless `.deb` simulation/install | **FAIL** (100) | **FAIL** (100) |
| `_bsvault` service active | NOT RUN | NOT RUN |
| Stock bwrap namespace probe | PASS (0) | **FAIL** (1) |
| Stock bwrap-specific AppArmor denial | NONE OBSERVED | **FAIL** (`setpcap`, `net_admin`) |
| Sandboxed `bsv` child | NOT RUN | NOT RUN |
| `bsv drill` | NOT RUN | NOT RUN |
| Tripwire PID-tree kill | NOT RUN | NOT RUN |
| Below-floor fail-closed check | PASS (exit 1) | PASS (exit 1) |

`_bsvault`, `bsv drill`, and the tripwire check were not run because package
installation correctly stopped at the Bubblewrap dependency floor. This is a
valid fail-closed result, not evidence that the installed runtime works.

## Raw Ubuntu 26.04 Blocker

```text
The following packages have unmet dependencies:
 buttersauce-vault : Depends: bubblewrap (>= 0.12.0)
 but 0.11.1-1ubuntu0.3 is to be installed

E: Unable to satisfy dependencies. Reached two conflicting assignments:
   1. buttersauce-vault:amd64=1.0.0 is selected for install
   2. buttersauce-vault:amd64 Depends bubblewrap (>= 0.12.0)
      but none of the choices are installable:
      [no choices]
```

The independent stock AppArmor/bwrap probe succeeded:

```text
+ bwrap --ro-bind / / --proc /proc --dev /dev \
    --unshare-user --unshare-pid --unshare-net --cap-drop ALL /bin/true
===== stock_bwrap_namespace exit=0 =====
```

The journal had no bwrap-specific denial in this probe. The package still cannot
be installed, so no package AppArmor profile was loaded or overwritten.

## Raw Ubuntu 24.04 Blocker

The package was rejected because the available Bubblewrap was below the floor:

```text
The following packages have unmet dependencies:
 buttersauce-vault : Depends: bubblewrap (>= 0.12.0)
 but 0.9.0-1ubuntu0.3 is to be installed
E: Unable to correct problems, you have held broken packages.
```

The independent stock sandbox probe failed:

```text
bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted
===== stock_bwrap_namespace exit=1 =====
```

The corresponding AppArmor records were:

```text
apparmor="AUDIT" operation="userns_create" class="namespace"
profile="unconfined" ... comm="bwrap" ... execpath="/usr/bin/bwrap"
apparmor="DENIED" operation="capable" class="cap"
profile="unprivileged_userns" ... comm="bwrap" capability=8 capname="setpcap"
apparmor="DENIED" operation="capable" class="cap"
profile="unprivileged_userns" ... comm="bwrap" capability=12 capname="net_admin"
```

## Fail-Closed Output

Running the published v1.0.0 CLI extracted from the verified package with the
packaged Bubblewrap floor forced produced:

```text
bsv drill: probe child environment and filesystem
bsv: bsv-sandbox: bubblewrap 0.11.1 is below the CVE-2026-87766 floor 0.12.0
```

on Ubuntu 26.04, and:

```text
bsv drill: probe child environment and filesystem
bsv: bsv-sandbox: bubblewrap 0.9.0 is below the CVE-2026-87766 floor 0.12.0
```

on Ubuntu 24.04. Both exited 1 without launching an unsandboxed fallback.

## Decision

**Hosted launch blocker confirmed.** Neither tested stock hosted image can
install the current v1.0.0 package. Ubuntu 26.04's raw stock bwrap probe passed,
but its packaged Bubblewrap is below the security floor. Ubuntu 24.04 is below
the floor and its stock AppArmor profile also denied required namespace
capabilities.

The launch target is therefore **self-hosted Debian 13 first**. GitHub-hosted
support remains pending until:

1. a Bubblewrap `>= 0.12.0` package is available without replacing a
   distribution security fix;
2. the packaged AppArmor rule is reconciled with the stock
   `bwrap-userns-restrict`, `glycin`, and `unpriv_bwrap` ownership without
   overwriting or attaching a duplicate conflicting `/usr/bin/bwrap` profile;
3. package installation, daemon startup, `bsv drill`, tripwire termination, and
   failure-closed behavior pass on that exact image.

Phase 2 development is stopped pending approval because Phase 1 revealed a
hosted-runner blocker.

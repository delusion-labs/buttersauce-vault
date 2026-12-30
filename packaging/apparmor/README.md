# AppArmor notes for Ubuntu 24.04+

Ubuntu 24.04 can deny unprivileged user namespaces. Bubblewrap needs those namespaces. Buttersauce Vault fails closed if `bwrap` cannot create a namespace; it never runs the child unsandboxed.

## Symptoms

- `bwrap: No permissions to create a new namespace`
- loopback `RTM_NEWADDR` failures during sandbox setup

## What this package ships

`usr.bin.bwrap` is a local profile fragment that allows `/usr/bin/bwrap` to create the namespaces Vault needs. Load it after install:

```text
sudo apparmor_parser -r /etc/apparmor.d/buttersauce-vault-bwrap
```

Stock Ubuntu 24.04 also ships Bubblewrap `0.9.0`, which is below the `CVE-2026-87766` floor of `0.12.0`. Install Bubblewrap `>= 0.12.0` before installing `buttersauce-vault`. Debian 13 already ships `0.12.0`.

Do not disable AppArmor globally to make Vault run.

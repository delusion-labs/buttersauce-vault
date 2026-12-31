# AppArmor notes for hosts that restrict unprivileged user namespaces

Bubblewrap needs unprivileged user namespaces. Buttersauce Vault fails closed if `bwrap` cannot create a namespace; it never runs the child unsandboxed.

Debian 13 (amd64) is the supported packaged platform. Some AppArmor 4.x hosts set `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` to `1`. On those hosts, an unconfined `/usr/bin/bwrap` profile is required unless another profile in `/etc/apparmor.d` already attaches to `/usr/bin/bwrap`.

## Symptoms

- `bwrap: No permissions to create a new namespace`
- loopback `RTM_NEWADDR` failures during sandbox setup

## What this package ships

The package installs the profile fragment at:

```text
/usr/share/buttersauce-vault/buttersauce-vault-bwrap
```

`postinst` copies that fragment to `/etc/apparmor.d/buttersauce-vault-bwrap` and loads it only when both of these are true:

1. `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` is `1`.
2. No other file in `/etc/apparmor.d` already attaches to `/usr/bin/bwrap`.

If either condition is false, the package leaves `/etc/apparmor.d` unchanged and removes a leftover `buttersauce-vault-bwrap` file from a previous install. `remove` and `purge` unload and delete `/etc/apparmor.d/buttersauce-vault-bwrap`.

To reload the installed profile by hand after the package has copied it:

```text
sudo apparmor_parser -r /etc/apparmor.d/buttersauce-vault-bwrap
```

Stock Ubuntu 22.04, 24.04, and 26.04 ship Bubblewrap older than `0.12.0` and are not supported. Debian 13 ships `0.12.0`.

Do not disable AppArmor globally to make Vault run.

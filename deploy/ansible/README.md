# Ansible rollout

This playbook installs the Buttersauce Vault `.deb`, enrolls a signed org policy, and checks `bsv status --json`. It does not stand up a cloud service.

Run it from the repository root:

```text
ansible-playbook -i deploy/ansible/inventory.ini deploy/ansible/buttersauce-vault.yml \
  -e bsv_deb_src=/tmp/buttersauce-vault_1.0.1_amd64.deb \
  -e bsv_org_pubkey_src=/secure/org-pubkey \
  -e bsv_policy_src=/secure/org-policy.bsvpolicy \
  -e bsv_license_src=/secure/team.license.json \
  -e bsv_siem_config_src=/secure/siem.toml
```

`--license` and `--siem-config` are passed to `bsv enroll` only when `bsv_license_src` or `bsv_siem_config_src` is set. Optional `bsv_deb_sha256` verifies the local `.deb` before install. `bsv_users` is a list of accounts added to `bsv-users`. Staged copies under `/root` are removed after enrollment, including when it fails. Reruns skip enrollment when the inputs are unchanged and the policy is still active; delete `/etc/buttersauce-vault/.enrolled` to force it.

Enrollment is non-interactive and validates signatures plus anti-downgrade before writing `/etc/buttersauce-vault/`. SIEM configs are installed `0640` `root:_bsvault`. Status JSON never includes sink secrets.

Sample inventory and vars: `inventory.ini`, `group_vars/buttersauce_vault.yml`.

# Ansible rollout

This playbook installs the Buttersauce Vault `.deb`, enrolls a signed org policy, and checks `bsv status --json`. It does not stand up a cloud service.

```text
ansible-playbook -i inventory.ini deploy/ansible/buttersauce-vault.yml \
  -e bsv_deb_src=/tmp/buttersauce-vault_1.0.0_amd64.deb \
  -e bsv_org_pubkey_src=/secure/org-pubkey \
  -e bsv_policy_src=/secure/org-policy.bsvpolicy \
  -e bsv_license_src=/secure/team.license.json \
  -e bsv_siem_config_src=/secure/siem.toml
```

Enrollment is non-interactive and validates signatures plus anti-downgrade before writing `/etc/buttersauce-vault/`. SIEM configs that contain `webhook_hmac_secret` are installed `0640` `root:_bsvault`. Status JSON never includes sink secrets.

Sample inventory and vars: `inventory.ini`, `group_vars/buttersauce_vault.yml`.

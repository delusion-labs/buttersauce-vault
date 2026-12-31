#!/usr/bin/env python3
"""Upgrade test: populate a v1.0.0 install, upgrade in place, and check that
credentials, backups, the audit chain, org policy and the Pro license survive.

Usage (same environment as repro.py, with v1.0.0 installed):
    upgrade.py NEW_DEB [--license FILE] [--extra-deb FILE ...]
"""
import argparse
import json
import os
import shutil
import sys
import time

import repro
from repro import GH, OAI, WORK, check, cli, end, ipc, log, must, req, reset, sh, start


def version():
    return sh(["dpkg-query", "-W", "-f=${Version}", "buttersauce-vault"]).stdout


def enroll(policy):
    r = sh(["sudo", "bsv", "enroll", "--non-interactive", "--org-pubkey", WORK + "/org/org-pubkey",
            "--policy", policy])
    log("  $ sudo bsv enroll --policy %s -> rc=%d %s" % (os.path.basename(policy), r.returncode,
                                                         (r.stdout + r.stderr).strip()[-200:].replace("\n", " | ")))
    return r.returncode


def sign_policy(seq):
    src, out = "%s/p%d.toml" % (WORK, seq), "%s/p%d.bsvpolicy" % (WORK, seq)
    open(src, "w").write('org_id = "repro-org"\npolicy_seq = %d\nissued_at = 1790000000\nmax_session_ttl_secs = 900\n' % seq)
    must("policy", "sign", "--input", src, "--key", WORK + "/org/org.ed25519", "--out", out)
    return out


def use_credentials():
    for profile, host, path, var, who in (("github", "api.github.com", "/repos/o/r", "GH_TOKEN", b"cred=gh"),
                                          ("llm", "api.openai.com", "/v1/models", "OPENAI_API_KEY", b"cred=oai")):
        st = start(profile)
        if not check(st is not None, "%s session starts on %s" % (profile, version())):
            continue
        code, _, body, _ = req(st, host, path, auth="Bearer " + st["phantom_env"][var])
        check(code == 200 and who in body, "%s credential injected on %s" % (profile, version()))
        end(st)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("deb")
    ap.add_argument("--license")
    ap.add_argument("--extra-deb", action="append", default=[])
    args = ap.parse_args()
    old = version()
    log("installed before upgrade: " + old)
    reset()
    use_credentials()
    backup = WORK + "/old.bak"
    must("vault", "export", "--out", backup)
    legacy = None
    if args.license:
        must("license", "set", args.license)
        legacy = WORK + "/legacy.json"
        must("audit", "export", "--out", legacy)
        legacy_key = json.load(open(legacy))["pubkey"]
    must("policy", "keygen", "--out-dir", WORK + "/org")
    p1, p2 = sign_policy(1), sign_policy(2)
    check(enroll(p2) == 0, "org policy enrolled before upgrade")
    siem = WORK + "/siem.toml"
    open(siem, "w").write('webhook_url = "https://siem.example.com/e"\nwebhook_hmac_secret = "repro-hmac-secret-value"\n')
    r = sh(["sudo", "bsv", "enroll", "--non-interactive", "--siem-config", siem])
    check(r.returncode == 0, "SIEM config enrolled before upgrade")
    before = ipc("StatusJson")["body"]
    log("  status before: " + json.dumps(before, sort_keys=True))
    tip = before["audit"]["tip"]

    r = sh(["sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", args.deb, *args.extra_deb])
    log(r.stdout + r.stderr)
    if not check(r.returncode == 0, "apt upgrade succeeds"):
        sys.exit(1)
    time.sleep(1)
    log("installed after upgrade: " + version())
    check(version() != old, "package version changed")
    perm = sh(["stat", "-c", "%a %U:%G", "/etc/buttersauce-vault/siem.toml"]).stdout.strip()
    check(perm == "640 root:_bsvault", "existing siem.toml restricted to the daemon (%s)" % perm)
    after = ipc("StatusJson")["body"]
    log("  status after: " + json.dumps(after, sort_keys=True))
    check(after.get("version") == version(), "running daemon reports the new version")
    check(after["initialized"], "vault still present")
    check(after["siem"]["enabled"] and not after["siem"]["config_error"], "daemon reads the existing SIEM config")
    check((after.get("org_policy") or {}).get("policy_seq") == 2, "org policy sequence preserved")
    check(enroll(p1) != 0, "policy downgrade still refused")
    check(ipc("AuditVerify")["ok"], "audit chain verifies after upgrade")
    rows = ipc("AuditList", limit=200)["body"]["rows"]
    check(any(row["entry_hash"] == tip for row in rows), "pre-upgrade chain tip preserved")
    rc, _ = cli("unlock")
    check(rc == 0, "existing passphrase unlocks the vault")
    names = sorted(s["name"] for s in ipc("List")["body"]["secrets"])
    check(names == ["gh", "openai"], "credentials preserved: %s" % names)
    use_credentials()
    rc, _ = cli("vault", "restore", "--in", backup, "--overwrite")
    check(rc == 0, "backup taken before the upgrade restores")
    use_credentials()
    if args.license:
        lic = ipc("LicenseStatus")["body"]
        log("  license after: " + json.dumps(lic, sort_keys=True))
        check(lic["tier"].lower() == "pro" and not lic["expired"], "Pro license still verified")
        rc, _ = cli("license", "status")
        check(rc == 0, "bsv license status works")
        key = must("audit", "pubkey").strip()
        check(key == legacy_key, "audit signing key preserved")
        rc, _ = cli("audit", "--verify", legacy, "--pubkey", key)
        check(rc == 0, "bundle exported before the upgrade verifies")
        rc, _ = cli("audit", "export", "--out", WORK + "/new")
        rc2, _ = cli("audit", "--verify", WORK + "/new", "--pubkey", key)
        check(rc == 0 and rc2 == 0, "new signed export works with the preserved license")
        forged = json.load(open(args.license))
        forged["max_seats"] = 999
        check(not ipc("LicenseSet", **forged)["ok"], "tampered license refused")
    else:
        log("  no license for this build's issuer key; license preservation not exercised")
    rc, out = cli("drill", t=90)
    check(rc == 0 and "PASS" in out, "bsv drill passes after upgrade")
    log("RESULT upgrade %s (%d failed checks)" % ("FAIL" if repro.failures else "PASS", len(repro.failures)))
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if repro.failures else 0)


if __name__ == "__main__":
    main()

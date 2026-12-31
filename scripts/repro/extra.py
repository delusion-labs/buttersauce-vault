#!/usr/bin/env python3
"""Reproducers for defects found after the audit (N02-N04, N07). Runs on v1.0.0 and v1.0.1."""
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import repro  # noqa: E402
from repro import WORK, check, cli, log, must, sh  # noqa: E402


def main():
    log("installed: " + sh(["dpkg-query", "-W", "buttersauce-vault"]).stdout.strip())
    repro.reset(False)
    must("init")
    must("unlock")
    rc, _ = cli("run", "--profile", "pkg", "--", "cmp", "/etc/ssl/certs/ca-certificates.crt", "/run/bsv/ca.pem")
    check(rc == 0, "N02 session CA available at the system bundle path used by pip")
    key = os.path.join(WORK, "id")
    sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    must("import", "ssh", key, "--yes", "--allow-ssh-host", "mapped.example.com:22")
    sh("echo '::ffff:127.0.0.1 mapped.example.com # bsv-extra' | sudo tee -a /etc/hosts", check=True)
    try:
        ssh = ("run", "--profile", "ssh", "--allow-ssh-host", "mapped.example.com:22", "--timeout", "30", "--", "sh", "-c")
        rc, out = cli(*ssh, "ssh -G mapped.example.com | grep -i '^proxycommand'")
        check(rc == 0 and "ssh-relay" in out, "N03 plain ssh uses the session tunnel")
        rc, out = cli(*ssh, "$GIT_SSH_COMMAND -o BatchMode=yes -o ConnectTimeout=8 mapped.example.com true")
        check(rc != 0 and "ssh-relay: DENIED_POLICY" in out, "N04 tunnel refuses an IPv4-mapped loopback address")
    finally:
        sh(["sudo", "sed", "-i", "/# bsv-extra/d", "/etc/hosts"])
    siem = os.path.join(WORK, "siem.toml")
    open(siem, "w").write('webhook_url = "https://siem.example.com/e"\nwebhook_hmac_secret = "repro-hmac-secret-value"\n')
    r = sh(["sudo", "bsv", "enroll", "--non-interactive", "--siem-config", siem])
    installed = sh(["sudo", "test", "-f", "/etc/buttersauce-vault/siem.toml"]).returncode == 0
    readable = sh(["cat", "/etc/buttersauce-vault/siem.toml"]).returncode == 0
    check(r.returncode == 0 and installed and not readable, "N07 developer cannot read the enrolled SIEM secret")
    sh(["sudo", "rm", "-f", "/etc/buttersauce-vault/siem.toml"])
    shutil.rmtree(WORK, ignore_errors=True)
    n = len(repro.failures)
    log("RESULT extra %s (%d failed checks)" % ("FAIL" if n else "PASS", n))
    sys.exit(1 if n else 0)


if __name__ == "__main__":
    main()

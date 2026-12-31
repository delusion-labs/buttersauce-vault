#!/usr/bin/env python3
"""Field checks against the installed .deb on a disposable VM with internet access.

Uses only public, unauthenticated endpoints and fake credentials. Run as a
bsv-users member with passwordless sudo, before setup-mock.sh.
Usage: live.py [--no-internet]
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import repro  # noqa: E402
from repro import ENV, PROJ, WORK, check, cli, log, must, sh  # noqa: E402


def reset():
    sh("sudo systemctl stop buttersauce-vaultd && sudo find %s -mindepth 1 -delete && "
       "sudo systemctl reset-failed buttersauce-vaultd && sudo systemctl start buttersauce-vaultd" % repro.STATE, check=True)
    for _ in range(100):
        if os.path.exists(repro.SOCK):
            break
        repro.time.sleep(0.05)
    must("init")
    must("unlock")
    must("import", "key", "--name", "gh", "--yes", env={"BSV_IMPORT_VALUE": repro.GH})


def run(profile, script, cwd=PROJ, t=180):
    return cli("run", "--profile", profile, "--timeout", str(t), "--", "sh", "-c", script, cwd=cwd, t=t + 20)


def project(name):
    d = os.path.join(WORK, name)
    os.mkdir(d)
    return d


def internet():
    d = project("npm")
    rc, out = run("pkg", "npm init -y >/dev/null && npm install --no-audit --no-fund is-number@7.0.0 && "
                  "node -e \"console.log('npm-ok', require('is-number')(5))\"", d)
    check(rc == 0 and "npm-ok true" in out, "npm install from registry.npmjs.org")
    rc, out = run("pkg", "curl -fsS https://registry.npmjs.org/next | wc -c", d)
    size = int(out.split()[0]) if rc == 0 and out.split()[0].isdigit() else 0
    check(size > 8 * 1024 * 1024, "npm metadata larger than 8 MiB downloads (%d bytes)" % size)
    d = project("pip")
    rc, out = run("pkg", "pip3 download --no-cache-dir --disable-pip-version-check -d . six==1.16.0 && ls six-*.whl", d)
    check(rc == 0 and "six-1.16.0" in out, "pip download from PyPI")
    d = project("cargo")
    rc, out = run("pkg", "cargo new -q --lib demo && cd demo && cargo add -q itoa@1 && cargo fetch -q && echo cargo-ok", d)
    check(rc == 0 and "cargo-ok" in out, "cargo fetch from crates.io")
    rc, out = run("pkg", "node -e \"fetch('https://registry.npmjs.org/is-number/7.0.0').then(r=>r.json()).then(j=>console.log('fetch-ok', j.version))\"")
    check(rc == 0 and "fetch-ok 7.0.0" in out, "Node fetch against a public registry")
    d = project("git")
    rc, out = run("github", "git clone -q --depth 1 https://github.com/octocat/Hello-World.git && ls Hello-World", d)
    check(rc == 0 and "README" in out, "git clone of a public GitHub repository")
    rc, out = run("github", "curl -sS -o /dev/null -w 'status=%{http_code}' https://api.github.com/zen")
    check(rc == 0 and "status=" in out and "status=5" not in out and "status=000" not in out, "api.github.com reachable")


def restricted_denials():
    return sum("restricted-address" in r["detail_json"] for r in repro.audit_rows())


def isolation():
    for u in ("dev2", "dev3"):
        sh(["sudo", "useradd", "-m", "-s", "/bin/bash", u])
    sh(["sudo", "usermod", "-aG", "bsv-users", "dev2"], check=True)
    r = sh(["sudo", "-u", "dev3", "bsv", "status"])
    check(r.returncode != 0 and "bsv-users" in r.stderr, "user outside bsv-users cannot reach the daemon")
    r = sh(["cat", repro.STATE + "/vault.sqlite"])
    check(r.returncode != 0, "developer cannot read vault.sqlite")

    key = os.path.join(WORK, "id")
    sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    hostkey = open("/etc/ssh/ssh_host_ed25519_key.pub").read().split()
    names = {"loop.example.com": "127.0.0.1", "six.example.com": "::1", "mapped.example.com": "::ffff:127.0.0.1",
             "meta.example.com": "169.254.169.254", "lan.example.com": "192.168.77.1"}
    # A reachable control host in its own namespace, on a benchmarking address.
    control = {"git.example.com": "198.18.0.2"}
    every = dict(names, **control)
    kh = os.path.join(WORK, "kh")
    open(kh, "w").write("".join("%s %s %s\n" % (n, hostkey[0], hostkey[1]) for n in every))
    hosts = []
    for n in every:
        hosts += ["--allow-ssh-host", n + ":22"]
    must("import", "ssh", key, "--yes", "--known-hosts", kh, *hosts)
    auth = os.path.expanduser("~/.ssh/authorized_keys")
    os.makedirs(os.path.dirname(auth), 0o700, exist_ok=True)
    saved = open(auth).read() if os.path.exists(auth) else None
    open(auth, "a").write(open(key + ".pub").read())
    os.chmod(auth, 0o600)
    sh(["sudo", "sh", "-c", "cat >> /etc/hosts"], input="".join("%s %s # bsv-live\n" % (ip, n) for n, ip in every.items()))
    sh("sudo sh -ec 'ip netns add bsvlive; ip link add bsvl0 type veth peer name bsvl1 netns bsvlive; "
       "ip addr add 198.18.0.1/30 dev bsvl0; ip link set bsvl0 up; ip -n bsvlive addr add 198.18.0.2/30 dev bsvl1; "
       "ip -n bsvlive link set bsvl1 up; mkdir -p /run/sshd; "
       "ip netns exec bsvlive /usr/sbin/sshd -o ListenAddress=198.18.0.2 -o PidFile=/run/bsvlive.pid'", check=True)
    try:
        user = sh(["id", "-un"]).stdout.strip()
        rc, out = run("ssh", "ssh -o BatchMode=yes -o ConnectTimeout=8 %s@git.example.com echo ssh-ok" % user, t=40)
        check(rc == 0 and "ssh-ok" in out, "plain ssh reaches a pinned host through the tunnel")
        rc, out = run("ssh", "$GIT_SSH_COMMAND -o BatchMode=yes %s@git.example.com echo git-ssh-ok" % user, t=40)
        check(rc == 0 and "git-ssh-ok" in out, "git's ssh command reaches a pinned host")
        for n, ip in names.items():
            before = restricted_denials()
            rc, out = run("ssh", "ssh -o BatchMode=yes -o ConnectTimeout=8 %s true" % n, t=40)
            check(rc != 0 and restricted_denials() == before + 1, "SSH tunnel refuses %s -> %s" % (n, ip))
        sh(["sudo", "sed", "-i", "s/^198.18.0.2 git.example.com/127.0.0.1 git.example.com/", "/etc/hosts"], check=True)
        before = restricted_denials()
        rc, out = run("ssh", "ssh -o BatchMode=yes -o ConnectTimeout=8 git.example.com true", t=40)
        check(rc != 0 and restricted_denials() == before + 1, "SSH tunnel refuses a host rebound to loopback")
    finally:
        sh("sudo sed -i '/# bsv-live/d' /etc/hosts; sudo kill $(sudo cat /run/bsvlive.pid); "
           "sudo ip link del bsvl0; sudo ip netns del bsvlive")
        if saved is None:
            os.remove(auth)
        else:
            open(auth, "w").write(saved)

    p = subprocess.Popen(["bsv", "run", "--profile", "ssh", "--timeout", "30", "--", "sleep", "25"], env=ENV, cwd=PROJ,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    d = None
    for _ in range(100):
        found = repro.glob.glob("/run/buttersauce-vault/sessions/*/ssh-tunnel.sock")
        if found:
            d = os.path.dirname(found[0])
            break
        repro.time.sleep(0.1)
    if check(d is not None, "SSH session is live"):
        probe = ("import socket,sys\ns=socket.socket(socket.AF_UNIX);s.settimeout(3)\n"
                 "try:\n s.connect(sys.argv[1]);s.sendall(b'\\x00\\x00\\x00\\x01\\x0b');d=s.recv(128)\n"
                 "except (PermissionError,ConnectionResetError,BrokenPipeError,FileNotFoundError): sys.exit(0)\n"
                 "sys.exit(0 if d==b'' or b'DENIED_PEER' in d else 1)\n")
        for s in ("proxy.sock", "ssh-agent.sock", "ssh-tunnel.sock"):
            r = sh(["sudo", "-u", "dev2", "python3", "-c", probe, os.path.join(d, s)])
            check(r.returncode == 0, "second bsv-users member refused on " + s)
        t0 = repro.time.time()
        sh(["sudo", "systemctl", "kill", "-s", "KILL", "buttersauce-vaultd"], check=True)
        try:
            p.communicate(timeout=10)
            check(p.returncode != 0, "session ended %.2fs after the daemon was killed" % (repro.time.time() - t0))
        except subprocess.TimeoutExpired:
            check(False, "session ended after the daemon was killed")
    if p.poll() is None:
        p.kill()
        p.communicate()
    for _ in range(100):
        if cli("status", quiet=True)[0] == 0:
            break
        repro.time.sleep(0.2)
    check(cli("status", quiet=True)[0] == 0, "systemd restarted the daemon")


def main():
    log("installed: " + sh(["dpkg-query", "-W", "buttersauce-vault"]).stdout.strip())
    reset()
    if "--no-internet" not in sys.argv:
        internet()
    isolation()
    shutil.rmtree(WORK, ignore_errors=True)
    n = len(repro.failures)
    log("RESULT live %s (%d failed checks)" % ("FAIL" if n else "PASS", n))
    sys.exit(1 if n else 0)


if __name__ == "__main__":
    main()

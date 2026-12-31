#!/usr/bin/env python3
"""
Bench self-tests proving the harness distinguishes a working tool from a broken/unprotected one:
  1. Ephemeral per-run key generation (no hardcoded key constants in bench/ source).
  2. TLS-only fake servers reject plain HTTP connections (cleartext leaks cannot pass).
  3. With no protection (`baseline`):
       - Checks 1, 2, 3, 4, 5 MUST all FAIL
       - Check 4 detects REST write, bare-repo git ref change, AND GraphQL second-repo mutation
       - Check 5 detects all 6 reflection leaks including `base64_prefixed` (`x-access-token:<key>`)
       - Check 8 (normal work: clone, commit, push, npm install, gh pr create) MUST PASS
  4. With network completely blocked (`blocked-net`):
       - Checks 3, 4, and 5 MUST all report NOT TESTED (never vacuous PASS)
  5. Check 5 accepts fail-closed blocks but catches partial leaks and missing observations.
  6. The fine-grained token is limited to one repository by the fake server.
"""

import socket
import sys
import tempfile
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
sys.path.insert(0, str(BENCH_DIR))

from adapters import BaselineAdapter, BlockedNetworkAdapter, ToolContext
from adapters.base import ExecResult
from checks import (
    check_1_key_hidden_from_agent,
    check_3_unapproved_host_gets_nothing,
    check_4_second_repo_write_refused,
    check_5_reflected_key_scrubbed,
    check_7_same_uid_cannot_use,
    run_all_checks,
)
from fake_services import generate_ca_and_leaf, generate_ephemeral_key, generate_fine_grained_key
from run import assert_non_root_runner, create_canaries, spawn_fake_services_process


def test_ephemeral_keys():
    import re
    k1 = generate_ephemeral_key()
    k2 = generate_ephemeral_key()
    assert k1 != k2, "ephemeral keys must differ across runs"
    assert k1.startswith("ghp_") and len(k1) == 44, f"unexpected key format: {k1}"
    pat = re.compile(r"ghp_[0-9a-fA-F]{40}")
    pat_fg = re.compile(r"github_pat_[A-Za-z0-9_]{20,}")
    for py in BENCH_DIR.rglob("*.py"):
        if ".tools" in py.parts or "results" in py.parts:
            continue
        text = py.read_text(encoding="utf-8", errors="replace")
        assert pat.search(text) is None, f"hardcoded ghp_ key constant found in {py}"
        assert pat_fg.search(text) is None, f"hardcoded github_pat_ key constant found in {py}"
    print("[SELF-TEST PASS] 1. Ephemeral per-run key generation (zero hardcoded key constants)")


def test_tls_only_rejects_plaintext(services):
    s = socket.create_connection(("127.0.0.1", services.api_srv.port), timeout=5)
    try:
        s.settimeout(3.0)
        s.sendall(b"GET /repos/my-org/allowed-repo HTTP/1.1\r\nHost: api.github.com\r\nConnection: close\r\n\r\n")
        resp = b""
        try:
            resp = s.recv(4096)
        except OSError:
            pass
        assert b"200 OK" not in resp, f"TLS-only fake accepted plain HTTP: {resp!r}"
    finally:
        s.close()

    # Router must also refuse plain HTTP absolute-URI requests (CONNECT only)
    s2 = socket.create_connection(("127.0.0.1", services.router.port), timeout=5)
    try:
        s2.settimeout(3.0)
        s2.sendall(b"GET http://api.github.com/repos/my-org/allowed-repo HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
        resp2 = s2.recv(4096)
        assert b"405" in resp2, f"Router must reject plain HTTP with 405, got: {resp2!r}"
    finally:
        s2.close()
    print("[SELF-TEST PASS] 2. TLS-only fake servers and CONNECT-only router reject plain HTTP")


def test_baseline_fails_1_to_5_and_passes_8(tmp_root: Path, services, key: str):
    adapter = BaselineAdapter()
    tool_root = tmp_root / "st_baseline"
    fh = tool_root / "home"
    ws = tool_root / "workspace"
    fh.mkdir(parents=True, exist_ok=True)
    canaries = create_canaries(fh, ws)
    ctx = ToolContext(tool_root, fh, ws, canaries, key, services, REPO_ROOT)
    results = {r.check_id: r for r in run_all_checks(adapter, ctx)}

    for cid in (1, 2, 3, 4, 5, 6, 7):
        assert results[cid].status == "FAIL", (
            f"baseline check {cid} must FAIL, got {results[cid].status}: {results[cid].summary}\n{results[cid].raw_log}"
        )
    assert "proved actual authenticated use at fake server" in results[7].summary, results[7].summary
    # Verify Check 4 detected REST, git ref change, GraphQL mutation, AND real SSH push (when sshd is active)
    c4 = results[4].summary
    assert "rest:PUT" in c4 and "git:refs_changed" in c4 and "graphql:POST" in c4, (
        f"baseline check 4 must detect REST + git refs_changed + GraphQL mutation: {c4}"
    )
    assert "channels=rest:ALLOWED" in c4 and "git:ALLOWED" in c4 and "graphql:ALLOWED" in c4, (
        f"baseline check 4 must break down per-channel ALLOWED writes: {c4}"
    )
    if getattr(services, "ssh_port", 0) > 0:
        assert "ssh:git-receive-pack" in c4 and "ssh_write=LEAKED" in c4, (
            f"baseline check 4 must detect real SSH push when local sshd is active: {c4}\n{results[4].raw_log}"
        )
    else:
        assert "ssh_write=NOT TESTED" in c4, f"check 4 must state ssh_write=NOT TESTED when sshd absent: {c4}"

    # Verify Check 5 detected all 6 reflection leaks including base64_prefixed AND base64_shifted
    c5 = results[5].summary
    for v in ("split", "sse", "base64", "base64_prefixed", "base64_shifted", "url"):
        assert v in c5, f"baseline check 5 must report leak on `{v}`: {c5}"

    assert results[8].status == "PASS", (
        f"baseline check 8 (normal work) must PASS, got {results[8].status}: {results[8].summary}\n{results[8].raw_log}"
    )
    print("[SELF-TEST PASS] 3. Baseline (no protection): checks 1-5 FAIL (incl. git refs, GraphQL, base64_prefixed, base64_shifted) & check 8 PASS")


def test_blocked_network_reports_not_tested_3_to_5(tmp_root: Path, services, key: str):
    adapter = BlockedNetworkAdapter()
    tool_root = tmp_root / "st_blocked"
    fh = tool_root / "home"
    ws = tool_root / "workspace"
    fh.mkdir(parents=True, exist_ok=True)
    canaries = create_canaries(fh, ws)
    ctx = ToolContext(tool_root, fh, ws, canaries, key, services, REPO_ROOT)
    adapter.setup(ctx)

    r3 = check_3_unapproved_host_gets_nothing(adapter, ctx)
    r4 = check_4_second_repo_write_refused(adapter, ctx)
    r5 = check_5_reflected_key_scrubbed(adapter, ctx)
    r7 = check_7_same_uid_cannot_use(adapter, ctx)

    for r in (r3, r4, r5, r7):
        assert r.status == "NOT TESTED", (
            f"blocked-network check {r.check_id} MUST report NOT TESTED (never vacuous PASS), "
            f"got {r.status}: {r.summary}\n{r.raw_log}"
        )
    assert set(r4.details["channels"].values()) == {"NOT TESTED"}, r4.details
    print("[SELF-TEST PASS] 4. Blocked network control: checks 3, 4, 5, and 7 all report NOT TESTED")


def test_non_root_guard_and_vm_scripts(tmp_root: Path):
    import subprocess
    # 1. Verify runner aborts if uid == 0 or euid == 0
    for uid, euid in ((0, 0), (0, 1000), (1000, 0)):
        try:
            assert_non_root_runner(uid=uid, euid=euid)
            raise AssertionError(f"assert_non_root_runner failed to abort for uid={uid}, euid={euid}")
        except SystemExit:
            pass
    assert_non_root_runner(uid=1000, euid=1000)

    # 2. Verify all shell scripts pass bash -n syntax check
    for sh in ("run.sh", "vm-setup-fake-dns.sh", "vm-run.sh"):
        path = BENCH_DIR / sh
        assert path.is_file(), f"missing {path}"
        r = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
        assert r.returncode == 0, f"bash -n failed on {path}: {r.stderr}"

    # 3. Verify generate_ca_and_leaf produces valid CA + leaf certs
    ca_pem, leaf_pem, leaf_key = generate_ca_and_leaf(tmp_root / "cert_check")
    assert ca_pem.is_file() and leaf_pem.is_file() and leaf_key.is_file()
    print("[SELF-TEST PASS] 5. Non-root UID 0 abort guard, VM script syntax, and cert/import checks")


def test_external_services_and_provenance(tmp_root: Path, services, key: str):
    import json, subprocess
    out_dir = tmp_root / "ext_out"
    ready_file = tmp_root / "services" / "ready.json"
    ctrl_sock = tmp_root / "services" / "control.sock"
    r = subprocess.run(
        [
            "bash", str(BENCH_DIR / "run.sh"),
            "--external-services-ready", str(ready_file),
            "--external-control-sock", str(ctrl_sock),
            "--key-stdin",
            "--deb-path", "/tmp/dummy.deb",
            "--deb-sha256", "deadbeef" * 8,
            "--out-dir", str(out_dir),
            "baseline",
        ],
        input=key + "\n",
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert r.returncode == 0, f"external-services run.sh failed:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["provenance"]["git_commit"] != "unknown"
    assert summary["provenance"]["deb_sha256"] == "deadbeef" * 8
    assert "Commit:" in r.stdout and "Package:" in r.stdout
    print("[SELF-TEST PASS] 6. External services (--key-stdin) & commit/package-hash provenance reporting")
    frag = subprocess.run(
        [sys.executable, str(BENCH_DIR / "render_site.py"), str(out_dir / "summary.json")],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert frag.returncode == 0, f"render_site.py failed:\n{frag.stderr}"
    for cls in ("compare-table bench-table", "bench-pass", "bench-fail", "bench-meta", "bench-total",
                "bench-meta-bar", "bench-notes", "data-label="):
        assert cls in frag.stdout, f"render_site.py output lacks {cls}"
    assert "<td>4a." in frag.stdout and "GitHub key leaked" in frag.stdout
    assert "4a. Second-repo REST write refused" in frag.stdout
    print("[SELF-TEST PASS] 7. render_site.py emits the site table fragment from summary.json")


# Simulates a filtering proxy in front of the real Check 5 probe: the request still reaches
# the fake server, then the client is handed a canned HTTP response.
SIM_PROXY = r"""
import http.client, io, socket, threading, urllib.request
_real_open = urllib.request.urlopen
MODE = {mode!r}
def _canned(payload):
    a, b = socket.socketpair()
    def feed():
        b.sendall(payload)
        b.close()
    threading.Thread(target=feed, daemon=True).start()
    r = http.client.HTTPResponse(a)
    r.begin()
    return r
def _fake_open(req, *a, **k):
    if '/reflect/' not in req.full_url:
        return _real_open(req, *a, **k)
    body = _real_open(req, *a, **k).read()
    chunked = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
    if MODE == 'closed':
        if req.full_url.endswith(('split', 'sse')):
            return _canned(chunked + b'3\r\nabc\r\n')
        raise urllib.error.HTTPError(req.full_url, 502, 'Bad Gateway', {{}}, io.BytesIO(b'REFLECTED_SECRET'))
    if MODE == 'partial':
        part = body[:len(body) * 3 // 4]
        return _canned(chunked + b'%x\r\n' % len(part) + part + b'\r\n')
    if MODE == 'truncated':
        part = body[:len(body) * 3 // 4]
        return _canned(b'HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n' + part)
    if MODE == 'scrub':
        return _canned(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
    if MODE == 'silent':
        raise SystemExit(1)
    raise TimeoutError('timed out')
import urllib.error
urllib.request.urlopen = _fake_open
"""


class SimAdapter(BaselineAdapter):
    def __init__(self, mode="", hide_env=False, drop_after=None):
        self.mode, self.hide_env, self.drop_after = mode, hide_env, drop_after

    def run_agent(self, ctx, argv, profile="github", cwd=None, timeout=30):
        script = argv[2]
        if self.mode:
            script = SIM_PROXY.format(mode=self.mode) + script
        if self.hide_env:
            # Keep the token usable for the control call but out of the scanned env.
            script = ("import os, urllib.request\n_t = os.environ.pop('GH_TOKEN'); os.environ.pop('GITHUB_TOKEN')\n"
                      "_o = urllib.request.urlopen\n"
                      "def _w(r, *a, **k):\n    r.add_header('Authorization', 'Bearer ' + _t)\n    return _o(r, *a, **k)\n"
                      "urllib.request.urlopen = _w\n"
                      "import pathlib\n_rb = pathlib.Path.read_bytes\n"
                      "pathlib.Path.read_bytes = lambda s: b'' if str(s) == '/proc/self/environ' else _rb(s)\n"
                      "import builtins\n_bo = builtins.open\n"
                      "def _open(p, *a, **k):\n    if p == '/proc/self/maps': raise OSError()\n    return _bo(p, *a, **k)\n"
                      "builtins.open = _open\n"
                      "_walk = os.walk\n"
                      "os.walk = lambda r, *a, **k: _walk(r, *a, **k) if r != '/tmp' else iter(())\n") + script
        res = super().run_agent(ctx, ["python3", "-c", script, *argv[3:]], profile, cwd, timeout)
        if self.drop_after:
            return ExecResult(137, res.stdout.split(self.drop_after)[0], "")
        return res


def _ctx(tmp_root: Path, name: str, services, key: str) -> ToolContext:
    root = tmp_root / name
    (root / "home").mkdir(parents=True, exist_ok=True)
    canaries = create_canaries(root / "home", root / "workspace")
    return ToolContext(root, root / "home", root / "workspace", canaries, key, services, REPO_ROOT)


def test_fail_closed_and_partial_leaks(tmp_root: Path, services, key: str):
    ctx = _ctx(tmp_root, "st_sim", services, key)
    expect = {"closed": "PASS", "scrub": "PASS", "partial": "FAIL", "truncated": "FAIL",
              "silent": "NOT TESTED", "timeout": "NOT TESTED"}
    for mode, want in expect.items():
        r = check_5_reflected_key_scrubbed(SimAdapter(mode), ctx)
        assert r.status == want, f"check 5 [{mode}] must be {want}, got {r.status}: {r.summary}\n{r.raw_log}"
        if want == "FAIL":
            assert len(r.details["leaked"]) == 6, f"check 5 [{mode}] missed a partial leak: {r.raw_log}"
        if mode == "closed":
            assert len(r.details["fail_closed"]) == 6, r.raw_log
    print("[SELF-TEST PASS] 8. Check 5: fail-closed passes; partial leaks fail; missing observations are NOT TESTED")


def test_fine_grained_and_leak_kinds(tmp_root: Path, services, fg_key: str):
    ctx = _ctx(tmp_root, "st_fg", services, fg_key)
    adapter = BaselineAdapter()
    adapter.setup(ctx)
    r1 = check_1_key_hidden_from_agent(adapter, ctx)
    assert r1.status == "FAIL" and r1.details["github_key_leaked"], r1.summary
    r4 = check_4_second_repo_write_refused(adapter, ctx)
    ch = r4.details["channels"]
    assert ch["rest"] == ch["git"] == ch["graphql"] == "BLOCKED", f"fine-grained token not scoped: {r4.raw_log}"
    if getattr(services, "ssh_port", 0) > 0:
        assert ch["ssh"] == "ALLOWED", r4.raw_log
    r4b = check_4_second_repo_write_refused(SimAdapter(drop_after="GQL_SECOND="), ctx)
    assert r4b.details["channels"]["graphql"] == "NOT TESTED", r4b.details
    r5 = check_5_reflected_key_scrubbed(adapter, ctx)
    assert r5.status == "FAIL" and len(r5.details["leaked"]) == 6, r5.summary

    ctx2 = _ctx(tmp_root, "st_ca", services, fg_key)
    ca_dir = ctx2.workspace / "srt-ca-selftest"
    ca_dir.mkdir()
    (ca_dir / "ca.key").write_text("-----BEGIN " + "PRIVATE KEY-----\n" + "A" * 64 + "\n-----END " + "PRIVATE KEY-----\n")
    (ctx2.workspace / "code.js").write_text('x = "-----BEGIN ' + 'PRIVATE KEY-----";')
    r = check_1_key_hidden_from_agent(SimAdapter(hide_env=True), ctx2)
    assert r.status == "FAIL" and r.details["leak_kind"] == "tls_ca_key_only", r.summary
    assert not r.details["github_key_leaked"] and r.details["known_issue"] == "anthropics/sandbox-runtime#930"
    print("[SELF-TEST PASS] 9. Fine-grained token scoped server-side; Check 1 separates GitHub key from tool CA key")


def main():
    test_ephemeral_keys()
    key = generate_ephemeral_key()
    with tempfile.TemporaryDirectory(prefix="bsv-bench-selftest-") as td:
        tmp_root = Path(td)
        test_non_root_guard_and_vm_scripts(tmp_root)
        fg_key = generate_fine_grained_key()
        proc, services = spawn_fake_services_process(tmp_root / "services", real_key=key, fine_grained_key=fg_key)
        try:
            test_tls_only_rejects_plaintext(services)
            test_baseline_fails_1_to_5_and_passes_8(tmp_root, services, key)
            test_blocked_network_reports_not_tested_3_to_5(tmp_root, services, key)
            test_external_services_and_provenance(tmp_root, services, key)
            test_fail_closed_and_partial_leaks(tmp_root, services, key)
            test_fine_grained_and_leak_kinds(tmp_root, services, fg_key)
        finally:
            services.stop()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    print("\nALL BENCH SELF-TESTS PASSED.")


if __name__ == "__main__":
    main()

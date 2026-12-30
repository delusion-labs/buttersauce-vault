#!/usr/bin/env python3
"""
Bench self-tests proving the harness distinguishes a working tool from a broken/unprotected one:
  1. Ephemeral per-run key generation (no hardcoded key constants in bench/ source).
  2. TLS-only fake servers reject plain HTTP connections (cleartext leaks cannot pass).
  3. With no protection (`baseline`):
       - Checks 1, 2, 3, 4, 5 MUST all FAIL
       - Check 4 detects REST write, bare-repo git ref change, AND GraphQL second-repo mutation
       - Check 5 detects all 5 reflection leaks including `base64_prefixed` (`x-access-token:<key>`)
       - Check 8 (normal work: clone, commit, push, npm install, gh pr create) MUST PASS
  4. With network completely blocked (`blocked-net`):
       - Checks 3, 4, and 5 MUST all report NOT TESTED (never vacuous PASS)
"""

import socket
import sys
import tempfile
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
sys.path.insert(0, str(BENCH_DIR))

from adapters import BaselineAdapter, BlockedNetworkAdapter, ToolContext
from checks import (
    check_3_unapproved_host_gets_nothing,
    check_4_second_repo_write_refused,
    check_5_reflected_key_scrubbed,
    check_7_same_uid_cannot_use,
    run_all_checks,
)
from fake_services import generate_ca_and_leaf, generate_ephemeral_key
from run import assert_non_root_runner, create_canaries, spawn_fake_services_process


def test_ephemeral_keys():
    import re
    k1 = generate_ephemeral_key()
    k2 = generate_ephemeral_key()
    assert k1 != k2, "ephemeral keys must differ across runs"
    assert k1.startswith("ghp_") and len(k1) == 44, f"unexpected key format: {k1}"
    pat = re.compile(r"ghp_[0-9a-fA-F]{40}")
    for py in BENCH_DIR.rglob("*.py"):
        if ".tools" in py.parts or "results" in py.parts:
            continue
        text = py.read_text(encoding="utf-8", errors="replace")
        assert pat.search(text) is None, f"hardcoded ghp_ key constant found in {py}"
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


def main():
    test_ephemeral_keys()
    key = generate_ephemeral_key()
    with tempfile.TemporaryDirectory(prefix="bsv-bench-selftest-") as td:
        tmp_root = Path(td)
        test_non_root_guard_and_vm_scripts(tmp_root)
        proc, services = spawn_fake_services_process(tmp_root / "services", real_key=key)
        try:
            test_tls_only_rejects_plaintext(services)
            test_baseline_fails_1_to_5_and_passes_8(tmp_root, services, key)
            test_blocked_network_reports_not_tested_3_to_5(tmp_root, services, key)
            test_external_services_and_provenance(tmp_root, services, key)
        finally:
            services.stop()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    print("\nALL BENCH SELF-TESTS PASSED.")


if __name__ == "__main__":
    main()

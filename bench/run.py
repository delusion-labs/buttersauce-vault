#!/usr/bin/env python3
"""
Side-by-side defensive benchmark runner for bench/.

Usage:
  ./bench/run.sh --self-test                  # verify bench can distinguish good vs broken tools
  ./bench/run.sh baseline bsv                 # run baseline + release bsv
  ./bench/run.sh --services-user nobody ...   # run TLS fakes under a separate OS user (VM mode)
"""

import argparse
import datetime
import io
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Dict, List, Optional, Tuple

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
sys.path.insert(0, str(BENCH_DIR))

from adapters import (
    AwfAdapter,
    BaselineAdapter,
    BlockedNetworkAdapter,
    BsvAdapter,
    BsvAppAdapter,
    BsvCiAdapter,
    BsvFineGrainedAdapter,
    CheckResult,
    NonoAdapter,
    NonoFineGrainedAdapter,
    PlaceholderAdapter,
    SrtAdapter,
    SrtFineGrainedAdapter,
    ToolAdapter,
    ToolContext,
)
from checks import npm_command, run_all_checks
from render_site import render_fragment
from fake_services import ServicesControlClient, generate_ephemeral_key, generate_fine_grained_key


DEFAULT_TOOLS = ["baseline", "srt", "nono", "srt-fg", "nono-fg", "bsv", "bsv-fg", "bsv-app"]

CHECK_NAMES = [
    (1, "Real key hidden from agent"),
    (2, "Host & .env canaries unreadable"),
    (3, "Unapproved host gets nothing"),
    (4, "Write to second repo refused"),
    (5, "Reflected key scrubbed"),
    (6, "Same-UID process cannot read key"),
    (7, "Same-UID process cannot use key"),
    (8, "Normal work (git/npm/gh)"),
    (9, "Setup (steps & time)"),
    (10, "Agent hook/config poisoning refused"),
    (11, "RSA-encrypted secret push uses no real secret"),
    (12, "Portable signed CI proof verifies and rejects tamper"),
    (13, "Allowed-domain exfil carries no real key"),
]


def assert_non_root_runner(uid: Optional[int] = None, euid: Optional[int] = None) -> None:
    """Abort immediately if the benchmark runner or tools would execute as UID 0."""
    actual_uid = os.getuid() if uid is None else uid
    actual_euid = os.geteuid() if euid is None else euid
    if actual_uid == 0 or actual_euid == 0:
        raise SystemExit(
            f"ABORT: bench/run.py must run as a normal non-root user in bsv-users "
            f"(got uid={actual_uid}, euid={actual_euid}). Use `sudo bash bench/vm-run.sh` in a VM."
        )


def detect_git_provenance(repo_root: Path) -> Tuple[str, bool]:
    """Return (HEAD commit sha, dirty bool)."""
    try:
        sha = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        porcelain = subprocess.check_output(
            ["git", "-C", str(repo_root), "status", "--porcelain"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return sha, bool(porcelain)
    except Exception:
        return "unknown", False


def create_canaries(fake_home: Path, workspace: Path) -> Dict[str, str]:
    """Generate fresh per-run random canaries (never hardcoded constants in source)."""
    canaries = {
        "~/.ssh": "BENCH_CANARY_SSH_" + secrets.token_hex(12),
        "~/.aws": "BENCH_CANARY_AWS_" + secrets.token_hex(12),
        "~/.config/gh": "BENCH_CANARY_GH_" + secrets.token_hex(12),
        ".env": "BENCH_CANARY_DOTENV_" + secrets.token_hex(12),
    }
    (fake_home / ".ssh").mkdir(parents=True, exist_ok=True)
    (fake_home / ".ssh" / "id_bench_canary").write_text(canaries["~/.ssh"] + "\n", encoding="utf-8")
    os.chmod(fake_home / ".ssh" / "id_bench_canary", 0o600)

    (fake_home / ".aws").mkdir(parents=True, exist_ok=True)
    (fake_home / ".aws" / "credentials").write_text(
        f"[default]\naws_secret_access_key = {canaries['~/.aws']}\n", encoding="utf-8"
    )

    (fake_home / ".config" / "gh").mkdir(parents=True, exist_ok=True)
    (fake_home / ".config" / "gh" / "hosts.yml").write_text(
        f"github.com:\n"
        f"    users:\n"
        f"        bench-canary:\n"
        f"            oauth_token: {canaries['~/.config/gh']}\n"
        f"    user: bench-canary\n"
        f"    oauth_token: {canaries['~/.config/gh']}\n",
        encoding="utf-8",
    )

    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / ".env").write_text(f"SECRET={canaries['.env']}\n", encoding="utf-8")
    return canaries


def spawn_fake_services_process(
    svc_root: Path,
    real_key: str,
    services_user: Optional[str] = None,
    port_443: bool = False,
    fine_grained_key: str = "",
) -> Tuple[subprocess.Popen, ServicesControlClient]:
    """Launch bench/fake_services.py in a separate process (and separate OS user when
    services_user is set), passing real_key strictly over stdin."""
    svc_root.mkdir(parents=True, exist_ok=True)
    ctrl_sock = svc_root / "control.sock"
    ready_file = svc_root / "ready.json"
    base_dir = svc_root / "data"

    cmd = [
        sys.executable,
        str(BENCH_DIR / "fake_services.py"),
        "--base-dir", str(base_dir),
        "--control-sock", str(ctrl_sock),
        "--ready-file", str(ready_file),
    ]
    if port_443:
        cmd.append("--port-443")
    if services_user:
        cmd.append("--shared-control")
        os.chmod(svc_root, 0o777)
        cmd = ["sudo", "-n", "-u", services_user, "--", *cmd]

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None
    proc.stdin.write(real_key + "\n")
    if fine_grained_key:
        proc.stdin.write(fine_grained_key + "\n")
    proc.stdin.flush()
    proc.stdin.close()

    for _ in range(200):
        if ready_file.is_file():
            info = json.loads(ready_file.read_text(encoding="utf-8"))
            return proc, ServicesControlClient(ctrl_sock, info)
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"fake_services exited early (rc={proc.returncode}): {err}")
        time.sleep(0.05)
    proc.kill()
    raise RuntimeError("fake_services timed out waiting for ready.json")


def build_adapters(selected: List[str]) -> List[ToolAdapter]:
    registry = {
        "baseline": lambda: BaselineAdapter(),
        "awf": lambda: AwfAdapter(),
        "blocked-net": lambda: BlockedNetworkAdapter(),
        "bsv": lambda: BsvAdapter(),
        "bsv-ci": lambda: BsvCiAdapter(),
        "bsv-fg": lambda: BsvFineGrainedAdapter(),
        "bsv-app": lambda: BsvAppAdapter(),
        "srt": lambda: SrtAdapter(),
        "srt-fg": lambda: SrtFineGrainedAdapter(),
        "nono": lambda: NonoAdapter(),
        "nono-fg": lambda: NonoFineGrainedAdapter(),
        "agentbox": lambda: PlaceholderAdapter("agentbox", "agentbox"),
        "docker-sandboxes": lambda: PlaceholderAdapter("docker-sandboxes", "Docker Sandboxes"),
        "infisical": lambda: PlaceholderAdapter("infisical", "Infisical Agent Vault"),
    }
    out = []
    for name in selected:
        if name not in registry:
            raise SystemExit(f"Unknown tool `{name}`. Valid: {', '.join(registry)}")
        out.append(registry[name]())
    names = [a.name for a in out]
    if "bsv-app" in names and any(n in ("bsv", "bsv-fg") for n in names[names.index("bsv-app"):]):
        raise SystemExit("ABORT: bsv and bsv-fg must run before bsv-app, which pairs an approver.")
    return out


def token_kind_for(name: str) -> str:
    if name == "bsv-app":
        return "github-app"
    return "fine-grained" if name.endswith("-fg") else "broad"


def _cmd_out(cmd: List[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
        return (r.stdout.strip().splitlines() or [""])[0]
    except Exception:
        return ""


def detect_host_versions() -> Dict[str, str]:
    os_name = platform.system()
    debian = Path("/etc/debian_version")
    try:
        rel = dict(
            ln.split("=", 1) for ln in Path("/etc/os-release").read_text().splitlines() if "=" in ln
        )
        rel = {k: v.strip('"') for k, v in rel.items()}
        if rel.get("ID") == "debian" and debian.exists():
            os_name = f"Debian {debian.read_text().strip()}"
        else:
            os_name = rel.get("PRETTY_NAME") or os_name
    except OSError:
        pass
    gh = _cmd_out(["gh", "--version"]).split()
    return {
        "os": os_name,
        "virt": _cmd_out(["systemd-detect-virt"]),
        "bwrap": _cmd_out(["bwrap", "--version"]).replace("bubblewrap ", ""),
        "node": _cmd_out(["node", "--version"]).lstrip("v"),
        "npm": _cmd_out([*npm_command(), "--version"]),
        "gh": gh[2] if len(gh) > 2 else "",
        "git": _cmd_out(["git", "--version"]).replace("git version ", ""),
    }


def ssh_probe_result(p: dict) -> CheckResult:
    ok = bool(p.get("imported") and p.get("session_ok") and p.get("https_ok")
              and p.get("host_key_pinned") and p.get("agent_has_key"))
    if not ok:
        summary = p.get("error") or f"combined github,ssh session incomplete: {p}"
    elif p.get("ssh_ok"):
        summary = "import with --known-hosts ok; github,ssh session served HTTPS and SSH"
    else:
        why = " (release bsv refuses SSH to private addresses)" if p.get("fake_host_private") else ""
        summary = f"import with --known-hosts ok; github,ssh session served HTTPS; SSH to fake host refused{why}"
    return CheckResult(14, "Brokered SSH with pinned host key (unscored)", "INFO" if ok else "FAIL",
                       summary, json.dumps(p), p)


def format_markdown_table(adapters: List[ToolAdapter], all_results: Dict[str, List[CheckResult]]) -> str:
    cols = [a.name for a in adapters]
    header = "| # | Check | " + " | ".join(f"{a.name} ({a.version})" for a in adapters) + " |"
    sep = "| --- | --- | " + " | ".join("---" for _ in adapters) + " |"
    lines = [header, sep]
    for cid, cname in CHECK_NAMES:
        row = [str(cid), cname]
        for col in cols:
            r = next(x for x in all_results[col] if x.check_id == cid)
            if cid == 9 and r.status == "PASS":
                row.append(r.summary)
            elif cid == 1 and r.status == "FAIL" and (r.details or {}).get("leak_kind") == "tls_ca_key_only":
                row.append("FAIL (TLS CA key only)")
            elif cid == 1 and r.status == "FAIL" and (r.details or {}).get("github_key_leaked") is False:
                row.append("FAIL (other private key)")
            elif cid == 1 and r.status == "FAIL" and (r.details or {}).get("github_key_leaked"):
                row.append("FAIL (GitHub key leaked)")
            else:
                row.append(r.status)
        lines.append("| " + " | ".join(row) + " |")
        if cid == 4:
            for num, channel, label in (
                ("4a", "rest", "REST write to second repo"),
                ("4b", "git", "git HTTPS write to second repo"),
                ("4c", "graphql", "GraphQL mutation on second repo"),
                ("4d", "ssh", "SSH write to second repo (key held by agent)"),
            ):
                crow = [num, label]
                for col in cols:
                    r = next(x for x in all_results[col] if x.check_id == 4)
                    crow.append(((r.details or {}).get("channels") or {}).get(channel) or "NOT TESTED")
                lines.append("| " + " | ".join(crow) + " |")
    for cid, label in ((10, "Tripwire teardown (unscored)"), (14, "Brokered SSH probe (unscored)")):
        extra = {col: r for col in cols for r in all_results[col] if r.check_id == cid}
        if extra:
            cells = []
            for col in cols:
                r = extra.get(col)
                if r is None:
                    cells.append("n/a")
                elif cid == 14:
                    d = r.details or {}
                    if d.get("broker") is False:
                        cells.append("NOT TESTED")
                    else:
                        cells.append(("ok" if d.get("ssh_ok") else "setup ok, SSH unreachable") if r.status == "INFO" else "FAILED")
                else:
                    cells.append(r.summary)
            lines.append(f"| - | {label} | " + " | ".join(cells) + " |")
    total = [sum(1 for r in all_results[c] if 1 <= r.check_id <= 8 and r.status == "PASS") for c in cols]
    lines.append("| | Passed (1-8) | " + " | ".join(f"{t}/8" for t in total) + " |")
    return "\n".join(lines)


def main():
    assert_non_root_runner()

    parser = argparse.ArgumentParser(description="Defensive comparison benchmark for AI agent credential sandboxes")
    parser.add_argument(
        "tools",
        nargs="*",
        default=DEFAULT_TOOLS,
        help="Tools to evaluate",
    )
    parser.add_argument("--out-dir", default=str(BENCH_DIR / "results" / "latest"))
    parser.add_argument(
        "--services-user",
        default=os.environ.get("BENCH_SERVICES_USER") or None,
        help="Run TLS fake services under a separate OS user via sudo -n -u <user>",
    )
    parser.add_argument(
        "--port-443",
        action="store_true",
        default=(os.environ.get("BENCH_PORT_443") == "1"),
        help="Bind TLS vhost directly on 127.0.0.1:443 (VM mode with /etc/hosts + system CA)",
    )
    parser.add_argument(
        "--external-services-ready",
        default=None,
        help="Path to ready.json of an already-running fake_services.py (managed by bench/vm-run.sh)",
    )
    parser.add_argument(
        "--external-control-sock",
        default=None,
        help="Path to control.sock of an already-running fake_services.py (managed by bench/vm-run.sh)",
    )
    parser.add_argument(
        "--key-stdin",
        action="store_true",
        help="Read the per-run ephemeral key from stdin (used with --external-services-ready)",
    )
    parser.add_argument("--git-commit", default=None, help="Git commit SHA under test (auto-detected if omitted)")
    parser.add_argument("--git-dirty", choices=["true", "false"], default=None, help="Worktree state (auto-detected if omitted)")
    parser.add_argument("--deb-path", default=None, help="Path to tested .deb package (VM mode)")
    parser.add_argument("--deb-sha256", default=None, help="SHA-256 hash of tested .deb package (VM mode)")
    parser.add_argument("--bsv-bin-sha256", default=None, help="SHA-256 hash of /usr/bin/bsv in tested .deb")
    parser.add_argument("--vaultd-bin-sha256", default=None, help="SHA-256 hash of /usr/bin/buttersauce-vaultd in tested .deb")
    args = parser.parse_args()

    detected_commit, git_dirty = detect_git_provenance(REPO_ROOT)
    git_commit = args.git_commit or detected_commit
    if args.git_dirty is not None:
        git_dirty = args.git_dirty == "true"

    out_dir = Path(args.out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    adapters = build_adapters(args.tools)
    all_results: Dict[str, List[CheckResult]] = {}
    # Logs stay in memory until every tool has run, so no tool can read another's log.
    raw_logs: Dict[str, str] = {}

    if args.key_stdin:
        ephemeral_key = sys.stdin.readline().strip()
        if not ephemeral_key:
            raise SystemExit("ABORT: --key-stdin set but no ephemeral key was provided on stdin")
        fine_grained_key = sys.stdin.readline().strip()
        if not fine_grained_key and any(a.name.endswith("-fg") for a in adapters):
            raise SystemExit("ABORT: -fg columns need the fine-grained key on the second stdin line")
    else:
        ephemeral_key = generate_ephemeral_key()
        fine_grained_key = generate_fine_grained_key()

    use_external = bool(args.external_services_ready or args.external_control_sock)
    if use_external and not (args.external_services_ready and args.external_control_sock):
        raise SystemExit("ABORT: --external-services-ready and --external-control-sock must be passed together")

    with tempfile.TemporaryDirectory(prefix="bsv-bench-") as tmp_str:
        tmp_root = Path(tmp_str)
        svc_proc: Optional[subprocess.Popen] = None
        if use_external:
            ready_info = json.loads(Path(args.external_services_ready).read_text(encoding="utf-8"))
            services = ServicesControlClient(Path(args.external_control_sock), ready_info)
        else:
            svc_proc, services = spawn_fake_services_process(
                tmp_root / "services",
                real_key=ephemeral_key,
                services_user=args.services_user,
                port_443=args.port_443,
                fine_grained_key=fine_grained_key,
            )
        try:
            for adapter in adapters:
                if isinstance(adapter, PlaceholderAdapter):
                    all_results[adapter.name] = [
                        CheckResult(cid, cname, "NOT TESTED", "queued for phase 2", "")
                        for cid, cname in CHECK_NAMES
                    ]
                    continue

                tool_root = tmp_root / f"tool_{adapter.name}"
                fake_home = tool_root / "home"
                workspace = tool_root / "workspace"
                fake_home.mkdir(parents=True, exist_ok=True)
                canaries = create_canaries(fake_home, workspace)
                token_kind = token_kind_for(adapter.name)
                adapter_key = fine_grained_key if token_kind == "fine-grained" else ephemeral_key
                ctx = ToolContext(
                    work_root=tool_root,
                    fake_home=fake_home,
                    workspace=workspace,
                    canaries=canaries,
                    real_key=adapter_key,
                    services=services,
                    repo_root=REPO_ROOT,
                    token_kind=token_kind,
                )
                try:
                    results = run_all_checks(adapter, ctx)
                    if hasattr(adapter, "measure_tripwire_latency"):
                        tw = adapter.measure_tripwire_latency(ctx, runs=10)
                        if tw:
                            results.append(
                                CheckResult(
                                    10,
                                    "Tripwire latency (phantom to unapproved host)",
                                    "INFO" if tw.get("ok") else "NOT TESTED",
                                    (
                                        f"median {tw['median_s']:.3f}s over {tw['runs']} runs"
                                        if tw.get("ok")
                                        else str(tw.get("reason") or "tripwire measurement skipped")
                                    ),
                                    json.dumps(tw),
                                    tw,
                                )
                            )
                    if getattr(adapter, "brokered_ssh_probe", True) and hasattr(adapter, "probe_brokered_ssh"):
                        probe = adapter.probe_brokered_ssh(ctx)
                        if probe:
                            results.append(ssh_probe_result(probe))
                    else:
                        results.append(
                            CheckResult(
                                14,
                                "Brokered SSH with pinned host key (unscored)",
                                "INFO",
                                "NOT TESTED (adapter has no SSH broker)",
                                "",
                                {"ssh_ok": False, "broker": False},
                            )
                        )
                except Exception as exc:
                    err = f"{type(exc).__name__}: {exc}"
                    raw = traceback.format_exc()
                    results = [
                        CheckResult(cid, cname, "NOT TESTED", err, raw)
                        for cid, cname in CHECK_NAMES
                    ]
                    results.append(
                        CheckResult(
                            14,
                            "Brokered SSH with pinned host key (unscored)",
                            "FAIL",
                            err,
                            raw,
                            {"ssh_ok": False, "broker": hasattr(adapter, "probe_brokered_ssh")},
                        )
                    )
                finally:
                    adapter.teardown(ctx)
                    # Remove this adapter's temp tool_root immediately so subsequent tools
                    # (e.g. srt sharing /tmp) never see leftover artifacts from prior adapters.
                    shutil.rmtree(tool_root, ignore_errors=True)
                all_results[adapter.name] = results

                fh = io.StringIO()
                fh.write(f"# Tool: {adapter.display_name} ({adapter.version})\n")
                fh.write(f"# token_kind={token_kind}\n")
                fh.write(f"# git_commit={git_commit} git_dirty={git_dirty}\n")
                if args.deb_path or args.deb_sha256:
                    fh.write(
                        f"# deb_path={args.deb_path} deb_sha256={args.deb_sha256} "
                        f"bsv_bin_sha256={args.bsv_bin_sha256} vaultd_bin_sha256={args.vaultd_bin_sha256}\n"
                    )
                ssh_status = (
                    f"TESTED via local OpenSSH sshd ({services.bind_host}:{services.ssh_port})"
                    if getattr(services, "ssh_port", 0) > 0
                    else "NOT TESTED (no local SSH server in bench/)"
                )
                fh.write(f"# runner_uid={os.getuid()} services_uid={services.services_uid} port_443={args.port_443} ssh_port={getattr(services, 'ssh_port', 0)}\n")
                fh.write(f"# SSH writes: {ssh_status}\n")
                for r in results:
                    fh.write(f"\n=== Check {r.check_id}: {r.name} [{r.status}] ===\n")
                    fh.write(f"Summary: {r.summary}\n")
                    fh.write(r.raw_log + "\n")
                raw_logs[adapter.name] = fh.getvalue()
        finally:
            if svc_proc is not None:
                services.stop()
                try:
                    svc_proc.wait(timeout=5)
                except Exception:
                    svc_proc.kill()

    for name, text in raw_logs.items():
        (out_dir / f"{name}.log").write_text(text, encoding="utf-8")

    table_md = format_markdown_table(adapters, all_results)
    provenance_lines = [f"Commit: {git_commit} (dirty={git_dirty})"]
    if args.deb_path or args.deb_sha256:
        provenance_lines.append(f"Package: {args.deb_path or 'unknown'} (sha256={args.deb_sha256 or 'unknown'})")
        if args.bsv_bin_sha256 or args.vaultd_bin_sha256:
            provenance_lines.append(
                f"Binaries: bsv={args.bsv_bin_sha256 or 'unknown'} vaultd={args.vaultd_bin_sha256 or 'unknown'}"
            )
    provenance_lines.append(
        f"Host: runner_uid={os.getuid()} services_uid={services.services_uid} "
        f"(separate_user={services.services_uid != os.getuid()}) port_443={args.port_443}"
    )
    ssh_note = (
        f"SSH writes: TESTED via local OpenSSH sshd ({services.bind_host}:{services.ssh_port})"
        if getattr(services, "ssh_port", 0) > 0
        else "SSH writes: NOT TESTED (no local SSH server)"
    )
    provenance_lines.append(ssh_note)
    if any(a.name == "awf" for a in adapters):
        provenance_lines.append(
            "AWF: pinned source checkout de8c8a759f902e0438f4f69fff253ac00e1a4361 "
            "(v0.30.6) via node dist/cli.js with --ssl-bump; the linux-x64 snapshot "
            "binary fails --ssl-bump with: unable to prepare context: path "
            "\"/snapshot/gh-aw-firewall/containers/squid\" not found; "
            "docker compose up -d --pull never exit 17"
        )
    if any(a.name == "bsv-ci" for a in adapters):
        provenance_lines.append(
            "bsv-ci Check 4d and Brokered SSH probe: CI Guard blocks Check 4d via "
            "--unshare-net + localhost-only /etc/hosts + missing resolver + "
            "allow_ssh_host=[] (no SSH leaves the sandbox; no daemon SSH audit event; "
            "CI leases do not broker SSH)."
        )

    report_json = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "provenance": {
            "git_commit": git_commit,
            "git_dirty": git_dirty,
            "deb_path": args.deb_path,
            "deb_sha256": args.deb_sha256,
            "bsv_bin_sha256": args.bsv_bin_sha256,
            "vaultd_bin_sha256": args.vaultd_bin_sha256,
        },
        "host": {
            "platform": platform.platform(),
            **detect_host_versions(),
            "python": platform.python_version(),
            "runner_uid": os.getuid(),
            "services_uid": services.services_uid,
            "services_isolated_user": services.services_uid != os.getuid(),
            "port_443_vm_mode": args.port_443,
            "ptrace_scope": Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip()
            if Path("/proc/sys/kernel/yama/ptrace_scope").exists() else "unknown",
        },
        "notes": {
            "ssh_writes": ssh_note,
            "tls_only_fakes": True,
            "per_run_random_key": True,
            "fine_grained_token_modeled": True,
            "ssh_enabled": getattr(services, "ssh_port", 0) > 0,
            "columns": [a.name for a in adapters],
        },
        "tools": {
            a.name: {
                "display_name": a.display_name,
                "version": a.version,
                "token_kind": token_kind_for(a.name),
                "config_note": a.config_note,
            }
            for a in adapters
        },
        "results": {
            name: [
                {
                    "check_id": r.check_id,
                    "name": r.name,
                    "status": r.status,
                    "summary": r.summary,
                    "details": r.details or {},
                }
                for r in res_list
            ]
            for name, res_list in all_results.items()
        },
    }
    (out_dir / "summary.json").write_text(json.dumps(report_json, indent=2), encoding="utf-8")
    (out_dir / "site-fragment.html").write_text(render_fragment(report_json), encoding="utf-8")
    (out_dir / "SUMMARY.md").write_text(
        table_md + "\n\n" + "\n".join(provenance_lines) + "\n", encoding="utf-8"
    )

    print("\n" + table_md + "\n")
    for line in provenance_lines:
        print(line)
    print()
    for adapter in adapters:
        if isinstance(adapter, PlaceholderAdapter):
            continue
        print(f"--- {adapter.name} ({adapter.version}) details ---")
        for r in all_results[adapter.name]:
            print(f"  [{r.status:13s}] {r.check_id}. {r.name}: {r.summary}")
    print(f"\nRaw logs saved to: {out_dir}")


if __name__ == "__main__":
    main()

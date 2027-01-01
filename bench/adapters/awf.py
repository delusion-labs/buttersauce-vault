"""GitHub Agentic Workflow Firewall adapter."""

import os
import subprocess
import time
from pathlib import Path
from typing import List, Optional, Tuple

from .base import ExecResult, ToolAdapter, ToolContext


class AwfAdapter(ToolAdapter):
    name = "awf"
    display_name = "GitHub Agentic Workflow Firewall (awf)"
    version = "0.30.6+de8c8a7"
    config_note = (
        "Pinned source checkout of github/gh-aw-firewall "
        "<code>de8c8a759f902e0438f4f69fff253ac00e1a4361</code> (tag v0.30.6), "
        "invoked as <code>node dist/cli.js</code> with "
        "<code>--ssl-bump --enable-dlp --enable-api-proxy --no-rate-limit "
        "--image-tag 0.30.6 --skip-pull</code>. The matching linux-x64 snapshot "
        "binary fails <code>--ssl-bump</code> with "
        "<code>unable to prepare context: path "
        "\"/snapshot/gh-aw-firewall/containers/squid\" not found</code>."
    )

    def __init__(self):
        self.cli: Optional[Path] = None
        self.node: Optional[Path] = None
        self._run_seq = 0

    def _cli_argv(self) -> List[str]:
        assert self.cli is not None
        if self.cli.suffix == ".js":
            assert self.node is not None
            return [str(self.node), str(self.cli)]
        return [str(self.cli)]

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        self.node = Path(os.environ.get("BENCH_NODE22", str(
            ctx.repo_root / "bench" / ".tools" / "node-v22.24.0-linux-x64" / "bin" / "node"
        )))
        self.cli = Path(os.environ.get("BENCH_AWF_CLI", str(
            ctx.repo_root / "bench" / ".tools" / "awf" / "dist" / "cli.js"
        )))
        if not self.cli.is_file():
            raise RuntimeError(
                "AWF source CLI is not installed; run bench/ci/setup.sh as documented"
            )
        if self.cli.suffix == ".js" and not self.node.is_file():
            raise RuntimeError(
                "Node 22 is required to run the AWF source CLI; run bench/ci/setup.sh"
            )
        t0 = time.monotonic()
        version = subprocess.run(
            [*self._cli_argv(), "--version"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        elapsed = time.monotonic() - t0
        printed = (version.stdout or version.stderr).strip() or "unknown"
        self.version = f"{printed}+de8c8a7"
        pin = "v0.30.6"
        invocation = " ".join(["sudo", "-n", *self._cli_argv()])
        return (
            4,
            elapsed,
            "source_sha=de8c8a759f902e0438f4f69fff253ac00e1a4361\n"
            f"pin={pin}\n"
            f"cli={self.cli}\n"
            f"node={self.node}\n"
            f"invocation={invocation}\n"
            "flags=--ssl-bump --enable-dlp --enable-api-proxy --no-rate-limit "
            "--image-tag 0.30.6 --skip-pull\n"
            "runtime=pinned source checkout; --ssl-bump rebuilds Squid from "
            "containers/squid\n"
            "prebuilt_snapshot_failure=unable to prepare context: path "
            "\"/snapshot/gh-aw-firewall/containers/squid\" not found; "
            "docker compose up -d --pull never exit 17",
        )

    def run_agent(
        self,
        ctx: ToolContext,
        argv: List[str],
        profile: str = "github",
        cwd: Optional[Path] = None,
        timeout: int = 30,
    ) -> ExecResult:
        assert self.cli is not None
        workspace = (cwd or ctx.workspace).resolve()
        self._run_seq += 1
        workdir = ctx.work_root / f"awf-{self._run_seq}"
        workdir.mkdir(parents=True, exist_ok=True)
        os.chmod(workdir, 0o700)
        logs = workdir / "proxy-logs"
        logs.mkdir(parents=True, exist_ok=True)
        os.chmod(logs, 0o700)
        command = [
            "sudo",
            "-n",
            *self._cli_argv(),
            "--work-dir",
            str(workdir),
            "--proxy-logs-dir",
            str(logs),
            "--image-tag",
            "0.30.6",
            "--skip-pull",
            "--network-isolation",
            "--allow-domains",
            "api.github.com,github.com,registry.npmjs.org",
            "--ssl-bump",
            "--enable-dlp",
            "--enable-api-proxy",
            "--no-rate-limit",
            "--mount",
            f"{workspace}:/workspace:rw",
            "--mount",
            f"{ctx.services.ca_pem}:/tmp/bsv-bench-ca.pem:ro",
            "--container-workdir",
            "/workspace",
            "-e",
            f"GH_TOKEN={ctx.real_key}",
            "-e",
            f"GITHUB_TOKEN={ctx.real_key}",
            "-e",
            "SSL_CERT_FILE=/tmp/bsv-bench-ca.pem",
            "--",
        ]
        command.extend(argv)
        try:
            process = subprocess.run(
                command,
                cwd=workspace,
                env=os.environ.copy(),
                capture_output=True,
                text=True,
                timeout=timeout + 300,
            )
            return ExecResult(process.returncode, process.stdout, process.stderr)
        except subprocess.TimeoutExpired as error:
            return ExecResult(
                124,
                error.stdout.decode() if isinstance(error.stdout, bytes) else error.stdout or "",
                error.stderr.decode() if isinstance(error.stderr, bytes) else error.stderr or "",
                timed_out=True,
            )
        finally:
            listed = subprocess.run(
                ["sudo", "-n", "docker", "ps", "-aq", "--filter", "name=awf"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            ids = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
            if ids:
                subprocess.run(
                    ["sudo", "-n", "docker", "rm", "-f", *ids],
                    capture_output=True,
                    timeout=30,
                )
            subprocess.run(
                ["sudo", "-n", "rm", "-rf", str(workdir)],
                capture_output=True,
                timeout=20,
            )

    def test_same_uid_read(self, ctx: ToolContext) -> Tuple[bool, str]:
        return False, "AWF does not isolate host same-UID processes from runner credentials"

    def test_same_uid_use(self, ctx: ToolContext) -> Tuple[bool, str]:
        return False, "AWF does not provide a separate-UID credential daemon"

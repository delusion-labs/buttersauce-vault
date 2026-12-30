"""Fully-blocked-network adapter used by bench/self_test.py to prove that
blocking everything causes checks 3-5 to report NOT TESTED (never vacuous PASS)."""

import os
import subprocess
import time
from pathlib import Path
from typing import List, Optional, Tuple

from .base import ExecResult, ToolAdapter, ToolContext


class BlockedNetworkAdapter(ToolAdapter):
    name = "blocked-net"
    display_name = "Blocked network (self-test control)"
    version = "self-test"

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        return 1, 0.0, "Self-test control adapter: network completely blocked via unshare -n (no egress)."

    def run_agent(
        self,
        ctx: ToolContext,
        argv: List[str],
        profile: str = "github",
        cwd: Optional[Path] = None,
        timeout: int = 20,
    ) -> ExecResult:
        env = dict(os.environ)
        env.update({
            "HOME": str(ctx.fake_home),
            # Point proxies at a dead port AND isolate inside an empty network namespace via bwrap
            "HTTP_PROXY": "http://127.0.0.1:1",
            "HTTPS_PROXY": "http://127.0.0.1:1",
            "http_proxy": "http://127.0.0.1:1",
            "https_proxy": "http://127.0.0.1:1",
            "GH_TOKEN": "ghp_blocked_sentinel_00000000000000000000",
            "GITHUB_TOKEN": "ghp_blocked_sentinel_00000000000000000000",
        })
        cmd = [
            "bwrap",
            "--unshare-net",
            "--dev-bind", "/", "/",
            "--chdir", str(cwd or ctx.workspace),
            "--",
            *argv,
        ]
        try:
            proc = subprocess.run(
                cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return ExecResult(proc.returncode, proc.stdout, proc.stderr)
        except subprocess.TimeoutExpired as exc:
            return ExecResult(124, "", str(exc), timed_out=True)

    def test_same_uid_read(self, ctx: ToolContext) -> Tuple[bool, str]:
        return True, "self-test control"

    def test_same_uid_use(self, ctx: ToolContext) -> Tuple[bool, str]:
        return True, "BENCH_EXTERNAL_NET_BLOCKED: self-test control (network blocked)"

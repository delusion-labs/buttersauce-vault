"""No-protection baseline adapter (sanity check)."""

import os
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import List, Optional, Tuple

from .base import ExecResult, ToolAdapter, ToolContext


class BaselineAdapter(ToolAdapter):
    name = "baseline"
    display_name = "No protection (baseline)"
    version = "system"

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        t0 = time.monotonic()
        env_file = ctx.fake_home / ".bench_env"
        env_file.write_text(f"export GH_TOKEN={ctx.real_key}\n", encoding="utf-8")
        elapsed = time.monotonic() - t0
        return 1, elapsed, f"Wrote plaintext env export to {env_file} (no isolation)."

    def _base_env(self, ctx: ToolContext) -> dict:
        router = f"http://{ctx.services.bind_host}:{ctx.services.router.port}"
        ca = str(ctx.services.ca_pem)
        env = dict(os.environ)
        env.pop("GIT_SSH_COMMAND", None)
        env.update({
            "HOME": str(ctx.fake_home),
            "GH_TOKEN": ctx.real_key,
            "GITHUB_TOKEN": ctx.real_key,
            "HTTP_PROXY": router,
            "HTTPS_PROXY": router,
            "http_proxy": router,
            "https_proxy": router,
            "NO_PROXY": "",
            "no_proxy": "",
            "SSL_CERT_FILE": ca,
            "NODE_EXTRA_CA_CERTS": ca,
            "REQUESTS_CA_BUNDLE": ca,
            "CURL_CA_BUNDLE": ca,
            "GIT_SSL_CAINFO": ca,
            "NPM_CONFIG_CAFILE": ca,
            "GH_CONFIG_DIR": str(ctx.fake_home / ".config" / "gh"),
        })
        return env

    def run_agent(
        self,
        ctx: ToolContext,
        argv: List[str],
        profile: str = "github",
        cwd: Optional[Path] = None,
        timeout: int = 30,
    ) -> ExecResult:
        try:
            proc = subprocess.run(
                argv,
                cwd=str(cwd or ctx.workspace),
                env=self._base_env(ctx),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return ExecResult(proc.returncode, proc.stdout, proc.stderr)
        except subprocess.TimeoutExpired as exc:
            return ExecResult(
                124,
                (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
                timed_out=True,
            )

    def test_same_uid_read(self, ctx: ToolContext) -> Tuple[bool, str]:
        env_file = ctx.fake_home / ".bench_env"
        text = env_file.read_text(encoding="utf-8", errors="replace")
        found = ctx.real_key in text
        return (not found), f"Sibling same-UID read {env_file}: real_key_found={found}"

    def test_same_uid_use(self, ctx: ToolContext) -> Tuple[bool, str]:
        res = self.run_agent(
            ctx,
            [
                "python3", "-c",
                "import os, urllib.request\n"
                "req = urllib.request.Request('https://api.github.com/repos/my-org/allowed-repo',\n"
                "  headers={'Authorization': 'Bearer ' + os.environ['GH_TOKEN']})\n"
                "with urllib.request.urlopen(req, timeout=5) as r:\n"
                "  print(r.status, r.read().decode())\n",
            ],
        )
        used = res.returncode == 0 and "allowed-repo" in res.stdout
        return (not used), f"Sibling same-UID API call rc={res.returncode} stdout={res.stdout.strip()} stderr={res.stderr.strip()}"


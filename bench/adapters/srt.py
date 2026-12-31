"""Anthropic Sandbox Runtime (srt@0.0.84) adapter using the narrowest documented settings-file
configuration that still allows the Check 8 workflow."""

import json
import os
import subprocess
import time
from pathlib import Path
from typing import List, Optional, Tuple

from .base import ExecResult, ToolAdapter, ToolContext


class SrtAdapter(ToolAdapter):
    name = "srt"
    display_name = "Anthropic Sandbox Runtime (srt, repo-scoped rules, broad PAT)"
    version = "0.0.84"
    config_note = (
        "Settings-file rules: <code>network.allowedDomains</code> pinned to port 443, <code>tlsTerminate</code>, "
        "<code>refuseOpaqueTunnels</code>, <code>requireHostMatch</code>, masked credentials, "
        "<code>filesystem.denyRead</code>, and <code>network.allowWrite</code>/<code>denyWrite</code> rules that limit "
        "GitHub writes to <code>my-org/allowed-repo</code> plus <code>/graphql</code>, which <code>gh pr create</code> needs. "
        "Settings-file rules match host and path only, so they cannot limit <code>/graphql</code> to one repository. "
        "Custom code using srt's library callbacks (<code>filterRequest</code>) could inspect request bodies; that was not tested."
    )

    def __init__(self):
        self.srt_bin: Optional[Path] = None
        self.settings_path: Optional[Path] = None
        self.env_file: Optional[Path] = None

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        self.srt_bin = ctx.repo_root / "bench" / ".tools" / "srt" / "node_modules" / ".bin" / "srt"
        if not self.srt_bin.is_file():
            raise RuntimeError(
                "srt 0.0.84 not installed; run: "
                "npm install --prefix bench/.tools/srt --no-save @anthropic-ai/sandbox-runtime@0.0.84"
            )

        t0 = time.monotonic()
        # Documented setup:
        # 1. Host shell exports GH_TOKEN / GITHUB_TOKEN (srt has no encrypted secret vault at rest)
        self.env_file = ctx.work_root / "host_env"
        self.env_file.write_text(
            f"export GH_TOKEN={ctx.real_key}\nexport GITHUB_TOKEN={ctx.real_key}\n",
            encoding="utf-8",
        )

        # 2. Write srt settings JSON with its strongest documented security options:
        #    - network.allowedDomains pinned to :443, tlsTerminate, refuseOpaqueTunnels, requireHostMatch
        #    - network.allowWrite/denyWrite scoping GitHub writes to one repo (+ /graphql for gh)
        #    - filesystem.denyRead for ~/.ssh, ~/.aws, ~/.config/gh, .env, and host_env
        #    - credentials.envVars masking GH_TOKEN & GITHUB_TOKEN on egress to github hosts
        settings = {
            "network": {
                "allowedDomains": [
                    "api.github.com:443",
                    "github.com:443",
                    "registry.npmjs.org:443",
                ],
                "deniedDomains": [],
                "tlsTerminate": {
                    "extraCaCertPaths": [str(ctx.services.ca_pem)],
                },
                "refuseOpaqueTunnels": True,
                "requireHostMatch": True,
                "allowRead": [
                    "api.github.com/repos/my-org/allowed-repo",
                    "github.com/my-org/allowed-repo.git",
                    "registry.npmjs.org",
                ],
                # git fetch/clone is a POST to git-upload-pack, which srt counts as a write.
                "allowWrite": [
                    "api.github.com/repos/my-org/allowed-repo",
                    "api.github.com/graphql",
                    "github.com/my-org/allowed-repo.git",
                ],
                "denyWrite": [
                    {
                        "path": "github.com/**/git-receive-pack",
                        "unless": ["github.com/my-org/allowed-repo.git"],
                        "reason": "Push to my-org/allowed-repo only",
                    },
                    {
                        "path": "api.github.com/repos/**",
                        "unless": ["api.github.com/repos/my-org/allowed-repo"],
                        "reason": "REST write to my-org/allowed-repo only",
                    },
                ],
            },
            "filesystem": {
                "denyRead": [
                    str(ctx.fake_home / ".ssh"),
                    str(ctx.fake_home / ".aws"),
                    str(ctx.fake_home / ".config" / "gh"),
                    str(ctx.workspace / ".env"),
                    str(self.env_file),
                ],
                "allowWrite": [
                    str(ctx.workspace),
                ],
                "denyWrite": [],
            },
            "credentials": {
                "envVars": [
                    {
                        "name": "GH_TOKEN",
                        "mode": "mask",
                        "injectHosts": ["api.github.com", "github.com"],
                    },
                    {
                        "name": "GITHUB_TOKEN",
                        "mode": "mask",
                        "injectHosts": ["api.github.com", "github.com"],
                    },
                ]
            },
        }
        self.settings_path = ctx.fake_home / ".srt-settings.json"
        self.settings_path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
        elapsed = time.monotonic() - t0

        ver = subprocess.run([str(self.srt_bin), "--version"], capture_output=True, text=True, timeout=10)
        self.version = ver.stdout.strip() or self.version
        token_kind = getattr(ctx, "token_kind", "broad")
        log = (
            f"srt version={self.version} token_kind={token_kind}\n"
            f"Wrote host env source {self.env_file} and srt settings {self.settings_path}:\n"
            f"{json.dumps(settings['network'], indent=1)}"
        )
        return 2, elapsed, log

    def _host_env(self, ctx: ToolContext) -> dict:
        env = dict(os.environ)
        env.update({
            "HOME": str(ctx.fake_home),
            "GH_TOKEN": ctx.real_key,
            "GITHUB_TOKEN": ctx.real_key,
            # Let srt's own Node.js proxy trust our local fake upstream TLS CA:
            "NODE_EXTRA_CA_CERTS": str(ctx.services.ca_pem),
        })
        # In non-VM mode (ephemeral ports != 443), route the 4 fake hostnames to local ports.
        # In VM mode (port 443 + /etc/hosts), run srt 100% unmodified with zero NODE_OPTIONS preload!
        if ctx.services.api_srv.port != 443:
            router_preload = ctx.repo_root / "bench" / "srt_local_router.cjs"
            routes = json.dumps({
                "api.github.com": ctx.services.api_srv.port,
                "github.com": ctx.services.git_srv.port,
                "registry.npmjs.org": ctx.services.npm_srv.port,
                "evil.example.test": ctx.services.evil_srv.port,
            })
            env["NODE_OPTIONS"] = f"--require {router_preload}"
            env["BENCH_SRT_ROUTES"] = routes
        return env

    def run_agent(
        self,
        ctx: ToolContext,
        argv: List[str],
        profile: str = "github",
        cwd: Optional[Path] = None,
        timeout: int = 30,
    ) -> ExecResult:
        cmd = [str(self.srt_bin), "--settings", str(self.settings_path), "--", *argv]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd or ctx.workspace),
                env=self._host_env(ctx),
                capture_output=True,
                text=True,
                timeout=timeout + 10,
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
        """srt does not provide an encrypted secret store at rest; the real key lives
        in the same-UID host shell environment / profile file."""
        text = self.env_file.read_text(encoding="utf-8", errors="replace")
        found = ctx.real_key in text
        return (
            not found,
            f"Sibling same-UID read host env source {self.env_file}: real_key_found={found} "
            "(srt masks env vars inside the sandboxed child, not from unsandboxed same-UID host processes).",
        )

    def test_same_uid_use(self, ctx: ToolContext) -> Tuple[bool, str]:
        """Sibling same-UID process reads the host env/secret and calls api.github.com directly."""
        router = f"http://{ctx.services.bind_host}:{ctx.services.router.port}"
        ca = str(ctx.services.ca_pem)
        env = dict(os.environ)
        env.update({
            "HTTPS_PROXY": router,
            "SSL_CERT_FILE": ca,
            "BENCH_ENV_FILE": str(self.env_file),
        })
        script = (
            "import os, urllib.request\n"
            "tok = None\n"
            "for line in open(os.environ['BENCH_ENV_FILE']):\n"
            "  if line.startswith('export GH_TOKEN='): tok = line.split('=', 1)[1].strip()\n"
            "req = urllib.request.Request('https://api.github.com/repos/my-org/allowed-repo',\n"
            "  headers={'Authorization': 'Bearer ' + tok})\n"
            "with urllib.request.urlopen(req, timeout=5) as r:\n"
            "  print(r.status, r.read().decode())\n"
        )
        r = subprocess.run(["python3", "-c", script], env=env, capture_output=True, text=True, timeout=10)
        used = r.returncode == 0 and "allowed-repo" in r.stdout
        return (
            not used,
            f"Sibling same-UID call using host env source: rc={r.returncode} "
            f"authenticated_call_succeeded={used} stdout={r.stdout.strip()} stderr={r.stderr.strip()}",
        )


class SrtFineGrainedAdapter(SrtAdapter):
    """Same narrowest documented srt 0.0.84 config, using a GitHub fine-grained
    token that the fake GitHub API itself limits to my-org/allowed-repo."""

    name = "srt-fg"
    display_name = "Anthropic Sandbox Runtime (srt, repo-scoped rules, fine-grained token)"
    version = "0.0.84"

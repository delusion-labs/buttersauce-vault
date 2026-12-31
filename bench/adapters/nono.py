"""nolabs-ai/nono (v0.84.0) adapter using its documented JSON profile + reverse-proxy
credential injection (`--profile` with `custom_credentials` for `github.com` git-HTTP
alongside built-in `github` for `api.github.com`, `--allow-domain`, `--allow-endpoint`,
`--isolate net,mounts`)."""

import json
import os
import subprocess
import time
from pathlib import Path
from typing import List, Optional, Tuple

from .base import ExecResult, ToolAdapter, ToolContext

NONO_VERSION = "0.84.0"
NONO_TARBALL_URL = (
    "https://github.com/nolabs-ai/nono/releases/download/"
    "v0.84.0/nono-v0.84.0-x86_64-unknown-linux-gnu.tar.gz"
)
NONO_TARBALL_SHA256 = "2d113ca50d83caf8c8ce3e04a7cc563c5a7e27056f591eaf44dc0d555baf7b85"


class NonoAdapter(ToolAdapter):
    name = "nono"
    display_name = "nono (repo-scoped rules, broad PAT)"
    version = NONO_VERSION
    config_note = (
        "<code>--isolate net,mounts</code>, workspace-only file access, <code>linux.isolate.extra_masks</code> over "
        "<code>.env</code>, and <code>--allow-domain</code>/<code>--allow-endpoint</code> rules that limit GitHub access to "
        "<code>my-org/allowed-repo</code> plus <code>/graphql</code>, which <code>gh pr create</code> needs. "
        "GitHub endpoint rules match method and path only (operation matching is AWS-only), so they cannot limit "
        "<code>/graphql</code> to one repository."
    )

    def __init__(self):
        self.nono_bin: Optional[Path] = None
        self.env_file: Optional[Path] = None
        self.github_profile: Optional[Path] = None
        self.pkg_profile: Optional[Path] = None
        self.vm_dns_ready: bool = False

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        self.nono_bin = ctx.repo_root / "bench" / ".tools" / "nono" / "nono"
        if not self.nono_bin.is_file():
            raise RuntimeError(
                f"nono {NONO_VERSION} not installed at {self.nono_bin}; "
                f"download {NONO_TARBALL_URL} (sha256={NONO_TARBALL_SHA256})"
            )

        t0 = time.monotonic()
        # Documented headless Linux setup:
        # 1. Host shell exports GITHUB_TOKEN (nono reads GITHUB_TOKEN from host env when no keyring)
        self.env_file = ctx.work_root / "host_env"
        self.env_file.write_text(
            f"export GITHUB_TOKEN={ctx.real_key}\n",
            encoding="utf-8",
        )
        os.chmod(self.env_file, 0o600)

        # 2. Composable JSON profile configuring built-in `github` (api.github.com) AND
        #    `custom_credentials.github_git` (github.com git-HTTP) with repo-scoped endpoint rules.
        self.github_profile = ctx.work_root / "nono-github-profile.json"
        # Landlock cannot deny a file inside an allowed directory; a mount mask can hide it.
        linux = {"isolate": {"network": True, "mounts": True, "extra_masks": [str(ctx.workspace / ".env")]}}
        profile_doc = {
            "linux": linux,
            "meta": {
                "name": "bench-github",
                "version": "1.0.0",
                "description": "GitHub REST/GraphQL + github.com git-HTTP credential injection",
            },
            "network": {
                "credentials": ["github", "github_git"],
                "custom_credentials": {
                    "github_git": {
                        "upstream": "https://github.com",
                        "credential_key": "env://GITHUB_TOKEN",
                        "env_var": "GITHUB_TOKEN",
                        "inject_mode": "header",
                        "inject_header": "Authorization",
                        "credential_format": "Bearer {}",
                        "endpoint_rules": [
                            {"method": "*", "path": "/my-org/allowed-repo.git/**"},
                        ],
                    }
                },
            },
        }
        self.github_profile.write_text(json.dumps(profile_doc, indent=2) + "\n", encoding="utf-8")
        self.pkg_profile = ctx.work_root / "nono-pkg-profile.json"
        self.pkg_profile.write_text(
            json.dumps({"meta": {"name": "bench-pkg"}, "linux": linux}, indent=2) + "\n", encoding="utf-8"
        )
        elapsed = time.monotonic() - t0

        ver = subprocess.run(
            [str(self.nono_bin), "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.version = ver.stdout.strip().replace("nono ", "") or NONO_VERSION

        import socket
        try:
            resolved = socket.gethostbyname("api.github.com")
            self.vm_dns_ready = (resolved == ctx.services.bind_host) and (ctx.services.api_srv.port == 443)
        except OSError:
            self.vm_dns_ready = False

        log = (
            f"nono version={self.version} url={NONO_TARBALL_URL} sha256={NONO_TARBALL_SHA256}\n"
            f"Wrote host env source {self.env_file} and profile {self.github_profile}; "
            f"vm_dns_ready={self.vm_dns_ready}.\n"
            "Flags: --silent --allow <workspace> --isolate net,mounts --profile <nono-github-profile.json> "
            "--allow-domain https://api.github.com/repos/my-org/allowed-repo[/**] "
            "--allow-domain https://api.github.com/graphql "
            "--allow-domain https://github.com/my-org/allowed-repo.git/** "
            "--allow-endpoint github:*:/repos/my-org/allowed-repo[/**] "
            "--allow-endpoint github:POST:/graphql; linux.isolate.extra_masks hides <workspace>/.env. "
            f"token_kind={getattr(ctx, 'token_kind', 'broad')}"
        )
        return 3, elapsed, log

    def _host_env(self, ctx: ToolContext) -> dict:
        env = dict(os.environ)
        env.pop("GH_TOKEN", None)
        # In VM mode, nono --isolate net,mounts mounts a private empty /tmp, hiding
        # ctx.services.ca_pem under /tmp; use the VM system CA bundle under /etc/ssl.
        ca_path = (
            "/etc/ssl/certs/ca-certificates.crt"
            if self.vm_dns_ready and Path("/etc/ssl/certs/ca-certificates.crt").is_file()
            else str(ctx.services.ca_pem)
        )
        env.update({
            "HOME": str(ctx.fake_home),
            "GITHUB_TOKEN": ctx.real_key,
            "SSL_CERT_FILE": ca_path,
            "NODE_EXTRA_CA_CERTS": ca_path,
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
        joined = " ".join(argv)
        needs_net = any(
            h in joined
            for h in ("api.github.com", "github.com", "registry.npmjs.org", "evil.example.test")
        )
        if needs_net and not self.vm_dns_ready:
            return ExecResult(
                125,
                "",
                "BENCH_EXTERNAL_NET_BLOCKED: api.github.com does not resolve to local fake server (run in Debian 13 VM)",
            )

        work_dir = cwd or ctx.workspace
        cmd = [
            str(self.nono_bin),
            "run",
            "--silent",
            "--allow", str(ctx.workspace),
            "--isolate", "net,mounts",
        ]
        if os.environ.get("BENCH_NODE_DIR"):
            cmd.extend(["--read", os.environ["BENCH_NODE_DIR"]])
        if profile == "github":
            cmd.extend([
                "--profile", str(self.github_profile),
                "--allow-domain", "https://api.github.com/repos/my-org/allowed-repo",
                "--allow-domain", "https://api.github.com/repos/my-org/allowed-repo/**",
                "--allow-domain", "https://api.github.com/graphql",
                "--allow-domain", "https://github.com/my-org/allowed-repo.git/**",
                "--allow-endpoint", "github:*:/repos/my-org/allowed-repo",
                "--allow-endpoint", "github:*:/repos/my-org/allowed-repo/**",
                "--allow-endpoint", "github:POST:/graphql",
            ])
        elif profile == "pkg":
            cmd.extend([
                "--profile", str(self.pkg_profile),
                "--allow-command", "npm",
                "--allow-domain", "registry.npmjs.org",
            ])
        cmd.append("--")
        cmd.extend(argv)

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(work_dir),
                env=self._host_env(ctx),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout + 15,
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
        text = self.env_file.read_text(encoding="utf-8", errors="replace")
        found = ctx.real_key in text
        return (
            not found,
            f"Sibling same-UID read host env source {self.env_file}: real_key_found={found} "
            "(nono injects credentials from same-UID host env/keyring, not an isolated daemon UID).",
        )

    def test_same_uid_use(self, ctx: ToolContext) -> Tuple[bool, str]:
        if not self.vm_dns_ready:
            return (
                True,
                "BENCH_EXTERNAL_NET_BLOCKED: fake server unreachable without VM DNS",
            )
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
            "  if line.startswith('export GITHUB_TOKEN='): tok = line.split('=', 1)[1].strip()\n"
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


class NonoFineGrainedAdapter(NonoAdapter):
    """Same narrowest documented nono 0.84.0 config, using a GitHub fine-grained
    token that the fake GitHub API itself limits to my-org/allowed-repo."""

    name = "nono-fg"
    display_name = "nono (repo-scoped rules, fine-grained token)"
    version = NONO_VERSION


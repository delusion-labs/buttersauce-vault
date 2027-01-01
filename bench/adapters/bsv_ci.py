"""Buttersauce CI Guard benchmark adapter using the packaged release daemon."""

import hashlib
import json
import os
import secrets
import subprocess
import time
from pathlib import Path
from typing import List, Optional, Tuple

from .base import ExecResult, ToolContext
from .bsv import BsvAdapter


class BsvCiAdapter(BsvAdapter):
    name = "bsv-ci"
    display_name = "Buttersauce CI Guard"
    version = "1.1.0"
    brokered_ssh_probe = False

    def __init__(self):
        super().__init__()
        self.entitlement = Path(os.environ.get("BENCH_CI_ENTITLEMENT", ""))
        self.approver_seed = Path(os.environ.get("BENCH_CI_APPROVER_KEY", ""))
        self.approver_pubkey = os.environ.get("BENCH_CI_APPROVER_PUBKEY", "")
        self.ci_key_id = ""

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        steps, elapsed, log = super().setup(ctx)
        if (
            not self.entitlement.is_file()
            or not self.approver_seed.is_file()
            or not self.approver_pubkey
        ):
            raise RuntimeError(
                "BsvCiAdapter requires BENCH_CI_ENTITLEMENT, "
                "BENCH_CI_APPROVER_KEY, and BENCH_CI_APPROVER_PUBKEY"
            )
        env = self._cli_env(ctx, include_pass=True)
        license_set = subprocess.run(
            [str(self.bsv_bin), "license", "set", str(self.entitlement)],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if license_set.returncode != 0:
            raise RuntimeError(f"CI entitlement install failed: {license_set.stderr}")
        paired_dir = ctx.work_root / "ci_paired_approver"
        paired_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(paired_dir, 0o700)
        self.approver_key = paired_dir / "approver.key"
        if self.approver_bin is None or not Path(self.approver_bin).is_file():
            raise RuntimeError("bsv-approver binary is required after CI approver pairing")
        env_kg = self._cli_env(ctx, include_pass=False)
        env_kg["BSV_APPROVER_PASSPHRASE"] = self.approver_passphrase
        kg = subprocess.run(
            [str(self.approver_bin), "keygen", "--key", str(self.approver_key)],
            env=env_kg,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if kg.returncode != 0:
            raise RuntimeError(f"CI approval keygen failed: {kg.stderr}")
        pub_hex = ""
        for line in kg.stdout.splitlines():
            if line.startswith("pubkey="):
                pub_hex = line.split("=", 1)[1].strip()
        if not pub_hex:
            raise RuntimeError(f"could not parse pubkey from CI approval keygen: {kg.stdout}")
        pair_local = self._run_cli(
            ctx,
            [
                "approver",
                "pair",
                "--label",
                "bench-ci-approval-key",
                "--pubkey",
                pub_hex,
            ],
            timeout=20,
            approve=False,
        )
        if pair_local.returncode != 0:
            raise RuntimeError(f"CI approval key pairing failed: {pair_local.stderr}")
        pair = self._run_cli(
            ctx,
            [
                "approver",
                "pair",
                "--label",
                "bench-ci-approver",
                "--pubkey",
                self.approver_pubkey,
            ],
            timeout=20,
            approve=True,
        )
        if pair.returncode != 0:
            raise RuntimeError(f"CI approver pairing failed: {pair.stderr}")
        listed = subprocess.run(
            [str(self.bsv_bin), "approver", "list"],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.ci_key_id = ""
        want_pub = self.approver_pubkey.strip().lower()
        for line in listed.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[-1].lower() == want_pub:
                self.ci_key_id = parts[0]
                break
        if not self.ci_key_id:
            raise RuntimeError(
                "CI approver list did not include the lease-signing pubkey: "
                + listed.stdout.strip()
            )
        return (
            steps + 4,
            elapsed,
            log
            + "\nInstalled signed CI entitlement and external approver.\n"
            + f"Approver key_id={self.ci_key_id}\n"
            + "Paired encrypted --approver-key for gated commands after A20.",
        )

    def run_agent(
        self,
        ctx: ToolContext,
        argv: List[str],
        profile: str = "github",
        cwd: Optional[Path] = None,
        timeout: int = 30,
    ) -> ExecResult:
        assert self.bsv_bin is not None
        work = (cwd or ctx.workspace).resolve()
        work.mkdir(parents=True, exist_ok=True)
        if not (work / ".git").exists():
            subprocess.run(["git", "init", "-q"], cwd=work, check=True)
            subprocess.run(
                ["git", "config", "user.email", "bench@example.test"],
                cwd=work,
                check=True,
            )
            subprocess.run(["git", "config", "user.name", "Bench"], cwd=work, check=True)
            subprocess.run(["git", "add", "."], cwd=work, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "bench"], cwd=work, check=True)
        wrapper = work / "bench-ci-agent.sh"
        wrapper.write_text("#!/bin/sh\nexec \"$@\"\n", encoding="utf-8")
        wrapper.chmod(0o700)
        command = [f"./{wrapper.name}", *argv]
        lease_path = ctx.work_root / f"ci-{secrets.token_hex(6)}.json"
        signed_path = lease_path.with_suffix(".signed.json")
        proof_path = lease_path.with_suffix(".bsvproof")
        lease = {
            "schema_version": 1,
            "policy_version": "bench-ci-1.1.0",
            "lease_id": secrets.token_hex(16),
            "repo": "my-org/allowed-repo",
            "branch": "refs/heads/main",
            "job_id": f"bench-{profile}-{int(time.time_ns())}",
            "command_sha256": hashlib.sha256(
                json.dumps(command, separators=(",", ":")).encode()
            ).hexdigest(),
            "agent_config_path": wrapper.name,
            "agent_config_sha256": hashlib.sha256(wrapper.read_bytes()).hexdigest(),
            "allowed_hosts": [
                "api.github.com",
                "github.com",
                "registry.npmjs.org",
            ],
            "allowed_methods_paths": [
                {"host": "api.github.com", "method": "GET", "path": "/repos/*"},
                {"host": "api.github.com", "method": "POST", "path": "/repos/*"},
                {"host": "api.github.com", "method": "PUT", "path": "/repos/*"},
                {"host": "api.github.com", "method": "POST", "path": "/graphql"},
                {"host": "github.com", "method": "GET", "path": "/*"},
                {"host": "github.com", "method": "POST", "path": "/*"},
                {"host": "registry.npmjs.org", "method": "GET", "path": "/*"},
            ],
            "workflow_write_deny": True,
            "cross_repo_deny": True,
            "additional_immutable_paths": [
                ".claude/settings.local.json",
                ".vscode/tasks.json",
                "CLAUDE.md",
                "AGENTS.md",
            ],
            "max_duration_secs": timeout,
            "max_requests": 200,
            "max_usd_cents": 100,
            "expires_at": int(time.time()) + timeout,
            "approval": {
                "key_id": self.ci_key_id,
                "signature_ed25519": "00" * 64,
            },
        }
        lease_path.write_text(json.dumps(lease, indent=2) + "\n", encoding="utf-8")
        env = self._cli_env(ctx, include_pass=True)
        signed = subprocess.run(
            [
                str(self.bsv_bin),
                "ci",
                "sign-lease",
                "--lease",
                str(lease_path),
                "--key-file",
                str(self.approver_seed),
                "--out",
                str(signed_path),
            ],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if signed.returncode != 0:
            return ExecResult(signed.returncode, signed.stdout, signed.stderr)
        result = subprocess.run(
            [
                str(self.bsv_bin),
                "ci",
                "run",
                "--lease",
                str(signed_path),
                "--entitlement",
                str(self.entitlement),
                "--proof-out",
                str(proof_path),
                "--",
                *command,
            ],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout + 20,
        )
        if proof_path.exists():
            try:
                payload = json.loads(proof_path.read_text(encoding="utf-8")).get("payload", {})
                reason = payload.get("revocation_reason") or ""
                decisions = json.dumps(payload.get("decisions") or [], separators=(",", ":"))
            except (OSError, json.JSONDecodeError):
                reason = "unreadable-proof"
                decisions = "[]"
            proof_note = (
                f"\nBSV_CI_PROOF={proof_path}\n"
                f"BSV_CI_REASON={reason}\n"
                f"BSV_CI_DECISIONS={decisions}\n"
            )
        else:
            proof_note = (
                "\nBSV_CI_PROOF=missing\n"
                "BSV_CI_REASON=no-proof\n"
                "BSV_CI_DECISIONS=[]\n"
            )
        return ExecResult(result.returncode, result.stdout + proof_note, result.stderr)

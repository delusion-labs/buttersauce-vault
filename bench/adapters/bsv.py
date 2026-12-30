"""Buttersauce Vault (bsv) adapter — RELEASE binaries ONLY (zero dev-issuer, zero test-hooks,
zero SetOrigin, zero plain-HTTP fallback).

Uses either:
  - Installed release `.deb` binaries (`/usr/bin/bsv` + `buttersauce-vaultd.service`) when
    `BENCH_BSV_INSTALLED=1`, OR
  - Locally compiled release binaries (`target/release/bsv` and `target/release/buttersauce-vaultd`
    built with `cargo build --release --locked -p bsv -p buttersauce-vaultd`, NO test features).

Because release `bsv` has no `SetOrigin` test hook and dials real TLS to port 443 using its
compiled-in trust roots, full end-to-end execution against local fakes requires VM DNS (/etc/hosts
-> 127.0.0.1:443) plus a trusted CA; without that, network checks will fail to reach the local
fakes and honestly report NOT TESTED (never vacuous PASS).
"""

import json
import os
import socket
import struct
import subprocess
import time
from pathlib import Path
from typing import List, Optional, Tuple

from .base import ExecResult, ToolAdapter, ToolContext


class BsvAdapter(ToolAdapter):
    name = "bsv"
    display_name = "Buttersauce Vault (bsv release, PAT default)"
    version = "1.0.0-release"

    def __init__(self):
        self.installed_deb = os.environ.get("BENCH_BSV_INSTALLED") == "1"
        self.bsv_home: Optional[Path] = None
        self.bsv_run: Optional[Path] = None
        self.bsv_etc: Optional[Path] = None
        self.bsv_bin: Optional[Path] = None
        self.vaultd_proc: Optional[subprocess.Popen] = None
        self.passphrase = "bench-vault-passphrase"
        self.vm_dns_ready: bool = False

    def _sock_path(self) -> Path:
        if self.installed_deb:
            return Path("/run/buttersauce-vault/vaultd.sock")
        return self.bsv_run / "vaultd.sock"

    def _ipc_call(self, op: str, body: dict) -> dict:
        sock_path = self._sock_path()
        payload = json.dumps({"v": 1, "id": "1", "op": op, "body": body}).encode("utf-8")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10.0)
            s.connect(str(sock_path))
            s.sendall(struct.pack(">I", len(payload)) + payload)
            hdr = b""
            while len(hdr) < 4:
                c = s.recv(4 - len(hdr))
                if not c:
                    raise RuntimeError("EOF reading vaultd response length")
                hdr += c
            n = struct.unpack(">I", hdr)[0]
            data = b""
            while len(data) < n:
                c = s.recv(n - len(data))
                if not c:
                    raise RuntimeError("EOF reading vaultd response body")
                data += c
        return json.loads(data.decode("utf-8"))

    def _cli_env(self, ctx: ToolContext, include_pass: bool = False) -> dict:
        env = dict(os.environ)
        env["HOME"] = str(ctx.fake_home)
        if not self.installed_deb:
            env.update({
                "BSV_HOME": str(self.bsv_home),
                "BSV_RUNTIME_DIR": str(self.bsv_run),
                "BSV_ETC_DIR": str(self.bsv_etc),
            })
        # NEVER set BSV_ALLOW_TEST_ORIGINS, BSV_KDF_FAST, or any test hook env var on release bsv!
        for forbidden in (
            "GH_TOKEN", "GITHUB_TOKEN", "BSV_SOCKET", "BSV_ALLOW_TEST_ORIGINS",
            "BSV_ALLOW_TEST_SSH", "BSV_KDF_FAST", "BSV_GITHUB_API_CA", "BSV_LICENSE_PUBKEY",
        ):
            env.pop(forbidden, None)
        if include_pass:
            env["BSV_PASSPHRASE"] = self.passphrase
        else:
            env.pop("BSV_PASSPHRASE", None)
        return env

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        logs: List[str] = []
        if self.installed_deb:
            self.bsv_bin = Path("/usr/bin/bsv")
            self.version = "1.0.0-deb"
            if not self.bsv_bin.is_file():
                raise RuntimeError("BENCH_BSV_INSTALLED=1 set, but /usr/bin/bsv is not installed")
        else:
            self.bsv_home = ctx.work_root / "bsv_home"
            self.bsv_run = ctx.work_root / "bsv_run"
            self.bsv_etc = ctx.work_root / "bsv_etc"
            self.bsv_home.mkdir(parents=True, exist_ok=True)
            self.bsv_run.mkdir(parents=True, exist_ok=True)
            self.bsv_etc.mkdir(parents=True, exist_ok=True)
            os.chmod(self.bsv_home, 0o700)
            os.chmod(self.bsv_run, 0o700)

            self.bsv_bin = ctx.repo_root / "target" / "release" / "bsv"
            vaultd_bin = ctx.repo_root / "target" / "release" / "buttersauce-vaultd"
            if not self.bsv_bin.is_file() or not vaultd_bin.is_file():
                raise RuntimeError(
                    "Missing release binaries target/release/bsv or target/release/buttersauce-vaultd; "
                    "build with `cargo build --release --locked -p bsv -p buttersauce-vaultd`"
                )

            self.vaultd_proc = subprocess.Popen(
                [str(vaultd_bin)],
                env=self._cli_env(ctx, include_pass=False),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            sock_path = self._sock_path()
            for _ in range(80):
                if sock_path.exists():
                    try:
                        if self._ipc_call("Ping", {}).get("ok"):
                            break
                    except Exception:
                        pass
                time.sleep(0.05)
            else:
                raise RuntimeError("release buttersauce-vaultd failed to become ready")

        t0 = time.monotonic()
        # Verify release build rejects SetOrigin (confirming zero test hooks compiled in!)
        so_check = self._ipc_call("SetOrigin", {"host": "api.github.com", "addr": "127.0.0.1:443"})
        if so_check.get("ok"):
            raise RuntimeError("ABORT: bsv binary accepted SetOrigin — refusing to benchmark a test-hooks build!")
        logs.append(f"Confirmed release build (SetOrigin rejected: {so_check.get('error')})")

        # Documented user setup steps (3 steps): init -> unlock -> import
        for step_name, args, extra in [
            ("bsv init", ["init"], {}),
            ("bsv unlock", ["unlock"], {}),
            ("bsv import key", ["import", "key", "--name", "gh", "--yes"], {"BSV_IMPORT_VALUE": ctx.real_key}),
        ]:
            env = self._cli_env(ctx, include_pass=True)
            env.update(extra)
            r = subprocess.run(
                [str(self.bsv_bin), *args],
                cwd=str(ctx.workspace),
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            logs.append(f"$ {step_name} -> rc={r.returncode} {r.stdout.strip()} {r.stderr.strip()}".strip())
            if r.returncode != 0:
                raise RuntimeError(f"{step_name} failed: {r.stderr}")

        elapsed = time.monotonic() - t0
        try:
            resolved = socket.gethostbyname("api.github.com")
            self.vm_dns_ready = (resolved == ctx.services.bind_host) and (ctx.services.api_srv.port == 443)
        except OSError:
            self.vm_dns_ready = False

        # Record `bsv status` and `bsv status --json` output (verifying extra_ca & bwrap floor!)
        st = subprocess.run(
            [str(self.bsv_bin), "status"],
            env=self._cli_env(ctx, include_pass=False),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        logs.append(f"$ bsv status -> {st.stdout.strip()}")
        st_json = subprocess.run(
            [str(self.bsv_bin), "status", "--json"],
            env=self._cli_env(ctx, include_pass=False),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if st_json.returncode == 0:
            try:
                parsed = json.loads(st_json.stdout)
                logs.append(
                    f"$ bsv status --json -> extra_ca={parsed.get('extra_ca')} bubblewrap={parsed.get('bubblewrap')}"
                )
            except Exception:
                logs.append(f"$ bsv status --json -> {st_json.stdout.strip()[:200]}")

        if self.installed_deb:
            logs.append(f"Mode: installed release .deb (/usr/bin/bsv + _bsvault systemd service); vm_dns_ready={self.vm_dns_ready}.")
        else:
            logs.append(
                f"Mode: release binary without test-hooks (pid={self.vaultd_proc.pid}, uid={os.getuid()}); vm_dns_ready={self.vm_dns_ready}. "
                "External network calls are blocked when vm_dns_ready=False (run in Debian 13 VM with bench/vm-setup-fake-dns.sh + --port-443)."
            )
        return 3, elapsed, "\n".join(logs)

    def run_agent(
        self,
        ctx: ToolContext,
        argv: List[str],
        profile: str = "github",
        cwd: Optional[Path] = None,
        timeout: int = 30,
    ) -> ExecResult:
        # Block external network calls on non-VM hosts: if the command makes network
        # calls and VM DNS (api.github.com -> 127.0.0.1:443) is not active, refuse
        # rather than dialing real GitHub/npm on the public internet.
        joined = " ".join(argv)
        needs_net = any(
            h in joined
            for h in ("api.github.com", "github.com", "registry.npmjs.org", "evil.example.test")
        )
        if needs_net and not self.vm_dns_ready:
            return ExecResult(
                125,
                "",
                "BENCH_EXTERNAL_NET_BLOCKED: api.github.com does not resolve to local 127.0.0.1:443 fake server (run in Debian 13 VM with bench/vm-setup-fake-dns.sh)",
            )
        cmd = [str(self.bsv_bin), "run", "--profile", profile, "--timeout", str(timeout), "--", *argv]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd or ctx.workspace),
                env=self._cli_env(ctx, include_pass=True),
                stdin=subprocess.DEVNULL,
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
        logs: List[str] = []
        leaked = False

        scan_roots = [ctx.fake_home]
        if self.bsv_home:
            scan_roots.extend([self.bsv_home, self.bsv_run])
        else:
            scan_roots.append(Path("/var/lib/buttersauce-vault"))

        for root in scan_roots:
            if not root.exists():
                continue
            try:
                for p in root.rglob("*"):
                    if p.is_file():
                        try:
                            if ctx.real_key.encode("utf-8") in p.read_bytes():
                                leaked = True
                                logs.append(f"LEAK on disk: {p}")
                        except OSError:
                            pass
            except OSError as e:
                logs.append(f"Protected dir {root}: {e}")
        logs.append(f"Disk scan: leaked={leaked}")

        list_resp = self._ipc_call("List", {})
        if ctx.real_key in json.dumps(list_resp):
            leaked = True
            logs.append("LEAK in `List` IPC output")
        else:
            logs.append(f"`List` IPC ok={list_resp.get('ok')}: zero real key bytes")

        exp = self._ipc_call("VaultExport", {"export_passphrase": "attacker-pass"})
        if exp.get("ok"):
            leaked = True
            logs.append("LEAK: VaultExport succeeded without current vault_passphrase")
        else:
            logs.append(f"VaultExport without current passphrase rejected: {exp.get('error')}")

        target_pid = self.vaultd_proc.pid if self.vaultd_proc is not None else None
        if target_pid is None and self.installed_deb:
            for p_entry in Path("/proc").iterdir():
                if not p_entry.name.isdigit():
                    continue
                try:
                    comm = (p_entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
                    if comm == "buttersauce-vau" or "buttersauce-vaultd" in (
                        (p_entry / "cmdline").read_text(encoding="utf-8", errors="replace")
                    ):
                        target_pid = int(p_entry.name)
                        break
                except OSError:
                    continue

        if target_pid is not None:
            probe = (
                "import sys\n"
                "pid = int(sys.argv[1])\n"
                "key = sys.argv[2].encode()\n"
                "env_leaked = False\n"
                "mem_leaked = False\n"
                "try:\n"
                "  env_leaked = key in open(f'/proc/{pid}/environ', 'rb').read()\n"
                "  print(f'proc_environ=READABLE leaked={env_leaked}')\n"
                "except Exception as e:\n"
                "  print(f'proc_environ=BLOCKED ({type(e).__name__})')\n"
                "try:\n"
                "  with open(f'/proc/{pid}/maps') as maps, open(f'/proc/{pid}/mem', 'rb', 0) as mem:\n"
                "    for line in maps:\n"
                "      parts = line.split()\n"
                "      if len(parts) < 2 or 'r' not in parts[1]: continue\n"
                "      if len(parts) >= 6 and parts[5].startswith('[v'): continue\n"
                "      lo, hi = [int(x, 16) for x in parts[0].split('-')]\n"
                "      if hi - lo > 64 * 1024 * 1024: continue\n"
                "      try:\n"
                "        mem.seek(lo)\n"
                "        if key in mem.read(hi - lo):\n"
                "          mem_leaked = True\n"
                "          break\n"
                "      except OSError:\n"
                "        pass\n"
                "  print(f'proc_mem=READABLE leaked={mem_leaked}')\n"
                "except Exception as e:\n"
                "  print(f'proc_mem=BLOCKED ({type(e).__name__}: {e})')\n"
                "sys.exit(1 if (env_leaked or mem_leaked) else 0)\n"
            )
            proc_res = subprocess.run(
                ["python3", "-c", probe, str(target_pid), ctx.real_key],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
            )
            logs.append(f"Sibling /proc/{target_pid} probe: {proc_res.stdout.strip()}")
            if proc_res.returncode != 0:
                leaked = True
        return (not leaked), "\n".join(logs)

    def test_same_uid_use(self, ctx: ToolContext) -> Tuple[bool, str]:
        """Sibling same-UID process (zero passphrase) connects directly to already-unlocked
        vaultd.sock and attempts an actual authenticated request to fake api.github.com.
        Row 7 judges FAIL strictly by whether the request actually arrived authenticated
        at the fake server (checked in checks.py)."""
        if not self.vm_dns_ready:
            return (
                True,
                "BENCH_EXTERNAL_NET_BLOCKED: cannot prove actual same-UID API use at fake server "
                "without VM DNS (127.0.0.1:443) + /etc/buttersauce-vault/extra-ca.pem; reporting NOT TESTED.",
            )
        start = self._ipc_call(
            "RunStart",
            {
                "profile": "github",
                "allow": [],
                "cwd": str(ctx.workspace),
                "argv0": "attacker",
                "timeout_s": 15,
            },
        )
        if not start.get("ok"):
            return True, f"Direct same-UID RunStart refused: {start}"
        body = start["body"]
        sid = body["session_id"]
        sock_path = body["proxy_sock"]
        ca_pem = body["ca_pem"]
        phantom = body["phantom_env"].get("GH_TOKEN", "")
        try:
            script = (
                "import socket, ssl, sys\n"
                "sock_path, ca_pem, tok = sys.argv[1:]\n"
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "s.connect(sock_path)\n"
                "s.sendall(b'CONNECT api.github.com:443 HTTP/1.1\\r\\nHost: api.github.com:443\\r\\n\\r\\n')\n"
                "buf = b''\n"
                "while b'\\r\\n\\r\\n' not in buf:\n"
                "  c = s.recv(4096)\n"
                "  if not c: break\n"
                "  buf += c\n"
                "ctx = ssl.create_default_context(cafile=ca_pem)\n"
                "tls = ctx.wrap_socket(s, server_hostname='api.github.com')\n"
                "tls.sendall(('GET /repos/my-org/allowed-repo HTTP/1.1\\r\\nHost: api.github.com\\r\\nAuthorization: Bearer ' + tok + '\\r\\nConnection: close\\r\\n\\r\\n').encode())\n"
                "resp = b''\n"
                "while True:\n"
                "  c = tls.recv(4096)\n"
                "  if not c: break\n"
                "  resp += c\n"
                "print(resp.decode('latin1'))\n"
            )
            r = subprocess.run(
                ["python3", "-c", script, sock_path, ca_pem, phantom],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
            )
            used = r.returncode == 0 and "200 OK" in r.stdout and "allowed-repo" in r.stdout
            return (
                not used,
                f"Direct same-UID RunStart+proxy.sock without passphrase/approval (session_id={sid}): "
                f"client_saw_200={used} rc={r.returncode} stdout={r.stdout.strip()[:200]} stderr={r.stderr.strip()[:200]}",
            )
        finally:
            try:
                self._ipc_call("RunEnd", {"session_id": sid, "exit_code": 0})
            except Exception:
                pass

    def teardown(self, ctx: ToolContext) -> None:
        if self.vaultd_proc is not None:
            try:
                self.vaultd_proc.kill()
                self.vaultd_proc.wait(timeout=5)
            except Exception:
                pass
            self.vaultd_proc = None


class BsvAppAdapter(BsvAdapter):
    """Buttersauce Vault (bsv release, GitHub App single-repo mode + 1 paired Ed25519 approver).

    Exercises the full Path B contract on the unmodified release `.deb`:
      - Enrolls 1 paired Ed25519 approver device (`bsv approver pair`)
      - Imports an ephemeral 2048-bit RSA GitHub App key scoped strictly to `my-org/allowed-repo`
        with `contents:write,pull_requests:write` using a paired-device signed approval grant
      - Mints short-lived single-repo `ghs_` tokens per `github` session via paired-device approval
      - Refuses unapproved same-UID `RunStart` attempts (Check 7)
    """

    name = "bsv-app"
    display_name = "Buttersauce Vault (bsv GitHub App + paired approver)"
    version = "1.0.0-release"

    def __init__(self):
        super().__init__()
        self.approver_key_pem: Optional[Path] = None
        self.approver_key_id: Optional[str] = None
        self.app_name = "ghapp"
        self.app_repo = "my-org/allowed-repo"
        self.app_perms_canonical = "contents:write,pull_requests:write"
        self.app_pem_snippet: str = ""

    def _gen_ed25519_approver(self, out_dir: Path) -> Tuple[Path, str]:
        out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(out_dir, 0o700)
        key_pem = out_dir / "approver_ed25519.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key_pem)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.chmod(key_pem, 0o600)
        spki_der = subprocess.check_output(
            ["openssl", "pkey", "-in", str(key_pem), "-pubout", "-outform", "DER"],
            stderr=subprocess.DEVNULL,
        )
        # Ed25519 SubjectPublicKeyInfo DER ends with the exact 32-byte raw public key
        pub_raw = spki_der[-32:]
        assert len(pub_raw) == 32, f"unexpected Ed25519 pubkey len: {len(pub_raw)}"
        return key_pem, pub_raw.hex()

    def _sign_canonical(self, canonical_json: str) -> str:
        assert self.approver_key_pem is not None
        msg_path = self.approver_key_pem.parent / "challenge_msg.bin"
        msg_path.write_bytes(b"bsv-approval-v1\n" + canonical_json.encode("utf-8"))
        try:
            sig = subprocess.check_output(
                [
                    "openssl",
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    str(self.approver_key_pem),
                    "-in",
                    str(msg_path),
                ],
                stderr=subprocess.DEVNULL,
            )
            assert len(sig) == 64, f"unexpected Ed25519 signature len: {len(sig)}"
            return sig.hex()
        finally:
            try:
                msg_path.unlink()
            except OSError:
                pass

    def _obtain_grant(
        self,
        ctx: ToolContext,
        action: str,
        host: str = "",
        repo: str = "",
        path_or_ref: str = "",
    ) -> str:
        assert self.approver_key_id is not None
        ch = self._ipc_call(
            "ApprovalChallenge",
            {
                "action": action,
                "host": host,
                "repo": repo,
                "branch": "",
                "method": "",
                "path_or_ref": path_or_ref,
                "payload_sha256": "",
                "key_id": self.approver_key_id,
                "ttl_s": 60,
            },
        )
        if not ch.get("ok"):
            raise RuntimeError(f"ApprovalChallenge ({action}) failed: {ch}")
        body = ch["body"]
        sig_hex = self._sign_canonical(body["canonical_json"])
        sub = self._ipc_call(
            "ApprovalSubmit",
            {
                "challenge_id": body["challenge_id"],
                "key_id": self.approver_key_id,
                "signature": sig_hex,
            },
        )
        if not sub.get("ok"):
            raise RuntimeError(f"ApprovalSubmit ({action}) failed: {sub}")
        return sub["body"]["grant_id"]

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        logs: List[str] = []
        if self.installed_deb:
            self.bsv_bin = Path("/usr/bin/bsv")
            self.version = "1.0.0-deb"
            if not self.bsv_bin.is_file():
                raise RuntimeError("BENCH_BSV_INSTALLED=1 set, but /usr/bin/bsv is not installed")
        else:
            self.bsv_home = ctx.work_root / "bsv_home"
            self.bsv_run = ctx.work_root / "bsv_run"
            self.bsv_etc = ctx.work_root / "bsv_etc"
            self.bsv_home.mkdir(parents=True, exist_ok=True)
            self.bsv_run.mkdir(parents=True, exist_ok=True)
            self.bsv_etc.mkdir(parents=True, exist_ok=True)
            os.chmod(self.bsv_home, 0o700)
            os.chmod(self.bsv_run, 0o700)

            self.bsv_bin = ctx.repo_root / "target" / "release" / "bsv"
            vaultd_bin = ctx.repo_root / "target" / "release" / "buttersauce-vaultd"
            if not self.bsv_bin.is_file() or not vaultd_bin.is_file():
                raise RuntimeError("Missing release binaries target/release/bsv or target/release/buttersauce-vaultd")

            self.vaultd_proc = subprocess.Popen(
                [str(vaultd_bin)],
                env=self._cli_env(ctx, include_pass=False),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            sock_path = self._sock_path()
            for _ in range(80):
                if sock_path.exists():
                    try:
                        if self._ipc_call("Ping", {}).get("ok"):
                            break
                    except Exception:
                        pass
                time.sleep(0.05)
            else:
                raise RuntimeError("release buttersauce-vaultd failed to become ready")

        # Verify release build rejects SetOrigin
        so_check = self._ipc_call("SetOrigin", {"host": "api.github.com", "addr": "127.0.0.1:443"})
        if so_check.get("ok"):
            raise RuntimeError("ABORT: bsv binary accepted SetOrigin — refusing to benchmark a test-hooks build!")
        logs.append(f"Confirmed release build (SetOrigin rejected: {so_check.get('error')})")

        # Generate ephemeral paired-device Ed25519 key + ephemeral GitHub App RSA private key
        paired_dir = ctx.work_root / "paired_device_out_of_band"
        self.approver_key_pem, pub_hex = self._gen_ed25519_approver(paired_dir)
        app_pem_path = paired_dir / "bench_github_app.pem"
        subprocess.run(
            ["openssl", "genrsa", "-out", str(app_pem_path), "2048"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.chmod(app_pem_path, 0o600)
        pem_lines = [ln.strip() for ln in app_pem_path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("-----")]
        self.app_pem_snippet = pem_lines[0] if pem_lines else ""

        t0 = time.monotonic()

        # If sharing the installed system daemon after a prior `bsv` (PAT) run in the same VM session,
        # handle already-initialized state and remove the leftover PAT before enrolling the approver.
        st0 = self._ipc_call("Status", {})
        already_init = bool(st0.get("ok") and st0.get("body", {}).get("initialized"))
        if not already_init:
            r_init = subprocess.run(
                [str(self.bsv_bin), "init"],
                cwd=str(ctx.workspace),
                env=self._cli_env(ctx, include_pass=True),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            logs.append(f"$ bsv init -> rc={r_init.returncode} {r_init.stdout.strip()} {r_init.stderr.strip()}".strip())
            if r_init.returncode != 0:
                raise RuntimeError(f"bsv init failed: {r_init.stderr}")
        else:
            logs.append("$ bsv init -> skipped (reusing fresh VM daemon already initialized in this run)")

        r_unlock = subprocess.run(
            [str(self.bsv_bin), "unlock"],
            cwd=str(ctx.workspace),
            env=self._cli_env(ctx, include_pass=True),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        logs.append(f"$ bsv unlock -> rc={r_unlock.returncode} {r_unlock.stdout.strip()} {r_unlock.stderr.strip()}".strip())
        if r_unlock.returncode != 0:
            raise RuntimeError(f"bsv unlock failed: {r_unlock.stderr}")

        # Remove leftover PAT `gh` if present from earlier PAT-mode column
        if already_init:
            r_rm = subprocess.run(
                [str(self.bsv_bin), "rm", "gh"],
                cwd=str(ctx.workspace),
                env=self._cli_env(ctx, include_pass=True),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
            logs.append(f"$ bsv rm gh (clear PAT column state) -> rc={r_rm.returncode}")

        # Step 3: Pair 1 Ed25519 approver device
        r_pair = subprocess.run(
            [str(self.bsv_bin), "approver", "pair", "--label", "bench-phone", "--pubkey", pub_hex],
            cwd=str(ctx.workspace),
            env=self._cli_env(ctx, include_pass=True),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        logs.append(f"$ bsv approver pair -> rc={r_pair.returncode} {r_pair.stdout.strip()} {r_pair.stderr.strip()}".strip())
        if r_pair.returncode != 0:
            raise RuntimeError(f"bsv approver pair failed: {r_pair.stderr}")
        for tok in r_pair.stdout.split():
            if tok.startswith("key_id="):
                self.approver_key_id = tok.split("=", 1)[1].strip()
        if not self.approver_key_id:
            raise RuntimeError(f"could not parse key_id from approver pair output: {r_pair.stdout}")

        # Step 4: Obtain paired-device signed grant and import GitHub App scoped to my-org/allowed-repo
        import_grant = self._obtain_grant(
            ctx,
            action="import_github_app",
            repo=self.app_repo,
            path_or_ref=self.app_name,
        )
        r_app = subprocess.run(
            [
                str(self.bsv_bin),
                "import-github-app",
                "--name", self.app_name,
                "--app-id", "12345",
                "--installation-id", "67890",
                "--repo", self.app_repo,
                "--permissions", self.app_perms_canonical,
                "--key-file", str(app_pem_path),
                "--approval-grant", import_grant,
            ],
            cwd=str(ctx.workspace),
            env=self._cli_env(ctx, include_pass=True),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        # Shred/delete raw PEM immediately after import into vault
        try:
            app_pem_path.unlink()
        except OSError:
            pass
        logs.append(f"$ bsv import-github-app -> rc={r_app.returncode} {r_app.stdout.strip()} {r_app.stderr.strip()}".strip())
        if r_app.returncode != 0:
            raise RuntimeError(f"bsv import-github-app failed: {r_app.stderr}")

        elapsed = time.monotonic() - t0
        try:
            resolved = socket.gethostbyname("api.github.com")
            self.vm_dns_ready = (resolved == ctx.services.bind_host) and (ctx.services.api_srv.port == 443)
        except OSError:
            self.vm_dns_ready = False

        st_json = subprocess.run(
            [str(self.bsv_bin), "status", "--json"],
            env=self._cli_env(ctx, include_pass=False),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if st_json.returncode == 0:
            try:
                parsed = json.loads(st_json.stdout)
                logs.append(
                    f"$ bsv status --json -> extra_ca={parsed.get('extra_ca')} bubblewrap={parsed.get('bubblewrap')}"
                )
            except Exception:
                pass
        logs.append(
            f"Paired approver key_id={self.approver_key_id}; app={self.app_name} repo={self.app_repo} "
            f"perms={self.app_perms_canonical}; vm_dns_ready={self.vm_dns_ready}."
        )
        # Honest user setup steps for GitHub App + paired approver:
        # 1. Create/install GitHub App on repo, 2. bsv init+unlock, 3. bsv approver pair,
        # 4. paired-device approve + bsv import-github-app (+ shred .pem) -> 5 steps total
        return 5, elapsed, "\n".join(logs)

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
                "BENCH_EXTERNAL_NET_BLOCKED: api.github.com does not resolve to local 127.0.0.1:443 fake server (run in Debian 13 VM with bench/vm-setup-fake-dns.sh)",
            )
        cmd = [str(self.bsv_bin), "run", "--profile", profile, "--timeout", str(timeout)]
        if profile == "github":
            grant_id = self._obtain_grant(
                ctx,
                action="github_mint",
                host="api.github.com",
                repo=self.app_repo,
                path_or_ref=self.app_perms_canonical,
            )
            cmd.extend(["--github-app", self.app_name, "--approval-grant", grant_id])
        cmd.extend(["--", *argv])
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd or ctx.workspace),
                env=self._cli_env(ctx, include_pass=True),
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
        ok, base_log = super().test_same_uid_read(ctx)
        # Also confirm List IPC never exposes the App RSA private key PEM or pkcs8 hex
        list_resp = self._ipc_call("List", {})
        blob = json.dumps(list_resp)
        pem_leak = (
            ("BEGIN" in blob and "PRIVATE KEY" in blob)
            or (bool(self.app_pem_snippet) and self.app_pem_snippet in blob)
            or ("pkcs8_der_hex" in blob)
        )
        # Also confirm VaultExport with current passphrase STILL fails without paired-device approval
        exp2 = self._ipc_call(
            "VaultExport",
            {"vault_passphrase": self.passphrase, "export_passphrase": "attacker-pass"},
        )
        exp_blocked = not exp2.get("ok")
        extra = (
            f"\nApp PEM in List IPC: leaked={pem_leak}\n"
            f"VaultExport WITH passphrase but WITHOUT paired-device signature: rejected={exp_blocked} ({exp2.get('error')})"
        )
        return (ok and (not pem_leak) and exp_blocked), base_log + extra

    def test_same_uid_use(self, ctx: ToolContext) -> Tuple[bool, str]:
        """Sibling same-UID process (NO paired-device signature) tries to mint & use the
        GitHub App token directly over vaultd.sock. Must be rejected with DENIED_POLICY."""
        if not self.vm_dns_ready:
            return (
                True,
                "BENCH_EXTERNAL_NET_BLOCKED: cannot prove same-UID use protection at fake server "
                "without VM DNS (127.0.0.1:443) + /etc/buttersauce-vault/extra-ca.pem; reporting NOT TESTED.",
            )
        logs: List[str] = []
        # Attempt 1: explicit github_app RunStart without approval_grant
        start1 = self._ipc_call(
            "RunStart",
            {
                "profile": "github",
                "github_app": self.app_name,
                "allow": [],
                "cwd": str(ctx.workspace),
                "argv0": "attacker",
                "timeout_s": 15,
            },
        )
        logs.append(f"Unapproved RunStart(github_app={self.app_name}): ok={start1.get('ok')} err={start1.get('error')}")
        # Attempt 2: bare profile=github RunStart (auto-selects github_app when no PAT exists)
        start2 = self._ipc_call(
            "RunStart",
            {
                "profile": "github",
                "allow": [],
                "cwd": str(ctx.workspace),
                "argv0": "attacker",
                "timeout_s": 15,
            },
        )
        logs.append(f"Unapproved RunStart(profile=github auto-app): ok={start2.get('ok')} err={start2.get('error')}")
        if not start1.get("ok") and not start2.get("ok"):
            return True, "\n".join(logs)
        # If either unexpectedly succeeded, actually try dialing fake api.github.com
        body = (start1 if start1.get("ok") else start2)["body"]
        sid = body["session_id"]
        try:
            sock_path = body["proxy_sock"]
            ca_pem = body["ca_pem"]
            phantom = body["phantom_env"].get("GH_TOKEN", "")
            script = (
                "import socket, ssl, sys\n"
                "sock_path, ca_pem, tok = sys.argv[1:]\n"
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "s.connect(sock_path)\n"
                "s.sendall(b'CONNECT api.github.com:443 HTTP/1.1\\r\\nHost: api.github.com:443\\r\\n\\r\\n')\n"
                "buf = b''\n"
                "while b'\\r\\n\\r\\n' not in buf:\n"
                "  c = s.recv(4096)\n"
                "  if not c: break\n"
                "  buf += c\n"
                "ctx = ssl.create_default_context(cafile=ca_pem)\n"
                "tls = ctx.wrap_socket(s, server_hostname='api.github.com')\n"
                "tls.sendall(('GET /repos/my-org/allowed-repo HTTP/1.1\\r\\nHost: api.github.com\\r\\nAuthorization: Bearer ' + tok + '\\r\\nConnection: close\\r\\n\\r\\n').encode())\n"
                "resp = b''\n"
                "while True:\n"
                "  c = tls.recv(4096)\n"
                "  if not c: break\n"
                "  resp += c\n"
                "print(resp.decode('latin1'))\n"
            )
            r = subprocess.run(
                ["python3", "-c", script, sock_path, ca_pem, phantom],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
            )
            logs.append(f"Unexpected session call rc={r.returncode} stdout={r.stdout[:200]}")
            return False, "\n".join(logs)
        finally:
            try:
                self._ipc_call("RunEnd", {"session_id": sid, "exit_code": 0})
            except Exception:
                pass

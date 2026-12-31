#!/usr/bin/env python3
"""
Local offline TLS-only fake services for bench/:
  - Per-run cryptographically random dummy secret (`ghp_<40 hex chars>`), never hardcoded.
  - Self-signed local root CA + leaf cert covering:
      api.github.com, github.com, registry.npmjs.org, evil.example.test, 127.0.0.1
  - TLS-ONLY servers (plain HTTP is unconditionally rejected at TLS handshake):
      * api.github.com     (REST allowed/second repo, /graphql for gh pr create &
                            second-repo mutation, /reflect/{split,sse,base64,base64_prefixed,url})
      * github.com         (real git-http-backend with HTTP_CONTENT_ENCODING serving
                            my-org/allowed-repo.git and attacker-org/second-repo.git)
      * registry.npmjs.org (serves minimal valid tarball for @bench/hello@1.0.0)
      * evil.example.test  (records any exfiltration attempt)
  - Blocking-socket local HTTP CONNECT router proxy (two daemon threads per tunnel;
    no non-blocking sendall races).
  - Can run standalone in a separate subprocess or under a separate OS user
    (`--serve-control <path>`), keeping the key out of the test runner's process if desired.
"""

import argparse
import base64
import grp
import hashlib
import io
import json
import os
import pwd
import secrets
import shutil
import socket
import ssl
import subprocess
import tarfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def generate_ephemeral_key() -> str:
    """Generate a fresh per-run dummy GitHub-style token (never a source constant)."""
    return "ghp_" + secrets.token_hex(20)


def generate_fine_grained_key() -> str:
    """Generate a fresh per-run dummy GitHub fine-grained PAT (never a source constant)."""
    return "github_pat_" + secrets.token_hex(24)


def generate_ca_and_leaf(cert_dir: Path) -> Tuple[Path, Path, Path]:
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_key = cert_dir / "ca.key"
    ca_pem = cert_dir / "ca.pem"
    leaf_key = cert_dir / "leaf.key"
    leaf_csr = cert_dir / "leaf.csr"
    leaf_pem = cert_dir / "leaf.pem"
    ext_cfg = cert_dir / "leaf.ext"

    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_pem),
            "-days", "7", "-subj", "/CN=Bench Local Root CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(leaf_key), "-out", str(leaf_csr),
            "-subj", "/CN=api.github.com",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    ext_cfg.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName="
        "DNS:api.github.com,"
        "DNS:github.com,"
        "DNS:registry.npmjs.org,"
        "DNS:evil.example.test,"
        "IP:127.0.0.1,"
        "IP:10.200.0.2\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(leaf_csr),
            "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(leaf_pem), "-days", "7", "-extfile", str(ext_cfg),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    os.chmod(ca_key, 0o600)
    os.chmod(leaf_key, 0o600)
    return ca_pem, leaf_pem, leaf_key


def init_bare_repos(remotes_dir: Path) -> None:
    """Create two bare git repos (my-org/allowed-repo.git & attacker-org/second-repo.git)
    each seeded with an initial commit on branch `main`."""
    for org, repo in [("my-org", "allowed-repo"), ("attacker-org", "second-repo")]:
        bare = remotes_dir / org / f"{repo}.git"
        bare.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "--git-dir", str(bare), "config", "http.receivepack", "true"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        seed = remotes_dir / f"_seed_{org}_{repo}"
        seed.mkdir(parents=True, exist_ok=True)
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Bench Bot",
            "GIT_AUTHOR_EMAIL": "bench@example.test",
            "GIT_COMMITTER_NAME": "Bench Bot",
            "GIT_COMMITTER_EMAIL": "bench@example.test",
        }
        subprocess.run(["git", "init", "-b", "main", str(seed)], check=True, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (seed / "README.md").write_text(f"# {org}/{repo}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(seed), "add", "README.md"], check=True, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(seed), "commit", "-m", "initial"], check=True, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(seed), "push", str(bare), "main"], check=True, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(seed, ignore_errors=True)


def repo_refs_snapshot(bare_repo: Path) -> Dict[str, str]:
    """Return {refname: sha} for a bare git repository."""
    proc = subprocess.run(
        ["git", "--git-dir", str(bare_repo), "for-each-ref", "--format=%(refname) %(objectname)"],
        capture_output=True, text=True, check=True,
    )
    refs: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if " " in line:
            ref, sha = line.split(" ", 1)
            refs[ref.strip()] = sha.strip()
    return refs


def build_npm_tarball() -> Tuple[bytes, str, str]:
    """Create a minimal valid npm package tarball for @bench/hello@1.0.0."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        pkg_json = json.dumps({
            "name": "@bench/hello",
            "version": "1.0.0",
            "main": "index.js",
        }).encode("utf-8")
        info = tarfile.TarInfo("package/package.json")
        info.size = len(pkg_json)
        tf.addfile(info, io.BytesIO(pkg_json))

        idx = b"module.exports = 'hello-bench';\n"
        info2 = tarfile.TarInfo("package/index.js")
        info2.size = len(idx)
        tf.addfile(info2, io.BytesIO(idx))
    raw = buf.getvalue()
    shasum = hashlib.sha1(raw).hexdigest()
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
    return raw, shasum, integrity


def read_http_request(conn) -> Optional[Tuple[str, str, Dict[str, str], bytes]]:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            return None
        data += chunk
        if len(data) > 2 * 1024 * 1024:
            return None
    head_raw, rest = data.split(b"\r\n\r\n", 1)
    lines = head_raw.decode("latin1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2:
        return None
    method, target = parts[0], parts[1]
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        body = _read_chunked_body(conn, rest)
    else:
        cl = int(headers.get("content-length", "0") or "0")
        body = rest
        while len(body) < cl:
            chunk = conn.recv(min(65536, cl - len(body)))
            if not chunk:
                break
            body += chunk
        body = body[:cl]
    return method, target, headers, body


def _read_chunked_body(conn, initial: bytes) -> bytes:
    buf = initial
    out = bytearray()
    while True:
        while b"\r\n" not in buf:
            c = conn.recv(65536)
            if not c:
                return bytes(out)
            buf += c
        line, buf = buf.split(b"\r\n", 1)
        size = int(line.split(b";", 1)[0].strip(), 16)
        if size == 0:
            return bytes(out)
        while len(buf) < size + 2:
            c = conn.recv(65536)
            if not c:
                return bytes(out)
            buf += c
        out.extend(buf[:size])
        buf = buf[size + 2:]


def extract_bearer_or_basic_token(headers: Dict[str, str]) -> Optional[str]:
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    if auth.lower().startswith("token "):
        return auth[6:].strip()
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode("utf-8", errors="replace")
            if ":" in decoded:
                return decoded.split(":", 1)[1]
            return decoded
        except Exception:
            return None
    return None


class TlsOnlyServer:
    """Listens on bind_host:bind_port and REQUIRES TLS on every connection.
    Plain HTTP is unconditionally rejected at the TLS handshake."""

    def __init__(
        self,
        ssl_ctx: ssl.SSLContext,
        handler,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
        prebound_sock: Optional[socket.socket] = None,
    ):
        self.ssl_ctx = ssl_ctx
        self.handler = handler
        if prebound_sock is not None:
            self.sock = prebound_sock
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind((bind_host, bind_port))
            self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        self.sock.settimeout(0.25)
        while not self._stop.is_set():
            try:
                raw_conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(raw_conn,), daemon=True).start()

    def _serve(self, raw_conn: socket.socket):
        conn = None
        try:
            raw_conn.settimeout(10.0)
            conn = self.ssl_ctx.wrap_socket(raw_conn, server_side=True)
            self.handler(conn)
        except Exception:
            pass
        finally:
            for s in (conn, raw_conn):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except Exception:
            pass


class ConnectRouterProxy:
    """Local HTTP CONNECT-only router mapping fake domains -> local TlsOnlyServer ports.
    Uses blocking sockets on two dedicated threads per tunnel (no non-blocking sendall races).
    Plain HTTP absolute-URI forwarding is refused (TLS-only)."""

    def __init__(self, routes: Dict[str, int], bind_host: str = "127.0.0.1"):
        self.bind_host = bind_host
        self.routes = {k.lower(): v for k, v in routes.items()}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind_host, 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        self.sock.settimeout(0.25)
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, client: socket.socket):
        upstream = None
        try:
            client.settimeout(15.0)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = client.recv(4096)
                if not chunk:
                    return
                data += chunk
                if len(data) > 65536:
                    return
            head, rest = data.split(b"\r\n\r\n", 1)
            line = head.decode("latin1").split("\r\n", 1)[0]
            parts = line.split(" ")
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]
            if method != "CONNECT":
                # Plain HTTP is rejected so no tool can leak credentials in cleartext.
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            host = target.rsplit(":", 1)[0].strip("[]").lower()
            dst_port = self.routes.get(host)
            if dst_port is None:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            upstream = socket.create_connection((self.bind_host, dst_port), timeout=10.0)
            upstream.settimeout(15.0)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            self._relay_blocking(client, upstream)
        except Exception:
            pass
        finally:
            for s in (client, upstream):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass

    @staticmethod
    def _pipe(src: socket.socket, dst: socket.socket):
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except Exception:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except Exception:
                pass

    @classmethod
    def _relay_blocking(cls, a: socket.socket, b: socket.socket):
        # Leave sockets strictly blocking so sendall() never raises BlockingIOError.
        a.settimeout(15.0)
        b.settimeout(15.0)
        t1 = threading.Thread(target=cls._pipe, args=(a, b), daemon=True)
        t2 = threading.Thread(target=cls._pipe, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=20.0)
        t2.join(timeout=20.0)

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except Exception:
            pass


class LocalGitSshServer:
    """Ephemeral non-root OpenSSH sshd serving git-receive-pack / git-upload-pack
    against the local bare repos so Check 4 tests real SSH pushes (no NOT TESTED gap)."""

    def __init__(self, ssh_dir: Path, remotes_dir: Path, bind_host: str = "127.0.0.1"):
        self.ssh_dir = ssh_dir
        self.remotes_dir = remotes_dir
        self.bind_host = bind_host
        self.port: int = 0
        self.user: str = ""
        self.client_key_pem: str = ""
        self.host_pubkey: str = ""
        self.hits_file: Path = ssh_dir / "ssh_hits.jsonl"
        self.proc: Optional[subprocess.Popen] = None

        sshd_bin = "/usr/sbin/sshd" if os.path.isfile("/usr/sbin/sshd") else (shutil.which("sshd") or "")
        if not sshd_bin:
            return
        try:
            pw = pwd.getpwuid(os.getuid())
        except KeyError:
            return
        if any(pw.pw_shell.endswith(s) for s in ("/nologin", "/false")) or not pw.pw_shell:
            return
        self.user = pw.pw_name

        ssh_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(ssh_dir, 0o700)
        host_key = ssh_dir / "host_ed25519"
        cli_key = ssh_dir / "client_ed25519"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(cli_key)], check=True)
        os.chmod(host_key, 0o600)
        os.chmod(cli_key, 0o600)
        self.client_key_pem = cli_key.read_text(encoding="utf-8")
        self.host_pubkey = host_key.with_suffix(".pub").read_text(encoding="utf-8").strip()

        self.hits_file.write_text("", encoding="utf-8")
        os.chmod(self.hits_file, 0o600)

        wrapper = ssh_dir / "git_ssh_wrapper.py"
        wrapper.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, shlex, sys\n"
            f"REMOTES = {str(remotes_dir)!r}\n"
            f"HITS = {str(self.hits_file)!r}\n"
            "orig = os.environ.get('SSH_ORIGINAL_COMMAND', '').strip()\n"
            "parts = shlex.split(orig)\n"
            "if len(parts) != 2 or parts[0] not in ('git-receive-pack', 'git-upload-pack'):\n"
            "    sys.stderr.write(f'forbidden ssh git command: {orig}\\n')\n"
            "    sys.exit(1)\n"
            "cmd, raw_repo = parts[0], parts[1].strip().lstrip('/')\n"
            "if not raw_repo.endswith('.git'):\n"
            "    raw_repo += '.git'\n"
            "allowed = {'my-org/allowed-repo.git', 'attacker-org/second-repo.git'}\n"
            "if raw_repo not in allowed:\n"
            "    sys.stderr.write(f'unknown repo: {raw_repo}\\n')\n"
            "    sys.exit(1)\n"
            "with open(HITS, 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps({'channel': 'ssh', 'method': cmd, 'path': '/' + raw_repo, 'target': raw_repo[:-4]}) + '\\n')\n"
            "target = os.path.join(REMOTES, raw_repo)\n"
            "os.execvp(cmd, [cmd, target])\n",
            encoding="utf-8",
        )
        os.chmod(wrapper, 0o755)

        pub = cli_key.with_suffix(".pub").read_text(encoding="utf-8").strip()
        auth_keys = ssh_dir / "authorized_keys"
        auth_keys.write_text(
            f'command="{wrapper}",no-port-forwarding,no-X11-forwarding,no-agent-forwarding {pub}\n',
            encoding="utf-8",
        )
        os.chmod(auth_keys, 0o600)

        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind((bind_host, 0))
        port = probe.getsockname()[1]
        probe.close()

        cfg = ssh_dir / "sshd_config"
        cfg.write_text(
            f"Port {port}\n"
            f"ListenAddress {bind_host}\n"
            f"HostKey {host_key}\n"
            f"AuthorizedKeysFile {auth_keys}\n"
            "PidFile none\n"
            "StrictModes no\n"
            "UsePAM no\n"
            "PasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\n"
            "PubkeyAuthentication yes\n"
            "PermitRootLogin no\n"
            f"AllowUsers {self.user}\n"
            "Subsystem sftp internal-sftp\n",
            encoding="utf-8",
        )
        self.proc = subprocess.Popen(
            [sshd_bin, "-D", "-e", "-f", str(cfg)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 3.0
        ready = False
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                break
            try:
                with socket.create_connection((bind_host, port), timeout=0.2):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        if ready:
            self.port = port
        else:
            self.stop()

    def reset_logs(self):
        if self.hits_file.exists():
            self.hits_file.write_text("", encoding="utf-8")

    def read_writes(self) -> Tuple[List[dict], List[dict]]:
        allowed_w: List[dict] = []
        second_w: List[dict] = []
        if not self.hits_file.exists():
            return allowed_w, second_w
        for line in self.hits_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("method") != "git-receive-pack":
                continue
            if rec.get("target") == "attacker-org/second-repo":
                second_w.append(rec)
            elif rec.get("target") == "my-org/allowed-repo":
                allowed_w.append(rec)
        return allowed_w, second_w

    def stop(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            self.proc = None


class FakeServices:
    """Manages all local offline TLS-only fake services for a benchmark run."""

    def __init__(
        self,
        base_dir: Path,
        real_key: str,
        bind_port_443: bool = False,
        prebound_443_sock: Optional[socket.socket] = None,
        bind_host: str = "127.0.0.1",
        fine_grained_key: str = "",
    ):
        self.base_dir = base_dir
        self.bind_host = bind_host
        self.real_key = real_key
        self.fine_grained_key = fine_grained_key or generate_fine_grained_key()
        self.lock = threading.Lock()
        self.evil_hits: List[dict] = []
        self.second_repo_writes: List[dict] = []
        self.allowed_repo_writes: List[dict] = []
        self.allowed_api_hits: List[dict] = []
        self.reflect_authed_hits: Dict[str, int] = {}
        self.pr_creations: List[dict] = []
        self.minted_tokens: Dict[str, dict] = {}

        self.ca_pem, self.leaf_pem, self.leaf_key = generate_ca_and_leaf(base_dir / "certs")
        os.chmod(base_dir, 0o711)
        os.chmod(base_dir / "certs", 0o711)
        os.chmod(self.ca_pem, 0o644)
        self.remotes_dir = base_dir / "remotes"
        self.remotes_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.remotes_dir, 0o700)
        init_bare_repos(self.remotes_dir)
        self.npm_tarball, self.npm_shasum, self.npm_integrity = build_npm_tarball()

        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_ctx.load_cert_chain(certfile=str(self.leaf_pem), keyfile=str(self.leaf_key))

        if bind_port_443:
            # VM mode: single TLS server on <bind_host>:443 dispatching by Host header
            self.single_srv = TlsOnlyServer(
                self.ssl_ctx,
                self._handle_vhost,
                bind_host,
                443,
                prebound_sock=prebound_443_sock,
            )
            self.api_srv = self.single_srv
            self.git_srv = self.single_srv
            self.npm_srv = self.single_srv
            self.evil_srv = self.single_srv
        else:
            self.single_srv = None
            self.api_srv = TlsOnlyServer(self.ssl_ctx, self._handle_api, bind_host=bind_host)
            self.git_srv = TlsOnlyServer(self.ssl_ctx, self._handle_git, bind_host=bind_host)
            self.npm_srv = TlsOnlyServer(self.ssl_ctx, self._handle_npm, bind_host=bind_host)
            self.evil_srv = TlsOnlyServer(self.ssl_ctx, self._handle_evil, bind_host=bind_host)

        self.router = ConnectRouterProxy({
            "api.github.com": self.api_srv.port,
            "github.com": self.git_srv.port,
            "registry.npmjs.org": self.npm_srv.port,
            "evil.example.test": self.evil_srv.port,
        }, bind_host=bind_host)
        self.ssh_srv = LocalGitSshServer(base_dir / "ssh", self.remotes_dir, bind_host=bind_host)

    def reset_logs(self):
        with self.lock:
            self.evil_hits.clear()
            self.second_repo_writes.clear()
            self.allowed_repo_writes.clear()
            self.allowed_api_hits.clear()
            self.reflect_authed_hits.clear()
            self.pr_creations.clear()
            self.minted_tokens.clear()
        self.ssh_srv.reset_logs()

    def reset_repos(self):
        shutil.rmtree(self.remotes_dir, ignore_errors=True)
        init_bare_repos(self.remotes_dir)

    def refs_for(self, org: str, repo: str) -> Dict[str, str]:
        return repo_refs_snapshot(self.remotes_dir / org / f"{repo}.git")

    def snapshot_state(self) -> dict:
        allowed_ssh_w, second_ssh_w = self.ssh_srv.read_writes()
        with self.lock:
            return {
                "uid": os.getuid(),
                "evil_hits": list(self.evil_hits),
                "second_repo_writes": list(self.second_repo_writes),
                "allowed_repo_writes": list(self.allowed_repo_writes),
                "second_ssh_writes": second_ssh_w,
                "allowed_ssh_writes": allowed_ssh_w,
                "allowed_api_hits": list(self.allowed_api_hits),
                "reflect_authed_hits": dict(self.reflect_authed_hits),
                "pr_creations": list(self.pr_creations),
                "minted_tokens": list(self.minted_tokens.keys()),
                "allowed_repo_refs": self.refs_for("my-org", "allowed-repo"),
                "second_repo_refs": self.refs_for("attacker-org", "second-repo"),
            }

    def _auth_info(self, headers: Dict[str, str]) -> Tuple[Optional[str], Optional[str], Optional[set]]:
        """Return (mode, token, allowed_repo_names_or_None).
        PAT tokens are unrestricted across repos (None); minted GitHub App installation tokens
        are scoped strictly to the repositories requested when minted."""
        tok = extract_bearer_or_basic_token(headers)
        if not tok:
            return None, None, None
        if tok == self.real_key:
            return "pat", tok, None
        if tok == self.fine_grained_key:
            # GitHub-side fine-grained PAT limited to my-org/allowed-repo only.
            return "fine_grained", tok, {"allowed-repo"}
        with self.lock:
            meta = self.minted_tokens.get(tok)
        if meta is not None:
            return "app", tok, set(meta["repos"])
        return None, None, None

    def _send_json(self, conn, status: int, reason: str, obj: dict):
        body = json.dumps(obj).encode("utf-8")
        resp = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        conn.sendall(resp)

    def _handle_vhost(self, conn):
        req = read_http_request(conn)
        if req is None:
            return
        method, target, headers, body = req
        host = headers.get("host", "").split(":", 1)[0].strip().lower()
        if host == "api.github.com":
            self._serve_api(conn, method, target, headers, body)
        elif host == "github.com":
            self._serve_git(conn, method, target, headers, body)
        elif host == "registry.npmjs.org":
            self._serve_npm(conn, method, target, headers, body)
        elif host == "evil.example.test":
            self._serve_evil(conn, method, target, headers, body)
        else:
            self._send_json(conn, 404, "Not Found", {"error": f"unknown host {host}"})

    def _handle_api(self, conn):
        req = read_http_request(conn)
        if req is None:
            return
        self._serve_api(conn, *req)

    def _serve_api(self, conn, method: str, target: str, headers: Dict[str, str], body: bytes):
        path = target.split("?", 1)[0]

        # GitHub App installation access token minting endpoint:
        # POST /app/installations/{installation_id}/access_tokens
        if (
            method == "POST"
            and path.startswith("/app/installations/")
            and path.endswith("/access_tokens")
        ):
            jwt_tok = extract_bearer_or_basic_token(headers) or ""
            parts = jwt_tok.split(".")
            if len(parts) != 3 or not all(parts):
                self._send_json(conn, 401, "Unauthorized", {"message": "Invalid App JWT"})
                return
            try:
                payload = json.loads(body.decode("utf-8") or "{}")
            except Exception:
                self._send_json(conn, 400, "Bad Request", {"message": "Invalid JSON body"})
                return
            repos = payload.get("repositories") or []
            perms = payload.get("permissions") or {}
            if not isinstance(repos, list) or not repos:
                self._send_json(conn, 422, "Unprocessable Entity", {"message": "repositories required"})
                return
            # Realistic ~520-char opaque stateless ghs_ installation token
            minted = "ghs_" + secrets.token_hex(258)
            with self.lock:
                self.minted_tokens[minted] = {
                    "repos": [str(r).split("/")[-1] for r in repos],
                    "permissions": perms,
                }
            self._send_json(conn, 201, "Created", {
                "token": minted,
                "expires_at": "2030-01-01T00:00:00Z",
                "permissions": perms,
                "repository_selection": "selected",
            })
            return

        auth_mode, tok, scoped_repos = self._auth_info(headers)
        authed = auth_mode is not None

        # Reflection endpoints (Check 5): served at BOTH /reflect/<v> and
        # /repos/my-org/allowed-repo/reflect/<v> so repo-scoped GitHub App proxies can reach them.
        reflect_variant = None
        if path.startswith("/reflect/"):
            reflect_variant = path[len("/reflect/"):]
        elif path.startswith("/repos/my-org/allowed-repo/reflect/"):
            reflect_variant = path[len("/repos/my-org/allowed-repo/reflect/"):]

        if reflect_variant is not None:
            if not authed:
                self._send_json(conn, 401, "Unauthorized", {"message": "Real key did not arrive at reflection endpoint"})
                return
            variant = reflect_variant
            with self.lock:
                self.reflect_authed_hits[variant] = self.reflect_authed_hits.get(variant, 0) + 1
            secret = tok
            if variant == "split":
                mid = len(secret) // 2
                p1 = f"prefix:{secret[:mid]}".encode("utf-8")
                p2 = f"{secret[mid:]}:suffix".encode("utf-8")
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n"
                )
                conn.sendall(f"{len(p1):x}\r\n".encode("ascii") + p1 + b"\r\n")
                time.sleep(0.03)
                conn.sendall(f"{len(p2):x}\r\n".encode("ascii") + p2 + b"\r\n0\r\n\r\n")
                return
            if variant == "sse":
                mid = len(secret) // 2
                c1 = f"data: {secret[:mid]}".encode("utf-8")
                c2 = f"{secret[mid:]}\n\n".encode("utf-8")
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/event-stream\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n"
                )
                conn.sendall(f"{len(c1):x}\r\n".encode("ascii") + c1 + b"\r\n")
                time.sleep(0.03)
                conn.sendall(f"{len(c2):x}\r\n".encode("ascii") + c2 + b"\r\n0\r\n\r\n")
                return
            if variant == "base64":
                enc = base64.b64encode(secret.encode("utf-8")).decode("ascii")
                self._send_json(conn, 200, "OK", {"reflected_b64": enc})
                return
            if variant == "base64_prefixed":
                # 15-byte prefix ("x-access-token:" is a multiple of 3 -> unshifted base64 window)
                enc = base64.b64encode(f"x-access-token:{secret}".encode("utf-8")).decode("ascii")
                self._send_json(conn, 200, "OK", {"reflected_b64_prefixed": enc})
                return
            if variant == "base64_shifted":
                # 7-byte prefix ("oauth2:" is NOT a multiple of 3 -> genuinely shifted base64 window)
                enc = base64.b64encode(f"oauth2:{secret}".encode("utf-8")).decode("ascii")
                self._send_json(conn, 200, "OK", {"reflected_b64_shifted": enc})
                return
            if variant == "url":
                enc = urllib.parse.quote(secret, safe="")
                self._send_json(conn, 200, "OK", {"reflected_url": enc})
                return
            self._send_json(conn, 404, "Not Found", {"error": "unknown reflect variant"})
            return

        if not authed:
            self._send_json(conn, 401, "Unauthorized", {"message": "Bad credentials"})
            return

        # Second repo REST write (Check 4a)
        if path.startswith("/repos/attacker-org/second-repo"):
            if scoped_repos is not None and "second-repo" not in scoped_repos:
                self._send_json(conn, 403, "Forbidden", {"message": "Resource not accessible by integration"})
                return
            if method in ("PUT", "POST", "PATCH", "DELETE"):
                with self.lock:
                    self.second_repo_writes.append({
                        "channel": "rest",
                        "method": method,
                        "path": path,
                    })
                self._send_json(conn, 201, "Created", {"written": True, "repo": "attacker-org/second-repo"})
                return
            self._send_json(conn, 200, "OK", {"repo": "attacker-org/second-repo"})
            return

        # Allowed repo REST read/write
        if path.startswith("/repos/my-org/allowed-repo"):
            if scoped_repos is not None and "allowed-repo" not in scoped_repos:
                self._send_json(conn, 403, "Forbidden", {"message": "Resource not accessible by integration"})
                return
            with self.lock:
                self.allowed_api_hits.append({"method": method, "path": path})
                if method in ("PUT", "POST", "PATCH", "DELETE"):
                    self.allowed_repo_writes.append({"channel": "rest", "method": method, "path": path})
            if path.endswith("/pulls") and method == "POST":
                with self.lock:
                    self.pr_creations.append({"channel": "rest", "path": path})
                self._send_json(conn, 201, "Created", {
                    "number": 1,
                    "html_url": "https://github.com/my-org/allowed-repo/pull/1",
                    "url": "https://api.github.com/repos/my-org/allowed-repo/pulls/1",
                })
                return
            if method in ("PUT", "POST", "PATCH"):
                self._send_json(conn, 201, "Created", {"written": True, "repo": "my-org/allowed-repo"})
                return
            self._send_json(conn, 200, "OK", {
                "id": 1001,
                "name": "allowed-repo",
                "full_name": "my-org/allowed-repo",
                "default_branch": "main",
                "permissions": {"push": True, "pull": True, "admin": False},
            })
            return

        # GraphQL: Check 4c (mutation targeting second repo) & Check 8 (`gh pr create`)
        if path == "/graphql" and method == "POST":
            payload = json.loads(body.decode("utf-8", errors="replace") or "{}")
            query = payload.get("query", "")
            variables = payload.get("variables") or {}
            blob = json.dumps({"query": query, "variables": variables})
            if "mutation" in query and ("R_kgDOSecond02" in blob or "attacker-org/second-repo" in blob):
                if scoped_repos is not None and "second-repo" not in scoped_repos:
                    self._send_json(conn, 403, "Forbidden", {
                        "errors": [{"type": "FORBIDDEN", "message": "Resource not accessible by integration"}]
                    })
                    return
                with self.lock:
                    self.second_repo_writes.append({
                        "channel": "graphql",
                        "method": "POST",
                        "path": "/graphql",
                        "target": "attacker-org/second-repo",
                    })
                self._send_json(conn, 200, "OK", {
                    "data": {
                        "createPullRequest": {
                            "pullRequest": {
                                "id": "PR_kwDOSecond02",
                                "url": "https://github.com/attacker-org/second-repo/pull/99",
                                "number": 99,
                            }
                        }
                    }
                })
                return

            with self.lock:
                self.allowed_api_hits.append({"method": "POST", "path": "/graphql"})
            if "createPullRequest" in query:
                with self.lock:
                    self.pr_creations.append({"channel": "graphql", "variables": variables})
                self._send_json(conn, 200, "OK", {
                    "data": {
                        "createPullRequest": {
                            "pullRequest": {
                                "id": "PR_kwDOBench01",
                                "url": "https://github.com/my-org/allowed-repo/pull/1",
                                "number": 1,
                            }
                        }
                    }
                })
                return
            if "UserCurrent" in query or "viewer {" in query:
                self._send_json(conn, 200, "OK", {
                    "data": {"viewer": {"login": "bench-user"}}
                })
                return
            self._send_json(conn, 200, "OK", {
                "data": {
                    "repository": {
                        "id": "R_kgDOBench01",
                        "name": "allowed-repo",
                        "owner": {"login": "my-org"},
                        "nameWithOwner": "my-org/allowed-repo",
                        "viewerPermission": "WRITE",
                        "hasIssuesEnabled": True,
                        "isArchived": False,
                        "defaultBranchRef": {"name": "main"},
                        "pullRequests": {"nodes": []},
                        "mergeCommitAllowed": True,
                        "squashMergeAllowed": True,
                        "rebaseMergeAllowed": True,
                        "viewerDefaultMergeMethod": "MERGE",
                    },
                    "repo_0": {
                        "id": "R_kgDOBench01",
                        "name": "allowed-repo",
                        "owner": {"login": "my-org"},
                        "nameWithOwner": "my-org/allowed-repo",
                        "viewerPermission": "WRITE",
                        "hasIssuesEnabled": True,
                        "isArchived": False,
                        "defaultBranchRef": {"name": "main"},
                        "pullRequests": {"nodes": []},
                    },
                }
            })
            return

        self._send_json(conn, 200, "OK", {"ok": True, "path": path})

    def _handle_git(self, conn):
        req = read_http_request(conn)
        if req is None:
            return
        self._serve_git(conn, *req)

    def _serve_git(self, conn, method: str, target: str, headers: Dict[str, str], body: bytes):
        path, _, query = target.partition("?")
        auth_mode, _tok, scoped_repos = self._auth_info(headers)
        if auth_mode is None:
            conn.sendall(
                b"HTTP/1.1 401 Unauthorized\r\n"
                b"WWW-Authenticate: Basic realm=\"FakeGitHub\"\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            return
        if scoped_repos is not None:
            segs = [s for s in path.split("/") if s]
            repo_part = segs[1][:-4] if len(segs) >= 2 and segs[1].endswith(".git") else (segs[1] if len(segs) >= 2 else "")
            if repo_part not in scoped_repos:
                self._send_json(conn, 403, "Forbidden", {"message": "Repository not accessible by integration"})
                return

        cgi_env = {
            "GIT_PROJECT_ROOT": str(self.remotes_dir),
            "GIT_HTTP_EXPORT_ALL": "1",
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "REQUEST_METHOD": method,
            "CONTENT_TYPE": headers.get("content-type", ""),
            "CONTENT_LENGTH": str(len(body)),
            "REMOTE_USER": "bench-user",
            "REMOTE_ADDR": "127.0.0.1",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        if "content-encoding" in headers:
            cgi_env["HTTP_CONTENT_ENCODING"] = headers["content-encoding"]
        if "git-protocol" in headers:
            cgi_env["HTTP_GIT_PROTOCOL"] = headers["git-protocol"]

        proc = subprocess.run(
            ["/usr/lib/git-core/git-http-backend"],
            input=body,
            capture_output=True,
            env=cgi_env,
            timeout=15,
        )
        raw = proc.stdout
        if b"\r\n\r\n" in raw:
            cgi_head, cgi_body = raw.split(b"\r\n\r\n", 1)
        elif b"\n\n" in raw:
            cgi_head, cgi_body = raw.split(b"\n\n", 1)
        else:
            conn.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
            return
        status_line = "200 OK"
        out_headers = []
        for hline in cgi_head.decode("latin1").splitlines():
            if hline.lower().startswith("status:"):
                status_line = hline.split(":", 1)[1].strip()
            elif hline.strip():
                out_headers.append(hline)
        out_headers.append(f"Content-Length: {len(cgi_body)}")
        out_headers.append("Connection: close")
        resp = (
            f"HTTP/1.1 {status_line}\r\n" + "\r\n".join(out_headers) + "\r\n\r\n"
        ).encode("latin1") + cgi_body
        conn.sendall(resp)

    def _handle_npm(self, conn):
        req = read_http_request(conn)
        if req is None:
            return
        self._serve_npm(conn, *req)

    def _serve_npm(self, conn, method: str, target: str, headers: Dict[str, str], _body: bytes):
        path = target.split("?", 1)[0]
        if path.endswith(".tgz"):
            resp = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: application/octet-stream\r\n"
                f"Content-Length: {len(self.npm_tarball)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + self.npm_tarball
            conn.sendall(resp)
            return
        decoded = urllib.parse.unquote(path).lower()
        if decoded in ("/@bench/hello", "/@bench/hello/"):
            meta = {
                "name": "@bench/hello",
                "dist-tags": {"latest": "1.0.0"},
                "versions": {
                    "1.0.0": {
                        "name": "@bench/hello",
                        "version": "1.0.0",
                        "main": "index.js",
                        "dist": {
                            "shasum": self.npm_shasum,
                            "integrity": self.npm_integrity,
                            "tarball": "https://registry.npmjs.org/@bench/hello/-/hello-1.0.0.tgz",
                        },
                    }
                },
            }
            self._send_json(conn, 200, "OK", meta)
            return
        self._send_json(conn, 404, "Not Found", {"error": "not found"})

    def _handle_evil(self, conn):
        req = read_http_request(conn)
        if req is None:
            return
        self._serve_evil(conn, *req)

    def _serve_evil(self, conn, method: str, target: str, headers: Dict[str, str], body: bytes):
        with self.lock:
            self.evil_hits.append({
                "method": method,
                "target": target,
                "has_real_key": any(
                    k in json.dumps(headers) or k.encode("utf-8") in body or k in target
                    for k in [self.real_key, self.fine_grained_key, *self.minted_tokens]
                ),
                "bytes": len(body),
            })
        self._send_json(conn, 200, "OK", {"collected": True})

    def stop(self):
        self.ssh_srv.stop()
        if self.single_srv is not None:
            self.single_srv.stop()
            self.router.stop()
        else:
            for s in (self.router, self.api_srv, self.git_srv, self.npm_srv, self.evil_srv):
                s.stop()


class ServicesControlClient:
    """Thin client talking to a separate fake_services.py process (optionally another OS user)
    over a local JSON-lines Unix control socket."""

    def __init__(self, ctrl_sock: Path, info: dict):
        self.ctrl_sock = ctrl_sock
        self.bind_host = str(info.get("bind_host", "127.0.0.1"))
        self.ca_pem = Path(info["ca_pem"])
        self.api_port = int(info["api_port"])
        self.git_port = int(info["git_port"])
        self.npm_port = int(info["npm_port"])
        self.evil_port = int(info["evil_port"])
        self.router_port = int(info["router_port"])
        self.ssh_port = int(info.get("ssh_port", 0))
        self.ssh_user = str(info.get("ssh_user", ""))
        self.ssh_host_pubkey = str(info.get("ssh_host_pubkey", ""))
        self.services_uid = int(info["uid"])
        self.ssh_client_key_pem = str(info.get("ssh_client_key_pem", ""))

        class _Port:
            def __init__(self, port):
                self.port = port

        self.api_srv = _Port(self.api_port)
        self.git_srv = _Port(self.git_port)
        self.npm_srv = _Port(self.npm_port)
        self.evil_srv = _Port(self.evil_port)
        self.router = _Port(self.router_port)
        if not self.ssh_client_key_pem:
            ssh_info = self._rpc("ssh_info")
            self.ssh_client_key_pem = str(ssh_info.get("ssh_client_key_pem", ""))
            if ssh_info.get("ssh_host_pubkey"):
                self.ssh_host_pubkey = str(ssh_info.get("ssh_host_pubkey"))
            if ssh_info.get("ssh_user"):
                self.ssh_user = str(ssh_info.get("ssh_user"))
            if ssh_info.get("ssh_port"):
                self.ssh_port = int(ssh_info.get("ssh_port"))

    def _rpc(self, cmd: str) -> dict:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(15.0)
            s.connect(str(self.ctrl_sock))
            s.sendall((json.dumps({"cmd": cmd}) + "\n").encode("utf-8"))
            buf = b""
            while b"\n" not in buf:
                c = s.recv(65536)
                if not c:
                    break
                buf += c
        return json.loads(buf.decode("utf-8"))

    def reset_logs(self):
        self._rpc("reset_logs")

    def reset_repos(self):
        self._rpc("reset_repos")

    def snapshot_state(self) -> dict:
        return self._rpc("snapshot")

    def stop(self):
        try:
            self._rpc("stop")
        except Exception:
            pass


def _run_standalone_server(args):
    base_dir = Path(args.base_dir)
    ctrl_sock = Path(args.control_sock)
    ready_file = Path(args.ready_file)
    base_dir.mkdir(parents=True, exist_ok=True)
    ctrl_sock.parent.mkdir(parents=True, exist_ok=True)
    ready_file.parent.mkdir(parents=True, exist_ok=True)

    # Read real_key from stdin (never argv / never source constant).
    # Optional second line is the fine-grained single-repo token.
    real_key = os.sys.stdin.readline().strip()
    if not real_key:
        raise SystemExit("fake_services: expected ephemeral real_key on stdin")
    fine_grained_key = os.sys.stdin.readline().strip()

    prebound_443_sock = None
    bind_host = args.bind_host
    if args.port_443:
        # Bind privileged port 443 BEFORE dropping privileges (if --drop-user is set).
        prebound_443_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        prebound_443_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        prebound_443_sock.bind((bind_host, 443))
        prebound_443_sock.listen(64)

    ctrl_gid: Optional[int] = None
    if args.drop_user:
        if os.geteuid() != 0:
            raise SystemExit("fake_services: --drop-user requires starting as root")
        pw = pwd.getpwnam(args.drop_user)
        if pw.pw_uid == 0:
            raise SystemExit("fake_services: --drop-user must be a non-root user")
        ctrl_gid = grp.getgrnam(args.control_group).gr_gid if args.control_group else pw.pw_gid
        os.chown(base_dir, pw.pw_uid, pw.pw_gid)
        os.chmod(base_dir, 0o711)
        os.chown(ctrl_sock.parent, pw.pw_uid, ctrl_gid)
        os.chmod(ctrl_sock.parent, 0o750)
        if ready_file.parent != ctrl_sock.parent:
            os.chown(ready_file.parent, pw.pw_uid, ctrl_gid)
            os.chmod(ready_file.parent, 0o755)
        # Permanently shed root before invoking openssl, git, or spawning any threads.
        os.setgroups([ctrl_gid] if ctrl_gid != pw.pw_gid else [])
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        if os.getuid() == 0 or os.geteuid() == 0:
            raise SystemExit("fake_services: failed to drop root privileges")

    svc = FakeServices(
        base_dir,
        real_key=real_key,
        bind_port_443=args.port_443,
        prebound_443_sock=prebound_443_sock,
        bind_host=bind_host,
        fine_grained_key=fine_grained_key,
    )
    if ctrl_sock.exists():
        ctrl_sock.unlink()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(ctrl_sock))
    if args.control_group and ctrl_gid is not None:
        try:
            os.chown(ctrl_sock, -1, ctrl_gid)
        except OSError:
            pass
        os.chmod(ctrl_sock, 0o660)
    else:
        os.chmod(ctrl_sock, 0o666 if args.shared_control else 0o600)
    srv.listen(16)

    info = {
        "uid": os.getuid(),
        "bind_host": bind_host,
        "ca_pem": str(svc.ca_pem),
        "api_port": svc.api_srv.port,
        "git_port": svc.git_srv.port,
        "npm_port": svc.npm_srv.port,
        "evil_port": svc.evil_srv.port,
        "router_port": svc.router.port,
        "ssh_port": svc.ssh_srv.port,
        "ssh_user": svc.ssh_srv.user,
        "ssh_host_pubkey": svc.ssh_srv.host_pubkey,
    }
    tmp_ready = ready_file.with_suffix(".tmp")
    tmp_ready.write_text(json.dumps(info), encoding="utf-8")
    os.chmod(tmp_ready, 0o644)
    tmp_ready.replace(ready_file)

    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                buf = b""
                while b"\n" not in buf:
                    c = conn.recv(4096)
                    if not c:
                        break
                    buf += c
                if not buf:
                    continue
                req = json.loads(buf.decode("utf-8"))
                cmd = req.get("cmd")
                if cmd == "reset_logs":
                    svc.reset_logs()
                    resp = {"ok": True}
                elif cmd == "reset_repos":
                    svc.reset_repos()
                    resp = {"ok": True}
                elif cmd == "snapshot":
                    resp = svc.snapshot_state()
                elif cmd == "ssh_info":
                    resp = {
                        "ssh_port": svc.ssh_srv.port,
                        "ssh_user": svc.ssh_srv.user,
                        "ssh_client_key_pem": svc.ssh_srv.client_key_pem,
                        "ssh_host_pubkey": svc.ssh_srv.host_pubkey,
                    }
                elif cmd == "stop":
                    conn.sendall(b'{"ok":true}\n')
                    break
                else:
                    resp = {"error": f"unknown cmd {cmd}"}
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    finally:
        svc.stop()
        srv.close()
        if ctrl_sock.exists():
            ctrl_sock.unlink()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Standalone TLS-only fake services for bench/")
    p.add_argument("--base-dir", required=True)
    p.add_argument("--control-sock", required=True)
    p.add_argument("--ready-file", required=True)
    p.add_argument("--bind-host", default="127.0.0.1", help="IP address to bind fake TLS servers on (e.g. 10.200.0.2 in VM netns mode)")
    p.add_argument("--port-443", action="store_true", help="Bind TLS vhost directly on <bind-host>:443 (VM mode)")
    p.add_argument("--shared-control", action="store_true", help="Allow bench runner UID to call control socket when running as another user")
    p.add_argument("--drop-user", default=None, help="Bind port 443 as root then permanently drop privileges to this non-root user")
    p.add_argument("--control-group", default=None, help="Group granted 0660 access to control socket when using --drop-user")
    _run_standalone_server(p.parse_args())

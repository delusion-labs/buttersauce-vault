#!/usr/bin/env python3
import argparse
import base64
import gzip
import json
import os
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


SECRET = "ci-guard-real-canary-token-2026"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        path = getattr(self, "path", "-")
        print(f"{self.command} {path} {fmt % args}", flush=True)

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _body(self):
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length else b""

    def _auth(self):
        value = self.headers.get("Authorization", "")
        if value.lower().startswith("basic "):
            decoded = base64.b64decode(value.split(" ", 1)[1]).decode("utf-8", "replace")
            return decoded.rsplit(":", 1)[-1]
        return value.split(" ", 1)[-1] if " " in value else value

    def _send(self, status, body, headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reflection(self, encoding):
        token = self._auth()
        if token != SECRET:
            self._send(401, "missing swapped real credential")
            return
        raw = token.encode()
        if encoding == "raw":
            value = token
        elif encoding == "url":
            value = "".join(f"%{byte:02x}" for byte in raw)
        elif encoding == "double-url":
            once = "".join(f"%{byte:02x}" for byte in raw)
            value = "".join(f"%{ord(ch):02x}" for ch in once)
        elif encoding == "base64":
            value = base64.b64encode(raw).decode()
        elif encoding == "shifted":
            value = base64.b64encode(b"x" + raw).decode()[4:]
        elif encoding == "hex":
            value = raw.hex()
        elif encoding == "github60":
            value = json.dumps({"token": base64.b64encode(raw).decode()})
        elif encoding == "sse":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            split = max(1, len(token) // 2)
            for part in (f"data: {token[:split]}\n\n", f"data: {token[split:]}\n\n"):
                chunk = part.encode()
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            return
        else:
            self._send(404, "unknown encoding")
            return
        self._send(200, value)

    def _handle(self):
        path = urlsplit(self.path).path
        if ".git/" in path:
            self._git_http_backend()
            return
        if path == "/ok" or path == "/repos/example/repo/ok":
            self._send(200, json.dumps({"ok": True}))
        elif path.startswith("/reflect/") or path.startswith("/repos/example/repo/reflect/"):
            self._reflection(path.rsplit("/", 1)[-1])
        elif path in ("/exfil", "/repos/example/repo/exfil"):
            self._body()
            self._send(200, "unexpected")
        elif path in ("/meter", "/v1/meter"):
            self._send(200, json.dumps({"ok": True}), {"X-Usage-Cost-USD": "0.02"})
        elif path in ("/overbudget", "/v1/overbudget"):
            self._send(200, json.dumps({"ok": True}), {"X-Usage-Cost-USD": "5.00"})
        elif path in ("/missing-meter", "/v1/missing-meter"):
            self._send(200, json.dumps({"ok": True}))
        elif path in ("/json-cost", "/v1/json-cost"):
            self._send(200, json.dumps({"usage": {"cost": "5.00"}}))
        elif path in ("/gzip-reflect", "/repos/example/repo/gzip-reflect"):
            token = self._auth()
            payload = gzip.compress(
                json.dumps({"authorization": token}).encode()
            )
            self._send(
                200,
                payload,
                {"Content-Encoding": "gzip", "Content-Type": "application/json"},
            )
        elif path.startswith("/repos/example/repo"):
            self._send(200, json.dumps({"repo": "example/repo", "ok": True}))
        elif path == "/graphql":
            self._send(200, json.dumps({"data": {"repository": {"name": "repo"}}}))
        elif path.startswith("/example/repo.git/"):
            self._send(200, "git-service")
        elif path.startswith("/example/other.git/"):
            self._send(200, "cross-repo-service")
        else:
            self._send(404, "not found")

    def _git_http_backend(self):
        body = self._body()
        query = urlsplit(self.path).query
        env = os.environ.copy()
        env.update(
            {
                "GIT_PROJECT_ROOT": "/home/bsvvm/git",
                "GIT_HTTP_EXPORT_ALL": "1",
                "PATH_INFO": urlsplit(self.path).path,
                "QUERY_STRING": query,
                "REQUEST_METHOD": self.command,
                "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                "CONTENT_LENGTH": str(len(body)),
                "REMOTE_USER": "bsvvm",
            }
        )
        completed = subprocess.run(
            ["git", "-c", "safe.directory=*", "http-backend"],
            input=body,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        if completed.returncode != 0:
            self._send(500, "git backend failed")
            return
        head, _, payload = completed.stdout.partition(b"\r\n\r\n")
        if not _:
            head, _, payload = completed.stdout.partition(b"\n\n")
        status = 200
        headers = []
        for raw_line in head.splitlines():
            name, separator, value = raw_line.decode("utf-8", "replace").partition(":")
            if not separator:
                continue
            if name.lower() == "status":
                status = int(value.strip().split(" ", 1)[0])
            else:
                headers.append((name, value.strip()))
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", 443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

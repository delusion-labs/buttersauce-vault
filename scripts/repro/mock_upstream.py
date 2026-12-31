#!/usr/bin/env python3
"""Mock TLS upstream for the v1.0.1 reproducers.

Serves every hostname in HOSTS on port 443 and records each request. A plain
HTTP control endpoint on 127.0.0.1:8081 exposes and clears the recording.
"""
import base64
import gzip
import hashlib
import http.server
import json
import os
import ssl
import sys
import threading
import time
import urllib.parse

HOSTS = [
    "api.github.com", "github.com", "uploads.github.com", "api.openai.com",
    "api.anthropic.com", "generativelanguage.googleapis.com", "pypi.org", "files.pythonhosted.org",
    "registry.npmjs.org", "crates.io", "evil.example.com",
]
GH = "ghp_ReproRealGithubToken0123456789abcdef"
OAI = "sk-proj-ReproRealOpenAiKey0123456789abcdef"
GHS = "ghs_ReproMintedAppToken0123456789abcdef"
BIG = b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(12 * 1024 * 1024 // 32))

seen = []
lock = threading.Lock()


def wrap(text, width, sep="\n"):
    return sep.join(text[i:i + width] for i in range(0, len(text), width))


def pct(data):
    return "".join("%%%02X" % b for b in data)


def reflection(name):
    raw = GH.encode()
    b64 = base64.b64encode(b"#" * 31 + raw + b"\n").decode()
    if name == "contents60":
        return json.dumps({"name": "f", "encoding": "base64", "content": wrap(b64, 60) + "\n"}).encode()
    if name == "mime76":
        return wrap(b64, 76, "\r\n").encode()
    if name == "json-crlf":
        return json.dumps({"content": wrap(b64, 60, "\r\n")}).encode()
    if name == "json-u000a":
        return ('{"content":"%s"}' % wrap(b64, 60, "\\u000a")).encode()
    if name == "json-u000d":
        return ('{"content":"%s"}' % wrap(b64, 60, "\\u000d\\u000a")).encode()
    if name == "raw":
        return b"echo " + raw
    if name == "url":
        return pct(raw).encode()
    if name == "url2":
        return urllib.parse.quote(pct(raw), safe="").encode()
    if name == "hex":
        return raw.hex().encode()
    if name == "HEX":
        return raw.hex().upper().encode()
    if name == "b64":
        return base64.b64encode(raw)
    if name == "b64url":
        return base64.urlsafe_b64encode(b"\xfb\xff" + raw).rstrip(b"=")
    if name == "shifted":
        return base64.b64encode(b"oauth2:" + raw)
    return None


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def chunk(self, data):
        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
        self.wfile.flush()

    def stream(self, ctype="text/event-stream"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()

    def handle_any(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        host = (self.headers.get("host") or "").split(":")[0]
        auth = self.headers.get("authorization") or ""
        with lock:
            seen.append({"host": host, "method": self.command, "path": self.path,
                         "headers": dict(self.headers.items()),
                         "body": body.decode("latin1")[:4096], "body_len": len(body)})
        path = self.path.split("?")[0]
        who = "gh" if GH in auth else "oai" if OAI in auth else "app" if GHS in auth else "none"
        tail = path.rsplit("/", 1)[-1]
        try:
            if path.startswith("/app/installations/") and tail == "access_tokens":
                exp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))
                doc = {"token": GHS, "expires_at": exp, "repository_selection": "selected",
                       "permissions": json.loads(body or b"{}").get("permissions", {})}
                return self.send(201, json.dumps(doc).encode(), [("Content-Type", "application/json")])
            if "/reflect/" in path:
                if tail == "gzip":
                    return self.send(200, gzip.compress(json.dumps({"t": GH}).encode()),
                                     [("Content-Encoding", "gzip"), ("Content-Type", "application/json")])
                if tail == "sse":
                    self.stream()
                    self.chunk(b'data: {"delta":"hello"}\n\n')
                    time.sleep(0.2)
                    self.chunk(b'data: {"delta":"' + GH[:17].encode())
                    time.sleep(0.2)
                    self.chunk(GH[17:].encode() + b'"}\n\n')
                    self.wfile.write(b"0\r\n\r\n")
                    return
                if tail == "sse-wrapped":
                    self.stream()
                    b64 = base64.b64encode(b"#" * 31 + GH.encode()).decode()
                    doc = ('data: {"c":"%s"}\n\n' % wrap(b64, 60, "\\n")).encode()
                    cut = doc.index(b"\\n") + 1
                    self.chunk(doc[:cut])
                    time.sleep(0.2)
                    self.chunk(doc[cut:])
                    self.wfile.write(b"0\r\n\r\n")
                    return
                if tail == "header":
                    return self.send(200, b"ok", [("X-Echo", GH)])
                if tail == "late":
                    return self.send(200, b"x" * (2 * 1024 * 1024) + GH.encode())
                return self.send(200, reflection(tail), [("Content-Type", "application/json")])
            if tail == "big":
                return self.send(200, BIG, [("Content-Type", "application/octet-stream")])
            if tail == "bigchunked":
                self.stream("application/octet-stream")
                for i in range(0, len(BIG), 100000):
                    self.chunk(BIG[i:i + 100000])
                self.wfile.write(b"0\r\n\r\n")
                return
            if tail == "forever":
                self.stream()
                for i in range(600):
                    self.chunk(b"data: tick-%d\n\n" % i)
                    time.sleep(0.1)
                return
            if tail == "interim":
                self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                return self.send(200, b"after-interim")
            if tail == "nocontent":
                self.send_response(204)
                self.end_headers()
                return
            if host == "pypi.org":
                if path == "/simple/demo":
                    return self.send(301, b"", [("Location", "/simple/demo/")])
                if path == "/simple/demo/":
                    return self.send(302, b"", [("Location", "https://files.pythonhosted.org/packages/demo.whl")])
                if path == "/loop":
                    return self.send(302, b"", [("Location", "https://pypi.org/loop")])
                if path.startswith("/hops/"):
                    return self.send(302, b"", [("Location", "/hops/%d" % (int(tail) + 1))])
                if path == "/offsite":
                    return self.send(302, b"", [("Location", "https://evil.example.com/x")])
                if path == "/downgrade":
                    return self.send(302, b"", [("Location", "http://files.pythonhosted.org/x")])
            if host == "files.pythonhosted.org":
                return self.send(200, b"wheel-bytes")
            if tail == "offsite":
                return self.send(302, b"", [("Location", "https://evil.example.com/steal")])
            if tail == "stream":
                self.stream()
                for i in range(5):
                    self.chunk(b'data: {"i":%d}\n\n' % i)
                    time.sleep(0.3)
                self.chunk(b"data: [DONE]\n\n")
                self.wfile.write(b"0\r\n\r\n")
                return
            if tail == "xhost":
                return self.send(302, b"", [("Location", "https://api.github.com/repos/o/r/landed")])
            return self.send(200, ("upstream-ok host=%s cred=%s" % (host, who)).encode())
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = do_PATCH = handle_any


class C(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        with lock:
            if self.path == "/reset":
                seen.clear()
            out = json.dumps(seen).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class S(http.server.ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def main():
    d = sys.argv[1]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(d, "srv.pem"), os.path.join(d, "srv.key"))
    srv = S(("127.0.0.1", 443), H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    ctl = S(("127.0.0.1", 8081), C)
    threading.Thread(target=ctl.serve_forever, daemon=True).start()
    srv.serve_forever()


if __name__ == "__main__":
    if sys.argv[1] == "--hosts":
        print(" ".join(HOSTS))
    elif sys.argv[1] == "--sha":
        print(hashlib.sha256(BIG).hexdigest())
    else:
        main()

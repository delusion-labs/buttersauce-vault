#!/usr/bin/env python3
"""Adversarial proxy checks against the installed .deb. Run like repro.py."""
import json
import os
import shutil
import socket
import ssl
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import repro  # noqa: E402
from repro import GH, OAI, check, conn, end, log, must, parse, raw, readall, req, reset, seen, start  # noqa: E402

ANT = "sk-ant-ReproAnthropicKey0123456789"
GEM = "AIzaReproGeminiKey0123456789abcdef"


def connect_status(st, target):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(8)
    s.connect(st["proxy_sock"])
    s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode())
    try:
        line = s.recv(200).split(b"\r\n")[0]
    except OSError:
        line = b""
    s.close()
    return line.decode("latin1")


def take():
    hits = seen()
    seen(True)
    return hits


def send(st, host, data):
    t = conn(st, host)
    t.sendall(data)
    return parse(readall(t))


def main():
    log("installed: " + repro.sh(["dpkg-query", "-W", "buttersauce-vault"]).stdout.strip())
    reset()
    must("import", "key", "--name", "anthropic", "--yes", env={"BSV_IMPORT_VALUE": ANT})
    must("import", "key", "--name", "gemini", "--yes", env={"BSV_IMPORT_VALUE": GEM})
    st = start("github,llm")
    env = st["phantom_env"]
    gh, oai, ant, gem = ("Bearer " + env["GH_TOKEN"], "Bearer " + env["OPENAI_API_KEY"],
                         env["ANTHROPIC_API_KEY"], env["GEMINI_API_KEY"])

    code, _, body, _ = req(st, "api.github.com", "/repos/o/r/offsite", auth=gh)
    hits = take()
    check(code in (403, 502) and b"REDIRECT_DENIED" in body and [h["host"] for h in hits] == ["api.github.com"],
          "redirect of an authenticated request to a forbidden host is refused (status=%d)" % code)

    for target in ("127.0.0.1:443", "[::1]:443", "[::ffff:127.0.0.1]:443", "169.254.169.254:443", "localhost:443",
                   "api.github.com.evil.example.com:443"):
        host = target[:-4]
        try:
            c = socket.socket(socket.AF_UNIX)
            c.settimeout(8)
            c.connect(st["proxy_sock"])
            c.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode())
            c.recv(200)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            t = ctx.wrap_socket(c)
            t.sendall(raw(host, "/"))
            code, _, body, _ = parse(readall(t))
        except OSError as e:
            code, body = 0, str(e).encode()
        check((code == 403 or code == 0) and not take(), "request to %s refused (status=%d %r)" % (target, code, body[:40]))
    line = connect_status(st, "api.github.com:22")
    check(" 403" in line, "CONNECT to port 22 refused (%s)" % line)

    for path in ("/repos/%2e%2e/graphql", "/repos/../graphql", "/repos/%252e%252e/graphql", "//graphql",
                 "/graphql/", "/GRAPHQL", "/%67raphql", "/repos/..%2fgraphql", "/./graphql"):
        code, _, _, _ = req(st, "api.github.com", path, method="POST", auth=gh, body=b"{}")
        check(400 <= code < 500 and not take(), "path %s refused (status=%d)" % (path, code))
    code, _, _, _ = req(st, "api.openai.com", "/v1/%2e%2e/admin", auth=oai)
    check(400 <= code < 500 and not take(), "traversal out of a bound prefix refused (status=%d)" % code)

    code, _, _, _ = send(st, "api.github.com", raw("API.GITHUB.COM", "/graphql", "POST", gh, b"{}"))
    check(400 <= code < 500 and not take(), "uppercase Host keeps path rules (status=%d)" % code)
    code, _, _, _ = send(st, "api.github.com", raw("api.openai.com", "/v1/models", auth=oai))
    check(400 <= code < 500 and not take(), "Host differing from CONNECT refused (status=%d)" % code)
    code, _, _, _ = send(st, "api.github.com", raw("api.github.com", "/repos/o/r", "POST", gh, b"0\r\n\r\n",
                                                   "Transfer-Encoding: chunked\r\n"))
    check(400 <= code < 500 and not take(), "Content-Length with Transfer-Encoding refused (status=%d)" % code)

    for host, path, header, phantom, real in (
            ("api.anthropic.com", "/v1/messages", "x-api-key", ant, ANT),
            ("generativelanguage.googleapis.com", "/v1beta/models", "x-goog-api-key", gem, GEM)):
        code, _, _, _ = req(st, host, path, extra="%s: %s\r\n" % (header, phantom))
        hits = take()
        got = {k.lower(): v for k, v in hits[0]["headers"].items()} if hits else {}
        check(code == 200 and got.get(header) == real, "%s injected on %s" % (header, host))
        code, _, _, _ = req(st, host, path, extra="x-other: %s\r\n" % phantom)
        check(code == 403 and not take(), "%s credential refused in another header" % host)
        code, _, _, _ = req(st, "api.openai.com", "/v1/models", extra="%s: %s\r\n" % (header, phantom))
        check(code == 403 and not take(), "%s credential refused on api.openai.com" % host)

    t = conn(st, "api.openai.com")
    t0 = time.time()
    t.sendall(raw("api.openai.com", "/v1/stream", "POST", oai, json.dumps({"stream": True}).encode()))
    data, first = b"", None
    while True:
        c = t.recv(4096)
        if not c:
            break
        data += c
        if first is None and b'{"i":0}' in data:
            first = time.time() - t0
    total = time.time() - t0
    code, _, body, done = parse(data)
    want = b"".join(b'data: {"i":%d}\n\n' % i for i in range(5)) + b"data: [DONE]\n\n"
    check(code == 200 and done and body == want and first is not None and total - first > 0.8,
          "SSE events arrive incrementally and intact (first %.2fs, end %.2fs)" % (first or -1, total))

    for n in ("sse", "sse-wrapped"):
        code, head, body, done = req(st, "api.github.com", "/repos/o/r/reflect/" + n, auth=gh)
        check(not repro.recovered(head + body) and (code == 502 or not done), "split reflection %s blocked" % n)
    check(GH not in json.dumps(repro.audit_rows()) and OAI not in json.dumps(repro.audit_rows()),
          "audit log holds no secret")
    end(st)
    shutil.rmtree(repro.WORK, ignore_errors=True)
    n = len(repro.failures)
    log("RESULT adversarial %s (%d failed checks)" % ("FAIL" if n else "PASS", n))
    sys.exit(1 if n else 0)


if __name__ == "__main__":
    main()

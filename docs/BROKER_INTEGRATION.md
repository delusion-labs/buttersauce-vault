# Buttersauce Vault — Broker Mode Integration (`bsv broker`)

`bsv broker` runs `buttersauce-vaultd` strictly as a **credential, phantom-token, scoped GitHub App, and paired-device approval broker** without invoking local Bubblewrap (`bwrap`). Use it when an outer sandbox runtime already confines the filesystem and network, or on hosts whose distro `bubblewrap` is below the `CVE-2026-87766` floor (`>= 0.12.0`).

---

## 1. When to Use `bsv run` vs `bsv broker`

| Mode | Use When | Isolation Model |
| --- | --- | --- |
| **`bsv run`** | **Debian 13+** or any Linux host with **`bubblewrap >= 0.12.0`** | Built-in Bubblewrap `--unshare-net` + read-only filesystem confinement + `_bsvault` credential broker (`bubblewrap >= 0.12.0` hard floor stays enforced). |
| **`bsv broker`** | **Ubuntu 22.04 / 24.04 / 26.04** (where stock `bubblewrap < 0.12.0`), or pairing `_bsvault` underneath **`nono`**, **`srt` / Claude Code**, or **Docker Sandboxes** | Outer runtime owns filesystem + network isolation; `_bsvault` owns secret custody and policy enforcement. |

---

## 2. Responsibility Split

- **Outer sandbox runtime (`nono`, `srt`, Docker Sandboxes, container/VM):**
  - Confines process filesystem access (blocks `~/.ssh`, `~/.aws`, `~/.config`, `~/.cargo/credentials*`, etc.).
  - Confines outbound networking so the workload can reach the network **only** via the mounted `BSV_PROXY_SOCK` Unix socket (or opt-in authenticated loopback proxy).
- **Buttersauce Vault (`_bsvault` daemon + `bsv broker`):**
  - Keeps real secrets and GitHub App RSA private keys exclusively inside `_bsvault`-owned storage and daemon RAM (zero real secret bytes in `bsv broker` or child env).
  - Swaps format-preserving phantom tokens (`GH_TOKEN`, `OPENAI_API_KEY`, etc.) on outbound TLS requests and scrubs reflected secrets (raw, base64, URL-encoded, split-chunk/SSE) from responses.
  - Enforces org policy narrowing, GitHub App single-repo installation-token minting, paired-device Ed25519 approvals, tripwire process-tree termination, and SHA-256 hash-chained audit logs + external checkpoints.
  - Registers `SIGINT`/`SIGTERM` handlers and tears down the child process group + calls `RunEnd` fail-closed if the child exits, a tripwire fires, or `buttersauce-vaultd` disconnects.

---

## 3. Transport Security: Unix Sockets vs `--listen-loopback`

- **Default (recommended — Unix sockets only):**
  - `bsv broker` binds **no** TCP port by default.
  - It exports `BSV_PROXY_SOCK` (pointing at `<session_dir>/proxy.sock`), ephemeral session CA bundle variables (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`), phantom tokens, and optional `SSH_AUTH_SOCK` + `GIT_SSH_COMMAND` (when `--profile ssh` or `--allow-ssh-host` is enabled).
  - Every connection to `proxy.sock`, `ssh-agent.sock`, and `ssh-tunnel.sock` is authenticated by the kernel via `SO_PEERCRED` (`cred.uid == session.owner_uid`).
- **Opt-in loopback TCP bridge (`--listen-loopback`):**
  - For tools or outer runtimes that require `HTTPS_PROXY=http://...` instead of a Unix domain socket, pass `--listen-loopback`.
  - `bsv broker` binds strictly to `127.0.0.1:0` and generates a per-session 256-bit random `Proxy-Authorization: Basic` token (exporting `HTTPS_PROXY=http://bsv:<token>@127.0.0.1:<port>`). Connections with missing or mismatched `Proxy-Authorization` receive `407 Proxy Authentication Required` before touching `proxy.sock`, and `Proxy-Authorization` is stripped before forwarding.
  - **Security caveat:** Loopback TCP does **not** carry kernel `SO_PEERCRED` UID isolation — any local process that obtains the loopback proxy URL can authenticate to the bridge for the lifetime of the session. Prefer Unix sockets (`BSV_PROXY_SOCK`) whenever your outer runtime supports them.
- **No orphan sessions:** `bsv broker` requires `-- <command...>` (even when `--format env` or `--format json` is passed) and refuses to exit early leaving live daemon sockets behind.

---

## 4. Examples

> **Note:** Upstream sandbox CLI flags vary by version. Treat the outer runtime flags below as illustrative and verify against your installed `nono`, `srt`, or `docker` version.

### Generic command (Unix socket proxy)

```bash
# Default: Unix socket only (no TCP listener), phantom env + session CA exported
bsv broker --profile github --github-app my-app -- \
  sh -c 'echo "Proxy socket: $BSV_PROXY_SOCK"; echo "CA: $SSL_CERT_FILE"'
```

### Generic command with opt-in loopback bridge (for tools expecting `HTTPS_PROXY`)

```bash
# Opt-in loopback bridge on 127.0.0.1:0 with per-session Proxy-Authorization
bsv broker --profile github --github-app my-app --listen-loopback -- \
  gh pr view 42
```

### Pairing with `nono` (illustrative)

Mount the brokered session directory (containing `proxy.sock` and `ca.pem`) read/write for the socket while keeping host credential directories inaccessible to the agent:

```bash
# Illustrative — check your installed `nono` version for exact mount/net flags
bsv broker --profile github --github-app my-app --format env -- \
  sh -c 'exec nono run --allow-read "$(dirname "$BSV_PROXY_SOCK")" -- <agent-command>'
```

### Pairing with `srt` / Claude Code (illustrative)

Wrap `srt` (Sandbox Runtime) with `bsv broker --listen-loopback` when `srt` routes child HTTPS traffic through `HTTPS_PROXY`, or forward `BSV_PROXY_SOCK` into `srt`'s Unix socket allowlist when supported:

```bash
# Illustrative — verify exact `srt` flags for your installed version
bsv broker --profile llm --secret anthropic --listen-loopback -- \
  srt -- <claude-code-or-agent-command>
```

### Pairing with Docker Sandboxes / Containers (illustrative)

Bind-mount the daemon session directory (or `BSV_PROXY_SOCK` + `SSL_CERT_FILE`) into an `--network=none` container so the container has **no direct NIC** and can reach upstream APIs strictly through the mounted Unix socket:

```bash
# Illustrative — verify container mount/user options for your Docker Sandbox setup
bsv broker --profile github --github-app my-app -- \
  sh -c '
    SESSION_DIR="$(dirname "$BSV_PROXY_SOCK")"
    exec docker run --rm --network=none \
      -v "$SESSION_DIR:/run/bsv:ro" \
      -e BSV_PROXY_SOCK=/run/bsv/proxy.sock \
      -e SSL_CERT_FILE=/run/bsv/ca.pem \
      -e NODE_EXTRA_CA_CERTS=/run/bsv/ca.pem \
      -e REQUESTS_CA_BUNDLE=/run/bsv/ca.pem \
      -e GH_TOKEN="$GH_TOKEN" \
      my-agent-image:latest <agent-command>
  '
```

*(Note: for a container running as a different UID than the host developer UID, use an explicit host-side Unix-socket forwarder or `--listen-loopback` on an isolated bridge rather than weakening `SO_PEERCRED` on `_bsvault`.)*


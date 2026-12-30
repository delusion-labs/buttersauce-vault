use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::audit::Audit;
use crate::ca::{self, SessionCa};
use crate::error::{BsvError, Result};
use crate::phantom::{
    contains_token, decode_base64_std, encode_base64_std, replace_token, StreamScrubber,
};
use crate::profiles::{normalize_host, normalize_path_for_profile, Policy};
use crate::vault::UnlockedSecret;

const MAX_HEADER: usize = 64 * 1024;
const MAX_BODY: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct TokenMap {
    pub secrets: Vec<UnlockedSecret>,
}

impl TokenMap {
    pub fn phantom_present(&self, buf: &[u8]) -> bool {
        if self
            .secrets
            .iter()
            .any(|secret| contains_token(buf, &secret.phantom))
        {
            return true;
        }
        // Also detect phantoms encoded inside HTTP `Authorization: Basic <base64>`
        // headers (used by git smart-HTTP `https://x-access-token:<token>@...`).
        let head_end = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or(buf.len());
        if let Ok(head_str) = std::str::from_utf8(&buf[..head_end]) {
            for line in head_str.split("\r\n") {
                if let Some((name, value)) = line.split_once(':') {
                    if name.trim().eq_ignore_ascii_case("authorization") {
                        let val = value.trim();
                        if val.len() > 6 && val[..6].eq_ignore_ascii_case("basic ") {
                            if let Some(decoded) = decode_base64_std(val[6..].trim()) {
                                if self
                                    .secrets
                                    .iter()
                                    .any(|secret| contains_token(&decoded, &secret.phantom))
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }

    pub fn swap_to_real(&self, buf: &[u8]) -> Vec<u8> {
        let swapped_basic = self.swap_basic_auth_headers(buf);
        let mut out = swapped_basic;
        for secret in &self.secrets {
            out = replace_token(&out, &secret.phantom, secret.value.as_str());
        }
        out
    }

    fn swap_basic_auth_headers(&self, buf: &[u8]) -> Vec<u8> {
        let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            return buf.to_vec();
        };
        let Ok(head_str) = std::str::from_utf8(&buf[..head_end]) else {
            return buf.to_vec();
        };
        let mut changed = false;
        let mut rebuilt = Vec::new();
        for line in head_str.split("\r\n") {
            let mut replaced_line = None;
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("authorization") {
                    let val = value.trim();
                    if val.len() > 6 && val[..6].eq_ignore_ascii_case("basic ") {
                        if let Some(decoded) = decode_base64_std(val[6..].trim()) {
                            let mut swapped = decoded.clone();
                            for secret in &self.secrets {
                                swapped =
                                    replace_token(&swapped, &secret.phantom, secret.value.as_str());
                            }
                            if swapped != decoded {
                                changed = true;
                                let encoded = encode_base64_std(&swapped);
                                replaced_line = format!("{}: Basic {encoded}", name.trim()).into();
                            }
                        }
                    }
                }
            }
            if let Some(new_line) = replaced_line {
                rebuilt.push(new_line);
            } else {
                rebuilt.push(line.to_string());
            }
        }
        if !changed {
            return buf.to_vec();
        }
        let mut out = rebuilt.join("\r\n").into_bytes();
        out.extend_from_slice(&buf[head_end..]);
        out
    }

    pub fn scrub_real(&self, buf: &[u8]) -> Vec<u8> {
        let mut scrubber = self.stream_scrubber();
        let mut out = scrubber.push(buf);
        out.extend_from_slice(&scrubber.finish());
        out
    }

    pub fn stream_scrubber(&self) -> StreamScrubber {
        let refs: Vec<&str> = self
            .secrets
            .iter()
            .map(|secret| secret.value.as_str())
            .collect();
        StreamScrubber::new(&refs)
    }
}

#[derive(Clone, Default)]
pub struct OriginMap {
    inner: Arc<Mutex<HashMap<String, SocketAddr>>>,
}

impl OriginMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn insert(&self, host: &str, addr: SocketAddr) {
        self.inner
            .lock()
            .await
            .insert(host.to_ascii_lowercase(), addr);
    }

    async fn lookup(&self, host: &str) -> Option<SocketAddr> {
        self.inner
            .lock()
            .await
            .get(&host.to_ascii_lowercase())
            .copied()
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) async fn lookup_addr(&self, host: &str) -> Option<SocketAddr> {
        self.lookup(host).await
    }
}

pub struct GithubAppRefresh {
    pub app: crate::github_app::StoredGithubApp,
    pub phantom: String,
    pub expires_at: i64,
}

pub struct ProxyState {
    pub ca: Arc<SessionCa>,
    pub policy: Policy,
    pub tokens: Arc<tokio::sync::RwLock<TokenMap>>,
    pub github_app_refresh: Option<Arc<Mutex<GithubAppRefresh>>>,
    pub origins: OriginMap,
    pub audit: Arc<Mutex<Audit>>,
    pub vault_id: String,
    pub tripwire: Arc<tokio::sync::Notify>,
    pub tripwire_hit: Arc<std::sync::atomic::AtomicBool>,
    pub shutdown: Arc<Notify>,
    pub proxy_sock: PathBuf,
    pub binary: String,
    pub events: Option<tokio::sync::mpsc::UnboundedSender<serde_json::Value>>,
    pub owner_uid: u32,
    pub org_policy: Option<crate::policy::OrgPolicy>,
}

pub async fn serve_unix(listener: UnixListener, state: Arc<ProxyState>) -> Result<()> {
    loop {
        if state.tripwire_hit.load(Ordering::SeqCst) {
            close_proxy_socket(&state);
            break;
        }
        tokio::select! {
            _ = state.shutdown.notified() => {
                close_proxy_socket(&state);
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if state.tripwire_hit.load(Ordering::SeqCst) {
                    close_proxy_socket(&state);
                    break;
                }
                match crate::peer::peer_cred(&stream) {
                    Ok(cred) if cred.uid == state.owner_uid => {}
                    Ok(cred) => {
                        let _ = audit(
                            &state,
                            "deny",
                            serde_json::json!({
                                "reason": "DENIED_PEER",
                                "socket": "proxy",
                                "uid": cred.uid,
                                "owner_uid": state.owner_uid
                            }),
                        )
                        .await;
                        continue;
                    }
                    Err(_) => continue,
                }
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    if handle_client(stream, state).await.is_err() {
                        tracing::debug!("proxy client failed");
                    }
                });
            }
        }
    }
    Ok(())
}

fn close_proxy_socket(state: &ProxyState) {
    let _ = std::fs::remove_file(&state.proxy_sock);
    state.shutdown.notify_waiters();
}

async fn handle_client(mut stream: UnixStream, state: Arc<ProxyState>) -> Result<()> {
    let (header_bytes, leftover) = read_headers(&mut stream).await?;
    let header_text = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") {
        write_plain(&mut stream, 405, "CONNECT required").await?;
        return Ok(());
    }
    let (host, port) = split_host_port(target)?;
    if port != 443 {
        audit(
            &state,
            "deny",
            serde_json::json!({"reason":"non-443","host":host,"port":port}),
        )
        .await?;
        write_plain(&mut stream, 403, "non-443 CONNECT denied").await?;
        return Ok(());
    }
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    if !leftover.is_empty() {
        return Err(BsvError::msg("unexpected bytes after CONNECT"));
    }

    let server_cfg = state.ca.server_config(&host)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let mut tls = acceptor
        .accept(stream)
        .await
        .map_err(|error| BsvError::msg(format!("client TLS: {error}")))?;

    serve_http_connection(&mut tls, &state, &host).await
}

/// Process every HTTP request on a (possibly reused keep-alive) connection,
/// validating smuggling rules, Host header, path/method/org policy, and tripwire
/// independently for each request.
async fn serve_http_connection<S>(client: &mut S, state: &ProxyState, host: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        if state.tripwire_hit.load(Ordering::SeqCst) {
            break;
        }
        let Some((req_head, req_rest)) = read_headers_or_eof(client).await? else {
            break;
        };
        let parsed = match parse_request(&req_head, req_rest, client).await {
            Ok(req) => req,
            Err(ParseReqError::Smuggling(reason)) => {
                let _ = audit(
                    state,
                    "deny",
                    serde_json::json!({
                        "binary": state.binary,
                        "host": host,
                        "reason": "smuggling"
                    }),
                )
                .await;
                let _ = write_plain(client, 400, reason).await;
                break;
            }
            Err(ParseReqError::Fatal(error)) => {
                let _ = write_plain(client, 400, "malformed request").await;
                return Err(error);
            }
        };
        let keep_alive = inspect_and_forward(client, state, host, parsed).await?;
        if !keep_alive {
            break;
        }
    }
    let _ = client.shutdown().await;
    Ok(())
}

struct HttpRequest {
    method: String,
    path: String,
    version: u8,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn wants_close(&self) -> bool {
        if self.version == 0 {
            return true;
        }
        self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
    }
}

enum ParseReqError {
    Smuggling(&'static str),
    Fatal(BsvError),
}

fn validate_host_headers(
    headers: &[(String, String)],
    connect_host: &str,
) -> std::result::Result<(), &'static str> {
    let host_values: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.as_str())
        .collect();
    if host_values.is_empty() {
        return Err("missing Host header");
    }
    if host_values.len() > 1 {
        return Err("conflicting multiple Host headers");
    }
    let raw = host_values[0].trim();
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        || raw.contains('@')
        || raw.contains('/')
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err("malformed Host header");
    }
    let parsed_host = if let Some((h, port_str)) = raw.rsplit_once(':') {
        if port_str != "443" {
            return Err("Host header port mismatch");
        }
        normalize_host(h)
    } else {
        normalize_host(raw)
    };
    if parsed_host != connect_host {
        return Err("Host header does not match CONNECT target");
    }
    Ok(())
}

async fn inspect_and_forward<S>(
    client: &mut S,
    state: &ProxyState,
    host: &str,
    req: HttpRequest,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if state.tripwire_hit.load(Ordering::SeqCst) {
        write_plain(client, 403, "tripwire").await?;
        return Ok(false);
    }
    let connect_host = normalize_host(host);
    let client_wants_close = req.wants_close();

    // Detect phantom presence on raw headers + body before normalizing/rejecting so
    // an unapproved host exfil attempt still fires the tripwire immediately.
    let mut raw_probe = Vec::new();
    raw_probe.extend_from_slice(req.path.as_bytes());
    for (name, value) in &req.headers {
        raw_probe.extend_from_slice(name.as_bytes());
        raw_probe.extend_from_slice(value.as_bytes());
    }
    raw_probe.extend_from_slice(&req.body);
    let phantom = state.tokens.read().await.phantom_present(&raw_probe);
    let allowed_host = state.policy.host_allowed(&connect_host);

    if !allowed_host {
        if phantom {
            tripwire(state, &connect_host, &req.method, &req.path).await?;
            write_plain(client, 403, "tripwire").await?;
            return Ok(false);
        }
        audit(
            state,
            "deny",
            serde_json::json!({
                "binary": state.binary,
                "host": connect_host,
                "method": req.method,
                "path": req.path,
                "reason": "unapproved-host"
            }),
        )
        .await?;
        write_plain(client, 403, "host denied").await?;
        return Ok(false);
    }

    if let Err(reason) = validate_host_headers(&req.headers, &connect_host) {
        audit(
            state,
            "deny",
            serde_json::json!({
                "binary": state.binary,
                "host": connect_host,
                "method": req.method,
                "path": req.path,
                "reason": "host-mismatch"
            }),
        )
        .await?;
        write_plain(client, 403, reason).await?;
        return Ok(false);
    }

    let Some(canonical_target) = normalize_path_for_profile(state.policy.profile, &req.path) else {
        audit(
            state,
            "deny",
            serde_json::json!({
                "binary": state.binary,
                "host": connect_host,
                "method": req.method,
                "path": req.path,
                "reason": "method-or-path"
            }),
        )
        .await?;
        write_plain(client, 403, "invalid or encoded traversal path denied").await?;
        return Ok(false);
    };
    let canonical_path_only = canonical_target
        .split('?')
        .next()
        .unwrap_or(&canonical_target);

    if let Some(org) = &state.org_policy {
        if crate::policy::host_denied(org, &connect_host)
            || !crate::policy::method_allowed_by_org(org, &req.method)
            || crate::policy::path_denied_by_org(org, canonical_path_only)
        {
            audit(
                state,
                "policy_violation",
                serde_json::json!({
                    "binary": state.binary,
                    "host": connect_host,
                    "method": req.method,
                    "path": canonical_path_only,
                    "reason": "org-policy"
                }),
            )
            .await?;
            write_plain(client, 403, "org policy denied").await?;
            return Ok(false);
        }
    }

    if !state.policy.method_allowed(&req.method)
        || !state.policy.path_allowed(&req.method, &canonical_target)
    {
        audit(
            state,
            "deny",
            serde_json::json!({
                "binary": state.binary,
                "host": connect_host,
                "method": req.method,
                "path": canonical_path_only,
                "reason": "method-or-path"
            }),
        )
        .await?;
        write_plain(client, 403, "method or path denied").await?;
        return Ok(false);
    }

    if !state
        .policy
        .repo_path_allowed(&connect_host, canonical_path_only)
    {
        audit(
            state,
            "deny",
            serde_json::json!({
                "binary": state.binary,
                "host": connect_host,
                "method": req.method,
                "path": canonical_path_only,
                "reason": "repo-scope"
            }),
        )
        .await?;
        write_plain(client, 403, "repository outside GitHub App scope").await?;
        return Ok(false);
    }

    if phantom && !state.policy.inject_for_host(&connect_host) {
        tripwire(state, &connect_host, &req.method, canonical_path_only).await?;
        write_plain(client, 403, "tripwire").await?;
        return Ok(false);
    }

    // Refresh short-lived GitHub App token if nearing expiry (within 120s).
    if let Some(refresh_lock) = &state.github_app_refresh {
        let mut refresh = refresh_lock.lock().await;
        if now_ts() + 120 >= refresh.expires_at {
            if let Ok(minted) =
                crate::github_app::mint_installation_token(&refresh.app, &state.origins).await
            {
                refresh.expires_at = minted.expires_at;
                let mut tokens = state.tokens.write().await;
                for secret in &mut tokens.secrets {
                    if secret.phantom == refresh.phantom {
                        secret.value = minted.token.clone();
                    }
                }
            }
        }
    }

    // Forward the exact canonical path matched against policy, with stripped Range
    // and Accept-Encoding: identity.
    let mut raw = serialize_request(&req, &connect_host, &canonical_target);
    if state.policy.inject_for_host(&connect_host) {
        raw = state.tokens.read().await.swap_to_real(&raw);
        audit(
            state,
            "inject",
            serde_json::json!({
                "binary": state.binary,
                "host": connect_host,
                "method": req.method,
                "path": canonical_path_only
            }),
        )
        .await?;
    }

    forward_and_scrub(client, state, &connect_host, &raw, client_wants_close).await
}

async fn forward_and_scrub<S>(
    client: &mut S,
    state: &ProxyState,
    host: &str,
    request: &[u8],
    client_wants_close: bool,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(addr) = state.origins.lookup(host).await {
        let mut tcp = TcpStream::connect(addr).await?;
        tcp.write_all(request).await?;
        tcp.flush().await?;
        return relay_and_scrub_response(&mut tcp, client, state, host, client_wants_close).await;
    }
    let tcp = TcpStream::connect((host, 443)).await?;
    let connector = TlsConnector::from(ca::client_config()?);
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| BsvError::msg("invalid upstream host"))?;
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|error| BsvError::msg(format!("upstream TLS: {error}")))?;
    tls.write_all(request).await?;
    tls.flush().await?;
    relay_and_scrub_response(&mut tls, client, state, host, client_wants_close).await
}

async fn relay_and_scrub_response<U, C>(
    upstream: &mut U,
    client: &mut C,
    state: &ProxyState,
    host: &str,
    client_wants_close: bool,
) -> Result<bool>
where
    U: AsyncRead + Unpin,
    C: AsyncWrite + Unpin,
{
    let (head_bytes, leftover) = read_headers(upstream).await?;
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers_buf);
    let parsed = resp
        .parse(&head_bytes)
        .map_err(|error| BsvError::msg(format!("upstream http parse: {error}")))?;
    if !parsed.is_complete() {
        return Err(BsvError::msg("incomplete upstream response headers"));
    }

    let code = resp.code.unwrap_or(502);
    let reason = resp.reason.unwrap_or("OK");
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut scrubbed_headers: Vec<(String, String)> = Vec::new();

    for header in resp.headers.iter() {
        let name = header.name.to_string();
        let raw_value = String::from_utf8_lossy(header.value);
        if name.eq_ignore_ascii_case("content-encoding") {
            let disallowed = raw_value.split(',').any(|enc| {
                let enc = enc.trim();
                !enc.is_empty() && !enc.eq_ignore_ascii_case("identity")
            });
            if disallowed {
                let _ = audit(
                    state,
                    "deny",
                    serde_json::json!({
                        "binary": state.binary,
                        "host": host,
                        "reason": "compressed-response"
                    }),
                )
                .await;
                write_plain(client, 502, "compressed upstream response blocked").await?;
                return Ok(false);
            }
            continue;
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if raw_value.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            content_length = raw_value.trim().parse::<usize>().ok();
            continue;
        }
        if name.eq_ignore_ascii_case("connection") {
            continue;
        }
        let tokens = state.tokens.read().await;
        let clean_name = String::from_utf8_lossy(&tokens.scrub_real(name.as_bytes())).into_owned();
        let clean_val = String::from_utf8_lossy(&tokens.scrub_real(header.value)).into_owned();
        scrubbed_headers.push((clean_name, clean_val));
    }

    let clean_reason = {
        let tokens = state.tokens.read().await;
        String::from_utf8_lossy(&tokens.scrub_real(reason.as_bytes())).into_owned()
    };
    let conn_header = if client_wants_close {
        "close"
    } else {
        "keep-alive"
    };

    if is_chunked {
        let mut out_head = format!("HTTP/1.1 {code} {clean_reason}\r\n");
        for (name, value) in &scrubbed_headers {
            out_head.push_str(&format!("{name}: {value}\r\n"));
        }
        out_head.push_str("Transfer-Encoding: chunked\r\n");
        out_head.push_str(&format!("Connection: {conn_header}\r\n\r\n"));
        client.write_all(out_head.as_bytes()).await?;
        client.flush().await?;

        let scrubber = state.tokens.read().await.stream_scrubber();
        let complete = stream_scrub_chunked(upstream, leftover, client, scrubber).await?;
        return Ok(complete && !client_wants_close);
    }

    // Non-chunked response: read up to Content-Length (or EOF), scrub, and emit exact Content-Length.
    let mut body = leftover;
    let limit = content_length.unwrap_or(MAX_BODY).min(MAX_BODY);
    let mut tmp = [0u8; 8192];
    while body.len() < limit {
        let want = (limit - body.len()).min(tmp.len());
        let n = upstream.read(&mut tmp[..want]).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    let scrubbed_body = state.tokens.read().await.scrub_real(&body);

    let mut out_head = format!("HTTP/1.1 {code} {clean_reason}\r\n");
    for (name, value) in &scrubbed_headers {
        out_head.push_str(&format!("{name}: {value}\r\n"));
    }
    out_head.push_str(&format!("Content-Length: {}\r\n", scrubbed_body.len()));
    out_head.push_str(&format!("Connection: {conn_header}\r\n\r\n"));
    client.write_all(out_head.as_bytes()).await?;
    client.write_all(&scrubbed_body).await?;
    client.flush().await?;
    Ok(!client_wants_close)
}

async fn write_http_chunk<C: AsyncWrite + Unpin>(client: &mut C, data: &[u8]) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    client
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    client.write_all(data).await?;
    client.write_all(b"\r\n").await?;
    client.flush().await?;
    Ok(())
}

/// Incrementally decode upstream HTTP chunked framing, scrub payload bytes through
/// `StreamScrubber` (holding back only trailing partial secret prefixes), and flush
/// valid chunks immediately to `client`. Returns `Ok(true)` if upstream terminated
/// cleanly with `0\r\n\r\n`, or `Ok(false)` if upstream dropped mid-stream.
async fn stream_scrub_chunked<U, C>(
    upstream: &mut U,
    mut buf: Vec<u8>,
    client: &mut C,
    mut scrubber: StreamScrubber,
) -> Result<bool>
where
    U: AsyncRead + Unpin,
    C: AsyncWrite + Unpin,
{
    let mut total_bytes = 0usize;
    let mut clean_eof = false;

    'chunks: loop {
        // Read chunk-size line terminated by CRLF
        let line_pos = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let mut tmp = [0u8; 4096];
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                break 'chunks;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > MAX_HEADER {
                break 'chunks;
            }
        };
        let size_line = String::from_utf8_lossy(&buf[..line_pos]).into_owned();
        buf.drain(..line_pos + 2);
        let Ok(mut remaining) =
            usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16)
        else {
            break 'chunks;
        };

        if remaining == 0 {
            clean_eof = true;
            break 'chunks;
        }

        // Stream chunk payload bytes into scrubber immediately as they arrive
        while remaining > 0 {
            if buf.is_empty() {
                let mut tmp = [0u8; 8192];
                let n = upstream.read(&mut tmp).await?;
                if n == 0 {
                    break 'chunks;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let take = remaining.min(buf.len());
            let scrubbed = scrubber.push(&buf[..take]);
            buf.drain(..take);
            remaining -= take;
            total_bytes += take;
            write_http_chunk(client, &scrubbed).await?;
            if total_bytes > MAX_BODY {
                break 'chunks;
            }
        }

        // Consume trailing CRLF after chunk payload
        while buf.len() < 2 {
            let mut tmp = [0u8; 2];
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                break 'chunks;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if buf.starts_with(b"\r\n") {
            buf.drain(..2);
        } else {
            break 'chunks;
        }
    }

    let tail = scrubber.finish();
    write_http_chunk(client, &tail).await?;
    if clean_eof {
        client.write_all(b"0\r\n\r\n").await?;
        client.flush().await?;
    }
    Ok(clean_eof)
}

async fn tripwire(state: &ProxyState, host: &str, method: &str, path: &str) -> Result<()> {
    state.tripwire_hit.store(true, Ordering::SeqCst);
    close_proxy_socket(state);
    audit(
        state,
        "tripwire",
        serde_json::json!({
            "binary": state.binary,
            "host": host,
            "method": method,
            "path": path,
            "ts": now_ts()
        }),
    )
    .await?;
    {
        let audit = state.audit.lock().await;
        if let Ok(cp) = audit.checkpoint(&state.vault_id) {
            crate::siem::current().emit_checkpoint(&cp);
        }
    }
    state.tripwire.notify_one();
    Ok(())
}

async fn audit(state: &ProxyState, kind: &str, detail: serde_json::Value) -> Result<()> {
    let siem = crate::siem::current();
    let mut detail = siem.redact_secret(&detail);
    {
        let tokens = state.tokens.read().await;
        scrub_secret_values(&mut detail, &tokens.secrets);
    }
    let detail = crate::audit::safe_detail(&detail)?;
    let audit = state.audit.lock().await;
    audit.append(kind, &detail)?;
    drop(audit);
    let alert_kind =
        if kind == "deny" && detail.get("reason").and_then(|v| v.as_str()) == Some("DENIED_PEER") {
            "peer_denied"
        } else {
            kind
        };
    siem.emit(alert_kind, &detail);
    if let Some(tx) = &state.events {
        let _ = tx.send(serde_json::json!({
            "event": kind,
            "detail": detail
        }));
    }
    Ok(())
}

pub(crate) fn scrub_secret_values(value: &mut serde_json::Value, secrets: &[UnlockedSecret]) {
    match value {
        serde_json::Value::String(text) => {
            let mut clean = Zeroizing::new(std::mem::take(text));
            for secret in secrets {
                for needle in [secret.value.as_str(), secret.phantom.as_str()] {
                    if !needle.is_empty() {
                        clean = Zeroizing::new(clean.replace(needle, "[BSV-REDACTED]"));
                    }
                }
            }
            *text = std::mem::take(&mut *clean);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_secret_values(item, secrets);
            }
        }
        serde_json::Value::Object(items) => {
            for item in items.values_mut() {
                scrub_secret_values(item, secrets);
            }
        }
        _ => {}
    }
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn split_host_port(target: &str) -> Result<(String, u16)> {
    if let Some((host, port)) = target.rsplit_once(':') {
        let port: u16 = port
            .parse()
            .map_err(|_| BsvError::msg("invalid CONNECT port"))?;
        Ok((normalize_host(host), port))
    } else {
        Err(BsvError::msg("CONNECT target missing port"))
    }
}

async fn read_headers<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Vec<u8>, Vec<u8>)> {
    match read_headers_or_eof(stream).await? {
        Some(pair) => Ok(pair),
        None => Err(BsvError::msg("connection closed before headers")),
    }
}

async fn read_headers_or_eof<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(BsvError::msg("connection closed mid-headers"));
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HEADER {
            return Err(BsvError::msg("headers too large"));
        }
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(Some((buf, Vec::new())));
        }
    }
}

async fn parse_request<S: AsyncRead + Unpin>(
    head: &[u8],
    mut rest: Vec<u8>,
    stream: &mut S,
) -> std::result::Result<HttpRequest, ParseReqError> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let status = req
        .parse(head)
        .map_err(|error| ParseReqError::Fatal(BsvError::msg(format!("http parse: {error}"))))?;
    if !status.is_complete() {
        return Err(ParseReqError::Fatal(BsvError::msg(
            "incomplete request headers",
        )));
    }
    let method = req.method.unwrap_or("GET").to_string();
    let path = req.path.unwrap_or("/").to_string();
    let version = req.version.unwrap_or(1);
    let mut collected = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut saw_content_length = false;
    let mut saw_transfer_encoding = false;
    let mut chunked = false;
    for header in req.headers.iter() {
        let name = header.name.to_string();
        let value = String::from_utf8_lossy(header.value).into_owned();
        if name.eq_ignore_ascii_case("content-length") {
            saw_content_length = true;
            let trimmed = value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseReqError::Smuggling("invalid Content-Length"));
            }
            let parsed = trimmed
                .parse::<usize>()
                .map_err(|_| ParseReqError::Smuggling("invalid Content-Length"))?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(ParseReqError::Smuggling(
                        "conflicting Content-Length headers",
                    ));
                }
            }
            content_length = Some(parsed);
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            saw_transfer_encoding = true;
            let lower = value.trim().to_ascii_lowercase();
            if lower == "chunked" {
                chunked = true;
            } else {
                return Err(ParseReqError::Smuggling("unsupported Transfer-Encoding"));
            }
        }
        collected.push((name, value));
    }
    if saw_content_length && saw_transfer_encoding {
        return Err(ParseReqError::Smuggling(
            "Content-Length and Transfer-Encoding both present",
        ));
    }
    let body = if chunked {
        read_chunked(stream, rest)
            .await
            .map_err(ParseReqError::Fatal)?
    } else if let Some(len) = content_length {
        if len > MAX_BODY {
            return Err(ParseReqError::Fatal(BsvError::msg(
                "request body too large",
            )));
        }
        while rest.len() < len {
            let mut buf = vec![0u8; (len - rest.len()).min(8192)];
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|e| ParseReqError::Fatal(e.into()))?;
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&buf[..n]);
        }
        rest.truncate(len);
        rest
    } else {
        Vec::new()
    };
    Ok(HttpRequest {
        method,
        path,
        version,
        headers: collected,
        body,
    })
}

async fn read_chunked<S: AsyncRead + Unpin>(stream: &mut S, mut buf: Vec<u8>) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        while !buf.windows(2).any(|w| w == b"\r\n") {
            let mut byte = [0u8; 1];
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                return Err(BsvError::msg("chunked body truncated"));
            }
            buf.push(byte[0]);
            if buf.len() > MAX_BODY {
                return Err(BsvError::msg("chunked body too large"));
            }
        }
        let pos = buf.windows(2).position(|w| w == b"\r\n").unwrap_or(0);
        let line = String::from_utf8_lossy(&buf[..pos]).into_owned();
        buf.drain(..pos + 2);
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("0").trim(), 16)
            .map_err(|_| BsvError::msg("invalid chunk size"))?;
        if size == 0 {
            break;
        }
        while buf.len() < size + 2 {
            let mut tmp = vec![0u8; (size + 2 - buf.len()).min(8192)];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(BsvError::msg("chunk truncated"));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        body.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
        if body.len() > MAX_BODY {
            return Err(BsvError::msg("chunked body too large"));
        }
    }
    Ok(body)
}

fn serialize_request(req: &HttpRequest, host: &str, canonical_target: &str) -> Vec<u8> {
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\n",
        req.method, canonical_target
    )
    .into_bytes();
    let mut saw_length = false;
    for (name, value) in &req.headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("range")
            || name.eq_ignore_ascii_case("accept-encoding")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            saw_length = true;
            out.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
            continue;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if !saw_length && !req.body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
    }
    out.extend_from_slice(b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    out.extend_from_slice(&req.body);
    out
}

async fn write_plain<S: AsyncWrite + Unpin>(stream: &mut S, code: u16, msg: &str) -> Result<()> {
    let body = format!("{msg}\n");
    let reason = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::Profile;

    fn test_state(
        tmp: &tempfile::TempDir,
        secret: &str,
        phantom: &str,
        origins: OriginMap,
    ) -> Arc<ProxyState> {
        let audit = Audit::open(&tmp.path().join("audit.sqlite")).expect("audit");
        Arc::new(ProxyState {
            ca: Arc::new(SessionCa::generate().expect("ca")),
            policy: Policy::for_profile(Profile::Github, &[]),
            tokens: Arc::new(tokio::sync::RwLock::new(TokenMap {
                secrets: vec![UnlockedSecret {
                    name: "gh".into(),
                    kind: "github".into(),
                    phantom: phantom.into(),
                    value: Zeroizing::new(secret.into()),
                }],
            })),
            github_app_refresh: None,
            origins,
            audit: Arc::new(Mutex::new(audit)),
            vault_id: "test-vault".into(),
            tripwire: Arc::new(Notify::new()),
            tripwire_hit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            shutdown: Arc::new(Notify::new()),
            proxy_sock: tmp.path().join("proxy.sock"),
            binary: "test".into(),
            events: None,
            owner_uid: 1000,
            org_policy: None,
        })
    }

    #[test]
    fn audit_fields_redact_real_and_phantom_values() {
        let tokens = TokenMap {
            secrets: vec![UnlockedSecret {
                name: "test".into(),
                kind: "github".into(),
                phantom: "phantom-canary".into(),
                value: Zeroizing::new("real-canary".into()),
            }],
        };
        let mut detail = serde_json::json!({
            "path": "/real-canary/phantom-canary",
            "nested": ["phantom-canary"]
        });
        scrub_secret_values(&mut detail, &tokens.secrets);
        let output = detail.to_string();
        assert!(!output.contains("real-canary"));
        assert!(!output.contains("phantom-canary"));
        assert!(output.contains("[BSV-REDACTED]"));
    }

    #[test]
    fn validate_host_headers_rejects_missing_duplicate_and_mismatch() {
        assert!(validate_host_headers(&[], "api.github.com").is_err());
        assert!(validate_host_headers(
            &[
                ("Host".into(), "api.github.com".into()),
                ("Host".into(), "evil.test".into()),
            ],
            "api.github.com"
        )
        .is_err());
        assert!(
            validate_host_headers(&[("Host".into(), "evil.test".into())], "api.github.com")
                .is_err()
        );
        assert!(validate_host_headers(
            &[("Host".into(), "api.github.com:8443".into())],
            "api.github.com"
        )
        .is_err());
        assert!(validate_host_headers(
            &[("Host".into(), "API.GITHUB.COM:443".into())],
            "api.github.com"
        )
        .is_ok());
    }

    #[tokio::test]
    async fn smuggling_cl_and_te_rejected_and_reused_conn_checks_second_request() {
        let tmp = tempfile::tempdir().expect("tmp");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen_requests: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen_requests);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let seen_conn = Arc::clone(&seen_bg);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    seen_conn
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                    let resp = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "X-Echo: ghp_realProxyTestToken000001\r\n",
                        "Content-Length: 2\r\n",
                        "Connection: close\r\n\r\nok"
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.flush().await;
                });
            }
        });

        let origins = OriginMap::new();
        origins.insert("api.github.com", addr).await;
        let state = test_state(
            &tmp,
            "ghp_realProxyTestToken000001",
            "ghp_BSVProxyTestToken0000001",
            origins,
        );

        // 1. Reused keep-alive connection: req1 allowed (with Range stripped + header scrubbed),
        //    req2 attempts /admin on same connection and must be rejected with 403.
        let (mut client, mut proxy_side) = tokio::io::duplex(16 * 1024);
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            serve_http_connection(&mut proxy_side, &st, "api.github.com").await
        });
        let req1 = concat!(
            "GET /repos/a/b?raw=%2e%2e HTTP/1.1\r\n",
            "Host: api.github.com\r\n",
            "Range: bytes=0-5\r\n",
            "Accept-Encoding: gzip, br\r\n",
            "Authorization: token ghp_BSVProxyTestToken0000001\r\n",
            "Connection: keep-alive\r\n\r\n"
        );
        let req2 = concat!(
            "GET /admin HTTP/1.1\r\n",
            "Host: api.github.com\r\n",
            "Connection: close\r\n\r\n"
        );
        client.write_all(req1.as_bytes()).await.unwrap();
        client.write_all(req2.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
        let mut resp_all = Vec::new();
        client.read_to_end(&mut resp_all).await.unwrap();
        let _ = task.await;
        let resp_text = String::from_utf8_lossy(&resp_all);
        assert!(resp_text.contains("HTTP/1.1 200 OK"), "{resp_text}");
        assert!(resp_text.contains("X-Echo: [BSV-REDACTED]"), "{resp_text}");
        assert!(
            !resp_text.contains("ghp_realProxyTestToken000001"),
            "{resp_text}"
        );
        assert!(resp_text.contains("HTTP/1.1 403 Forbidden"), "{resp_text}");

        let upstream = seen_requests.lock().unwrap().clone();
        assert_eq!(upstream.len(), 1, "req2 /admin must never reach upstream");
        assert!(
            upstream[0].starts_with("GET /repos/a/b?raw=%2e%2e HTTP/1.1"),
            "query string must stay untouched: {}",
            upstream[0]
        );
        assert!(
            !upstream[0].to_ascii_lowercase().contains("\r\nrange:"),
            "outbound Range must be stripped: {}",
            upstream[0]
        );
        assert!(
            upstream[0].contains("Accept-Encoding: identity"),
            "outbound Accept-Encoding must be identity: {}",
            upstream[0]
        );

        // 2. Request with both Content-Length and Transfer-Encoding rejected with 400
        let (mut client2, mut proxy_side2) = tokio::io::duplex(8 * 1024);
        let st2 = Arc::clone(&state);
        let task2 = tokio::spawn(async move {
            serve_http_connection(&mut proxy_side2, &st2, "api.github.com").await
        });
        let smuggle = concat!(
            "POST /repos/a/b HTTP/1.1\r\n",
            "Host: api.github.com\r\n",
            "Content-Length: 4\r\n",
            "Transfer-Encoding: chunked\r\n\r\n",
            "0\r\n\r\n"
        );
        client2.write_all(smuggle.as_bytes()).await.unwrap();
        client2.flush().await.unwrap();
        let mut resp2 = Vec::new();
        client2.read_to_end(&mut resp2).await.unwrap();
        let _ = task2.await;
        let resp2_text = String::from_utf8_lossy(&resp2);
        assert!(
            resp2_text.contains("HTTP/1.1 400 Bad Request"),
            "{resp2_text}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn compressed_upstream_response_fails_closed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Encoding: gzip\r\n",
                    "Content-Length: 10\r\n",
                    "Connection: close\r\n\r\n",
                    "0123456789"
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            }
        });
        let origins = OriginMap::new();
        origins.insert("api.github.com", addr).await;
        let state = test_state(
            &tmp,
            "ghp_realGzipCanaryToken00001",
            "ghp_BSVGzipCanaryToken000001",
            origins,
        );
        let (mut client, mut proxy_side) = tokio::io::duplex(8 * 1024);
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            serve_http_connection(&mut proxy_side, &st, "api.github.com").await
        });
        let req = "GET /repos/a/b HTTP/1.1\r\nHost: api.github.com\r\nConnection: close\r\n\r\n";
        client.write_all(req.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let _ = task.await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("HTTP/1.1 502 Bad Gateway"), "{text}");
        assert!(!text.contains("0123456789"), "{text}");
        server.abort();
    }

    #[test]
    fn basic_auth_phantom_is_detected_and_swapped_preserving_username() {
        let phantom = "ghs_BSV0123456789abcdef0123456789abcdef";
        let real = "ghs_REAL_LIVE_GITHUB_APP_TOKEN_9876543210abcdef_LONGER";
        let map = TokenMap {
            secrets: vec![UnlockedSecret {
                name: "gh".into(),
                kind: "github".into(),
                phantom: phantom.into(),
                value: Zeroizing::new(real.into()),
            }],
        };
        let b64_phantom = encode_base64_std(format!("x-access-token:{phantom}").as_bytes());
        let b64_real = encode_base64_std(format!("x-access-token:{real}").as_bytes());
        let req = format!(
            "GET /delusion-labs/bsv-proof-a.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
             Host: github.com\r\n\
             Authorization: Basic {b64_phantom}\r\n\
             Connection: close\r\n\r\n"
        );
        assert!(
            map.phantom_present(req.as_bytes()),
            "Basic-auth encoded phantom must trigger phantom_present for tripwire"
        );
        let swapped = String::from_utf8(map.swap_to_real(req.as_bytes())).expect("utf8");
        assert!(
            swapped.contains(&format!("Authorization: Basic {b64_real}\r\n")),
            "expected swapped Basic auth header, got: {swapped}"
        );
        assert!(!swapped.contains(&b64_phantom));
        assert!(!swapped.contains(phantom));
    }
}

use std::collections::HashMap;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::result::Result as StdResult;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::audit::Audit;
use crate::binding::{self, Placement};
use crate::ca::{self, SessionCa};
use crate::error::{BsvError, Result};
use crate::guard::SessionGuard;
use crate::phantom::{contains_token, ScanVerdict, SecretMatcher, StreamScrubber};
use crate::profiles::{normalize_host, normalize_path_for_profile, wire_target, Policy};
use crate::vault::UnlockedSecret;

const MAX_HEADER: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
/// Largest request body the proxy buffers for inspection.
pub const MAX_REQUEST_BODY: usize = 64 * 1024 * 1024;
/// Memory shared by all buffered request bodies in the daemon, in KiB.
const REQUEST_BUDGET_KIB: usize = 256 * 1024;
/// Fixed-length responses are inspected up to this size before any byte is
/// sent, so a reflection in an ordinary response yields a clean error.
const PRESCAN: usize = 256 * 1024;
const IO_CHUNK: usize = 32 * 1024;
pub const MAX_REDIRECTS: usize = 10;

const CI_MAX_BODY: usize = 8 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContentCompression {
    Gzip,
    Deflate,
}
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(600);

static REQUEST_BUDGET: Semaphore = Semaphore::const_new(REQUEST_BUDGET_KIB);

#[derive(Clone)]
pub struct TokenMap {
    pub secrets: Vec<UnlockedSecret>,
    /// Credentials rotated out during this session; still scanned for.
    retired: Vec<Zeroizing<String>>,
    matcher: Arc<SecretMatcher>,
    phantom_matchers: Vec<Arc<SecretMatcher>>,
}

impl TokenMap {
    pub fn new(secrets: Vec<UnlockedSecret>) -> Self {
        let phantom_matchers = secrets
            .iter()
            .map(|s| SecretMatcher::new(&[s.phantom.as_str()]))
            .collect();
        let mut map = Self {
            secrets,
            retired: Vec::new(),
            matcher: SecretMatcher::new(&[]),
            phantom_matchers,
        };
        map.rebuild();
        map
    }

    fn rebuild(&mut self) {
        let all: Vec<&str> = self
            .secrets
            .iter()
            .map(|s| s.value.as_str())
            .chain(self.retired.iter().map(|s| s.as_str()))
            .collect();
        self.matcher = SecretMatcher::new(&all);
    }

    fn rotate(&mut self, phantom: &str, value: Zeroizing<String>) {
        for secret in &mut self.secrets {
            if secret.phantom == phantom {
                let old = std::mem::replace(&mut secret.value, value.clone());
                self.retired.push(old);
            }
        }
        self.rebuild();
    }

    /// Drop every credential; `Zeroizing` wipes them.
    pub fn clear(&mut self) {
        *self = Self::new(Vec::new());
    }

    /// Indexes of credentials whose phantom appears anywhere in the request.
    fn presented(&self, req: &HttpRequest) -> Vec<usize> {
        let mut probe = req.path.clone().into_bytes();
        for (name, value) in &req.headers {
            probe.extend_from_slice(b"\0");
            probe.extend_from_slice(name.as_bytes());
            probe.extend_from_slice(b"\0");
            probe.extend_from_slice(value.as_bytes());
            if let Some(decoded) = binding::basic_payload(value) {
                probe.extend_from_slice(b"\0");
                probe.extend_from_slice(&decoded);
            }
        }
        probe.extend_from_slice(b"\0");
        (0..self.secrets.len())
            .filter(|&i| {
                let m = &self.phantom_matchers[i];
                m.contains(&probe) || m.contains(&req.body)
            })
            .collect()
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
    pub tripwire_hit: Arc<std::sync::atomic::AtomicBool>,
    pub guard: SessionGuard,
    pub proxy_sock: PathBuf,
    pub binary: String,
    pub events: Option<tokio::sync::mpsc::Sender<serde_json::Value>>,
    pub org_policy: Option<crate::policy::OrgPolicy>,
    pub ci_runtime: Option<Arc<crate::ci_guard::CiRuntime>>,
}

pub async fn serve_unix(listener: UnixListener, state: Arc<ProxyState>) -> Result<()> {
    let mut conns = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            biased;
            _ = state.guard.cancelled() => break,
            accepted = listener.accept() => accepted,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(cred) = crate::peer::peer_cred(&stream) else {
            continue;
        };
        if !state.guard.owner.covers(&cred) {
            let _ = audit(
                &state,
                "deny",
                json!({
                    "reason": "DENIED_PEER",
                    "socket": "proxy",
                    "uid": cred.uid,
                    "pid": cred.pid.max(0),
                    "owner_uid": state.guard.owner.uid
                }),
            )
            .await;
            continue;
        }
        let st = Arc::clone(&state);
        let spawned = state.guard.spawn(&mut conns, async move {
            if handle_client(stream, st).await.is_err() {
                tracing::debug!("proxy client failed");
            }
        });
        if !spawned {
            tracing::debug!("proxy connection limit reached");
        }
    }
    drop(listener);
    let _ = std::fs::remove_file(&state.proxy_sock);
    conns.shutdown().await;
    state.tokens.write().await.clear();
    Ok(())
}

async fn timed<T, E: Into<BsvError>>(
    limit: Duration,
    fut: impl std::future::Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    match timeout(limit, fut).await {
        Ok(result) => result.map_err(Into::into),
        Err(_) => Err(BsvError::msg("timed out")),
    }
}

/// Buffered reader over one side of a connection.
struct Conn<S> {
    io: S,
    buf: Vec<u8>,
    pos: usize,
    idle: Duration,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    fn new(io: S, idle: Duration) -> Self {
        Self {
            io,
            buf: Vec::new(),
            pos: 0,
            idle,
        }
    }

    fn avail(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }

    async fn fill(&mut self) -> Result<usize> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let start = self.buf.len();
        self.buf.resize(start + IO_CHUNK, 0);
        let n = timed(self.idle, self.io.read(&mut self.buf[start..])).await;
        self.buf.truncate(start + *n.as_ref().unwrap_or(&0));
        n
    }

    /// Read up to and including the blank line. `None` on clean EOF.
    async fn head(&mut self) -> Result<Option<Vec<u8>>> {
        let mut scanned = 0;
        loop {
            let avail = self.avail();
            if let Some(i) = avail[scanned..].windows(4).position(|w| w == b"\r\n\r\n") {
                let end = scanned + i + 4;
                if end > MAX_HEADER {
                    return Err(BsvError::msg("headers too large"));
                }
                let head = avail[..end].to_vec();
                self.consume(end);
                return Ok(Some(head));
            }
            if avail.len() > MAX_HEADER {
                return Err(BsvError::msg("headers too large"));
            }
            scanned = avail.len().saturating_sub(3);
            if self.fill().await? == 0 {
                if self.avail().is_empty() {
                    return Ok(None);
                }
                return Err(BsvError::msg("connection closed mid-headers"));
            }
        }
    }

    async fn line(&mut self) -> Result<Vec<u8>> {
        loop {
            let avail = self.avail();
            if let Some(i) = avail.windows(2).position(|w| w == b"\r\n") {
                let line = avail[..i].to_vec();
                self.consume(i + 2);
                return Ok(line);
            }
            if avail.len() > 4096 {
                return Err(BsvError::msg("chunk line too long"));
            }
            if self.fill().await? == 0 {
                return Err(BsvError::msg("body truncated"));
            }
        }
    }

    /// Take up to `max` buffered bytes, reading more if needed.
    async fn take(&mut self, max: usize) -> Result<Vec<u8>> {
        if self.avail().is_empty() && self.fill().await? == 0 {
            return Ok(Vec::new());
        }
        let n = max.min(self.avail().len());
        let out = self.avail()[..n].to_vec();
        self.consume(n);
        Ok(out)
    }

    async fn chunk_size(&mut self) -> Result<u64> {
        let line = self.line().await?;
        let digits = line.split(|b| *b == b';').next().unwrap_or(&[]);
        let digits = digits.trim_ascii();
        if digits.is_empty() || digits.len() > 16 || !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(BsvError::msg("invalid chunk size"));
        }
        u64::from_str_radix(std::str::from_utf8(digits).unwrap_or("x"), 16)
            .map_err(|_| BsvError::msg("invalid chunk size"))
    }

    async fn chunk_end(&mut self) -> Result<()> {
        if !self.line().await?.is_empty() {
            return Err(BsvError::msg("invalid chunk terminator"));
        }
        Ok(())
    }

    async fn trailers(&mut self) -> Result<()> {
        let mut total = 0;
        loop {
            let line = self.line().await?;
            if line.is_empty() {
                return Ok(());
            }
            total += line.len();
            if total > MAX_HEADER {
                return Err(BsvError::msg("trailers too large"));
            }
        }
    }

    async fn send(&mut self, data: &[u8]) -> Result<()> {
        timed(UPSTREAM_TIMEOUT, self.io.write_all(data)).await?;
        timed(UPSTREAM_TIMEOUT, self.io.flush()).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Length(u64),
    Chunked { left: u64, done: bool },
    Eof,
}

impl Framing {
    const CHUNKED: Framing = Framing::Chunked {
        left: 0,
        done: false,
    };
}

/// Next piece of a message body; empty at the clean end.
async fn next_body<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    framing: &mut Framing,
) -> Result<Vec<u8>> {
    match framing {
        // Close-delimited bodies often end without a TLS close_notify.
        Framing::Eof => match conn.take(IO_CHUNK).await {
            Err(BsvError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(Vec::new()),
            other => other,
        },
        Framing::Length(left) => {
            if *left == 0 {
                return Ok(Vec::new());
            }
            let data = conn.take((*left).min(IO_CHUNK as u64) as usize).await?;
            if data.is_empty() {
                return Err(BsvError::msg("body truncated"));
            }
            *left -= data.len() as u64;
            Ok(data)
        }
        Framing::Chunked { left, done } => {
            if *done {
                return Ok(Vec::new());
            }
            if *left == 0 {
                *left = conn.chunk_size().await?;
                if *left == 0 {
                    conn.trailers().await?;
                    *done = true;
                    return Ok(Vec::new());
                }
            }
            let data = conn.take((*left).min(IO_CHUNK as u64) as usize).await?;
            if data.is_empty() {
                return Err(BsvError::msg("body truncated"));
            }
            *left -= data.len() as u64;
            if *left == 0 {
                conn.chunk_end().await?;
            }
            Ok(data)
        }
    }
}

async fn handle_client(stream: UnixStream, state: Arc<ProxyState>) -> Result<()> {
    let mut conn = Conn::new(stream, HEADER_TIMEOUT);
    let head = timed(HEADER_TIMEOUT, conn.head())
        .await?
        .ok_or_else(|| BsvError::msg("connection closed before headers"))?;
    let header_text = String::from_utf8_lossy(&head);
    let mut parts = header_text
        .split("\r\n")
        .next()
        .unwrap_or("")
        .split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") {
        return write_plain(&mut conn.io, 405, "CONNECT required").await;
    }
    let (host, port) = split_host_port(target)?;
    if port != 443 {
        audit(
            &state,
            "deny",
            json!({"reason":"non-443","host":host,"port":port}),
        )
        .await?;
        return write_plain(&mut conn.io, 403, "non-443 CONNECT denied").await;
    }
    if !conn.avail().is_empty() {
        return Err(BsvError::msg("unexpected bytes after CONNECT"));
    }
    let mut stream = conn.io;
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let acceptor = TlsAcceptor::from(state.ca.server_config(&host)?);
    let tls = timed(HEADER_TIMEOUT, acceptor.accept(stream)).await?;
    serve_http_connection(tls, &state, &host).await
}

/// Process every HTTP request on a (possibly reused keep-alive) connection,
/// validating each one independently.
async fn serve_http_connection<S>(client: S, state: &ProxyState, host: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut conn = Conn::new(client, IDLE_TIMEOUT);
    while !state.guard.is_cancelled() {
        let Some(head) = conn.head().await? else {
            break;
        };
        let parsed = match parse_request(&head, &mut conn).await {
            Ok(req) => req,
            Err(ParseReqError::Smuggling(reason)) => {
                let _ = audit(
                    state,
                    "deny",
                    json!({"binary": state.binary, "host": host, "reason": "smuggling"}),
                )
                .await;
                let _ = write_plain(&mut conn.io, 400, reason).await;
                break;
            }
            Err(ParseReqError::TooLarge) => {
                let _ = audit(
                    state,
                    "deny",
                    json!({"binary": state.binary, "host": host, "reason": "body-too-large"}),
                )
                .await;
                let _ = write_plain(
                    &mut conn.io,
                    413,
                    "REQUEST_TOO_LARGE: request body exceeds the 64 MiB inspection limit",
                )
                .await;
                break;
            }
            Err(ParseReqError::Busy) => {
                let _ = write_plain(
                    &mut conn.io,
                    503,
                    "BUSY: too many large uploads in progress",
                )
                .await;
                break;
            }
            Err(ParseReqError::Fatal(error)) => {
                let _ = write_plain(&mut conn.io, 400, "malformed request").await;
                return Err(error);
            }
        };
        if !inspect_and_forward(&mut conn.io, state, host, parsed).await? {
            break;
        }
    }
    let _ = timeout(Duration::from_secs(2), conn.io.shutdown()).await;
    Ok(())
}

struct HttpRequest {
    method: String,
    path: String,
    version: u8,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    _budget: Vec<tokio::sync::SemaphorePermit<'static>>,
}

impl HttpRequest {
    fn wants_close(&self) -> bool {
        self.version == 0
            || self.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("connection")
                    && value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("close"))
            })
    }
}

enum ParseReqError {
    Smuggling(&'static str),
    TooLarge,
    Busy,
    Fatal(BsvError),
}

impl From<BsvError> for ParseReqError {
    fn from(error: BsvError) -> Self {
        ParseReqError::Fatal(error)
    }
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

struct Target {
    host: String,
    /// Decoded path used for policy decisions.
    path: String,
    query: Option<String>,
    /// Encoded target sent upstream.
    wire: String,
}

enum Denial {
    Path,
    Org,
    MethodOrPath(String),
    Repo(String),
}

fn check_target(
    state: &ProxyState,
    host: &str,
    method: &str,
    raw: &str,
) -> StdResult<Target, Denial> {
    let profile = state.policy.profile_for_host(host);
    let canonical = normalize_path_for_profile(profile, raw).ok_or(Denial::Path)?;
    let (path, query) = match canonical.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (canonical.clone(), None),
    };
    if let Some(org) = &state.org_policy {
        if crate::policy::host_denied(org, host)
            || !crate::policy::method_allowed_by_org(org, method)
            || crate::policy::path_denied_by_org(org, &path)
        {
            return Err(Denial::Org);
        }
    }
    if !state.policy.method_allowed_for(host, method)
        || !state.policy.path_allowed_for(host, method, raw)
    {
        return Err(Denial::MethodOrPath(path));
    }
    if !state.policy.repo_path_allowed(host, &path) {
        return Err(Denial::Repo(path));
    }
    Ok(Target {
        host: host.to_string(),
        wire: wire_target(profile, &canonical, raw),
        path,
        query,
    })
}

async fn ci_fail_closed<S: AsyncWrite + Unpin>(
    client: &mut S,
    state: &ProxyState,
    host: &str,
    method: &str,
    path: &str,
    reason: &str,
) -> Result<bool> {
    if let Some(runtime) = &state.ci_runtime {
        runtime.record_blocked(host, method);
        runtime.revoke(reason);
    }
    tripwire(state, host, method, path).await?;
    write_plain(client, 403, "tripwire").await?;
    state.guard.cancel();
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
async fn deny<S: AsyncWrite + Unpin>(
    client: &mut S,
    state: &ProxyState,
    kind: &str,
    reason: &str,
    host: &str,
    method: &str,
    path: &str,
    code: u16,
    msg: &str,
) -> Result<bool> {
    audit(
        state,
        kind,
        json!({
            "binary": state.binary,
            "host": host,
            "method": method,
            "path": path,
            "reason": reason
        }),
    )
    .await?;
    write_plain(client, code, msg).await?;
    Ok(false)
}

async fn inspect_and_forward<S>(
    client: &mut S,
    state: &ProxyState,
    host: &str,
    mut req: HttpRequest,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if state.tripwire_hit.load(Ordering::SeqCst) {
        write_plain(client, 403, "tripwire").await?;
        return Ok(false);
    }
    let host = normalize_host(host);
    let close = req.wants_close();
    let method = req.method.clone();
    let presented = state.tokens.read().await.presented(&req);

    if !state.policy.host_allowed(&host) {
        if !presented.is_empty() {
            if let Some(runtime) = &state.ci_runtime {
                runtime.record_blocked(&host, &method);
                runtime.revoke("unapproved-host");
            }
            tripwire(state, &host, &method, &req.path).await?;
            write_plain(client, 403, "tripwire").await?;
            state.guard.cancel();
            return Ok(false);
        }
        if state.ci_runtime.is_some() {
            return ci_fail_closed(client, state, &host, &method, &req.path, "unapproved-host")
                .await;
        }
        return deny(
            client,
            state,
            "deny",
            "unapproved-host",
            &host,
            &method,
            &req.path,
            403,
            "host denied",
        )
        .await;
    }
    if let Err(reason) = validate_host_headers(&req.headers, &host) {
        return deny(
            client,
            state,
            "deny",
            "host-mismatch",
            &host,
            &method,
            &req.path,
            403,
            reason,
        )
        .await;
    }
    let target = match check_target(state, &host, &method, &req.path) {
        Ok(target) => target,
        Err(Denial::Path) => {
            if state.ci_runtime.is_some() {
                return ci_fail_closed(client, state, &host, &method, &req.path, "method-or-path")
                    .await;
            }
            return deny(
                client,
                state,
                "deny",
                "method-or-path",
                &host,
                &method,
                &req.path,
                403,
                "invalid or encoded traversal path denied",
            )
            .await;
        }
        Err(Denial::Org) => {
            if state.ci_runtime.is_some() {
                return ci_fail_closed(client, state, &host, &method, &req.path, "org-policy")
                    .await;
            }
            return deny(
                client,
                state,
                "policy_violation",
                "org-policy",
                &host,
                &method,
                &req.path,
                403,
                "org policy denied",
            )
            .await;
        }
        Err(Denial::MethodOrPath(path)) => {
            if state.ci_runtime.is_some() {
                return ci_fail_closed(client, state, &host, &method, &path, "method-or-path")
                    .await;
            }
            return deny(
                client,
                state,
                "deny",
                "method-or-path",
                &host,
                &method,
                &path,
                403,
                "method or path denied",
            )
            .await;
        }
        Err(Denial::Repo(path)) => {
            if state.ci_runtime.is_some() {
                return ci_fail_closed(client, state, &host, &method, &path, "repo-scope").await;
            }
            return deny(
                client,
                state,
                "deny",
                "repo-scope",
                &host,
                &method,
                &path,
                403,
                "repository outside GitHub App scope",
            )
            .await;
        }
    };

    if let Some(runtime) = &state.ci_runtime {
        if crate::ci_guard::validate_ci_request(
            &runtime.lease,
            &host,
            &method,
            &target.path,
            &req.body,
        )
        .is_err()
            || (host.eq_ignore_ascii_case("api.github.com")
                && target.path.split('?').next() == Some("/graphql")
                && crate::ci_guard::JobLease::authorize_graphql_ids(runtime, &req.body).is_err())
        {
            runtime.record_blocked(&host, &method);
            runtime.revoke("policy-denial");
            tripwire(state, &host, &method, &target.path).await?;
            write_plain(client, 403, "tripwire").await?;
            state.guard.cancel();
            return Ok(false);
        }
        if let Err(error) = runtime.record_request(&host, &method, &target.path) {
            tripwire(state, &host, &method, &target.path).await?;
            write_plain(client, 403, &error.to_string()).await?;
            state.guard.cancel();
            return Ok(false);
        }
    }

    if !presented.is_empty() && !state.policy.inject_for_host(&host) {
        if let Some(runtime) = &state.ci_runtime {
            runtime.record_blocked(&host, &method);
            runtime.revoke("credential-host");
        }
        tripwire(state, &host, &method, &target.path).await?;
        write_plain(client, 403, "tripwire").await?;
        state.guard.cancel();
        return Ok(false);
    }

    refresh_github_app(state).await;

    // Bind the presented credential to its one permitted slot.
    let mut bound: Option<(usize, Placement)> = None;
    if let Some(&idx) = presented.first() {
        let verdict = {
            let tokens = state.tokens.read().await;
            let Some(secret) = tokens.secrets.get(idx) else {
                return Err(BsvError::msg("session ended"));
            };
            if presented.len() > 1 {
                Err(binding::Violation::Slot)
            } else {
                binding::locate(
                    &secret.kind,
                    &host,
                    &method,
                    &target.path,
                    target.query.as_deref(),
                    &req.headers,
                    &secret.phantom,
                )
                .and_then(|placement| {
                    // The phantom may appear in that slot and nowhere else.
                    let mut rest = HttpRequest {
                        method: String::new(),
                        path: req.path.clone(),
                        version: 1,
                        headers: req.headers.clone(),
                        body: std::mem::take(&mut req.body),
                        _budget: Vec::new(),
                    };
                    match &placement {
                        Placement::Header(i) => {
                            rest.headers.remove(*i);
                        }
                        Placement::Query(name) => {
                            rest.path =
                                rest.path
                                    .replacen(&format!("{name}={}", secret.phantom), "", 1);
                        }
                    }
                    let stray = !tokens.presented(&rest).is_empty();
                    req.body = rest.body;
                    if stray {
                        Err(binding::Violation::Slot)
                    } else {
                        Ok(placement)
                    }
                })
            }
        };
        match verdict {
            Ok(placement) => bound = Some((idx, placement)),
            Err(violation) => {
                if state.ci_runtime.is_some() {
                    return ci_fail_closed(
                        client,
                        state,
                        &host,
                        &method,
                        &target.path,
                        violation.reason(),
                    )
                    .await;
                }
                let msg = format!(
                    "CREDENTIAL_BINDING: credential is not permitted here ({})",
                    violation.reason()
                );
                return deny(
                    client,
                    state,
                    "deny",
                    violation.reason(),
                    &host,
                    &method,
                    &target.path,
                    403,
                    &msg,
                )
                .await;
            }
        }
    }

    let mut target = target;
    let mut visited = vec![(host.clone(), target.wire.clone())];
    loop {
        let raw = build_request(state, &req, &target, bound.as_ref()).await?;
        if state.policy.inject_for_host(&target.host) {
            let name = match &bound {
                Some((idx, _)) => state
                    .tokens
                    .read()
                    .await
                    .secrets
                    .get(*idx)
                    .map(|s| s.name.clone()),
                None => None,
            };
            let mut detail = json!({
                "binary": state.binary,
                "host": target.host,
                "method": method,
                "path": target.path,
                "injected": bound.is_some()
            });
            if let Some(name) = name {
                detail["name"] = json!(name);
            }
            audit(state, "inject", detail).await?;
        }
        let opened = open_upstream(state, &target.host, &raw).await;
        drop(raw);
        let (mut upstream, resp) = match opened {
            Ok(pair) => pair,
            Err(UpstreamError::Framing(reason)) => {
                return deny(
                    client,
                    state,
                    "deny",
                    reason,
                    &target.host,
                    &method,
                    &target.path,
                    502,
                    &format!("UPSTREAM_UNSCANNABLE: {reason}"),
                )
                .await
            }
            Err(UpstreamError::Io) => {
                return deny(
                    client,
                    state,
                    "deny",
                    "upstream-error",
                    &target.host,
                    &method,
                    &target.path,
                    502,
                    "UPSTREAM_ERROR: upstream connection failed",
                )
                .await
            }
        };

        let matcher = state.tokens.read().await.matcher.clone();
        if matcher.contains(&resp.raw_head) {
            return block_reflection(
                client,
                state,
                &target,
                &method,
                ScanVerdict::Reflected,
                true,
            )
            .await;
        }

        if matches!(resp.code, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = resp.header("location") {
                let follow = matches!(method.as_str(), "GET" | "HEAD");
                let next_method = if follow { method.as_str() } else { "GET" };
                let next = resolve_redirect(&target, location).and_then(|(h, t)| {
                    if !state.policy.host_allowed(&h) {
                        return None;
                    }
                    check_target(state, &h, next_method, &t).ok()
                });
                let Some(next) = next else {
                    return deny(
                        client,
                        state,
                        "deny",
                        "redirect-denied",
                        &target.host,
                        &method,
                        &target.path,
                        403,
                        "REDIRECT_DENIED: redirect target is outside this session's allowlist",
                    )
                    .await;
                };
                if follow {
                    let key = (next.host.clone(), next.wire.clone());
                    if visited.contains(&key) {
                        return deny(
                            client,
                            state,
                            "deny",
                            "redirect-loop",
                            &next.host,
                            &method,
                            &next.path,
                            508,
                            "REDIRECT_LOOP: redirect returned to an already visited URL",
                        )
                        .await;
                    }
                    if visited.len() > MAX_REDIRECTS {
                        return deny(
                            client,
                            state,
                            "deny",
                            "redirect-limit",
                            &next.host,
                            &method,
                            &next.path,
                            508,
                            "REDIRECT_LIMIT: more than 10 redirects",
                        )
                        .await;
                    }
                    visited.push(key);
                    if next.host != target.host {
                        bound = None;
                        req.headers.retain(|(n, _)| {
                            matches!(
                                n.to_ascii_lowercase().as_str(),
                                "accept" | "accept-language" | "user-agent" | "cache-control"
                            )
                        });
                    } else if let Some((idx, _)) = &bound {
                        let tokens = state.tokens.read().await;
                        let keep = tokens.secrets.get(*idx).is_some_and(|s| {
                            binding::locate(
                                &s.kind,
                                &next.host,
                                &method,
                                &next.path,
                                next.query.as_deref(),
                                &req.headers,
                                &s.phantom,
                            )
                            .is_ok()
                        });
                        if !keep {
                            if let Some((_, Placement::Header(i))) = bound.take() {
                                req.headers.remove(i);
                            }
                        }
                    }
                    req.body.clear();
                    req.headers
                        .retain(|(n, _)| !n.eq_ignore_ascii_case("content-length"));
                    target = next;
                    continue;
                }
            }
        }
        return relay(
            client,
            &mut upstream,
            state,
            &target,
            &method,
            resp,
            matcher,
            close,
            &req.body,
        )
        .await;
    }
}

async fn refresh_github_app(state: &ProxyState) {
    let Some(refresh_lock) = &state.github_app_refresh else {
        return;
    };
    let mut refresh = refresh_lock.lock().await;
    if now_ts() + 120 >= refresh.expires_at {
        if let Ok(minted) =
            crate::github_app::mint_installation_token(&refresh.app, &state.origins).await
        {
            refresh.expires_at = minted.expires_at;
            state
                .tokens
                .write()
                .await
                .rotate(&refresh.phantom, minted.token);
        }
    }
}

/// Resolve a `Location` value to `(host, request-target)`. Only HTTPS on 443.
fn resolve_redirect(from: &Target, location: &str) -> Option<(String, String)> {
    let location = location.trim().split('#').next().unwrap_or("");
    if location.is_empty()
        || location
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return None;
    }
    let lower = location.to_ascii_lowercase();
    let absolute = if lower.starts_with("https://") {
        Some(&location[8..])
    } else {
        location.strip_prefix("//")
    };
    if let Some(rest) = absolute {
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(split);
        if authority.contains('@') || authority.is_empty() {
            return None;
        }
        let host = match authority.rsplit_once(':') {
            Some((h, "443")) => h,
            Some(_) => return None,
            None => authority,
        };
        let target = if tail.starts_with('/') {
            tail.to_string()
        } else {
            format!("/{tail}")
        };
        return Some((normalize_host(host), target));
    }
    let base = from.wire.split('?').next().unwrap_or("/");
    if location.starts_with('/') {
        return Some((from.host.clone(), location.to_string()));
    }
    if location.starts_with('?') {
        return Some((from.host.clone(), format!("{base}{location}")));
    }
    let first = location.split(['/', '?']).next().unwrap_or("");
    if first.contains(':') {
        return None; // any other scheme
    }
    let dir = &base[..base.rfind('/').map(|i| i + 1).unwrap_or(1)];
    let (rel, query) = match location.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (location, None),
    };
    let joined = format!("{dir}{rel}");
    let mut parts: Vec<&str> = Vec::new();
    let segs: Vec<&str> = joined.split('/').skip(1).collect();
    for (i, seg) in segs.iter().enumerate() {
        match *seg {
            ".." => {
                parts.pop();
            }
            "." => {}
            other => {
                parts.push(other);
                continue;
            }
        }
        if i + 1 == segs.len() {
            parts.push("");
        }
    }
    let mut target = format!("/{}", parts.join("/"));
    if let Some(q) = query {
        target.push('?');
        target.push_str(q);
    }
    Some((from.host.clone(), target))
}

trait Upstream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Upstream for T {}

enum UpstreamError {
    Io,
    Framing(&'static str),
}

impl From<BsvError> for UpstreamError {
    fn from(_: BsvError) -> Self {
        UpstreamError::Io
    }
}

struct UpstreamHead {
    code: u16,
    reason: String,
    headers: Vec<(String, Vec<u8>)>,
    raw_head: Vec<u8>,
    framing: Framing,
    length: Option<u64>,
    encoding: Option<ContentCompression>,
}

impl UpstreamHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
    }
}

type UpstreamConn = Conn<Box<dyn Upstream>>;

async fn open_upstream(
    state: &ProxyState,
    host: &str,
    request: &[u8],
) -> StdResult<(UpstreamConn, UpstreamHead), UpstreamError> {
    let io: Box<dyn Upstream> = if let Some(addr) = state.origins.lookup(host).await {
        Box::new(timed(CONNECT_TIMEOUT, TcpStream::connect(addr)).await?)
    } else {
        let tcp = timed(CONNECT_TIMEOUT, TcpStream::connect((host, 443))).await?;
        let _ = tcp.set_nodelay(true);
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| UpstreamError::Io)?;
        let connector = TlsConnector::from(ca::client_config()?);
        Box::new(timed(CONNECT_TIMEOUT, connector.connect(name, tcp)).await?)
    };
    let mut conn = Conn::new(io, UPSTREAM_TIMEOUT);
    conn.send(request).await?;
    for _ in 0..8 {
        let head = conn.head().await?.ok_or(UpstreamError::Io)?;
        let parsed = parse_response(head)?;
        if parsed.code == 101 {
            return Err(UpstreamError::Framing("upgrade-unsupported"));
        }
        if parsed.code >= 200 {
            return Ok((conn, parsed));
        }
    }
    Err(UpstreamError::Framing("bad-upstream-framing"))
}

fn parse_response(raw_head: Vec<u8>) -> StdResult<UpstreamHead, UpstreamError> {
    const BAD: UpstreamError = UpstreamError::Framing("bad-upstream-framing");
    let mut slots = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut resp = httparse::Response::new(&mut slots);
    match resp.parse(&raw_head) {
        Ok(status) if status.is_complete() => {}
        _ => return Err(BAD),
    }
    let code = resp.code.ok_or(BAD)?;
    let reason = resp.reason.unwrap_or("").to_string();
    let mut headers = Vec::new();
    let mut length: Option<u64> = None;
    let mut chunked = false;
    let mut encoding = None;
    for h in resp.headers.iter() {
        let name = h.name.to_ascii_lowercase();
        let value = String::from_utf8_lossy(h.value);
        let value = value.trim();
        match name.as_str() {
            "content-encoding" => {
                let encodings: Vec<&str> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|e| !e.is_empty() && !e.eq_ignore_ascii_case("identity"))
                    .collect();
                if encodings.is_empty() {
                    continue;
                }
                if encodings.len() == 1 && encodings[0].eq_ignore_ascii_case("gzip") {
                    encoding = Some(ContentCompression::Gzip);
                    continue;
                }
                if encodings.len() == 1 && encodings[0].eq_ignore_ascii_case("deflate") {
                    encoding = Some(ContentCompression::Deflate);
                    continue;
                }
                return Err(UpstreamError::Framing("compressed-response"));
            }
            "transfer-encoding" => {
                if chunked || !value.eq_ignore_ascii_case("chunked") {
                    return Err(BAD);
                }
                chunked = true;
            }
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(BAD);
                }
                let n: u64 = value.parse().map_err(|_| BAD)?;
                if length.is_some_and(|prev| prev != n) {
                    return Err(BAD);
                }
                length = Some(n);
            }
            "connection" | "keep-alive" | "proxy-connection" | "upgrade" | "trailer" => {}
            _ => headers.push((h.name.to_string(), h.value.to_vec())),
        }
    }
    let framing = match (chunked, length) {
        (true, Some(_)) => return Err(BAD),
        (true, None) => Framing::CHUNKED,
        (false, Some(n)) => Framing::Length(n),
        (false, None) => Framing::Eof,
    };
    Ok(UpstreamHead {
        code,
        reason,
        headers,
        raw_head,
        framing,
        length,
        encoding,
    })
}

/// Response-reflection policy: nothing from the offending response is
/// forwarded once a secret is found. Before headers go out the client gets a
/// 502; afterwards the connection is cut without a terminator.
async fn block_reflection<S: AsyncWrite + Unpin>(
    client: &mut S,
    state: &ProxyState,
    target: &Target,
    method: &str,
    verdict: ScanVerdict,
    can_reply: bool,
) -> Result<bool> {
    if let Some(runtime) = &state.ci_runtime {
        runtime.record_blocked(&target.host, "RESPONSE");
        runtime.revoke("secret-reflection");
        tripwire(state, &target.host, method, &target.path).await?;
        state.guard.cancel();
    }
    let (reason, msg) = match verdict {
        ScanVerdict::Reflected => (
            "reflected-secret",
            "REFLECTED_SECRET: response blocked because it contained a protected credential [BSV-REDACTED]",
        ),
        ScanVerdict::Unscannable => (
            "unscannable-response",
            "UPSTREAM_UNSCANNABLE: response could not be inspected safely",
        ),
    };
    audit(
        state,
        "deny",
        json!({
            "binary": state.binary,
            "host": target.host,
            "method": method,
            "path": target.path,
            "reason": reason
        }),
    )
    .await?;
    if can_reply {
        write_plain(client, 502, msg).await?;
        return Ok(false);
    }
    Err(BsvError::msg(reason))
}

#[allow(clippy::too_many_arguments)]
async fn relay<S: AsyncWrite + Unpin>(
    client: &mut S,
    upstream: &mut UpstreamConn,
    state: &ProxyState,
    target: &Target,
    method: &str,
    resp: UpstreamHead,
    matcher: Arc<SecretMatcher>,
    close: bool,
    request_body: &[u8],
) -> Result<bool> {
    if state.ci_runtime.is_some() {
        return relay_ci(
            client,
            upstream,
            state,
            target,
            method,
            resp,
            matcher,
            close,
            request_body,
        )
        .await;
    }
    let _ = request_body;
    if resp.encoding.is_some() {
        return deny(
            client,
            state,
            "deny",
            "compressed-response",
            &target.host,
            method,
            &target.path,
            502,
            "UPSTREAM_UNSCANNABLE: compressed-response",
        )
        .await;
    }
    let mut framing = resp.framing;
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.code, resp.reason).into_bytes();
    for (name, value) in &resp.headers {
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value);
        head.extend_from_slice(b"\r\n");
    }
    let conn_line = |close: bool| {
        if close {
            "Connection: close\r\n\r\n"
        } else {
            "Connection: keep-alive\r\n\r\n"
        }
    };

    if method == "HEAD" || resp.code == 204 || resp.code == 304 {
        if let (Some(n), true) = (resp.length, resp.code != 204) {
            head.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
        }
        head.extend_from_slice(conn_line(close).as_bytes());
        send(client, &head).await?;
        return Ok(!close);
    }

    let mut scanner = StreamScrubber::with_matcher(matcher);
    let mut ready = Vec::new();
    let mut finished = false;
    if matches!(framing, Framing::Length(_)) {
        let mut read = 0;
        while read < PRESCAN {
            let data = match next_body(upstream, &mut framing).await {
                Ok(data) => data,
                Err(_) => {
                    return deny(
                        client,
                        state,
                        "deny",
                        "upstream-error",
                        &target.host,
                        method,
                        &target.path,
                        502,
                        "UPSTREAM_ERROR: upstream response was cut short",
                    )
                    .await
                }
            };
            if data.is_empty() {
                finished = true;
                ready.extend(scanner.finish());
                break;
            }
            read += data.len();
            match scanner.push(&data) {
                Ok(clean) => ready.extend(clean),
                Err(v) => return block_reflection(client, state, target, method, v, true).await,
            }
        }
    }

    let close = close || framing == Framing::Eof;
    match resp.length {
        Some(n) => head.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes()),
        None => head.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
    }
    head.extend_from_slice(conn_line(close).as_bytes());
    let chunked = resp.length.is_none();
    if !chunked {
        head.extend_from_slice(&ready);
        ready.clear();
    }
    send(client, &head).await?;

    loop {
        if !ready.is_empty() {
            if chunked {
                let mut frame = format!("{:x}\r\n", ready.len()).into_bytes();
                frame.extend_from_slice(&ready);
                frame.extend_from_slice(b"\r\n");
                send(client, &frame).await?;
            } else {
                send(client, &ready).await?;
            }
        }
        if finished {
            break;
        }
        let data = match next_body(upstream, &mut framing).await {
            Ok(data) => data,
            Err(error) => {
                let _ = audit(
                    state,
                    "deny",
                    json!({"binary": state.binary, "host": target.host, "method": method, "path": target.path, "reason": "upstream-error"}),
                )
                .await;
                return Err(error);
            }
        };
        if data.is_empty() {
            finished = true;
            ready = scanner.finish();
            continue;
        }
        ready = match scanner.push(&data) {
            Ok(clean) => clean,
            Err(v) => return block_reflection(client, state, target, method, v, false).await,
        };
    }
    if chunked {
        send(client, b"0\r\n\r\n").await?;
    }
    Ok(!close)
}

#[allow(clippy::too_many_arguments)]
async fn relay_ci<S: AsyncWrite + Unpin>(
    client: &mut S,
    upstream: &mut UpstreamConn,
    state: &ProxyState,
    target: &Target,
    method: &str,
    resp: UpstreamHead,
    matcher: Arc<SecretMatcher>,
    close: bool,
    request_body: &[u8],
) -> Result<bool> {
    if method == "HEAD" || resp.code == 204 || resp.code == 304 {
        let mut head = format!("HTTP/1.1 {} {}\r\n", resp.code, resp.reason).into_bytes();
        for (name, value) in &resp.headers {
            head.extend_from_slice(name.as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(value);
            head.extend_from_slice(b"\r\n");
        }
        if let (Some(n), true) = (resp.length, resp.code != 204) {
            head.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
        }
        head.extend_from_slice(if close {
            b"Connection: close\r\n\r\n"
        } else {
            b"Connection: keep-alive\r\n\r\n"
        });
        send(client, &head).await?;
        return Ok(!close);
    }

    let mut framing = resp.framing;
    let mut body = Vec::new();
    loop {
        let data = match next_body(upstream, &mut framing).await {
            Ok(data) => data,
            Err(_) => {
                return deny(
                    client,
                    state,
                    "deny",
                    "upstream-error",
                    &target.host,
                    method,
                    &target.path,
                    502,
                    "UPSTREAM_ERROR: upstream response was cut short",
                )
                .await
            }
        };
        if data.is_empty() {
            break;
        }
        if body.len().saturating_add(data.len()) > CI_MAX_BODY {
            if let Some(runtime) = &state.ci_runtime {
                runtime.record_blocked(&target.host, "RESPONSE");
                runtime.revoke("compressed-response");
            }
            tripwire(state, &target.host, method, &target.path).await?;
            state.guard.cancel();
            write_plain(client, 502, "compressed upstream response blocked").await?;
            return Ok(false);
        }
        body.extend_from_slice(&data);
    }

    let body = match decode_ci_response_body(&body, resp.encoding) {
        Ok(body) => body,
        Err(_) => {
            if let Some(runtime) = &state.ci_runtime {
                runtime.record_blocked(&target.host, "RESPONSE");
                runtime.revoke("compressed-response");
            }
            tripwire(state, &target.host, method, &target.path).await?;
            state.guard.cancel();
            write_plain(client, 502, "compressed upstream response blocked").await?;
            return Ok(false);
        }
    };

    let sse_payload = concat_sse_data(&body);
    if matcher.contains(&resp.raw_head)
        || matcher.contains(&body)
        || (!sse_payload.is_empty() && matcher.contains(&sse_payload))
    {
        return block_reflection(client, state, target, method, ScanVerdict::Reflected, true).await;
    }

    if let Err(error) = enforce_ci_budget(state, &target.host, &resp, &body).await {
        tripwire(state, &target.host, method, &target.path).await?;
        state.guard.cancel();
        write_plain(client, 502, &error.to_string()).await?;
        return Ok(false);
    }

    if let Some(runtime) = &state.ci_runtime {
        if target.host.eq_ignore_ascii_case("api.github.com")
            && target.path.split('?').next() == Some("/graphql")
        {
            crate::ci_guard::JobLease::bind_graphql_response(runtime, request_body, &body);
        }
    }

    let mut scanner = StreamScrubber::with_matcher(matcher);
    let mut clean = match scanner.push(&body) {
        Ok(clean) => clean,
        Err(v) => return block_reflection(client, state, target, method, v, true).await,
    };
    clean.extend(scanner.finish());

    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.code, resp.reason).into_bytes();
    for (name, value) in &resp.headers {
        if name.eq_ignore_ascii_case("content-encoding")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(format!("Content-Length: {}\r\n", clean.len()).as_bytes());
    head.extend_from_slice(if close {
        b"Connection: close\r\n\r\n"
    } else {
        b"Connection: keep-alive\r\n\r\n"
    });
    head.extend_from_slice(&clean);
    send(client, &head).await?;
    Ok(!close)
}

fn concat_sse_data(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for raw_line in body.split(|byte| *byte == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Some(rest) = line.strip_prefix(b"data:") else {
            continue;
        };
        let rest = rest.strip_prefix(b" ").unwrap_or(rest);
        out.extend_from_slice(rest);
    }
    out
}

fn decode_ci_response_body(
    body: &[u8],
    compression: Option<ContentCompression>,
) -> Result<Vec<u8>> {
    let Some(compression) = compression else {
        return Ok(body.to_vec());
    };
    let mut decoded = Vec::new();
    let result = match compression {
        ContentCompression::Gzip => flate2::read::GzDecoder::new(body)
            .take((CI_MAX_BODY + 1) as u64)
            .read_to_end(&mut decoded),
        ContentCompression::Deflate => flate2::read::DeflateDecoder::new(body)
            .take((CI_MAX_BODY + 1) as u64)
            .read_to_end(&mut decoded),
    };
    result.map_err(|_| BsvError::msg("invalid compressed upstream response blocked"))?;
    if decoded.len() > CI_MAX_BODY {
        return Err(BsvError::msg(
            "compressed upstream response exceeds the safe expansion limit",
        ));
    }
    Ok(decoded)
}

async fn enforce_ci_budget(
    state: &ProxyState,
    host: &str,
    resp: &UpstreamHead,
    body: &[u8],
) -> Result<()> {
    let Some(runtime) = &state.ci_runtime else {
        return Ok(());
    };
    if !ci_host_requires_metering(host) {
        return Ok(());
    }
    let header_cost = resp.headers.iter().find_map(|(name, value)| {
        let key = name.to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "x-bsv-cost-usd" | "x-usage-cost-usd" | "x-openai-cost-usd"
        ) {
            parse_usd_cents(&String::from_utf8_lossy(value))
        } else {
            None
        }
    });
    let cents = header_cost.or_else(|| parse_body_cost_cents(body));
    let Some(cents) = cents else {
        runtime.suppress(host, "RESPONSE", "budget-meter-missing");
        return Err(BsvError::msg(
            "DENIED_POLICY: upstream response is missing required budget metering",
        ));
    };
    if let Err(error) = runtime.record_cost_cents(cents) {
        runtime.suppress(host, "RESPONSE", "budget-limit");
        return Err(error);
    }
    Ok(())
}

fn ci_host_requires_metering(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "api.openai.com"
            | "api.anthropic.com"
            | "generativelanguage.googleapis.com"
            | "openrouter.ai"
    )
}

fn parse_usd_cents(raw: &str) -> Option<u64> {
    let (whole, fraction) = raw.trim().split_once('.').unwrap_or((raw.trim(), ""));
    if whole.is_empty() || !whole.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let whole = whole.parse::<u64>().ok()?;
    let cents = fraction
        .chars()
        .take_while(char::is_ascii_digit)
        .take(2)
        .collect::<String>();
    let fraction = match cents.len() {
        0 => 0,
        1 => cents.parse::<u64>().ok()?.saturating_mul(10),
        _ => cents.parse::<u64>().ok()?,
    };
    whole.checked_mul(100)?.checked_add(fraction)
}

fn parse_body_cost_cents(body: &[u8]) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    fn walk(value: &serde_json::Value) -> Option<u64> {
        match value {
            serde_json::Value::Object(map) => {
                for key in ["cost", "cost_usd", "total_cost_usd", "request_cost_usd"] {
                    if let Some(number) = map.get(key) {
                        let raw = match number {
                            serde_json::Value::Number(number) => number.to_string(),
                            serde_json::Value::String(text) => text.clone(),
                            _ => continue,
                        };
                        if let Some(cents) = parse_usd_cents(&raw) {
                            return Some(cents);
                        }
                    }
                }
                map.values().find_map(walk)
            }
            serde_json::Value::Array(items) => items.iter().find_map(walk),
            _ => None,
        }
    }
    walk(&value)
}

async fn send<S: AsyncWrite + Unpin>(client: &mut S, data: &[u8]) -> Result<()> {
    timed(UPSTREAM_TIMEOUT, client.write_all(data)).await?;
    timed(UPSTREAM_TIMEOUT, client.flush()).await
}

async fn tripwire(state: &ProxyState, host: &str, method: &str, path: &str) -> Result<()> {
    state.tripwire_hit.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&state.proxy_sock);
    let logged = audit(
        state,
        "tripwire",
        json!({
            "binary": state.binary,
            "host": host,
            "method": method,
            "path": path,
            "ts": now_ts()
        }),
    )
    .await;
    if let Err(error) = logged {
        state.guard.cancel();
        return Err(error);
    }
    let audit = state.audit.lock().await;
    if let Ok(cp) = audit.checkpoint(&state.vault_id) {
        crate::siem::current().emit_checkpoint(&cp);
    }
    Ok(())
}

async fn audit(state: &ProxyState, kind: &str, detail: serde_json::Value) -> Result<()> {
    let siem = crate::siem::current();
    let mut detail = siem.redact_secret(&detail);
    {
        let tokens = state.tokens.read().await;
        scrub_secret_values(&mut detail, &tokens.secrets);
        scrub_encoded(&mut detail, &tokens.matcher);
    }
    let detail = crate::audit::safe_detail(&detail)?;
    state.audit.lock().await.append(kind, &detail)?;
    let alert_kind =
        if kind == "deny" && detail.get("reason").and_then(|v| v.as_str()) == Some("DENIED_PEER") {
            "peer_denied"
        } else {
            kind
        };
    siem.emit(alert_kind, &detail);
    if let Some(tx) = &state.events {
        let _ = tx.try_send(json!({ "event": kind, "detail": detail }));
    }
    Ok(())
}

fn scrub_encoded(value: &mut serde_json::Value, matcher: &SecretMatcher) {
    if let serde_json::Value::Object(items) = value {
        for item in items.values_mut() {
            if let serde_json::Value::String(text) = item {
                if matcher.contains(text.as_bytes()) {
                    *text = "[BSV-REDACTED]".into();
                }
            }
        }
    }
}

pub(crate) fn scrub_secret_values(value: &mut serde_json::Value, secrets: &[UnlockedSecret]) {
    match value {
        serde_json::Value::String(text) => {
            for secret in secrets {
                for needle in [secret.value.as_str(), secret.phantom.as_str()] {
                    if !needle.is_empty() && contains_token(text.as_bytes(), needle) {
                        let clean = Zeroizing::new(std::mem::take(text));
                        *text = clean.replace(needle, "[BSV-REDACTED]");
                    }
                }
            }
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

fn reserve(
    budget: &mut Vec<tokio::sync::SemaphorePermit<'static>>,
    have: &mut usize,
    need: usize,
) -> StdResult<(), ParseReqError> {
    if need > MAX_REQUEST_BODY {
        return Err(ParseReqError::TooLarge);
    }
    if need > *have {
        let kib = (need - *have).div_ceil(1024).max(256);
        let permit = REQUEST_BUDGET
            .try_acquire_many(kib as u32)
            .map_err(|_| ParseReqError::Busy)?;
        budget.push(permit);
        *have += kib * 1024;
    }
    Ok(())
}

async fn parse_request<S: AsyncRead + AsyncWrite + Unpin>(
    head: &[u8],
    conn: &mut Conn<S>,
) -> StdResult<HttpRequest, ParseReqError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    let status = req
        .parse(head)
        .map_err(|error| BsvError::msg(format!("http parse: {error}")))?;
    if !status.is_complete() {
        return Err(BsvError::msg("incomplete request headers").into());
    }
    let method = req.method.unwrap_or("GET").to_string();
    let path = req.path.unwrap_or("/").to_string();
    let version = req.version.unwrap_or(1);
    let mut collected = Vec::new();
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut expect_continue = false;
    for header in req.headers.iter() {
        let name = header.name.to_string();
        let value = String::from_utf8_lossy(header.value).into_owned();
        if name.eq_ignore_ascii_case("content-length") {
            let trimmed = value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseReqError::Smuggling("invalid Content-Length"));
            }
            let parsed = trimmed
                .parse::<u64>()
                .map_err(|_| ParseReqError::Smuggling("invalid Content-Length"))?;
            if content_length.is_some_and(|prev| prev != parsed) {
                return Err(ParseReqError::Smuggling(
                    "conflicting Content-Length headers",
                ));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(ParseReqError::Smuggling("unsupported Transfer-Encoding"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("expect") {
            expect_continue = value.trim().eq_ignore_ascii_case("100-continue");
        }
        collected.push((name, value));
    }
    if content_length.is_some() && chunked {
        return Err(ParseReqError::Smuggling(
            "Content-Length and Transfer-Encoding both present",
        ));
    }
    let mut budget = Vec::new();
    let mut have = 0;
    let mut framing = if chunked {
        Framing::CHUNKED
    } else {
        let len = content_length.unwrap_or(0);
        reserve(
            &mut budget,
            &mut have,
            usize::try_from(len).unwrap_or(usize::MAX),
        )?;
        Framing::Length(len)
    };
    if expect_continue && framing != Framing::Length(0) {
        conn.send(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }
    let mut body = Vec::new();
    loop {
        if let Framing::Chunked { left, .. } = &mut framing {
            if *left == 0 {
                *left = conn.chunk_size().await?;
                if *left == 0 {
                    conn.trailers().await?;
                    break;
                }
                let need = body
                    .len()
                    .saturating_add(usize::try_from(*left).unwrap_or(usize::MAX));
                reserve(&mut budget, &mut have, need)?;
            }
        }
        let data = next_body(conn, &mut framing).await?;
        if data.is_empty() {
            break;
        }
        body.extend_from_slice(&data);
    }
    Ok(HttpRequest {
        method,
        path,
        version,
        headers: collected,
        body,
        _budget: budget,
    })
}

async fn build_request(
    state: &ProxyState,
    req: &HttpRequest,
    target: &Target,
    bound: Option<&(usize, Placement)>,
) -> Result<Zeroizing<Vec<u8>>> {
    let tokens = state.tokens.read().await;
    let cred = match bound {
        Some((idx, placement)) => Some((
            tokens
                .secrets
                .get(*idx)
                .ok_or_else(|| BsvError::msg("session ended"))?,
            placement,
        )),
        None => None,
    };
    let mut wire = Zeroizing::new(target.wire.clone());
    if let Some((secret, Placement::Query(name))) = cred {
        let (path, query) = target.wire.split_once('?').unwrap_or((&target.wire, ""));
        let pairs: Vec<String> = query
            .split('&')
            .map(|pair| {
                if pair.split_once('=') == Some((*name, secret.phantom.as_str())) {
                    let mut enc = format!("{name}=");
                    for b in secret.value.bytes() {
                        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                            enc.push(b as char);
                        } else {
                            enc.push_str(&format!("%{b:02X}"));
                        }
                    }
                    enc
                } else {
                    pair.to_string()
                }
            })
            .collect();
        *wire = format!("{path}?{}", pairs.join("&"));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(req.body.len() + 4096));
    out.extend_from_slice(
        format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            req.method,
            wire.as_str(),
            target.host
        )
        .as_bytes(),
    );
    let mut saw_length = false;
    for (i, (name, value)) in req.headers.iter().enumerate() {
        match name.to_ascii_lowercase().as_str() {
            "host"
            | "transfer-encoding"
            | "proxy-connection"
            | "proxy-authorization"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "expect"
            | "range"
            | "if-range"
            | "accept-encoding" => continue,
            "content-length" => {
                saw_length = true;
                continue;
            }
            _ => {}
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        match cred {
            Some((secret, Placement::Header(slot))) if *slot == i => {
                let real = Zeroizing::new(binding::real_header_value(
                    value,
                    &secret.phantom,
                    secret.value.as_str(),
                ));
                out.extend_from_slice(real.as_bytes());
            }
            _ => out.extend_from_slice(value.as_bytes()),
        }
        out.extend_from_slice(b"\r\n");
    }
    if saw_length || !req.body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
    }
    out.extend_from_slice(b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    out.extend_from_slice(&req.body);
    Ok(out)
}

async fn write_plain<S: AsyncWrite + Unpin>(stream: &mut S, code: u16, msg: &str) -> Result<()> {
    let body = format!("{msg}\n");
    let reason = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        508 => "Loop Detected",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    send(stream, resp.as_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::Owner;
    use crate::profiles::Profile;

    const REAL: &str = "ghp_realProxyTestToken000001";
    const PHANTOM: &str = "ghp_BSVProxyTestToken0000001";

    fn secret() -> UnlockedSecret {
        UnlockedSecret {
            name: "gh".into(),
            kind: "github".into(),
            phantom: PHANTOM.into(),
            value: Zeroizing::new(REAL.into()),
        }
    }

    fn test_state(
        tmp: &tempfile::TempDir,
        origins: OriginMap,
        profile: Profile,
    ) -> Arc<ProxyState> {
        Arc::new(ProxyState {
            ca: Arc::new(SessionCa::generate().expect("ca")),
            policy: Policy::for_profile(profile, &[]),
            tokens: Arc::new(tokio::sync::RwLock::new(TokenMap::new(vec![secret()]))),
            github_app_refresh: None,
            origins,
            audit: Arc::new(Mutex::new(
                Audit::open(&tmp.path().join("audit.sqlite")).expect("audit"),
            )),
            vault_id: "test-vault".into(),
            tripwire_hit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            guard: SessionGuard::new(Owner::current()),
            proxy_sock: tmp.path().join("proxy.sock"),
            binary: "test".into(),
            events: None,
            org_policy: None,
            ci_runtime: None,
        })
    }

    type Seen = Arc<std::sync::Mutex<Vec<String>>>;

    async fn origin(reply: fn(&str) -> Vec<u8>) -> (SocketAddr, Seen) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Seen = Arc::default();
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut conn = Conn::new(s, Duration::from_secs(5));
                    let Ok(Some(head)) = conn.head().await else {
                        return;
                    };
                    let text = String::from_utf8_lossy(&head).into_owned();
                    log.lock().unwrap().push(text.clone());
                    let _ = conn.send(&reply(&text)).await;
                });
            }
        });
        (addr, seen)
    }

    async fn exchange(state: &Arc<ProxyState>, host: &'static str, req: &str) -> Vec<u8> {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let st = Arc::clone(state);
        let task = tokio::spawn(async move { serve_http_connection(server, &st, host).await });
        client.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out).await;
        let _ = task.await;
        out
    }

    async fn get(state: &Arc<ProxyState>, host: &'static str, path: &str) -> String {
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        String::from_utf8_lossy(&exchange(state, host, &req).await).into_owned()
    }

    fn ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn redirect(to: &str) -> Vec<u8> {
        format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n").into_bytes()
    }

    #[test]
    fn sse_data_lines_reassemble_split_secrets() {
        let split = b"data: ghp_realStream\n\ndata: ScrubCanaryToken99xyz0\n\n";
        assert_eq!(
            concat_sse_data(split),
            b"ghp_realStreamScrubCanaryToken99xyz0"
        );
        assert!(
            SecretMatcher::new(&["ghp_realStreamScrubCanaryToken99xyz0"])
                .contains(&concat_sse_data(split))
        );
        assert!(!SecretMatcher::new(&["ghp_realStreamScrubCanaryToken99xyz0"]).contains(split));
    }

    #[test]
    fn audit_fields_redact_real_and_phantom_values() {
        let mut detail = json!({ "path": format!("/{REAL}/{PHANTOM}"), "nested": [PHANTOM] });
        scrub_secret_values(&mut detail, &[secret()]);
        let output = detail.to_string();
        assert!(!output.contains(REAL) && !output.contains(PHANTOM));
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
    async fn reused_connection_checks_each_request() {
        let tmp = tempfile::tempdir().unwrap();
        let (addr, seen) = origin(|_| ok("ok")).await;
        let origins = OriginMap::new();
        origins.insert("api.github.com", addr).await;
        let state = test_state(&tmp, origins, Profile::Github);
        let req = format!(
            "GET /repos/a/b?raw=%2e%2e HTTP/1.1\r\nHost: api.github.com\r\nRange: bytes=0-5\r\nAccept-Encoding: gzip\r\nAuthorization: token {PHANTOM}\r\n\r\nGET /admin HTTP/1.1\r\nHost: api.github.com\r\n\r\n"
        );
        let out = String::from_utf8(exchange(&state, "api.github.com", &req).await).unwrap();
        assert!(
            out.contains("200 OK") && out.contains("403 Forbidden"),
            "{out}"
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("GET /repos/a/b?raw=%2e%2e HTTP/1.1"));
        assert!(seen[0].contains(REAL) && !seen[0].contains("Range"));
        assert!(seen[0].contains("Accept-Encoding: identity"));

        let smuggle = "POST /repos/a/b HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(exchange(&state, "api.github.com", smuggle)
            .await
            .starts_with(b"HTTP/1.1 400"));
        let huge = "POST /repos/a/b HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n";
        assert!(exchange(&state, "api.github.com", huge)
            .await
            .starts_with(b"HTTP/1.1 413"));
    }

    #[tokio::test]
    async fn reflections_and_compression_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let (addr, _) = origin(|req| {
            if req.contains("/repos/gz") {
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nzz".to_vec()
            } else if req.contains("/repos/hdr") {
                format!("HTTP/1.1 200 OK\r\nX-Echo: {REAL}\r\nContent-Length: 0\r\n\r\n").into_bytes()
            } else if req.contains("/repos/late") {
                ok(&format!("{}{REAL}", "x".repeat(PRESCAN * 2)))
            } else if req.contains("/repos/sse") {
                format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{REAL}\r\n0\r\n\r\n", REAL.len()).into_bytes()
            } else if req.contains("/repos/short") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".to_vec()
            } else {
                ok(REAL)
            }
        })
        .await;
        let origins = OriginMap::new();
        origins.insert("api.github.com", addr).await;
        let state = test_state(&tmp, origins, Profile::Github);
        for path in ["/repos/gz", "/repos/hdr", "/repos/body", "/repos/short"] {
            let out = get(&state, "api.github.com", path).await;
            assert!(
                out.starts_with("HTTP/1.1 502") && !out.contains(REAL),
                "{path}: {out}"
            );
        }
        for path in ["/repos/late", "/repos/sse"] {
            let out = get(&state, "api.github.com", path).await;
            assert!(
                !out.contains(&REAL[..12]) && !out.ends_with("0\r\n\r\n"),
                "{path}"
            );
        }
        let rows = state.audit.lock().await.rows().unwrap();
        assert_eq!(
            rows.iter()
                .filter(|r| r.detail_json.contains("reflected-secret"))
                .count(),
            4
        );
    }

    #[tokio::test]
    async fn redirects_are_followed_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let (addr, seen) = origin(|req| {
            let path = req.split(' ').nth(1).unwrap();
            match path {
                "/simple/x" => redirect("/simple/x/"),
                "/simple/x/" => redirect("https://files.pythonhosted.org/f/x.whl"),
                "/loop" => redirect("https://pypi.org/loop"),
                "/evil" => redirect("https://evil.test/"),
                "/plain" => redirect("http://pypi.org/"),
                p if p.starts_with("/n/") => {
                    redirect(&format!("{}", p[3..].parse::<u32>().unwrap() + 1))
                }
                _ => ok("done"),
            }
        })
        .await;
        let origins = OriginMap::new();
        origins.insert("pypi.org", addr).await;
        origins.insert("files.pythonhosted.org", addr).await;
        let state = test_state(&tmp, origins, Profile::Pkg);
        assert!(get(&state, "pypi.org", "/simple/x").await.ends_with("done"));
        assert!(seen.lock().unwrap()[2].contains("Host: files.pythonhosted.org"));
        assert!(get(&state, "pypi.org", "/loop")
            .await
            .contains("REDIRECT_LOOP"));
        assert!(get(&state, "pypi.org", "/n/0")
            .await
            .contains("REDIRECT_LIMIT"));
        assert!(get(&state, "pypi.org", "/evil")
            .await
            .contains("REDIRECT_DENIED"));
        assert!(get(&state, "pypi.org", "/plain")
            .await
            .contains("REDIRECT_DENIED"));
    }

    #[tokio::test]
    async fn head_interim_and_large_bodies() {
        let tmp = tempfile::tempdir().unwrap();
        let (addr, _) = origin(|req| {
            if req.starts_with("HEAD") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n".to_vec()
            } else if req.contains("/repos/big") {
                ok(&"y".repeat(10 * 1024 * 1024))
            } else {
                [b"HTTP/1.1 100 Continue\r\n\r\n".to_vec(), ok("fine")].concat()
            }
        })
        .await;
        let origins = OriginMap::new();
        origins.insert("api.github.com", addr).await;
        let state = test_state(&tmp, origins, Profile::Github);
        let out = exchange(
            &state,
            "api.github.com",
            "HEAD /repos/a HTTP/1.1\r\nHost: api.github.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(String::from_utf8_lossy(&out).contains("Content-Length: 1234"));
        assert!(get(&state, "api.github.com", "/repos/a")
            .await
            .ends_with("fine"));
        let big = get(&state, "api.github.com", "/repos/big").await;
        assert_eq!(
            big.split_once("\r\n\r\n").unwrap().1.len(),
            10 * 1024 * 1024
        );
    }
}

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixDatagram};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::error::{BsvError, Result};
use crate::paths::siem_config_path;

const QUEUE_CAP: usize = 64;
const SEND_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SiemConfig {
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub webhook_hmac_secret: Option<String>,
    #[serde(default)]
    pub syslog_udp: Option<String>,
    #[serde(default)]
    pub syslog_unix: Option<String>,
    #[serde(default)]
    pub checkpoint_file: Option<String>,
}

#[derive(Clone)]
pub struct SiemHandle {
    tx: mpsc::Sender<Value>,
    drops: Arc<AtomicU64>,
    last_ok: Arc<AtomicBool>,
    enabled: bool,
    config_error: Option<String>,
    last_error: Arc<std::sync::Mutex<Option<String>>>,
    hmac_secret: Option<Arc<Zeroizing<String>>>,
}

static SIEM: OnceLock<std::sync::Mutex<SiemHandle>> = OnceLock::new();

fn sanitize_siem_error(raw: &str, secret: Option<&str>) -> String {
    let mut cleaned = raw
        .lines()
        .next()
        .unwrap_or("SIEM error")
        .trim()
        .to_string();
    if let Some(sec) = secret.filter(|s| !s.is_empty()) {
        cleaned = cleaned.replace(sec, "[BSV-REDACTED]");
    }
    // Strip any quoted values from TOML/IO error diagnostics so tokens/secrets never echo.
    let mut out = String::with_capacity(cleaned.len());
    let mut in_quote: Option<char> = None;
    for ch in cleaned.chars() {
        match in_quote {
            Some(q) if ch == q => {
                out.push_str("[redacted]");
                in_quote = None;
            }
            Some(_) => {}
            None if ch == '"' || ch == '\'' => {
                in_quote = Some(ch);
            }
            None => out.push(ch),
        }
    }
    if in_quote.is_some() {
        out.push_str("[redacted]");
    }
    if out.len() > 180 {
        out.truncate(180);
    }
    if out.is_empty() {
        "SIEM configuration or delivery error".into()
    } else {
        out
    }
}

impl SiemHandle {
    pub fn disabled() -> Self {
        let (tx, _rx) = mpsc::channel(1);
        Self {
            tx,
            drops: Arc::new(AtomicU64::new(0)),
            last_ok: Arc::new(AtomicBool::new(false)),
            enabled: false,
            config_error: None,
            last_error: Arc::new(std::sync::Mutex::new(None)),
            hmac_secret: None,
        }
    }

    pub fn with_config_error(error: impl AsRef<str>) -> Self {
        let (tx, _rx) = mpsc::channel(1);
        Self {
            tx,
            drops: Arc::new(AtomicU64::new(0)),
            last_ok: Arc::new(AtomicBool::new(false)),
            enabled: false,
            config_error: Some(sanitize_siem_error(error.as_ref(), None)),
            last_error: Arc::new(std::sync::Mutex::new(None)),
            hmac_secret: None,
        }
    }

    pub fn status_json(&self) -> Value {
        let last_error = self.last_error.lock().ok().and_then(|guard| guard.clone());
        json!({
            "enabled": self.enabled,
            "last_delivery_ok": self.last_ok.load(Ordering::SeqCst),
            "drop_count": self.drops.load(Ordering::SeqCst),
            "config_error": self.config_error,
            "last_error": last_error
        })
    }

    pub fn emit(&self, kind: &str, detail: &Value) {
        if !self.enabled {
            return;
        }
        if !matches!(
            kind,
            "tripwire"
                | "deny"
                | "peer_denied"
                | "policy_violation"
                | "org_policy_applied"
                | "org_policy_rejected"
        ) {
            return;
        }
        let detail = match crate::audit::safe_detail(detail) {
            Ok(detail) => detail,
            Err(_) => {
                self.drops.fetch_add(1, Ordering::SeqCst);
                return;
            }
        };
        let payload = json!({
            "event": kind,
            "event_id": uuid::Uuid::new_v4().to_string(),
            "ts": now_ts(),
            "detail": self.redact_secret(&detail),
        });
        if self.tx.try_send(payload).is_err() {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Emit a structured audit chain-head checkpoint event (strictly allowlisted
    /// metadata: vault_id, seq, tip_hash, ts, schema_version — zero secrets/phantoms).
    pub fn emit_checkpoint(&self, checkpoint: &crate::audit::AuditCheckpoint) {
        if !self.enabled {
            return;
        }
        let detail = json!({
            "vault_id": checkpoint.vault_id,
            "seq": checkpoint.seq,
            "tip_hash": checkpoint.tip_hash,
            "ts": checkpoint.ts,
            "schema_version": checkpoint.schema_version,
        });
        let payload = json!({
            "event": "checkpoint",
            "event_id": uuid::Uuid::new_v4().to_string(),
            "ts": checkpoint.ts,
            "detail": self.redact_secret(&detail),
        });
        if self.tx.try_send(payload).is_err() {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub(crate) fn redact_secret(&self, value: &Value) -> Value {
        let Some(secret) = self
            .hmac_secret
            .as_deref()
            .map(|value| value.as_str())
            .filter(|value| !value.is_empty())
        else {
            return value.clone();
        };
        fn redact(value: &Value, secret: &str) -> Value {
            match value {
                Value::String(text) => Value::String(text.replace(secret, "[BSV-REDACTED]")),
                Value::Array(items) => {
                    Value::Array(items.iter().map(|item| redact(item, secret)).collect())
                }
                Value::Object(items) => Value::Object(
                    items
                        .iter()
                        .map(|(key, item)| (key.clone(), redact(item, secret)))
                        .collect(),
                ),
                other => other.clone(),
            }
        }
        redact(value, secret)
    }
}

pub fn install(handle: SiemHandle) {
    let slot = SIEM.get_or_init(|| std::sync::Mutex::new(SiemHandle::disabled()));
    if let Ok(mut guard) = slot.lock() {
        *guard = handle;
    }
}

pub fn current() -> SiemHandle {
    SIEM.get()
        .and_then(|slot| slot.lock().ok().map(|guard| guard.clone()))
        .unwrap_or_else(SiemHandle::disabled)
}

pub fn parse_config(raw: &str) -> Result<SiemConfig> {
    toml::from_str(raw).map_err(|error| {
        BsvError::msg(format!(
            "siem.toml parse error: {}",
            sanitize_siem_error(error.message(), None)
        ))
    })
}

pub fn load_config_from_path(path: &std::path::Path) -> Result<Option<SiemConfig>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path).map_err(|err| {
        BsvError::msg(format!(
            "siem.toml unreadable at {}: {}",
            path.display(),
            err.kind()
        ))
    })?;
    Ok(Some(parse_config(&raw)?))
}

pub fn load_config() -> Result<Option<SiemConfig>> {
    load_config_from_path(&siem_config_path())
}

pub fn start_from_path(path: &std::path::Path) -> SiemHandle {
    match load_config_from_path(path) {
        Ok(Some(cfg)) => spawn_worker(cfg),
        Ok(None) => SiemHandle::disabled(),
        Err(err) => SiemHandle::with_config_error(err.to_string()),
    }
}

pub fn start_from_disk() -> SiemHandle {
    start_from_path(&siem_config_path())
}

fn spawn_worker(cfg: SiemConfig) -> SiemHandle {
    let enabled = cfg.webhook_url.is_some()
        || cfg.syslog_udp.is_some()
        || cfg.syslog_unix.is_some()
        || cfg.checkpoint_file.is_some();
    let (tx, mut rx) = mpsc::channel(QUEUE_CAP);
    let drops = Arc::new(AtomicU64::new(0));
    let last_ok = Arc::new(AtomicBool::new(false));
    let last_error = Arc::new(std::sync::Mutex::new(None));
    let handle = SiemHandle {
        tx,
        drops: Arc::clone(&drops),
        last_ok: Arc::clone(&last_ok),
        enabled,
        config_error: None,
        last_error: Arc::clone(&last_error),
        hmac_secret: cfg
            .webhook_hmac_secret
            .as_ref()
            .map(|secret| Arc::new(Zeroizing::new(secret.clone()))),
    };
    if enabled {
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                let outcome = tokio::time::timeout(SEND_TIMEOUT, deliver(&cfg, &event)).await;
                match outcome {
                    Ok(Ok(())) => {
                        last_ok.store(true, Ordering::SeqCst);
                        if let Ok(mut guard) = last_error.lock() {
                            *guard = None;
                        }
                    }
                    Ok(Err(err)) => {
                        last_ok.store(false, Ordering::SeqCst);
                        drops.fetch_add(1, Ordering::SeqCst);
                        if let Ok(mut guard) = last_error.lock() {
                            *guard = Some(sanitize_siem_error(
                                &err.to_string(),
                                cfg.webhook_hmac_secret.as_deref(),
                            ));
                        }
                    }
                    Err(_) => {
                        last_ok.store(false, Ordering::SeqCst);
                        drops.fetch_add(1, Ordering::SeqCst);
                        if let Ok(mut guard) = last_error.lock() {
                            *guard = Some("SIEM delivery timed out".into());
                        }
                    }
                }
            }
        });
    }
    handle
}

async fn deliver(cfg: &SiemConfig, event: &Value) -> Result<()> {
    if let Some(url) = &cfg.webhook_url {
        post_webhook(url, event, cfg.webhook_hmac_secret.as_deref()).await?;
    }
    if let Some(addr) = &cfg.syslog_udp {
        send_syslog_udp(addr, event).await?;
    }
    if let Some(path) = &cfg.syslog_unix {
        send_syslog_unix(path, event).await?;
    }
    if event.get("event").and_then(Value::as_str) == Some("checkpoint") {
        if let Some(path) = &cfg.checkpoint_file {
            append_checkpoint_file(path, event).await?;
        }
    }
    Ok(())
}

async fn append_checkpoint_file(path: &str, event: &Value) -> Result<()> {
    let mut line = serde_json::to_string(event)?;
    line.push('\n');
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await?;
    file.write_all(line.as_bytes()).await?;
    file.flush().await?;
    Ok(())
}

async fn post_webhook(url: &str, event: &Value, secret: Option<&str>) -> Result<()> {
    let parsed = parse_http_url(url)?;
    if parsed.scheme == "http" && !allow_http_webhook(&parsed.host) {
        return Err(BsvError::msg(
            "plain http webhooks are allowed only on loopback; use https",
        ));
    }
    let body = serde_json::to_vec(event)?;
    let ts = now_ts().to_string();
    let event_id = event.get("event_id").and_then(Value::as_str).unwrap_or("-");
    let mut request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-BSV-Timestamp: {}\r\nX-BSV-Event-Id: {}\r\nConnection: close\r\n",
        parsed.path,
        parsed.host_header,
        body.len(),
        ts,
        event_id
    );
    if let Some(secret) = secret {
        let mut mac_input = ts.as_bytes().to_vec();
        mac_input.push(b'.');
        mac_input.extend_from_slice(&body);
        request.push_str(&format!(
            "X-BSV-Signature: {}\r\n",
            hex::encode(hmac_sha256(secret.as_bytes(), &mac_input))
        ));
    }
    request.push_str("\r\n");
    let mut stream = TcpStream::connect((parsed.host.as_str(), parsed.port)).await?;
    if parsed.scheme == "https" {
        crate::ca::install_crypto_provider();
        let connector = TlsConnector::from(crate::ca::client_config()?);
        let server_name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
            .map_err(|_| BsvError::msg("invalid webhook host"))?;
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|error| BsvError::msg(format!("webhook tls: {error}")))?;
        tls.write_all(request.as_bytes()).await?;
        tls.write_all(&body).await?;
        read_webhook_http_status(&mut tls).await?;
    } else {
        stream.write_all(request.as_bytes()).await?;
        stream.write_all(&body).await?;
        read_webhook_http_status(&mut stream).await?;
    }
    Ok(())
}

const MAX_WEBHOOK_STATUS_LINE: usize = 1024;
const WEBHOOK_STATUS_READ_TIMEOUT: Duration = Duration::from_secs(2);

async fn read_webhook_http_status<S>(stream: &mut S) -> Result<()>
where
    S: AsyncReadExt + Unpin,
{
    let deadline = tokio::time::Instant::now() + WEBHOOK_STATUS_READ_TIMEOUT;
    let mut buf = Vec::with_capacity(128);
    let mut chunk = [0u8; 256];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(BsvError::msg("webhook status line read timed out"));
        }
        let remaining = deadline - now;
        let n = tokio::time::timeout(remaining, stream.read(&mut chunk))
            .await
            .map_err(|_| BsvError::msg("webhook status line read timed out"))??;
        if n == 0 {
            if buf.is_empty() {
                return Err(BsvError::msg(
                    "webhook closed connection without HTTP status",
                ));
            }
            return Err(BsvError::msg(
                "webhook closed connection before complete HTTP status line",
            ));
        }
        let take = n.min((MAX_WEBHOOK_STATUS_LINE + 2).saturating_sub(buf.len()));
        buf.extend_from_slice(&chunk[..take]);
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            if pos > MAX_WEBHOOK_STATUS_LINE {
                return Err(BsvError::msg("webhook HTTP status line exceeded limit"));
            }
            return parse_webhook_http_status_line(&buf[..pos]);
        }
        if buf.len() > MAX_WEBHOOK_STATUS_LINE {
            return Err(BsvError::msg("webhook HTTP status line exceeded limit"));
        }
    }
}

fn parse_webhook_http_status_line(line_bytes: &[u8]) -> Result<()> {
    if line_bytes.is_empty() {
        return Err(BsvError::msg("webhook returned empty HTTP status line"));
    }
    let line = std::str::from_utf8(line_bytes)
        .map_err(|_| BsvError::msg("webhook returned non-UTF-8 HTTP status line"))?;
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err(BsvError::msg("webhook returned malformed HTTP status line"));
    }
    let code: u16 = code_str
        .parse()
        .map_err(|_| BsvError::msg("webhook returned invalid HTTP status code"))?;
    if !(200..=299).contains(&code) {
        return Err(BsvError::msg(format!("webhook returned HTTP {code}")));
    }
    Ok(())
}

async fn send_syslog_udp(addr: &str, event: &Value) -> Result<()> {
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(rfc5424(event).as_bytes(), addr).await?;
    Ok(())
}

async fn send_syslog_unix(path: &str, event: &Value) -> Result<()> {
    let sock = UnixDatagram::unbound()?;
    sock.send_to(rfc5424(event).as_bytes(), PathBuf::from(path))
        .await?;
    Ok(())
}

fn rfc5424(event: &Value) -> String {
    format!(
        "<134>1 {} bsv buttersauce-vaultd - {} - {}",
        now_ts(),
        event
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or("event"),
        event
    )
}

struct HttpUrl {
    scheme: String,
    host: String,
    host_header: String,
    port: u16,
    path: String,
}

fn parse_http_url(url: &str) -> Result<HttpUrl> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| BsvError::msg("webhook url must include a scheme"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(BsvError::msg("webhook url must be http or https"));
    }
    let (hostport, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path = format!("/{path}");
    let (host, port) = if let Some((host, port)) = hostport.rsplit_once(':') {
        (
            host.to_string(),
            port.parse()
                .map_err(|_| BsvError::msg("invalid webhook port"))?,
        )
    } else if scheme == "https" {
        (hostport.to_string(), 443)
    } else {
        (hostport.to_string(), 80)
    };
    Ok(HttpUrl {
        scheme,
        host: host.clone(),
        host_header: hostport.to_string(),
        port,
        path,
    })
}

fn allow_http_webhook(host: &str) -> bool {
    (cfg!(any(test, feature = "test-hooks"))
        && matches!(std::env::var("BSV_ALLOW_TEST_WEBHOOK").as_deref(), Ok("1")))
        || host == "127.0.0.1"
        || host == "localhost"
        || host == "::1"
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = Sha256::digest(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for idx in 0..BLOCK {
        ipad[idx] ^= key_block[idx];
        opad[idx] ^= key_block[idx];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sink_secret_is_removed_from_nested_string_values() {
        let mut handle = SiemHandle::disabled();
        handle.hmac_secret = Some(Arc::new(Zeroizing::new("sink-canary".into())));
        let result =
            handle.redact_secret(&json!({"path": "/sink-canary", "nested": ["sink-canary"]}));
        assert!(!result.to_string().contains("sink-canary"));
        assert!(result.to_string().contains("[BSV-REDACTED]"));
    }

    #[tokio::test]
    async fn malformed_siem_config_surfaces_config_error_without_leaking_secret() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Absent file -> clean disabled, zero config_error
        let absent = start_from_path(&dir.path().join("missing-siem.toml"));
        let absent_status = absent.status_json();
        assert_eq!(absent_status["enabled"], false);
        assert!(absent_status["config_error"].is_null(), "{absent_status}");

        // 2. Valid config -> enabled, zero config_error
        let valid_path = dir.path().join("valid-siem.toml");
        std::fs::write(
            &valid_path,
            "checkpoint_file = \"/tmp/unused.jsonl\"\nwebhook_hmac_secret = \"valid-secret-123\"\n",
        )
        .expect("write valid");
        let valid = start_from_path(&valid_path);
        let valid_status = valid.status_json();
        assert_eq!(valid_status["enabled"], true);
        assert!(valid_status["config_error"].is_null(), "{valid_status}");

        // 3. Malformed config with secret -> loud config_error, zero leaked secret bytes
        let bad_path = dir.path().join("bad-siem.toml");
        std::fs::write(
            &bad_path,
            "webhook_hmac_secret = \"super-secret-siem-canary-99\"\nwebhook_url = [broken\n",
        )
        .expect("write malformed");
        let bad = start_from_path(&bad_path);
        let bad_status = bad.status_json();
        assert_eq!(bad_status["enabled"], false);
        let err_msg = bad_status["config_error"]
            .as_str()
            .expect("malformed siem.toml must surface config_error");
        assert!(err_msg.contains("siem.toml"), "{err_msg}");
        assert!(
            !bad_status
                .to_string()
                .contains("super-secret-siem-canary-99"),
            "config_error must never leak sink secret: {bad_status}"
        );
    }

    async fn run_webhook_case(chunks: Vec<(u64, Vec<u8>)>) -> Value {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req = [0u8; 2048];
                let _ = sock.read(&mut req).await;
                for (delay_ms, bytes) in chunks {
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    if sock.write_all(&bytes).await.is_err() {
                        break;
                    }
                    let _ = sock.flush().await;
                }
            }
        });
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("siem-case.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "webhook_url = \"http://{addr}/hook\"\nwebhook_hmac_secret = \"siem-case-secret\"\n"
            ),
        )
        .expect("write config");
        let handle = start_from_path(&cfg_path);
        handle.emit("tripwire", &json!({ "profile": "github" }));
        let _ = server.await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let status = handle.status_json();
            if status["last_delivery_ok"] == true || status["drop_count"].as_u64().unwrap_or(0) >= 1
            {
                assert!(
                    !status.to_string().contains("siem-case-secret"),
                    "SIEM status must never leak webhook secret: {status}"
                );
                return status;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for webhook delivery outcome, status={status}"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    #[tokio::test]
    async fn webhook_status_line_framing_handles_fragments_status_codes_eof_and_oversized() {
        // 1. Fragmented 200 OK split across two TCP writes with a short delay -> success
        let frag_ok = run_webhook_case(vec![
            (0, b"HTTP/1.".to_vec()),
            (25, b"1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
        ])
        .await;
        assert_eq!(frag_ok["last_delivery_ok"], true, "{frag_ok}");
        assert_eq!(frag_ok["drop_count"], 0, "{frag_ok}");
        assert!(frag_ok["last_error"].is_null(), "{frag_ok}");

        // 2. 204 No Content -> success
        let ok_204 = run_webhook_case(vec![(0, b"HTTP/1.1 204 No Content\r\n\r\n".to_vec())]).await;
        assert_eq!(ok_204["last_delivery_ok"], true, "{ok_204}");
        assert_eq!(ok_204["drop_count"], 0, "{ok_204}");

        // 3. 401 Unauthorized -> failure
        let err_401 = run_webhook_case(vec![(
            0,
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )])
        .await;
        assert_eq!(err_401["last_delivery_ok"], false, "{err_401}");
        assert_eq!(err_401["drop_count"], 1, "{err_401}");
        assert!(
            err_401["last_error"]
                .as_str()
                .unwrap_or("")
                .contains("HTTP 401"),
            "{err_401}"
        );

        // 4. 500 Internal Server Error -> failure
        let err_500 = run_webhook_case(vec![(
            0,
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )])
        .await;
        assert_eq!(err_500["last_delivery_ok"], false, "{err_500}");
        assert_eq!(err_500["drop_count"], 1, "{err_500}");
        assert!(
            err_500["last_error"]
                .as_str()
                .unwrap_or("")
                .contains("HTTP 500"),
            "{err_500}"
        );

        // 5a. Premature EOF (empty close) -> failure
        let eof_empty = run_webhook_case(vec![]).await;
        assert_eq!(eof_empty["last_delivery_ok"], false, "{eof_empty}");
        assert_eq!(eof_empty["drop_count"], 1, "{eof_empty}");
        assert!(
            eof_empty["last_error"]
                .as_str()
                .unwrap_or("")
                .contains("without HTTP status"),
            "{eof_empty}"
        );

        // 5b. Premature EOF (partial status line without CRLF) -> failure
        let eof_partial = run_webhook_case(vec![(0, b"HTTP/1.1 200".to_vec())]).await;
        assert_eq!(eof_partial["last_delivery_ok"], false, "{eof_partial}");
        assert_eq!(eof_partial["drop_count"], 1, "{eof_partial}");
        assert!(
            eof_partial["last_error"]
                .as_str()
                .unwrap_or("")
                .contains("before complete HTTP status line"),
            "{eof_partial}"
        );

        // 6. Oversized garbage (> 1024 bytes without CRLF) -> failure
        let oversized = run_webhook_case(vec![(0, vec![b'X'; 2048])]).await;
        assert_eq!(oversized["last_delivery_ok"], false, "{oversized}");
        assert_eq!(oversized["drop_count"], 1, "{oversized}");
        assert!(
            oversized["last_error"]
                .as_str()
                .unwrap_or("")
                .contains("exceeded limit"),
            "{oversized}"
        );
    }
}

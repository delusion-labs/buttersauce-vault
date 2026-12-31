use serde::Serialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

pub const MAX_FRAME: usize = 1024 * 1024;
const REQUEST_ID: &str = "desktop";
const SIGNATURE_PREFIX: &str = "bsvs1.";
const APPROVAL_REQUIRED: &str = "APPROVAL_REQUIRED";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Key derivation and full-ledger walks can take longer than a status poll.
const SLOW_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Serialize)]
struct Request<'a, T> {
    v: u32,
    id: &'a str,
    op: &'a str,
    body: &'a T,
}

/// The `approval` object attached to a retried gated request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalProof {
    pub challenge_id: String,
    pub key_id: String,
    pub signature: String,
}

#[derive(Debug)]
pub enum CallError {
    /// The daemon issued a challenge that must be signed first.
    ApprovalRequired(Box<Value>),
    Failed(String),
}

impl From<CallError> for String {
    fn from(error: CallError) -> Self {
        match error {
            CallError::ApprovalRequired(_) => {
                "APPROVAL_REQUIRED: this action needs a signed approval from a paired approver"
                    .into()
            }
            CallError::Failed(message) => message,
        }
    }
}

impl From<String> for CallError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

impl From<&str> for CallError {
    fn from(message: &str) -> Self {
        Self::Failed(message.into())
    }
}

/// Parse `bsvs1.<challenge_id>.<key_id>.<signature>` exactly as
/// `bsv_core::signer::decode_signature` does.
pub fn decode_signature(text: &str) -> Result<ApprovalProof, String> {
    let invalid = || {
        "Not a valid approval signature. Paste the full bsvs1.<challenge_id>.<key_id>.<signature> line printed by bsv-approver."
            .to_owned()
    };
    let body = text
        .trim()
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or_else(invalid)?;
    let parts: Vec<&str> = body.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|part| {
            part.is_empty() || part.len() > 128 || !part.bytes().all(|b| b.is_ascii_hexdigit())
        })
    {
        return Err(invalid());
    }
    Ok(ApprovalProof {
        challenge_id: parts[0].into(),
        key_id: parts[1].into(),
        signature: parts[2].into(),
    })
}

pub fn call<T: Serialize>(socket: &Path, op: &str, body: &T) -> Result<Value, String> {
    exchange(socket, op, body, DEFAULT_TIMEOUT).map_err(String::from)
}

/// Like [`call`], for operations that may walk the whole audit ledger.
pub fn call_slow<T: Serialize>(socket: &Path, op: &str, body: &T) -> Result<Value, String> {
    exchange(socket, op, body, SLOW_TIMEOUT).map_err(String::from)
}

fn exchange<T: Serialize>(
    socket: &Path,
    op: &str,
    body: &T,
    timeout: Duration,
) -> Result<Value, CallError> {
    let mut stream = connect(socket, timeout)?;
    send(&mut stream, op, body)?;
    receive(&mut stream)
}

pub fn unlock(socket: &Path, passphrase: String) -> Result<Value, String> {
    #[derive(Serialize)]
    struct Unlock<'a> {
        passphrase: &'a str,
    }

    let passphrase = Zeroizing::new(passphrase);
    let mut stream = connect(socket, SLOW_TIMEOUT)?;
    let result = send(
        &mut stream,
        "Unlock",
        &Unlock {
            passphrase: passphrase.as_str(),
        },
    );
    drop(passphrase);
    result?;
    receive(&mut stream).map_err(String::from)
}

pub fn import(
    socket: &Path,
    name: &str,
    kind: &str,
    value: &str,
    vault_passphrase: Option<&str>,
    approval: Option<&ApprovalProof>,
) -> Result<Value, CallError> {
    #[derive(Serialize)]
    struct Item<'a> {
        name: &'a str,
        kind: &'a str,
        value: &'a str,
    }
    #[derive(Serialize)]
    struct Import<'a> {
        items: [Item<'a>; 1],
        #[serde(skip_serializing_if = "Option::is_none")]
        vault_passphrase: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        approval: Option<&'a ApprovalProof>,
    }
    exchange(
        socket,
        "Import",
        &Import {
            items: [Item { name, kind, value }],
            vault_passphrase,
            approval,
        },
        SLOW_TIMEOUT,
    )
}

pub fn remove_secret(
    socket: &Path,
    name: &str,
    vault_passphrase: &str,
    approval: Option<&ApprovalProof>,
) -> Result<Value, CallError> {
    #[derive(Serialize)]
    struct Rm<'a> {
        name: &'a str,
        vault_passphrase: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        approval: Option<&'a ApprovalProof>,
    }
    exchange(
        socket,
        "Rm",
        &Rm {
            name,
            vault_passphrase,
            approval,
        },
        SLOW_TIMEOUT,
    )
}

pub fn export_backup(
    socket: &Path,
    vault_passphrase: &str,
    export_passphrase: &str,
    approval: Option<&ApprovalProof>,
) -> Result<Value, CallError> {
    #[derive(Serialize)]
    struct Backup<'a> {
        vault_passphrase: &'a str,
        export_passphrase: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        approval: Option<&'a ApprovalProof>,
    }
    exchange(
        socket,
        "VaultExport",
        &Backup {
            vault_passphrase,
            export_passphrase,
            approval,
        },
        SLOW_TIMEOUT,
    )
}

pub fn restore_backup(
    socket: &Path,
    vault_passphrase: &str,
    export_passphrase: &str,
    backup: &Value,
    overwrite: bool,
    approval: Option<&ApprovalProof>,
) -> Result<Value, CallError> {
    #[derive(Serialize)]
    struct Restore<'a> {
        vault_passphrase: &'a str,
        export_passphrase: &'a str,
        backup: &'a Value,
        overwrite: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        approval: Option<&'a ApprovalProof>,
    }
    exchange(
        socket,
        "VaultRestore",
        &Restore {
            vault_passphrase,
            export_passphrase,
            backup,
            overwrite,
            approval,
        },
        SLOW_TIMEOUT,
    )
}

/// Decide a queued approval. An allow needs either a `bsvs1.…` string or a
/// raw key ID and hex signature.
pub fn decide_approval(
    socket: &Path,
    id: &str,
    approved: bool,
    signed: Option<&str>,
    key_id: Option<&str>,
    signature: Option<&str>,
) -> Result<Value, String> {
    if !approved {
        return call(
            socket,
            "ApprovalDecide",
            &serde_json::json!({ "id": id, "approved": false }),
        );
    }
    let given = |value: Option<&str>| {
        value
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let (key_id, signature) = if let Some(signed) = given(signed) {
        let proof = decode_signature(&signed)?;
        // The daemon burns a queued request on any failed attempt, so catch a
        // signature meant for another request before submitting it.
        let listed = call(socket, "ApprovalList", &serde_json::json!({}))?;
        let entry = listed
            .get("approvals")
            .and_then(Value::as_array)
            .ok_or("Invalid daemon response")?
            .iter()
            .find(|entry| entry.get("id").and_then(Value::as_str) == Some(id))
            .ok_or("This approval request is no longer pending")?;
        if entry.get("challenge_id").and_then(Value::as_str) != Some(proof.challenge_id.as_str()) {
            return Err("That signature is for a different approval request".into());
        }
        (proof.key_id, proof.signature)
    } else {
        let (Some(key_id), Some(signature)) = (given(key_id), given(signature)) else {
            return Err(
                "A signed Ed25519 approval from bsv-approver is required (same-UID self-approval is disabled)"
                    .into(),
            );
        };
        (key_id, signature)
    };
    call(
        socket,
        "ApprovalDecide",
        &serde_json::json!({
            "id": id,
            "approved": true,
            "key_id": key_id,
            "signature": signature,
        }),
    )
}

fn connect(socket: &Path, timeout: Duration) -> Result<UnixStream, String> {
    let stream = UnixStream::connect(socket).map_err(|_| "Cannot connect to vault daemon")?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| "Cannot configure daemon connection")?;
    stream
        .set_write_timeout(Some(DEFAULT_TIMEOUT))
        .map_err(|_| "Cannot configure daemon connection")?;
    Ok(stream)
}

struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn send<T: Serialize>(stream: &mut UnixStream, op: &str, body: &T) -> Result<(), String> {
    let request = Request {
        v: 1,
        id: REQUEST_ID,
        op,
        body,
    };
    // Size the buffer up front so no reallocation leaves secret bytes behind.
    let mut size = Counter(0);
    serde_json::to_writer(&mut size, &request).map_err(|_| "Cannot encode daemon request")?;
    if size.0 == 0 || size.0 > MAX_FRAME {
        return Err("Daemon request is too large".into());
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(size.0));
    serde_json::to_writer(&mut *payload, &request).map_err(|_| "Cannot encode daemon request")?;
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(&payload))
        .map_err(|_| "Cannot send daemon request")?;
    Ok(())
}

/// Render a daemon error as `CODE: message`, the same form the CLI prints.
fn error_message(code: Option<&str>, message: Option<&str>) -> String {
    let code = code.map(str::trim).filter(|c| !c.is_empty());
    let message = message.map(str::trim).filter(|m| !m.is_empty());
    match (code, message) {
        (Some(code), Some(message)) => {
            let prefix = format!("{code}: ");
            let message = message.strip_prefix(prefix.as_str()).unwrap_or(message);
            format!("{prefix}{message}")
        }
        (Some(text), None) | (None, Some(text)) => text.to_owned(),
        (None, None) => "Daemon rejected the request".into(),
    }
}

fn receive(stream: &mut UnixStream) -> Result<Value, CallError> {
    let mut length = [0; 4];
    stream
        .read_exact(&mut length)
        .map_err(|_| "Cannot read daemon response")?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err("Invalid daemon response length".into());
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    stream
        .read_exact(&mut bytes)
        .map_err(|_| "Cannot read daemon response")?;
    let mut response: Value =
        serde_json::from_slice(&bytes).map_err(|_| "Invalid daemon response")?;
    let code = response.pointer("/error/code").and_then(Value::as_str);
    let id = response.get("id").and_then(Value::as_str);
    // Peer refusals are sent before the request is read.
    let peer_refused = id == Some("peer") && code == Some("DENIED_PEER");
    if response.get("v").and_then(Value::as_u64) != Some(1)
        || (id != Some(REQUEST_ID) && !peer_refused)
    {
        return Err("Invalid daemon response".into());
    }
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        if code == Some(APPROVAL_REQUIRED) {
            return Err(match response.get_mut("body").map(Value::take) {
                Some(body) if body.is_object() => CallError::ApprovalRequired(Box::new(body)),
                _ => "Daemon asked for approval without a challenge".into(),
            });
        }
        let message = response.pointer("/error/message").and_then(Value::as_str);
        return Err(error_message(code, message).into());
    }
    response
        .get_mut("body")
        .map(Value::take)
        .ok_or_else(|| "Invalid daemon response".into())
}

/// Scripted daemon used by unit tests across the crate.
#[cfg(test)]
pub mod mock {
    use serde_json::{json, Value};
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    pub enum Reply {
        Ok(Value),
        Err(&'static str, &'static str),
        Approval(Value),
    }

    pub struct MockDaemon {
        pub socket: PathBuf,
        requests: Arc<Mutex<Vec<Value>>>,
        stop: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
        _dir: tempfile::TempDir,
    }

    fn read_frame(stream: &mut UnixStream) -> Option<Value> {
        let mut size = [0; 4];
        stream.read_exact(&mut size).ok()?;
        let mut bytes = vec![0; u32::from_be_bytes(size) as usize];
        stream.read_exact(&mut bytes).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    impl MockDaemon {
        pub fn start(handler: impl Fn(&Value) -> Reply + Send + 'static) -> Self {
            let dir = tempfile::tempdir().expect("temporary directory");
            let socket = dir.path().join("vaultd.sock");
            let listener = UnixListener::bind(&socket).expect("listener");
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let (log, stopped) = (Arc::clone(&requests), Arc::clone(&stop));
            let worker = thread::spawn(move || {
                for stream in listener.incoming() {
                    if stopped.load(Ordering::SeqCst) {
                        break;
                    }
                    let mut stream = stream.expect("accept");
                    let Some(request) = read_frame(&mut stream) else {
                        continue;
                    };
                    let id = request["id"].clone();
                    let response = match handler(&request) {
                        Reply::Ok(body) => json!({"v": 1, "id": id, "ok": true, "body": body}),
                        Reply::Err(code, message) => json!({"v": 1, "id": id, "ok": false,
                            "error": {"code": code, "message": message}}),
                        Reply::Approval(body) => json!({"v": 1, "id": id, "ok": false,
                            "error": {"code": "APPROVAL_REQUIRED",
                                "message": "this action needs a signed approval from a paired approver"},
                            "body": body}),
                    };
                    log.lock().expect("log").push(request);
                    let bytes = response.to_string().into_bytes();
                    let _ = stream.write_all(&(bytes.len() as u32).to_be_bytes());
                    let _ = stream.write_all(&bytes);
                }
            });
            Self {
                socket,
                requests,
                stop,
                worker: Some(worker),
                _dir: dir,
            }
        }

        pub fn requests(&self) -> Vec<Value> {
            self.requests.lock().expect("log").clone()
        }
    }

    impl Drop for MockDaemon {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = UnixStream::connect(&self.socket);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::{MockDaemon, Reply};
    use super::*;
    use serde_json::json;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn framed_request_and_response_use_expected_protocol() {
        let daemon = MockDaemon::start(|_| Reply::Ok(json!({"unlocked": true})));
        let response = unlock(&daemon.socket, "test-canary".to_owned()).expect("call");
        assert_eq!(response["unlocked"], true);
        assert!(!response.to_string().contains("test-canary"));
        let req = &daemon.requests()[0];
        assert_eq!(req["v"], 1);
        assert_eq!(req["id"], REQUEST_ID);
        assert_eq!(req["op"], "Unlock");
        assert_eq!(req["body"]["passphrase"], "test-canary");
    }

    #[test]
    fn export_backup_sends_vault_passphrase_and_export_passphrase() {
        let daemon = MockDaemon::start(|_| Reply::Ok(json!({"backup": "ok"})));
        let proof = decode_signature("bsvs1.aa.bb.cc").expect("proof");
        let response = export_backup(
            &daemon.socket,
            "current-vault-pass",
            "backup-file-pass",
            Some(&proof),
        )
        .expect("export backup");
        assert_eq!(response["backup"], "ok");
        let req = &daemon.requests()[0];
        assert_eq!(req["op"], "VaultExport");
        assert_eq!(
            req["body"],
            json!({
                "vault_passphrase": "current-vault-pass",
                "export_passphrase": "backup-file-pass",
                "approval": {"challenge_id": "aa", "key_id": "bb", "signature": "cc"}
            })
        );
    }

    #[test]
    fn approval_required_keeps_the_challenge_body() {
        let daemon = MockDaemon::start(|_| Reply::Approval(json!({"challenge_id": "ab"})));
        match remove_secret(&daemon.socket, "example", "pass", None) {
            Err(CallError::ApprovalRequired(body)) => assert_eq!(body["challenge_id"], "ab"),
            other => panic!("expected an approval challenge, got {other:?}"),
        }
        let error = call(&daemon.socket, "Rm", &json!({})).expect_err("plain call");
        assert!(error.starts_with("APPROVAL_REQUIRED: "), "{error}");
    }

    #[test]
    fn daemon_errors_keep_their_code_and_message() {
        for (code, message) in [
            ("INVALID", "credential is too short (minimum 12 characters)"),
            (
                "WEAK_PASSPHRASE",
                "passphrase must be at least 12 characters",
            ),
            (
                "RATE_LIMITED",
                "too many failed passphrase attempts; retry in 30s",
            ),
            ("BAD_PASSPHRASE", "Wrong passphrase or corrupt data"),
            ("NOT_FOUND", "secret not found"),
            ("AUDIT_INVALID", "Audit ledger failed verification"),
        ] {
            let daemon = MockDaemon::start(move |_| Reply::Err(code, message));
            assert_eq!(
                call(&daemon.socket, "Ping", &json!({})).expect_err("error"),
                format!("{code}: {message}")
            );
        }
        assert_eq!(
            error_message(Some("BUSY"), Some("BUSY: too many")),
            "BUSY: too many"
        );
        assert_eq!(error_message(None, None), "Daemon rejected the request");
    }

    #[test]
    fn decode_signature_matches_the_signer_format() {
        let proof = decode_signature("  bsvs1.0a1b.cd.EF01\n").expect("decode");
        assert_eq!(proof.challenge_id, "0a1b");
        assert_eq!(proof.key_id, "cd");
        assert_eq!(proof.signature, "EF01");
        let long = format!("bsvs1.aa.bb.{}", "c".repeat(129));
        for bad in [
            "",
            "bsvs1.zz.1.2",
            "bsvs1.aa.bb",
            "bsvs1.aa.bb.cc.dd",
            "bsvs1..bb.cc",
            "bsvc1.aa.bb.cc",
            "bsvs1.aa. bb.cc",
            long.as_str(),
        ] {
            assert!(decode_signature(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn decide_approval_refuses_unsigned_allow_before_connecting() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("missing.sock");
        let err = decide_approval(&path, "req-1", true, None, None, None)
            .expect_err("unsigned allow must fail client-side");
        assert!(err.contains("Ed25519"), "unexpected error message: {err}");
        let err = decide_approval(&path, "req-1", true, Some("nope"), None, None)
            .expect_err("malformed allow must fail client-side");
        assert!(err.contains("bsvs1."), "unexpected error message: {err}");
    }

    #[test]
    fn decide_approval_accepts_bsvs1_and_raw_signatures() {
        let daemon = MockDaemon::start(|req| match req["op"].as_str() {
            Some("ApprovalList") => {
                Reply::Ok(json!({"approvals": [{"id": "req-1", "challenge_id": "aa"}]}))
            }
            _ => Reply::Ok(json!({"decided": true})),
        });
        let socket = &daemon.socket;
        let err = decide_approval(socket, "req-1", true, Some("bsvs1.dd.bb.cc"), None, None)
            .expect_err("mismatched challenge");
        assert!(err.contains("different approval request"), "{err}");
        assert!(daemon
            .requests()
            .iter()
            .all(|req| req["op"] == "ApprovalList"));

        decide_approval(socket, "req-1", true, Some("bsvs1.aa.bb.cc"), None, None)
            .expect("bsvs1 allow");
        decide_approval(socket, "req-1", true, None, Some("bb"), Some("cc")).expect("raw allow");
        let decided: Vec<Value> = daemon
            .requests()
            .into_iter()
            .filter(|req| req["op"] == "ApprovalDecide")
            .map(|req| req["body"].clone())
            .collect();
        let expected = json!({"id": "req-1", "approved": true, "key_id": "bb", "signature": "cc"});
        assert_eq!(decided, vec![expected.clone(), expected]);
    }

    #[test]
    fn rejects_invalid_response_length() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("vaultd.sock");
        let listener = UnixListener::bind(&path).expect("listener");
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut size = [0; 4];
            stream.read_exact(&mut size).expect("frame length");
            let mut bytes = vec![0; u32::from_be_bytes(size) as usize];
            stream.read_exact(&mut bytes).expect("frame body");
            stream.write_all(&0u32.to_be_bytes()).expect("response");
        });
        assert_eq!(
            call(&path, "Ping", &serde_json::json!({})).expect_err("invalid length"),
            "Invalid daemon response length"
        );
        worker.join().expect("worker");
    }
}

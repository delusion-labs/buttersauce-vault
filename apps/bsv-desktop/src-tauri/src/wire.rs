use serde::Serialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_FRAME: usize = 1024 * 1024;
const REQUEST_ID: &str = "desktop";

#[derive(Serialize)]
struct Request<'a, T> {
    v: u32,
    id: &'a str,
    op: &'a str,
    body: &'a T,
}

pub fn call<T: Serialize>(socket: &Path, op: &str, body: &T) -> Result<Value, String> {
    let mut stream = connect(socket)?;
    send(&mut stream, op, body)?;
    receive(&mut stream)
}

pub fn unlock(socket: &Path, passphrase: String) -> Result<Value, String> {
    #[derive(Serialize)]
    struct Unlock<'a> {
        passphrase: &'a str,
    }

    let passphrase = Zeroizing::new(passphrase);
    let mut stream = connect(socket)?;
    let result = send(
        &mut stream,
        "Unlock",
        &Unlock {
            passphrase: passphrase.as_str(),
        },
    );
    drop(passphrase);
    result?;
    receive(&mut stream)
}

pub fn import(socket: &Path, name: String, kind: String, value: String) -> Result<Value, String> {
    #[derive(Serialize)]
    struct Item<'a> {
        name: &'a str,
        kind: &'a str,
        value: &'a str,
    }
    #[derive(Serialize)]
    struct Import<'a> {
        items: [Item<'a>; 1],
    }
    let value = Zeroizing::new(value);
    let mut stream = connect(socket)?;
    let result = send(
        &mut stream,
        "Import",
        &Import {
            items: [Item {
                name: &name,
                kind: &kind,
                value: value.as_str(),
            }],
        },
    );
    drop(value);
    result?;
    receive(&mut stream)
}

pub fn export_backup(
    socket: &Path,
    vault_passphrase: Zeroizing<String>,
    export_passphrase: Zeroizing<String>,
    approval_grant: Option<String>,
) -> Result<Value, String> {
    #[derive(Serialize)]
    struct Backup<'a> {
        vault_passphrase: &'a str,
        export_passphrase: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        approval_grant: Option<&'a str>,
    }
    let grant = approval_grant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut stream = connect(socket)?;
    let result = send(
        &mut stream,
        "VaultExport",
        &Backup {
            vault_passphrase: vault_passphrase.as_str(),
            export_passphrase: export_passphrase.as_str(),
            approval_grant: grant,
        },
    );
    drop(vault_passphrase);
    drop(export_passphrase);
    result?;
    receive(&mut stream)
}

pub fn decide_approval(
    socket: &Path,
    id: &str,
    approved: bool,
    key_id: Option<&str>,
    signature: Option<&str>,
) -> Result<Value, String> {
    if approved {
        let kid = key_id.map(str::trim).filter(|s| !s.is_empty());
        let sig = signature.map(str::trim).filter(|s| !s.is_empty());
        let (Some(kid), Some(sig)) = (kid, sig) else {
            return Err(
                "Paired-device key_id and Ed25519 signature are required (same-UID self-approval is disabled)"
                    .into(),
            );
        };
        return call(
            socket,
            "ApprovalDecide",
            &serde_json::json!({
                "id": id,
                "approved": true,
                "key_id": kid,
                "signature": sig,
            }),
        );
    }
    call(
        socket,
        "ApprovalDecide",
        &serde_json::json!({ "id": id, "approved": false }),
    )
}

pub fn backup_challenge(socket: &Path, key_id: Option<&str>) -> Result<Value, String> {
    let mut body = serde_json::json!({
        "action": "vault_export",
        "host": "",
        "repo": "",
        "branch": "",
        "method": "",
        "path_or_ref": "",
        "payload_sha256": "",
        "ttl_s": 60
    });
    if let Some(kid) = key_id.map(str::trim).filter(|s| !s.is_empty()) {
        body["key_id"] = serde_json::json!(kid);
    }
    call(socket, "ApprovalChallenge", &body)
}

pub fn remove_challenge(socket: &Path, name: &str, key_id: Option<&str>) -> Result<Value, String> {
    let mut body = serde_json::json!({
        "action": "rm",
        "host": "",
        "repo": "",
        "branch": "",
        "method": "",
        "path_or_ref": name,
        "payload_sha256": "",
        "ttl_s": 60
    });
    if let Some(kid) = key_id.map(str::trim).filter(|s| !s.is_empty()) {
        body["key_id"] = serde_json::json!(kid);
    }
    call(socket, "ApprovalChallenge", &body)
}

pub fn remove_secret(
    socket: &Path,
    name: String,
    vault_passphrase: Zeroizing<String>,
    approval_grant: Option<String>,
) -> Result<Value, String> {
    #[derive(Serialize)]
    struct RmReq<'a> {
        name: &'a str,
        vault_passphrase: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        approval_grant: Option<&'a str>,
    }
    let grant = approval_grant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut stream = connect(socket)?;
    let result = send(
        &mut stream,
        "Rm",
        &RmReq {
            name: &name,
            vault_passphrase: vault_passphrase.as_str(),
            approval_grant: grant,
        },
    );
    drop(vault_passphrase);
    result?;
    receive(&mut stream)
}

pub fn submit_approval(
    socket: &Path,
    challenge_id: &str,
    key_id: &str,
    signature: &str,
) -> Result<Value, String> {
    let challenge_id = challenge_id.trim();
    let key_id = key_id.trim();
    let signature = signature.trim();
    if challenge_id.is_empty() || key_id.is_empty() || signature.is_empty() {
        return Err("challenge_id, key_id, and signature are required".into());
    }
    call(
        socket,
        "ApprovalSubmit",
        &serde_json::json!({
            "challenge_id": challenge_id,
            "key_id": key_id,
            "signature": signature
        }),
    )
}

fn connect(socket: &Path) -> Result<UnixStream, String> {
    let stream = UnixStream::connect(socket).map_err(|_| "Cannot connect to vault daemon")?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "Cannot configure daemon connection")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "Cannot configure daemon connection")?;
    Ok(stream)
}

fn send<T: Serialize>(stream: &mut UnixStream, op: &str, body: &T) -> Result<(), String> {
    let request = Request {
        v: 1,
        id: REQUEST_ID,
        op,
        body,
    };
    let payload =
        Zeroizing::new(serde_json::to_vec(&request).map_err(|_| "Cannot encode daemon request")?);
    if payload.is_empty() || payload.len() > MAX_FRAME {
        return Err("Daemon request is too large".into());
    }

    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(&payload))
        .map_err(|_| "Cannot send daemon request")?;
    Ok(())
}

fn receive(stream: &mut UnixStream) -> Result<Value, String> {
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
    let response: Value = serde_json::from_slice(&bytes).map_err(|_| "Invalid daemon response")?;
    if response.get("v").and_then(Value::as_u64) != Some(1)
        || response.get("id").and_then(Value::as_str) != Some(REQUEST_ID)
    {
        return Err("Invalid daemon response".into());
    }
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        let code = response.pointer("/error/code").and_then(Value::as_str);
        return Err(match code {
            Some("LOCKED") => "Vault is locked",
            Some("BAD_PASSPHRASE") => "Incorrect passphrase",
            Some("DENIED_PEER") => "Daemon denied access",
            Some("DENIED_POLICY") => response
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("Daemon denied request by policy"),
            Some("AUDIT_SENSITIVE") => {
                "Historical audit data requires review; securely archive and rotate the ledger before signed export"
            }
            _ => "Daemon rejected the request",
        }
        .into());
    }
    response
        .get("body")
        .cloned()
        .ok_or_else(|| "Invalid daemon response".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn framed_request_and_response_use_expected_protocol() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("vaultd.sock");
        let listener = UnixListener::bind(&path).expect("listener");
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut size = [0; 4];
            stream.read_exact(&mut size).expect("frame length");
            let mut bytes = vec![0; u32::from_be_bytes(size) as usize];
            stream.read_exact(&mut bytes).expect("frame body");
            let req: Value = serde_json::from_slice(&bytes).expect("request json");
            assert_eq!(req["v"], 1);
            assert_eq!(req["id"], REQUEST_ID);
            assert_eq!(req["op"], "Unlock");
            assert_eq!(req["body"]["passphrase"], "test-canary");
            let response = br#"{"v":1,"id":"desktop","ok":true,"body":{"unlocked":true}}"#;
            stream
                .write_all(&(response.len() as u32).to_be_bytes())
                .expect("response length");
            stream.write_all(response).expect("response");
        });
        let response = unlock(&path, "test-canary".to_owned()).expect("call");
        assert_eq!(response["unlocked"], true);
        assert!(!response.to_string().contains("test-canary"));
        worker.join().expect("worker");
    }

    #[test]
    fn export_backup_sends_vault_passphrase_and_export_passphrase() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("vaultd.sock");
        let listener = UnixListener::bind(&path).expect("listener");
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut size = [0; 4];
            stream.read_exact(&mut size).expect("frame length");
            let mut bytes = vec![0; u32::from_be_bytes(size) as usize];
            stream.read_exact(&mut bytes).expect("frame body");
            let req: Value = serde_json::from_slice(&bytes).expect("request json");
            assert_eq!(req["op"], "VaultExport");
            assert_eq!(req["body"]["vault_passphrase"], "current-vault-pass");
            assert_eq!(req["body"]["export_passphrase"], "backup-file-pass");
            assert_eq!(req["body"]["approval_grant"], "grant-abc123");
            let response = br#"{"v":1,"id":"desktop","ok":true,"body":{"backup":"ok"}}"#;
            stream
                .write_all(&(response.len() as u32).to_be_bytes())
                .expect("response length");
            stream.write_all(response).expect("response");
        });
        let response = export_backup(
            &path,
            Zeroizing::new("current-vault-pass".to_owned()),
            Zeroizing::new("backup-file-pass".to_owned()),
            Some("grant-abc123".to_owned()),
        )
        .expect("export backup");
        assert_eq!(response["backup"], "ok");
        worker.join().expect("worker");
    }

    #[test]
    fn decide_approval_refuses_unsigned_allow_before_connecting() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("missing.sock");
        let err = decide_approval(&path, "req-1", true, None, None)
            .expect_err("unsigned allow must fail client-side");
        assert!(
            err.contains("Ed25519 signature"),
            "unexpected error message: {err}"
        );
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

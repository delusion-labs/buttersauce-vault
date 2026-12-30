use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify};

use crate::audit::Audit;
use crate::error::Result;
use crate::peer::peer_cred;
use crate::ssh::{encode_ssh_string, signature_blob, LoadedSshKey};

const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH2_AGENTC_EXTENSION: u8 = 27;
const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const MAX_AGENT_FRAME: usize = 256 * 1024;

pub struct AgentState {
    pub keys: Vec<LoadedSshKey>,
    pub owner_uid: u32,
    pub sock: PathBuf,
    pub audit: Arc<Mutex<Audit>>,
    pub shutdown: Arc<Notify>,
    pub live: Arc<AtomicBool>,
}

struct BindState {
    bound: bool,
}

pub async fn serve_agent(listener: UnixListener, state: Arc<AgentState>) -> Result<()> {
    loop {
        if !state.live.load(Ordering::SeqCst) {
            close_agent_socket(&state);
            break;
        }
        tokio::select! {
            _ = state.shutdown.notified() => {
                close_agent_socket(&state);
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if !state.live.load(Ordering::SeqCst) {
                    close_agent_socket(&state);
                    break;
                }
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    if handle_agent_client(stream, state).await.is_err() {
                        tracing::debug!("ssh agent client failed");
                    }
                });
            }
        }
    }
    Ok(())
}

fn close_agent_socket(state: &AgentState) {
    let _ = std::fs::remove_file(&state.sock);
}

async fn handle_agent_client(mut stream: UnixStream, state: Arc<AgentState>) -> Result<()> {
    let cred = peer_cred(&stream)?;
    if cred.uid != state.owner_uid {
        let audit = state.audit.lock().await;
        let _ = audit.append(
            "deny",
            &json!({
                "reason": "DENIED_PEER",
                "socket": "ssh-agent",
                "uid": cred.uid,
                "owner_uid": state.owner_uid
            }),
        );
        return Ok(());
    }
    let mut bind = BindState { bound: false };
    loop {
        if !state.live.load(Ordering::SeqCst) {
            break;
        }
        let payload = match read_agent_frame(&mut stream).await {
            Ok(payload) => payload,
            Err(_) => break,
        };
        if payload.is_empty() {
            break;
        }
        let reply = dispatch_agent(&payload, &state, &mut bind).await?;
        write_agent_frame(&mut stream, &reply).await?;
    }
    Ok(())
}

async fn dispatch_agent(
    payload: &[u8],
    state: &AgentState,
    bind: &mut BindState,
) -> Result<Vec<u8>> {
    match payload[0] {
        SSH2_AGENTC_REQUEST_IDENTITIES => identities_answer(state).await,
        SSH2_AGENTC_SIGN_REQUEST => sign_request(&payload[1..], state, bind).await,
        SSH2_AGENTC_EXTENSION => extension_request(&payload[1..], state, bind).await,
        other => {
            let audit = state.audit.lock().await;
            let _ = audit.append(
                "deny",
                &json!({
                    "reason": "DENIED_POLICY",
                    "socket": "ssh-agent",
                    "op": other,
                    "detail": "unsupported or mutating agent request"
                }),
            );
            Ok(vec![SSH_AGENT_FAILURE])
        }
    }
}

async fn identities_answer(state: &AgentState) -> Result<Vec<u8>> {
    let mut body = vec![SSH2_AGENT_IDENTITIES_ANSWER];
    body.extend_from_slice(&(state.keys.len() as u32).to_be_bytes());
    for key in &state.keys {
        encode_ssh_string(&mut body, &key.public_blob);
        let comment = if key.comment.is_empty() {
            key.label.as_str()
        } else {
            key.comment.as_str()
        };
        encode_ssh_string(&mut body, comment.as_bytes());
    }
    let audit = state.audit.lock().await;
    let _ = audit.append(
        "ssh_identities",
        &json!({ "count": state.keys.len(), "labels": state.keys.iter().map(|k| k.label.clone()).collect::<Vec<_>>() }),
    );
    Ok(body)
}

async fn sign_request(body: &[u8], state: &AgentState, bind: &BindState) -> Result<Vec<u8>> {
    let Some((blob, rest)) = read_ssh_string(body) else {
        return deny_sign(state, "malformed sign request").await;
    };
    let Some((data, _)) = read_ssh_string(rest) else {
        return deny_sign(state, "malformed sign payload").await;
    };
    if !state.live.load(Ordering::SeqCst) {
        return deny_sign(state, "session closed").await;
    }
    // Require OpenSSH session-bind@openssh.com before signing so bare unbound
    // clients on ssh-agent.sock are refused. Note: session-bind only binds to
    // an SSH server host key and session ID; standard SSH_AUTH_SOCK signing
    // still cannot enforce git repository/commit scope or stop a same-UID
    // caller from crafting its own session-bind frame (tracked in R3b/Slice 2).
    if !bind.bound {
        return deny_sign(state, "unbound agent client").await;
    }
    let Some(key) = state.keys.iter().find(|key| key.public_blob == blob) else {
        return deny_sign(state, "out-of-scope key").await;
    };
    let sig = key.sign(&data);
    let blob = signature_blob(&sig);
    let mut reply = vec![SSH2_AGENT_SIGN_RESPONSE];
    encode_ssh_string(&mut reply, &blob);
    let audit = state.audit.lock().await;
    let _ = audit.append(
        "ssh_sign",
        &json!({
            "decision": "allow",
            "label": key.label,
            "fingerprint": key.fingerprint,
            "session_bind": bind.bound
        }),
    );
    Ok(reply)
}

async fn deny_sign(state: &AgentState, reason: &str) -> Result<Vec<u8>> {
    let audit = state.audit.lock().await;
    let _ = audit.append(
        "deny",
        &json!({
            "reason": "DENIED_POLICY",
            "socket": "ssh-agent",
            "detail": reason
        }),
    );
    Ok(vec![SSH_AGENT_FAILURE])
}

async fn extension_request(
    body: &[u8],
    state: &AgentState,
    bind: &mut BindState,
) -> Result<Vec<u8>> {
    let Some((name, rest)) = read_ssh_string(body) else {
        return Ok(vec![SSH_AGENT_FAILURE]);
    };
    if name == b"session-bind@openssh.com" {
        let Some((hostkey, rest)) = read_ssh_string(rest) else {
            return Ok(vec![SSH_AGENT_FAILURE]);
        };
        let Some((session_id, rest)) = read_ssh_string(rest) else {
            return Ok(vec![SSH_AGENT_FAILURE]);
        };
        if hostkey.is_empty() || session_id.is_empty() || rest.is_empty() {
            return Ok(vec![SSH_AGENT_FAILURE]);
        }
        let is_forwarding = rest[0] != 0;
        if is_forwarding {
            let audit = state.audit.lock().await;
            let _ = audit.append(
                "deny",
                &json!({
                    "reason": "DENIED_POLICY",
                    "socket": "ssh-agent",
                    "detail": "forwarded session-bind refused"
                }),
            );
            return Ok(vec![SSH_AGENT_FAILURE]);
        }
        bind.bound = true;
        let audit = state.audit.lock().await;
        let _ = audit.append(
            "ssh_bind",
            &json!({
                "hostkey_len": hostkey.len(),
                "forwarding": false
            }),
        );
        return Ok(vec![SSH_AGENT_SUCCESS]);
    }
    Ok(vec![SSH_AGENT_FAILURE])
}

async fn read_agent_frame(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_FRAME {
        return Err(crate::error::BsvError::msg("invalid agent frame"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

async fn write_agent_frame(stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

fn read_ssh_string(buf: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(buf[..4].try_into().ok()?) as usize;
    if buf.len() < 4 + len {
        return None;
    }
    Some((buf[4..4 + len].to_vec(), &buf[4 + len..]))
}

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify};

use crate::audit::Audit;
use crate::error::{BsvError, Result};
use crate::ipc::{read_frame, write_frame};
use crate::peer::peer_cred;
use crate::ssh::{host_allowed, ip_is_restricted, test_ssh_allowed, HostPort};

pub struct TunnelState {
    pub allow: Vec<HostPort>,
    pub owner_uid: u32,
    pub sock: PathBuf,
    pub audit: Arc<Mutex<Audit>>,
    pub shutdown: Arc<Notify>,
    pub live: Arc<AtomicBool>,
}

pub async fn serve_tunnel(listener: UnixListener, state: Arc<TunnelState>) -> Result<()> {
    loop {
        if !state.live.load(Ordering::SeqCst) {
            close_tunnel_socket(&state);
            break;
        }
        tokio::select! {
            _ = state.shutdown.notified() => {
                close_tunnel_socket(&state);
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if !state.live.load(Ordering::SeqCst) {
                    close_tunnel_socket(&state);
                    break;
                }
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    if handle_tunnel_client(stream, state).await.is_err() {
                        tracing::debug!("ssh tunnel client failed");
                    }
                });
            }
        }
    }
    Ok(())
}

fn close_tunnel_socket(state: &TunnelState) {
    let _ = std::fs::remove_file(&state.sock);
}

async fn handle_tunnel_client(mut stream: UnixStream, state: Arc<TunnelState>) -> Result<()> {
    let cred = peer_cred(&stream)?;
    if cred.uid != state.owner_uid {
        let audit = state.audit.lock().await;
        let _ = audit.append(
            "deny",
            &json!({
                "reason": "DENIED_PEER",
                "socket": "ssh-tunnel",
                "uid": cred.uid,
                "owner_uid": state.owner_uid
            }),
        );
        crate::siem::current().emit(
            "peer_denied",
            &json!({
                "reason": "DENIED_PEER",
                "socket": "ssh-tunnel",
                "uid": cred.uid,
                "owner_uid": state.owner_uid
            }),
        );
        write_frame(&mut stream, &json!({ "ok": false, "error": "DENIED_PEER" })).await?;
        return Ok(());
    }
    let req: Value = read_frame(&mut stream).await?;
    let host = req
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let port = req.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
    if host.is_empty() || port == 0 {
        deny_connect(&state, &host, port, "malformed connect").await?;
        write_frame(
            &mut stream,
            &json!({ "ok": false, "error": "DENIED_POLICY" }),
        )
        .await?;
        return Ok(());
    }
    if !host_allowed(&state.allow, &host, port) {
        deny_connect(&state, &host, port, "host not allowlisted").await?;
        write_frame(
            &mut stream,
            &json!({ "ok": false, "error": "DENIED_POLICY" }),
        )
        .await?;
        return Ok(());
    }
    let addrs = match resolve_host(&host, port).await {
        Ok(addrs) => addrs,
        Err(error) => {
            deny_connect(&state, &host, port, &error.to_string()).await?;
            write_frame(
                &mut stream,
                &json!({ "ok": false, "error": "DENIED_POLICY" }),
            )
            .await?;
            return Ok(());
        }
    };
    if addrs.is_empty() {
        deny_connect(&state, &host, port, "no addresses").await?;
        write_frame(
            &mut stream,
            &json!({ "ok": false, "error": "DENIED_POLICY" }),
        )
        .await?;
        return Ok(());
    }
    if addrs.iter().any(|addr| ip_is_restricted(addr.ip())) && !test_ssh_allowed() {
        deny_connect(&state, &host, port, "restricted address").await?;
        write_frame(
            &mut stream,
            &json!({ "ok": false, "error": "DENIED_POLICY" }),
        )
        .await?;
        return Ok(());
    }
    let addr = addrs[0];
    let mut remote = match TcpStream::connect(addr).await {
        Ok(remote) => remote,
        Err(error) => {
            deny_connect(&state, &host, port, &format!("connect failed: {error}")).await?;
            write_frame(
                &mut stream,
                &json!({ "ok": false, "error": "CONNECT_FAILED" }),
            )
            .await?;
            return Ok(());
        }
    };
    {
        let audit = state.audit.lock().await;
        let _ = audit.append(
            "ssh_connect",
            &json!({ "decision": "allow", "host": host, "port": port }),
        );
    }
    write_frame(&mut stream, &json!({ "ok": true })).await?;
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
    Ok(())
}

async fn deny_connect(state: &TunnelState, host: &str, port: u16, detail: &str) -> Result<()> {
    let audit = state.audit.lock().await;
    let _ = audit.append(
        "deny",
        &json!({
            "reason": "DENIED_POLICY",
            "socket": "ssh-tunnel",
            "host": host,
            "port": port,
            "detail": detail
        }),
    );
    crate::siem::current().emit(
        "deny",
        &json!({
            "reason": "DENIED_POLICY",
            "socket": "ssh-tunnel",
            "host": host,
            "port": port,
            "detail": detail
        }),
    );
    Ok(())
}

async fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let mut addrs = Vec::new();
    let lookup = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| BsvError::msg(format!("resolve {host}:{port}: {error}")))?;
    addrs.extend(lookup);
    if addrs.is_empty() {
        return Err(BsvError::msg(format!(
            "resolve {host}:{port}: no addresses"
        )));
    }
    Ok(addrs)
}

pub async fn relay_stdio(socket: &str, host: &str, port: u16) -> Result<i32> {
    let mut stream = UnixStream::connect(socket).await?;
    write_frame(&mut stream, &json!({ "host": host, "port": port })).await?;
    let resp: Value = read_frame(&mut stream).await?;
    if resp.get("ok").and_then(Value::as_bool) != Some(true) {
        let error = match resp.get("error").and_then(Value::as_str) {
            Some("DENIED_PEER") => "DENIED_PEER",
            Some("DENIED_POLICY") => "DENIED_POLICY",
            Some("CONNECT_FAILED") => "CONNECT_FAILED",
            _ => "unknown tunnel failure",
        };
        eprintln!("bsv ssh-relay: {error}");
        return Ok(1);
    }
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let (mut reader, mut writer) = stream.into_split();
    let up = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stdin, &mut writer).await;
        let _ = writer.shutdown().await;
    });
    let _ = tokio::io::copy(&mut reader, &mut stdout).await;
    let _ = up.await;
    let _ = stdout.flush().await;
    Ok(0)
}

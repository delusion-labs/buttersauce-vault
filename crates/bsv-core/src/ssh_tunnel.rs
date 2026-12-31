use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::audit::Audit;
use crate::error::{BsvError, Result};
use crate::guard::SessionGuard;
use crate::ipc::{read_frame, write_frame};
use crate::peer::peer_cred;
use crate::ssh::{host_allowed, ip_is_restricted, test_ssh_allowed, HostPort};

const SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

pub struct TunnelState {
    pub allow: Vec<HostPort>,
    pub guard: SessionGuard,
    pub sock: PathBuf,
    pub audit: Arc<Mutex<Audit>>,
}

pub async fn serve_tunnel(listener: UnixListener, state: Arc<TunnelState>) -> Result<()> {
    let mut conns = JoinSet::new();
    while let Some(accepted) = state.guard.run(listener.accept()).await {
        let Ok((stream, _)) = accepted else {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            continue;
        };
        let st = Arc::clone(&state);
        state.guard.spawn(&mut conns, async move {
            if handle_tunnel_client(stream, st).await.is_err() {
                tracing::debug!("ssh tunnel client failed");
            }
        });
    }
    drop(listener);
    let _ = std::fs::remove_file(&state.sock);
    conns.shutdown().await;
    Ok(())
}

async fn handle_tunnel_client(mut stream: UnixStream, state: Arc<TunnelState>) -> Result<()> {
    let cred = peer_cred(&stream)?;
    if !state.guard.owner.covers(&cred) {
        let audit = state.audit.lock().await;
        let _ = audit.append(
            "deny",
            &json!({
                "reason": "DENIED_PEER",
                "socket": "ssh-tunnel",
                "uid": cred.uid,
                "owner_uid": state.guard.owner.uid
            }),
        );
        crate::siem::current().emit(
            "peer_denied",
            &json!({
                "reason": "DENIED_PEER",
                "socket": "ssh-tunnel",
                "uid": cred.uid,
                "owner_uid": state.guard.owner.uid
            }),
        );
        write_frame(&mut stream, &json!({ "ok": false, "error": "DENIED_PEER" })).await?;
        return Ok(());
    }
    let req: Value = tokio::time::timeout(SETUP_TIMEOUT, read_frame(&mut stream))
        .await
        .map_err(|_| BsvError::msg("tunnel setup timed out"))??;
    let host = req
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let port = req
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);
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
    let connected = tokio::time::timeout(SETUP_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
    let mut remote = match connected {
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
    let reason = if detail == "restricted address" {
        "restricted-address"
    } else {
        "DENIED_POLICY"
    };
    let _ = audit.append(
        "deny",
        &json!({
            "reason": reason,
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
    let _ = stdout.flush().await;
    up.abort();
    Ok(0)
}

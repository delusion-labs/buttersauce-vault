use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use tokio::net::UnixStream;
use uuid::Uuid;

use crate::error::{BsvError, Result};
use crate::ipc::{read_frame, write_frame};
use crate::paths::daemon_sock_path;
use crate::proto::{Request, Response, SessionEvent, PROTOCOL_VERSION};

#[derive(Clone)]
pub struct Client {
    sock: PathBuf,
}

impl Client {
    pub fn new(sock: PathBuf) -> Self {
        Self { sock }
    }

    pub fn from_env() -> Result<Self> {
        Ok(Self::new(daemon_sock_path()?))
    }

    pub fn sock(&self) -> &Path {
        &self.sock
    }

    pub async fn call(&self, op: &str, body: Value) -> Result<Value> {
        let mut stream = UnixStream::connect(&self.sock).await.map_err(|error| {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                BsvError::msg(format!(
                    "permission denied connecting to buttersauce-vaultd at {}: confirm your user is in group `bsv-users` and log out and back in",
                    self.sock.display()
                ))
            } else {
                BsvError::msg(format!(
                    "cannot connect to buttersauce-vaultd at {}: {error}",
                    self.sock.display()
                ))
            }
        })?;
        let id = Uuid::new_v4().to_string();
        let req = Request {
            v: PROTOCOL_VERSION,
            id: id.clone(),
            op: op.into(),
            body,
        };
        write_frame(&mut stream, &req).await?;
        let resp: Response = read_frame(&mut stream).await?;
        if resp.id != id {
            return Err(BsvError::msg("IPC response id mismatch"));
        }
        if !resp.ok {
            let err = resp.error.unwrap_or(crate::proto::ProtoError {
                code: "INTERNAL".into(),
                message: "daemon error".into(),
            });
            return Err(BsvError::msg(format!("{}: {}", err.code, err.message)));
        }
        Ok(resp.body.unwrap_or(json!({})))
    }

    pub async fn subscribe(&self, session_id: &str) -> Result<UnixStream> {
        let mut stream = UnixStream::connect(&self.sock).await?;
        let id = Uuid::new_v4().to_string();
        let req = Request {
            v: PROTOCOL_VERSION,
            id: id.clone(),
            op: "RunSubscribe".into(),
            body: json!({ "session_id": session_id }),
        };
        write_frame(&mut stream, &req).await?;
        let resp: Response = read_frame(&mut stream).await?;
        if !resp.ok {
            let err = resp.error.unwrap_or(crate::proto::ProtoError {
                code: "INTERNAL".into(),
                message: "subscribe failed".into(),
            });
            return Err(BsvError::msg(format!("{}: {}", err.code, err.message)));
        }
        Ok(stream)
    }
}

pub async fn read_event(stream: &mut UnixStream) -> Result<SessionEvent> {
    read_frame(stream).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn client_permission_denied_mentions_bsv_users() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("vaultd.sock");
        let _listener = UnixListener::bind(&sock_path).expect("bind unix sock");
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 0000");

        let client = Client::new(sock_path);
        let err = client
            .call("Ping", json!({}))
            .await
            .expect_err("must fail with permission denied");
        let msg = err.to_string();
        assert!(
            msg.contains("permission denied") && msg.contains("bsv-users"),
            "expected clear bsv-users permission error, got: {msg}"
        );
    }
}

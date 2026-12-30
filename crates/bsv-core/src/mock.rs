use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::error::Result;

#[derive(Clone, Default)]
pub struct MockLog {
    pub hits: Arc<Mutex<Vec<String>>>,
}

pub struct MockOrigin {
    pub addr: SocketAddr,
    pub log: MockLog,
}

/// Parent-side mock origin. Speaks plain HTTP; only the parent proxy connects here.
pub async fn spawn_mock(routes: HashMap<String, MockRoute>) -> Result<MockOrigin> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let log = MockLog::default();
    let log_clone = log.clone();
    let routes = Arc::new(routes);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let routes = Arc::clone(&routes);
            let log = log_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                log.hits.lock().await.push(req.clone());
                let path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let route = routes
                    .get(path)
                    .or_else(|| routes.get("*"))
                    .cloned()
                    .unwrap_or(MockRoute {
                        status: 404,
                        body: "missing".into(),
                        require_substr: None,
                    });
                if let Some(need) = &route.require_substr {
                    if !req.contains(need) {
                        let body = "missing expected credential\n";
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                }
                let resp = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    route.status,
                    route.body.len(),
                    route.body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Ok(MockOrigin { addr, log })
}

#[derive(Clone)]
pub struct MockRoute {
    pub status: u16,
    pub body: String,
    pub require_substr: Option<String>,
}

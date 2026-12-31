use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bsv_core::client::{read_event, Client};
use bsv_core::phantom::{encode_base64_std, random_token_hex};
use bsv_sandbox::{locate_sibling_bin, notify_send, BrokerProcess, BrokerProcessConfig};
use clap::ValueEnum;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{oneshot, watch};
use zeroize::Zeroizing;

use crate::error::{BsvError, Result};

const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerFormat {
    Env,
    Json,
}

pub struct BrokerOpts {
    pub profile: String,
    pub secret: Option<String>,
    pub allow: Vec<String>,
    pub allow_ssh_host: Vec<String>,
    pub ssh_key: Option<String>,
    pub github_app: Option<String>,
    pub require_approval: bool,
    pub listen_loopback: bool,
    pub format: Option<BrokerFormat>,
    pub timeout_s: u64,
    pub cwd: PathBuf,
    pub argv: Vec<String>,
    pub approval: Option<Value>,
}

pub struct BrokerRunOutcome {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub tripwire: bool,
    pub format_output: Option<String>,
    pub loopback_addr: Option<SocketAddr>,
}

enum WatchOutcome {
    Ended,
    Tripwire,
    DaemonDisconnected,
    Signal(i32),
}

struct LoopbackBridge {
    addr: SocketAddr,
    proxy_url: Zeroizing<String>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl LoopbackBridge {
    async fn start(proxy_sock: PathBuf) -> Result<Self> {
        let token = Zeroizing::new(random_token_hex(32));
        let expected_auth = Arc::new(Zeroizing::new(format!(
            "Basic {}",
            encode_base64_std(format!("bsv:{}", token.as_str()).as_bytes())
        )));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let proxy_url = Zeroizing::new(format!(
            "http://bsv:{}@127.0.0.1:{}",
            token.as_str(),
            addr.port()
        ));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else {
                            break;
                        };
                        let sock = proxy_sock.clone();
                        let auth = Arc::clone(&expected_auth);
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            tokio::select! {
                                _ = handle_loopback_conn(stream, sock, auth) => {}
                                _ = async {
                                    while conn_shutdown.changed().await.is_ok() {
                                        if *conn_shutdown.borrow() {
                                            break;
                                        }
                                    }
                                } => {}
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            proxy_url,
            shutdown_tx,
            task,
        })
    }

    fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

async fn handle_loopback_conn(
    mut client: TcpStream,
    proxy_sock: PathBuf,
    expected_auth: Arc<Zeroizing<String>>,
) {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_CONNECT_HEADER_BYTES {
            let _ = write_407(&mut client).await;
            return;
        }
        match client.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    };

    let head = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_407(&mut client).await;
            return;
        }
    };

    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        let _ = write_407(&mut client).await;
        return;
    };
    if !req_line.starts_with("CONNECT ") {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    let mut auth_headers: Vec<&str> = Vec::new();
    let mut forwarded = String::with_capacity(head.len());
    forwarded.push_str(req_line);
    forwarded.push_str("\r\n");

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("proxy-authorization") {
                auth_headers.push(val.trim());
                continue;
            }
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("\r\n");

    if auth_headers.len() != 1
        || !constant_time_eq(auth_headers[0].as_bytes(), expected_auth.as_bytes())
    {
        let _ = write_407(&mut client).await;
        return;
    }

    let Ok(mut upstream) = UnixStream::connect(&proxy_sock).await else {
        let _ = client
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return;
    };

    if upstream.write_all(forwarded.as_bytes()).await.is_err() {
        return;
    }
    if header_end < buf.len() && upstream.write_all(&buf[header_end..]).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

async fn write_407(stream: &mut TcpStream) -> std::io::Result<()> {
    stream
        .write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"bsv-broker\"\r\n\
              Content-Length: 0\r\n\
              Connection: close\r\n\r\n",
        )
        .await?;
    stream.flush().await
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_broker_ssh_config(session_dir: &Path) -> Result<(tempfile::TempDir, PathBuf)> {
    let helper_dir = tempfile::Builder::new().prefix("bsv-broker-").tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(helper_dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    let bsv_bin = locate_sibling_bin("bsv")
        .ok()
        .or_else(|| std::env::current_exe().ok())
        .ok_or_else(|| BsvError::msg("unable to locate `bsv` binary for SSH relay"))?;
    let strict = if cfg!(debug_assertions)
        && matches!(std::env::var("BSV_ALLOW_TEST_SSH").as_deref(), Ok("1"))
    {
        "accept-new"
    } else {
        "yes"
    };
    let config = format!(
        "Host *\n\
         \tUserKnownHostsFile {}\n\
         \tGlobalKnownHostsFile /dev/null\n\
         \tStrictHostKeyChecking {strict}\n\
         \tHashKnownHosts no\n\
         \tIdentitiesOnly yes\n\
         \tIdentityFile {}\n\
         \tIdentityAgent {}\n\
         \tForwardAgent no\n\
         \tCanonicalizeHostname no\n\
         \tProxyCommand {} ssh-relay --socket {} --host %n --port %p\n",
        session_dir.join("known_hosts").display(),
        session_dir.join("id.pub").display(),
        session_dir.join("ssh-agent.sock").display(),
        bsv_bin.display(),
        session_dir.join("ssh-tunnel.sock").display(),
    );
    let cfg_path = helper_dir.path().join("ssh_config");
    std::fs::write(&cfg_path, config)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((helper_dir, cfg_path))
}

fn format_broker_env(format: BrokerFormat, env: &[(String, String)]) -> String {
    match format {
        BrokerFormat::Env => env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n"),
        BrokerFormat::Json => {
            let map: serde_json::Map<String, Value> = env
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            serde_json::to_string_pretty(&Value::Object(map)).unwrap_or_else(|_| "{}".into())
        }
    }
}

pub async fn broker_via_daemon(client: &Client, opts: BrokerOpts) -> Result<BrokerRunOutcome> {
    if opts.argv.is_empty() {
        return Err(BsvError::msg(
            "bsv broker requires a command after `--` (refusing to start a session and exit early with orphaned sockets)",
        ));
    }
    let mut start_body = json!({
        "profile": opts.profile,
        "secret": opts.secret,
        "allow": opts.allow,
        "allow_ssh_host": opts.allow_ssh_host,
        "ssh_key": opts.ssh_key,
        "github_app": opts.github_app,
        "cwd": opts.cwd,
        "argv0": opts.argv[0],
        "argv": opts.argv,
        "timeout_s": opts.timeout_s,
        "require_approval": opts.require_approval && !crate::approval::configured(),
    });
    if let Some(approval) = opts.approval {
        start_body["approval"] = approval;
    }

    let start = crate::approval::call_gated(client, "RunStart", start_body).await?;
    let session_id = start
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("RunStart missing session_id"))?
        .to_string();
    let session_dir = PathBuf::from(
        start
            .get("session_dir")
            .and_then(Value::as_str)
            .ok_or_else(|| BsvError::msg("RunStart missing session_dir"))?,
    );
    let proxy_sock = PathBuf::from(
        start
            .get("proxy_sock")
            .and_then(Value::as_str)
            .ok_or_else(|| BsvError::msg("RunStart missing proxy_sock"))?,
    );
    let ca_pem = start
        .get("ca_pem")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("RunStart missing ca_pem"))?
        .to_string();
    let ssh_enabled = start
        .get("ssh_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut broker_env: Vec<(String, String)> = start
        .get("phantom_env")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();

    broker_env.push(("BSV_PROXY_SOCK".into(), proxy_sock.display().to_string()));
    broker_env.push(("SSL_CERT_FILE".into(), ca_pem.clone()));
    broker_env.push(("NODE_EXTRA_CA_CERTS".into(), ca_pem.clone()));
    broker_env.push(("REQUESTS_CA_BUNDLE".into(), ca_pem.clone()));
    broker_env.push(("CURL_CA_BUNDLE".into(), ca_pem.clone()));
    broker_env.push(("GIT_SSL_CAINFO".into(), ca_pem.clone()));
    broker_env.push(("CARGO_HTTP_CAINFO".into(), ca_pem));

    let _ssh_helper_dir = if ssh_enabled {
        let (dir, cfg_path) = write_broker_ssh_config(&session_dir)?;
        broker_env.push((
            "SSH_AUTH_SOCK".into(),
            session_dir.join("ssh-agent.sock").display().to_string(),
        ));
        broker_env.push((
            "GIT_SSH_COMMAND".into(),
            format!("ssh -F {}", cfg_path.display()),
        ));
        Some(dir)
    } else {
        None
    };

    let loopback = if opts.listen_loopback {
        let bridge = LoopbackBridge::start(proxy_sock.clone()).await?;
        let url = bridge.proxy_url.as_str().to_string();
        broker_env.push(("HTTPS_PROXY".into(), url.clone()));
        broker_env.push(("HTTP_PROXY".into(), url.clone()));
        broker_env.push(("https_proxy".into(), url.clone()));
        broker_env.push(("http_proxy".into(), url.clone()));
        broker_env.push(("ALL_PROXY".into(), url));
        broker_env.push(("NO_PROXY".into(), "localhost,127.0.0.1,::1".into()));
        broker_env.push(("no_proxy".into(), "localhost,127.0.0.1,::1".into()));
        Some(bridge)
    } else {
        None
    };
    let loopback_addr = loopback.as_ref().map(|b| b.addr);

    let format_output = opts.format.map(|fmt| format_broker_env(fmt, &broker_env));
    if let Some(ref formatted) = format_output {
        eprintln!("{formatted}");
    }

    let mut subscribe = match client.subscribe(&session_id).await {
        Ok(s) => s,
        Err(err) => {
            if let Some(b) = loopback {
                b.stop();
            }
            let _ = client
                .call(
                    "RunEnd",
                    json!({ "session_id": session_id, "exit_code": 1 }),
                )
                .await;
            return Err(err.into());
        }
    };

    let proc = match BrokerProcess::spawn(BrokerProcessConfig {
        argv: opts.argv,
        cwd: opts.cwd,
        extra_env: broker_env,
        timeout_s: opts.timeout_s,
    })
    .await
    {
        Ok(p) => p,
        Err(err) => {
            if let Some(b) = loopback {
                b.stop();
            }
            let _ = client
                .call(
                    "RunEnd",
                    json!({ "session_id": session_id, "exit_code": 1 }),
                )
                .await;
            return Err(err.into());
        }
    };

    let killer = proc.killer();
    let (done_tx, mut done_rx) = oneshot::channel::<()>();
    let watch = tokio::spawn(async move {
        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        loop {
            #[cfg(unix)]
            let term_fut = async {
                match sigterm.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            #[cfg(not(unix))]
            let term_fut = std::future::pending::<()>();

            tokio::select! {
                _ = &mut done_rx => {
                    return WatchOutcome::Ended;
                }
                _ = tokio::signal::ctrl_c() => {
                    killer.kill();
                    return WatchOutcome::Signal(130);
                }
                _ = term_fut => {
                    killer.kill();
                    return WatchOutcome::Signal(143);
                }
                ev = read_event(&mut subscribe) => {
                    match ev {
                        Ok(event) if event.event == "tripwire" => {
                            killer.kill();
                            notify_send("Buttersauce Vault", "tripwire: phantom token blocked");
                            return WatchOutcome::Tripwire;
                        }
                        Ok(event) if event.event == "end" => {
                            killer.kill();
                            return WatchOutcome::DaemonDisconnected;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            killer.kill();
                            return WatchOutcome::DaemonDisconnected;
                        }
                    }
                }
            }
        }
    });

    let wait = proc.wait().await;
    let _ = done_tx.send(());
    if let Some(bridge) = loopback {
        bridge.stop();
    }

    let end = client
        .call(
            "RunEnd",
            json!({
                "session_id": session_id,
                "exit_code": wait.as_ref().map(|o| o.code).unwrap_or(1)
            }),
        )
        .await
        .unwrap_or(json!({}));

    let watch_outcome = watch.await.unwrap_or(WatchOutcome::DaemonDisconnected);
    let tripwire = matches!(
        watch_outcome,
        WatchOutcome::Tripwire | WatchOutcome::DaemonDisconnected
    ) || end
        .get("tripwire")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if tripwire {
        return Ok(BrokerRunOutcome {
            code: 2,
            stdout: wait.as_ref().map(|o| o.stdout.clone()).unwrap_or_default(),
            stderr: wait.as_ref().map(|o| o.stderr.clone()).unwrap_or_default(),
            tripwire: true,
            format_output,
            loopback_addr,
        });
    }
    if let WatchOutcome::Signal(sig_code) = watch_outcome {
        return Ok(BrokerRunOutcome {
            code: sig_code,
            stdout: wait.as_ref().map(|o| o.stdout.clone()).unwrap_or_default(),
            stderr: wait.as_ref().map(|o| o.stderr.clone()).unwrap_or_default(),
            tripwire: false,
            format_output,
            loopback_addr,
        });
    }
    match wait {
        Ok(output) => Ok(BrokerRunOutcome {
            code: output.code,
            stdout: output.stdout,
            stderr: output.stderr,
            tripwire: false,
            format_output,
            loopback_addr,
        }),
        Err(error) => Err(error.into()),
    }
}

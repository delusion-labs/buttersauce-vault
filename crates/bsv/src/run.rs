use std::path::{Path, PathBuf};
use std::time::Duration;

use bsv_core::client::{read_event, Client};
use bsv_core::paths::{bsv_home, daemon_sock_path, ensure_runtime, packaged, runtime_dir};
use bsv_sandbox::{
    locate_sibling_bin, notify_send, spawn_daemon, VaultSession, VaultSessionConfig,
};
use serde_json::json;

use crate::error::{BsvError, Result};

pub struct DaemonGuard {
    child: Option<std::process::Child>,
}

impl DaemonGuard {
    pub fn kill(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.child = None;
    }
}

pub async fn ensure_daemon() -> Result<(Client, DaemonGuard)> {
    let sock = daemon_sock_path()?;
    let client = Client::new(sock.clone());
    match client.call("Ping", json!({})).await {
        Ok(_) => return Ok((client, DaemonGuard { child: None })),
        Err(err) if err.to_string().contains("permission denied") => return Err(err.into()),
        Err(_) => {}
    }
    if packaged() {
        return Err(BsvError::msg(
            "buttersauce-vaultd is not running; start buttersauce-vaultd.service",
        ));
    }
    let runtime = runtime_dir()?;
    ensure_runtime(&runtime)?;
    let _ = bsv_home()?;
    let bin = locate_sibling_bin("buttersauce-vaultd")?;
    let child = spawn_daemon(&bin, &[])?;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if client.call("Ping", json!({})).await.is_ok() {
            return Ok((client, DaemonGuard { child: Some(child) }));
        }
    }
    Err(BsvError::msg(
        "buttersauce-vaultd did not become ready on the IPC socket",
    ))
}

pub async fn ensure_unlocked(client: &Client, passphrase: &str) -> Result<()> {
    let status = client.call("Status", json!({})).await?;
    if status.get("unlocked").and_then(|v| v.as_bool()) == Some(true) {
        return Ok(());
    }
    client
        .call("Unlock", json!({ "passphrase": passphrase }))
        .await?;
    Ok(())
}

pub struct CliRunOutcome {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub tripwire: bool,
}

pub struct RunOpts {
    pub profile: String,
    pub allow: Vec<String>,
    pub allow_ssh_host: Vec<String>,
    pub ssh_key: Option<String>,
    pub github_app: Option<String>,
    pub approval_grant: Option<String>,
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub timeout_s: u64,
    pub require_approval: bool,
}

pub async fn run_via_daemon(
    client: &Client,
    profile: &str,
    allow: &[String],
    argv: &[String],
    cwd: &Path,
    timeout_s: u64,
) -> Result<CliRunOutcome> {
    run_via_daemon_opts(
        client,
        RunOpts {
            profile: profile.to_string(),
            allow: allow.to_vec(),
            allow_ssh_host: Vec::new(),
            ssh_key: None,
            github_app: None,
            approval_grant: None,
            argv: argv.to_vec(),
            cwd: cwd.to_path_buf(),
            timeout_s,
            require_approval: false,
        },
    )
    .await
}

pub async fn run_via_daemon_opts(client: &Client, opts: RunOpts) -> Result<CliRunOutcome> {
    let argv = &opts.argv;
    let cwd = opts.cwd.as_path();
    let timeout_s = opts.timeout_s;
    if argv.is_empty() {
        return Err(BsvError::msg("missing command after --"));
    }
    let mut start_body = json!({
        "profile": opts.profile,
        "allow": opts.allow,
        "allow_ssh_host": opts.allow_ssh_host,
        "ssh_key": opts.ssh_key,
        "github_app": opts.github_app,
        "cwd": cwd,
        "argv0": argv[0],
        "timeout_s": timeout_s,
        "require_approval": opts.require_approval
    });
    if let Some(grant) = opts.approval_grant {
        start_body["approval_grant"] = json!(grant);
    }
    let start = client.call("RunStart", start_body).await?;
    let session_id = start
        .get("session_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| BsvError::msg("RunStart missing session_id"))?
        .to_string();
    let session_dir = PathBuf::from(
        start
            .get("session_dir")
            .and_then(|v| v.as_str())
            .ok_or_else(|| BsvError::msg("RunStart missing session_dir"))?,
    );
    let phantom_env = start
        .get("phantom_env")
        .and_then(|v| v.as_object())
        .map(|map| {
            map.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let ssh_enabled = start
        .get("ssh_enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut session_env = Vec::new();
    if ssh_enabled {
        session_env.push(("SSH_AUTH_SOCK".into(), "/run/bsv/ssh-agent.sock".into()));
        session_env.push((
            "GIT_SSH_COMMAND".into(),
            "ssh -F /run/bsv/ssh_config".into(),
        ));
    }

    let mut subscribe = client.subscribe(&session_id).await?;
    let session = VaultSession::spawn(VaultSessionConfig {
        argv: argv.to_vec(),
        cwd: cwd.to_path_buf(),
        session_dir,
        phantom_env,
        timeout_s,
        extra_env: Vec::new(),
        session_env,
    })
    .await?;
    let killer = session.killer();
    let watch = tokio::spawn(async move {
        loop {
            match read_event(&mut subscribe).await {
                Ok(event) if event.event == "tripwire" => {
                    killer.kill();
                    notify_send("Buttersauce Vault", "tripwire: phantom token blocked");
                    return true;
                }
                Ok(event) if event.event == "end" => return false,
                Ok(_) => {}
                Err(_) => {
                    killer.kill();
                    return true;
                }
            }
        }
    });

    let wait = session.wait().await;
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
    let tripwire = watch.await.unwrap_or(false)
        || end
            .get("tripwire")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

    if tripwire {
        return Ok(CliRunOutcome {
            code: 2,
            stdout: wait.as_ref().map(|o| o.stdout.clone()).unwrap_or_default(),
            stderr: wait.as_ref().map(|o| o.stderr.clone()).unwrap_or_default(),
            tripwire: true,
        });
    }
    match wait {
        Ok(output) => Ok(CliRunOutcome {
            code: output.code,
            stdout: output.stdout,
            stderr: output.stderr,
            tripwire: false,
        }),
        Err(error) => Err(error.into()),
    }
}

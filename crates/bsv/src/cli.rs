use bsv_core::client::Client;
use bsv_core::import::{
    confirm_plans, confirm_shred, plan_env, plan_gh, plan_named_key, shred_sources,
};
use bsv_core::profiles::Profile;
use bsv_core::session::default_cwd;
use clap::{Parser, Subcommand};
use serde_json::json;

#[cfg(feature = "broker")]
use crate::broker::{broker_via_daemon, BrokerFormat, BrokerOpts};
use crate::drill::run_drill_opts;
use crate::error::{BsvError, Result};
use crate::passphrase::passphrase_from_env_or_prompt;
use crate::run::{ensure_daemon, ensure_unlocked, run_via_daemon_opts, RunOpts};
use crate::ssh_relay::run_ssh_relay;

#[derive(Parser, Debug)]
#[command(
    name = "bsv",
    about = "Buttersauce Vault — local credential-injection broker"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    Init,
    Unlock,
    Lock,
    Status {
        #[arg(long)]
        json: bool,
    },
    Import {
        source: String,
        path: Option<String>,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        shred: bool,
        #[arg(long)]
        name: Option<String>,
        #[arg(long = "allow-ssh-host")]
        allow_ssh_host: Vec<String>,
    },
    ImportGithubApp {
        #[arg(long)]
        name: String,
        #[arg(long = "app-id")]
        app_id: String,
        #[arg(long = "installation-id")]
        installation_id: String,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        permissions: Vec<String>,
        #[arg(long = "key-file")]
        key_file: String,
        #[arg(long = "approval-grant")]
        approval_grant: Option<String>,
    },
    Run {
        #[arg(long)]
        profile: String,
        #[arg(long = "allow", alias = "allow-host")]
        allow: Vec<String>,
        #[arg(long = "allow-ssh-host")]
        allow_ssh_host: Vec<String>,
        #[arg(long = "ssh-key")]
        ssh_key: Option<String>,
        #[arg(long = "github-app")]
        github_app: Option<String>,
        #[arg(long = "approval-grant")]
        approval_grant: Option<String>,
        #[arg(long)]
        require_approval: bool,
        #[arg(long, default_value_t = 600)]
        timeout: u64,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Run a command with vault credentials brokered over Unix sockets (no Bubblewrap).
    /// Designed for external sandboxes (`nono`, `srt`, Docker Sandboxes) or Ubuntu hosts
    /// where stock `bubblewrap < 0.12.0`.
    #[cfg(feature = "broker")]
    Broker {
        #[arg(long)]
        profile: String,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long = "allow", alias = "allow-host")]
        allow: Vec<String>,
        #[arg(long = "allow-ssh-host")]
        allow_ssh_host: Vec<String>,
        #[arg(long = "ssh-key")]
        ssh_key: Option<String>,
        #[arg(long = "github-app")]
        github_app: Option<String>,
        #[arg(long)]
        require_approval: bool,
        /// Opt-in loopback TCP proxy bridge on 127.0.0.1:0 with per-session
        /// Proxy-Authorization (OFF by default; loopback TCP does NOT provide
        /// SO_PEERCRED UID isolation — prefer BSV_PROXY_SOCK Unix sockets).
        #[arg(long = "listen-loopback")]
        listen_loopback: bool,
        /// Print sanitized broker session environment (phantoms/paths only) to
        /// stderr before launching the wrapped command. Refuses to run without
        /// `-- <command...>` so live daemon sockets are never orphaned.
        #[arg(long, value_enum)]
        format: Option<BrokerFormat>,
        #[arg(long, default_value_t = 600)]
        timeout: u64,
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    SshRelay {
        #[arg(long)]
        socket: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
    },
    Drill {
        /// Refuse to prompt or read BSV_PASSPHRASE when the vault is locked; exit non-zero immediately.
        #[arg(long = "no-unlock")]
        no_unlock: bool,
    },
    Audit {
        #[command(subcommand)]
        command: Option<AuditCmd>,
        #[arg(long)]
        verify: bool,
        #[arg(long = "export-signed")]
        export_signed: Option<String>,
        #[arg(long)]
        out: Option<String>,
    },
    Policy {
        #[command(subcommand)]
        command: PolicyCmd,
    },
    Enroll {
        #[arg(long = "org-pubkey")]
        org_pubkey: Option<String>,
        #[arg(long)]
        policy: Option<String>,
        #[arg(long)]
        license: Option<String>,
        #[arg(long = "siem-config")]
        siem_config: Option<String>,
        #[arg(long = "non-interactive")]
        non_interactive: bool,
    },
    Vault {
        #[command(subcommand)]
        command: VaultCmd,
    },
    List,
    Rm {
        name: String,
    },
    License {
        #[command(subcommand)]
        command: LicenseCmd,
    },
    Approver {
        #[command(subcommand)]
        command: ApproverCmd,
    },
    Approve {
        challenge_id: String,
        #[arg(long = "key-id")]
        key_id: String,
        #[arg(long)]
        signature: String,
    },
    ApproveChallenge {
        #[arg(long)]
        action: String,
        #[arg(long, default_value = "")]
        host: String,
        #[arg(long, default_value = "")]
        repo: String,
        #[arg(long, default_value = "")]
        branch: String,
        #[arg(long, default_value = "")]
        method: String,
        #[arg(long = "path-or-ref", default_value = "")]
        path_or_ref: String,
        #[arg(long = "payload-sha256", default_value = "")]
        payload_sha256: String,
        #[arg(long = "session-id")]
        session_id: Option<String>,
        #[arg(long = "key-id")]
        key_id: Option<String>,
        #[arg(long, default_value_t = 60)]
        ttl: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum ApproverCmd {
    Pair {
        #[arg(long)]
        label: String,
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        challenge: Option<String>,
        #[arg(long = "key-id")]
        key_id: Option<String>,
        #[arg(long)]
        signature: Option<String>,
    },
    List,
    Remove {
        key_id: String,
        #[arg(long)]
        challenge: String,
        #[arg(long = "signer-key-id")]
        signer_key_id: String,
        #[arg(long)]
        signature: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum LicenseCmd {
    Status,
    Set { path: String },
}

#[derive(Subcommand, Debug)]
pub enum PolicyCmd {
    Keygen {
        #[arg(long = "out-dir")]
        out_dir: String,
    },
    Sign {
        #[arg(long)]
        input: String,
        #[arg(long)]
        key: String,
        #[arg(long)]
        out: String,
    },
    Verify {
        file: String,
        #[arg(long)]
        pubkey: String,
    },
    Show,
}

#[derive(Subcommand, Debug)]
pub enum AuditCmd {
    Export {
        #[arg(long)]
        out: String,
    },
    Checkpoint,
    VerifyBundle {
        path: String,
        #[arg(long)]
        pubkey: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum VaultCmd {
    Export {
        #[arg(long)]
        out: String,
    },
    Restore {
        #[arg(long = "in")]
        input: String,
        #[arg(long)]
        overwrite: bool,
    },
}

pub async fn dispatch(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::Init => cmd_init().await,
        Commands::Unlock => cmd_unlock().await,
        Commands::Lock => cmd_lock().await,
        Commands::Status { json } => cmd_status(json).await,
        Commands::Import {
            source,
            path,
            yes,
            shred,
            name,
            allow_ssh_host,
        } => cmd_import(&source, path, yes, shred, name, allow_ssh_host).await,
        Commands::ImportGithubApp {
            name,
            app_id,
            installation_id,
            repo,
            permissions,
            key_file,
            approval_grant,
        } => {
            cmd_import_github_app(
                &name,
                &app_id,
                &installation_id,
                &repo,
                permissions,
                &key_file,
                approval_grant,
            )
            .await
        }
        Commands::Run {
            profile,
            allow,
            allow_ssh_host,
            ssh_key,
            github_app,
            approval_grant,
            require_approval,
            timeout,
            cmd,
        } => {
            cmd_run(
                &profile,
                allow,
                allow_ssh_host,
                ssh_key,
                github_app,
                approval_grant,
                require_approval,
                timeout,
                cmd,
            )
            .await
        }
        #[cfg(feature = "broker")]
        Commands::Broker {
            profile,
            secret,
            allow,
            allow_ssh_host,
            ssh_key,
            github_app,
            require_approval,
            listen_loopback,
            format,
            timeout,
            cmd,
        } => {
            cmd_broker(
                &profile,
                secret,
                allow,
                allow_ssh_host,
                ssh_key,
                github_app,
                require_approval,
                listen_loopback,
                format,
                timeout,
                cmd,
            )
            .await
        }
        Commands::SshRelay { socket, host, port } => run_ssh_relay(&socket, &host, port).await,
        Commands::Drill { no_unlock } => {
            run_drill_opts(no_unlock).await?;
            Ok(0)
        }
        Commands::Audit {
            command,
            verify,
            export_signed,
            out,
        } => cmd_audit(command, verify, export_signed, out).await,
        Commands::Policy { command } => cmd_policy(command).await,
        Commands::Enroll {
            org_pubkey,
            policy,
            license,
            siem_config,
            non_interactive,
        } => cmd_enroll(org_pubkey, policy, license, siem_config, non_interactive).await,
        Commands::Vault { command } => cmd_vault(command).await,
        Commands::List => cmd_list().await,
        Commands::Rm { name } => cmd_rm(&name).await,
        Commands::License { command } => match command {
            LicenseCmd::Status => cmd_license_status().await,
            LicenseCmd::Set { path } => cmd_license_set(&path).await,
        },
        Commands::Approver { command } => cmd_approver(command).await,
        Commands::Approve {
            challenge_id,
            key_id,
            signature,
        } => cmd_approve(&challenge_id, &key_id, &signature).await,
        Commands::ApproveChallenge {
            action,
            host,
            repo,
            branch,
            method,
            path_or_ref,
            payload_sha256,
            session_id,
            key_id,
            ttl,
        } => {
            cmd_approve_challenge(
                &action,
                &host,
                &repo,
                &branch,
                &method,
                &path_or_ref,
                &payload_sha256,
                session_id.as_deref(),
                key_id.as_deref(),
                ttl,
            )
            .await
        }
    }
}

async fn client() -> Result<(Client, crate::run::DaemonGuard)> {
    ensure_daemon().await
}

async fn cmd_init() -> Result<i32> {
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(true)?;
    client
        .call("Init", json!({ "passphrase": passphrase.as_str() }))
        .await?;
    println!("initialized vault");
    Ok(0)
}

async fn cmd_unlock() -> Result<i32> {
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(false)?;
    client
        .call("Unlock", json!({ "passphrase": passphrase.as_str() }))
        .await?;
    println!("vault unlocked");
    Ok(0)
}

async fn cmd_lock() -> Result<i32> {
    let (client, _guard) = client().await?;
    client.call("Lock", json!({})).await?;
    println!("vault locked");
    Ok(0)
}

async fn cmd_status(as_json: bool) -> Result<i32> {
    let (client, _guard) = client().await?;
    if as_json {
        let mut status = client.call("StatusJson", json!({})).await?;
        let bwrap = bwrap_status();
        if let Some(obj) = status.as_object_mut() {
            obj.insert("bubblewrap".into(), bwrap);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&status)
                .map_err(|error| BsvError::msg(error.to_string()))?
        );
        return Ok(0);
    }
    let status = client.call("Status", json!({})).await?;
    println!(
        "initialized={} unlocked={}",
        status
            .get("initialized")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        status
            .get("unlocked")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    );
    if let Some(extra_ca) = status.get("extra_ca") {
        if extra_ca.get("loaded").and_then(|v| v.as_bool()) == Some(true) {
            println!(
                "extra_ca=loaded path={} certs={} sha256={}",
                extra_ca.get("path").and_then(|v| v.as_str()).unwrap_or("-"),
                extra_ca
                    .get("cert_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                extra_ca
                    .get("fingerprint_sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-")
            );
        } else if let Some(warning) = extra_ca.get("warning").and_then(|v| v.as_str()) {
            println!(
                "extra_ca=rejected path={} reason={warning}",
                extra_ca.get("path").and_then(|v| v.as_str()).unwrap_or("-")
            );
        }
    }
    if let Some(siem) = status.get("siem") {
        if let Some(config_err) = siem.get("config_error").and_then(|v| v.as_str()) {
            eprintln!("siem=error reason={config_err}");
        } else if siem.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
            let drops = siem.get("drop_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let last_err = siem.get("last_error").and_then(|v| v.as_str());
            if drops > 0 || last_err.is_some() {
                eprintln!(
                    "siem=degraded drops={drops} last_error={}",
                    last_err.unwrap_or("-")
                );
            }
        }
    }
    if status.get("license_expired").and_then(|v| v.as_bool()) == Some(true) {
        eprintln!(
            "warning: installed {} license is expired; vault access remains available, Pro/Team exports are disabled",
            status
                .get("license_tier")
                .and_then(|v| v.as_str())
                .unwrap_or("Pro/Team")
        );
    }
    Ok(0)
}

fn bwrap_status() -> serde_json::Value {
    match bsv_sandbox::current_bwrap_version() {
        Some(ver) => json!({
            "version": format!("{}.{}.{}", ver.0, ver.1, ver.2),
            "meets_floor": bsv_sandbox::bwrap_meets_floor(ver)
        }),
        None => json!({ "version": null, "meets_floor": false }),
    }
}

async fn cmd_import(
    source: &str,
    path: Option<String>,
    yes: bool,
    shred: bool,
    name: Option<String>,
    allow_ssh_host: Vec<String>,
) -> Result<i32> {
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(false)?;
    ensure_unlocked(&client, &passphrase).await?;
    if source == "ssh" {
        return cmd_import_ssh(
            &client,
            passphrase.as_str(),
            path,
            yes,
            name,
            allow_ssh_host,
        )
        .await;
    }
    if !matches!(source, "gh" | "env" | "key") {
        return Err(BsvError::msg(format!("unknown import source `{source}`")));
    }
    let cwd = default_cwd()?;
    let plans = match source {
        "gh" => plan_gh()?,
        "env" => plan_env(&cwd)?,
        "key" => {
            let key_name = name.ok_or_else(|| BsvError::msg("bsv import key requires --name"))?;
            let value = zeroize::Zeroizing::new(if let Ok(v) = std::env::var("BSV_IMPORT_VALUE") {
                v
            } else {
                rpassword::prompt_password("Secret value: ")
                    .map_err(|error| BsvError::msg(format!("secret prompt failed: {error}")))?
            });
            vec![plan_named_key(&key_name, value.to_string())?]
        }
        other => return Err(BsvError::msg(format!("unknown import source `{other}`"))),
    };
    if !confirm_plans(&plans, yes)? {
        println!("import cancelled");
        return Ok(1);
    }
    let items: Vec<serde_json::Value> = plans
        .iter()
        .map(|plan| {
            json!({
                "name": plan.name,
                "kind": plan.kind,
                "value": plan.value.as_str()
            })
        })
        .collect();
    let imported = client
        .call(
            "Import",
            json!({
                "items": items,
                "vault_passphrase": passphrase.as_str()
            }),
        )
        .await?;
    let count = imported
        .get("imported")
        .and_then(|v| v.as_array())
        .map(|v| v.len())
        .unwrap_or(0);
    if shred && confirm_shred(yes && shred)? {
        shred_sources(&plans)?;
        println!("plaintext sources overwritten where applicable");
    }
    println!("imported {count} secret(s)");
    Ok(0)
}

async fn cmd_import_ssh(
    client: &bsv_core::client::Client,
    vault_passphrase: &str,
    path: Option<String>,
    yes: bool,
    name: Option<String>,
    allow_ssh_host: Vec<String>,
) -> Result<i32> {
    let path = path.ok_or_else(|| BsvError::msg("bsv import ssh requires a key path"))?;
    let key = zeroize::Zeroizing::new(std::fs::read_to_string(&path)?);
    let label = name.unwrap_or_else(|| {
        std::path::Path::new(&path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("ssh")
            .to_string()
    });
    if !yes {
        println!("SSH key to import (private bytes hidden): {label} from {path}");
        print!("Import this SSH key into the vault? [y/N] ");
        use std::io::Write;
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if !matches!(line.trim(), "y" | "Y" | "yes" | "YES") {
            println!("import cancelled");
            return Ok(1);
        }
    }
    let mut body = serde_json::json!({
        "name": label,
        "key": key.as_str(),
        "allowed_hosts": allow_ssh_host,
        "vault_passphrase": vault_passphrase,
    });
    if bsv_core::ssh::looks_encrypted(key.as_str()) {
        let key_pass = if let Ok(value) = std::env::var("BSV_SSH_PASSPHRASE") {
            zeroize::Zeroizing::new(value)
        } else {
            zeroize::Zeroizing::new(rpassword::prompt_password("SSH key passphrase: ").map_err(
                |error| BsvError::msg(format!("SSH key passphrase prompt failed: {error}")),
            )?)
        };
        if key_pass.is_empty() {
            return Err(BsvError::msg("encrypted SSH key requires a passphrase"));
        }
        body["passphrase"] = serde_json::Value::String(key_pass.to_string());
    }
    let imported = client.call("ImportSsh", body).await?;
    println!(
        "imported ssh key {} fingerprint={}",
        imported
            .get("label")
            .and_then(|v| v.as_str())
            .unwrap_or(&label),
        imported
            .get("fingerprint")
            .and_then(|v| v.as_str())
            .unwrap_or("-")
    );
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_import_github_app(
    name: &str,
    app_id: &str,
    installation_id: &str,
    repo: &str,
    permissions: Vec<String>,
    key_file: &str,
    approval_grant: Option<String>,
) -> Result<i32> {
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(false)?;
    ensure_unlocked(&client, &passphrase).await?;
    let pem = zeroize::Zeroizing::new(std::fs::read_to_string(key_file)?);
    let parsed_perms = bsv_core::github_app::parse_permissions(&permissions)?;
    let mut body = json!({
        "name": name,
        "app_id": app_id,
        "installation_id": installation_id,
        "repo": repo,
        "permissions": parsed_perms,
        "pem": pem.as_str(),
        "vault_passphrase": passphrase.as_str()
    });
    if let Some(grant) = approval_grant {
        body["approval_grant"] = json!(grant);
    }
    let imported = client.call("ImportGithubApp", body).await?;
    println!(
        "imported github app {} repo={}",
        imported
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(name),
        imported
            .get("repo")
            .and_then(|v| v.as_str())
            .unwrap_or(repo)
    );
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_run(
    profile: &str,
    allow: Vec<String>,
    allow_ssh_host: Vec<String>,
    ssh_key: Option<String>,
    github_app: Option<String>,
    approval_grant: Option<String>,
    require_approval: bool,
    timeout: u64,
    cmd: Vec<String>,
) -> Result<i32> {
    let profile = Profile::parse(profile)?;
    if profile == Profile::Drill {
        return Err(BsvError::msg("use `bsv drill` for the drill profile"));
    }
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(false)?;
    ensure_unlocked(&client, &passphrase).await?;
    let outcome = run_via_daemon_opts(
        &client,
        RunOpts {
            profile: profile.as_str().to_string(),
            allow,
            allow_ssh_host,
            ssh_key,
            github_app,
            approval_grant,
            argv: cmd,
            cwd: default_cwd()?,
            timeout_s: timeout,
            require_approval,
        },
    )
    .await?;
    if outcome.tripwire {
        eprintln!("bsv: tripwire fired; process tree killed");
        return Ok(2);
    }
    print!("{}", outcome.stdout);
    eprint!("{}", outcome.stderr);
    Ok(outcome.code)
}

#[cfg(feature = "broker")]
#[allow(clippy::too_many_arguments)]
async fn cmd_broker(
    profile: &str,
    secret: Option<String>,
    allow: Vec<String>,
    allow_ssh_host: Vec<String>,
    ssh_key: Option<String>,
    github_app: Option<String>,
    require_approval: bool,
    listen_loopback: bool,
    format: Option<BrokerFormat>,
    timeout: u64,
    cmd: Vec<String>,
) -> Result<i32> {
    if cmd.is_empty() {
        return Err(BsvError::msg(
            "bsv broker requires a command after `--` (refusing to print session info and exit early with orphaned sockets)",
        ));
    }
    let profile = Profile::parse(profile)?;
    if profile == Profile::Drill {
        return Err(BsvError::msg("use `bsv drill` for the drill profile"));
    }
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(false)?;
    ensure_unlocked(&client, &passphrase).await?;
    let outcome = broker_via_daemon(
        &client,
        BrokerOpts {
            profile: profile.as_str().to_string(),
            secret,
            allow,
            allow_ssh_host,
            ssh_key,
            github_app,
            require_approval,
            listen_loopback,
            format,
            timeout_s: timeout,
            cwd: default_cwd()?,
            argv: cmd,
            approval: None,
        },
    )
    .await?;
    if outcome.tripwire {
        eprintln!("bsv: tripwire fired or daemon disconnected; brokered process tree killed");
        return Ok(2);
    }
    print!("{}", outcome.stdout);
    eprint!("{}", outcome.stderr);
    Ok(outcome.code)
}

async fn cmd_audit(
    command: Option<AuditCmd>,
    verify: bool,
    export_signed: Option<String>,
    out: Option<String>,
) -> Result<i32> {
    if let Some(AuditCmd::VerifyBundle { path, pubkey }) = command {
        return cmd_audit_verify_bundle(&path, &pubkey);
    }
    if matches!(command, Some(AuditCmd::Checkpoint)) {
        let (client, _guard) = client().await?;
        let cp = client.call("AuditCheckpoint", json!({})).await?;
        println!(
            "{}",
            serde_json::to_string_pretty(&cp).map_err(|error| BsvError::msg(error.to_string()))?
        );
        return Ok(0);
    }
    let export_path = match command {
        Some(AuditCmd::Export { out }) => Some(out),
        _ => export_signed.or(out),
    };
    let (client, _guard) = client().await?;
    if let Some(path) = export_path {
        warn_if_license_expired(&client).await?;
        let bundle = client.call("AuditExportSigned", json!({})).await?;
        let bytes =
            serde_json::to_vec_pretty(&bundle).map_err(|error| BsvError::msg(error.to_string()))?;
        std::fs::write(&path, bytes)?;
        println!("wrote signed audit bundle to {path}");
        return Ok(0);
    }
    if verify {
        client.call("AuditVerify", json!({})).await?;
        println!("audit chain ok");
        return Ok(0);
    }
    let body = client.call("AuditList", json!({ "limit": 1000 })).await?;
    if let Some(rows) = body.get("rows").and_then(|v| v.as_array()) {
        for row in rows {
            println!(
                "{}\t{}\t{}\t{}",
                row.get("seq").and_then(|v| v.as_i64()).unwrap_or(0),
                row.get("ts").and_then(|v| v.as_i64()).unwrap_or(0),
                row.get("kind").and_then(|v| v.as_str()).unwrap_or(""),
                row.get("detail_json")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
            );
        }
    }
    Ok(0)
}

async fn cmd_list() -> Result<i32> {
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(false)?;
    ensure_unlocked(&client, &passphrase).await?;
    let body = client.call("List", json!({})).await?;
    if let Some(secrets) = body.get("secrets").and_then(|v| v.as_array()) {
        for item in secrets {
            if item.get("kind").and_then(|v| v.as_str()) == Some("ssh") {
                println!(
                    "{}\tkind=ssh\tfingerprint={}\tpublic={}",
                    item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    item.get("fingerprint")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                    item.get("public_key")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                );
            } else {
                println!(
                    "{}\tkind={}\tphantom={}",
                    item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    item.get("kind").and_then(|v| v.as_str()).unwrap_or(""),
                    item.get("phantom").and_then(|v| v.as_str()).unwrap_or("")
                );
            }
        }
    }
    Ok(0)
}

async fn cmd_license_status() -> Result<i32> {
    let (client, _guard) = client().await?;
    let status = client.call("LicenseStatus", json!({})).await?;
    println!(
        "tier={} license_id={} holder={}",
        status
            .get("tier")
            .and_then(|v| v.as_str())
            .unwrap_or("Free"),
        status
            .get("license_id")
            .and_then(|v| v.as_str())
            .unwrap_or("-"),
        status.get("holder").and_then(|v| v.as_str()).unwrap_or("-")
    );
    if status.get("expired").and_then(|v| v.as_bool()) == Some(true) {
        eprintln!("warning: license is expired; vault access remains available, Pro/Team exports are disabled");
    }
    Ok(0)
}

async fn cmd_license_set(path: &str) -> Result<i32> {
    let (client, _guard) = client().await?;
    let raw = std::fs::read_to_string(path)?;
    let file: serde_json::Value =
        serde_json::from_str(&raw).map_err(|error| BsvError::msg(error.to_string()))?;
    let status = client.call("LicenseSet", file).await?;
    println!(
        "license installed tier={}",
        status.get("tier").and_then(|v| v.as_str()).unwrap_or("?")
    );
    Ok(0)
}

async fn cmd_rm(name: &str) -> Result<i32> {
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(false)?;
    ensure_unlocked(&client, &passphrase).await?;
    client
        .call(
            "Rm",
            json!({ "name": name, "vault_passphrase": passphrase.as_str() }),
        )
        .await?;
    println!("removed {name}");
    Ok(0)
}

async fn cmd_approver(command: ApproverCmd) -> Result<i32> {
    let (client, _guard) = client().await?;
    match command {
        ApproverCmd::Pair {
            label,
            pubkey,
            challenge,
            key_id,
            signature,
        } => {
            let mut body = json!({ "label": label, "pubkey": pubkey });
            if let (Some(challenge_id), Some(key_id), Some(signature)) =
                (challenge, key_id, signature)
            {
                body["approval"] = json!({
                    "challenge_id": challenge_id,
                    "key_id": key_id,
                    "signature": signature
                });
            } else {
                let passphrase = passphrase_from_env_or_prompt(false)?;
                body["vault_passphrase"] = json!(passphrase.as_str());
            }
            let rec = client.call("ApproverPair", body).await?;
            println!(
                "paired approver {} key_id={}",
                rec.get("label").and_then(|v| v.as_str()).unwrap_or(&label),
                rec.get("key_id").and_then(|v| v.as_str()).unwrap_or("-")
            );
            Ok(0)
        }
        ApproverCmd::List => {
            let resp = client.call("ApproverList", json!({})).await?;
            let items = resp
                .get("approvers")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if items.is_empty() {
                println!("no paired approvers enrolled");
            } else {
                for item in items {
                    println!(
                        "{}\t{}\treadonly={}\t{}",
                        item.get("key_id").and_then(|v| v.as_str()).unwrap_or("-"),
                        item.get("label").and_then(|v| v.as_str()).unwrap_or("-"),
                        item.get("readonly")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        item.get("pubkey_hex")
                            .and_then(|v| v.as_str())
                            .unwrap_or("-")
                    );
                }
            }
            Ok(0)
        }
        ApproverCmd::Remove {
            key_id,
            challenge,
            signer_key_id,
            signature,
        } => {
            client
                .call(
                    "ApproverRemove",
                    json!({
                        "key_id": key_id,
                        "approval": {
                            "challenge_id": challenge,
                            "key_id": signer_key_id,
                            "signature": signature
                        }
                    }),
                )
                .await?;
            println!("removed approver {key_id}");
            Ok(0)
        }
    }
}

async fn cmd_approve(challenge_id: &str, key_id: &str, signature: &str) -> Result<i32> {
    let (client, _guard) = client().await?;
    let resp = client
        .call(
            "ApprovalSubmit",
            json!({
                "challenge_id": challenge_id,
                "key_id": key_id,
                "signature": signature
            }),
        )
        .await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).map_err(|error| BsvError::msg(error.to_string()))?
    );
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_approve_challenge(
    action: &str,
    host: &str,
    repo: &str,
    branch: &str,
    method: &str,
    path_or_ref: &str,
    payload_sha256: &str,
    session_id: Option<&str>,
    key_id: Option<&str>,
    ttl: u64,
) -> Result<i32> {
    let (client, _guard) = client().await?;
    let mut body = json!({
        "action": action,
        "host": host,
        "repo": repo,
        "branch": branch,
        "method": method,
        "path_or_ref": path_or_ref,
        "payload_sha256": payload_sha256,
        "ttl_s": ttl,
    });
    if let Some(sid) = session_id {
        body["session_id"] = json!(sid);
    }
    if let Some(kid) = key_id {
        body["key_id"] = json!(kid);
    }
    let resp = client.call("ApprovalChallenge", body).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).map_err(|error| BsvError::msg(error.to_string()))?
    );
    Ok(0)
}

fn export_passphrase() -> Result<zeroize::Zeroizing<String>> {
    if let Ok(value) = std::env::var("BSV_EXPORT_PASSPHRASE") {
        if value.is_empty() {
            return Err(BsvError::msg("BSV_EXPORT_PASSPHRASE is empty"));
        }
        return Ok(zeroize::Zeroizing::new(value));
    }
    let value = rpassword::prompt_password("Export passphrase: ")
        .map_err(|error| BsvError::msg(format!("export passphrase prompt failed: {error}")))?;
    if value.is_empty() {
        return Err(BsvError::msg("export passphrase must not be empty"));
    }
    Ok(zeroize::Zeroizing::new(value))
}

fn cmd_audit_verify_bundle(path: &str, pubkey: &str) -> Result<i32> {
    let raw = std::fs::read_to_string(path)?;
    let bundle: serde_json::Value =
        serde_json::from_str(&raw).map_err(|error| BsvError::msg(error.to_string()))?;
    let pubkey_hex = std::fs::read_to_string(pubkey).unwrap_or_else(|_| pubkey.to_string());
    let verifying = bsv_core::license::parse_pubkey_hex(pubkey_hex.trim())?;
    bsv_core::audit::verify_exported_bundle(&bundle, &verifying)?;
    let rows = bundle
        .get("bundle")
        .and_then(|v| v.get("rows"))
        .and_then(|v| v.as_array())
        .map(|v| v.len())
        .unwrap_or(0);
    let tip = bundle
        .get("bundle")
        .and_then(|v| v.get("tip"))
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    println!("audit bundle ok rows={rows} tip={tip}");
    Ok(0)
}

async fn cmd_policy(command: PolicyCmd) -> Result<i32> {
    match command {
        PolicyCmd::Keygen { out_dir } => {
            std::fs::create_dir_all(&out_dir)?;
            let (seed, pubkey) = bsv_core::policy::generate_org_keypair();
            let key_path = std::path::Path::new(&out_dir).join("org.ed25519");
            let pub_path = std::path::Path::new(&out_dir).join("org-pubkey");
            std::fs::write(&key_path, hex_encode(seed.as_slice()))?;
            std::fs::write(&pub_path, hex_encode(&pubkey))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
                std::fs::set_permissions(&pub_path, std::fs::Permissions::from_mode(0o644))?;
            }
            println!("wrote org keypair to {out_dir}");
            Ok(0)
        }
        PolicyCmd::Sign { input, key, out } => {
            let raw = std::fs::read_to_string(&input)?;
            let policy = bsv_core::policy::parse_policy_input(&raw)?;
            let seed_hex = zeroize::Zeroizing::new(std::fs::read_to_string(&key)?);
            let seed = bsv_core::license::parse_seed_hex(seed_hex.trim())?;
            let signed = bsv_core::policy::sign_policy(policy, &seed)?;
            std::fs::write(
                &out,
                serde_json::to_vec_pretty(&signed)
                    .map_err(|error| BsvError::msg(error.to_string()))?,
            )?;
            println!("wrote signed policy to {out}");
            Ok(0)
        }
        PolicyCmd::Verify { file, pubkey } => {
            let raw = std::fs::read_to_string(&file)?;
            let policy = bsv_core::policy::parse_policy_input(&raw)?;
            let key = bsv_core::policy::load_pubkey_file(std::path::Path::new(&pubkey))?;
            bsv_core::policy::verify_policy(&policy, &key)?;
            println!(
                "policy ok org_id={} policy_seq={}",
                policy.org_id, policy.policy_seq
            );
            Ok(0)
        }
        PolicyCmd::Show => {
            let (client, _guard) = client().await?;
            let body = client.call("PolicyShow", json!({})).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&body)
                    .map_err(|error| BsvError::msg(error.to_string()))?
            );
            Ok(0)
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn cmd_enroll(
    org_pubkey: Option<String>,
    policy: Option<String>,
    license: Option<String>,
    siem_config: Option<String>,
    non_interactive: bool,
) -> Result<i32> {
    let _ = non_interactive;
    let etc = bsv_core::paths::etc_dir();
    std::fs::create_dir_all(&etc)?;
    let (client, _guard) = client().await?;
    match (org_pubkey.as_ref(), policy.as_ref()) {
        (Some(pubkey_path), Some(policy_path)) => {
            let pubkey = std::fs::read_to_string(pubkey_path)?;
            let raw = std::fs::read_to_string(policy_path)?;
            client
                .call(
                    "PolicyInstallCheck",
                    json!({ "policy": raw, "pubkey": pubkey }),
                )
                .await?;
            atomic_install(&etc.join("org-pubkey"), pubkey.as_bytes(), 0o644)?;
            atomic_install(&etc.join("org-policy.bsvpolicy"), raw.as_bytes(), 0o644)?;
        }
        (None, None) => {}
        _ => {
            return Err(BsvError::msg(
                "bsv enroll requires both --org-pubkey and --policy",
            ));
        }
    }
    if let Some(license_path) = license {
        cmd_license_set(&license_path).await?;
    }
    if let Some(siem_path) = siem_config {
        let raw = std::fs::read(&siem_path)?;
        let text =
            std::str::from_utf8(&raw).map_err(|_| BsvError::msg("siem.toml is not UTF-8"))?;
        let cfg = bsv_core::siem::parse_config(text)?;
        let mode = if cfg.webhook_hmac_secret.is_some() {
            0o640
        } else {
            0o644
        };
        atomic_install(&etc.join("siem.toml"), &raw, mode)?;
        if mode == 0o640 && bsv_core::paths::packaged() {
            let _ = bsv_core::paths::chown_root_system_group(&etc.join("siem.toml"));
        }
    }
    client.call("ConfigReload", json!({})).await?;
    println!("enrolled");
    Ok(0)
}

fn atomic_install(dest: &std::path::Path, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = dest.with_file_name(format!(
        "{}.tmp",
        dest.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("install")
    ));
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    }
    std::fs::rename(&tmp, dest)?;
    Ok(())
}

async fn warn_if_license_expired(client: &Client) -> Result<()> {
    let status = client.call("LicenseStatus", json!({})).await?;
    if status.get("expired").and_then(|v| v.as_bool()) == Some(true) {
        eprintln!(
            "warning: installed {} license is expired; vault access remains available, Pro/Team exports are disabled",
            status
                .get("tier")
                .and_then(|v| v.as_str())
                .unwrap_or("Pro/Team")
        );
    }
    Ok(())
}

async fn cmd_vault(command: VaultCmd) -> Result<i32> {
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(false)?;
    ensure_unlocked(&client, &passphrase).await?;
    match command {
        VaultCmd::Export { out } => {
            warn_if_license_expired(&client).await?;
            let export_pass = export_passphrase()?;
            let backup = client
                .call(
                    "VaultExport",
                    json!({
                        "vault_passphrase": passphrase.as_str(),
                        "export_passphrase": export_pass.as_str()
                    }),
                )
                .await?;
            let bytes = serde_json::to_vec_pretty(&backup)
                .map_err(|error| BsvError::msg(error.to_string()))?;
            std::fs::write(&out, bytes)?;
            println!("wrote encrypted vault backup to {out}");
            Ok(0)
        }
        VaultCmd::Restore { input, overwrite } => {
            let export_pass = export_passphrase()?;
            let raw = std::fs::read_to_string(&input)?;
            let backup: serde_json::Value =
                serde_json::from_str(&raw).map_err(|error| BsvError::msg(error.to_string()))?;
            client
                .call(
                    "VaultRestore",
                    json!({
                        "vault_passphrase": passphrase.as_str(),
                        "export_passphrase": export_pass.as_str(),
                        "overwrite": overwrite,
                        "backup": backup
                    }),
                )
                .await?;
            println!("restored vault backup from {input}");
            Ok(0)
        }
    }
}

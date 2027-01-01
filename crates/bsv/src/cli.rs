use std::path::{Path, PathBuf};

use bsv_core::audit_export::{self, write_private};
use bsv_core::client::Client;
use bsv_core::import::{
    confirm_plans, confirm_shred, plan_env, plan_gh, plan_named_key_as, shred_sources,
};
use bsv_core::profiles::Profile;
use bsv_core::session::default_cwd;
use clap::{Parser, Subcommand};
use serde_json::json;

use crate::approval::{self, call_gated, ApprovalOpts};
#[cfg(feature = "broker")]
use crate::broker::{broker_via_daemon, BrokerFormat, BrokerOpts};
use crate::drill::run_drill_opts;
use crate::error::{BsvError, Result};
use crate::passphrase::passphrase_from_env_or_prompt;
use crate::run::{ensure_daemon, ensure_unlocked, ensure_unlocked_prompt, run_session, RunOpts};
use crate::ssh_relay::run_ssh_relay;

#[derive(Parser, Debug)]
#[command(
    name = "bsv",
    version,
    about = "Buttersauce Vault — local credential-injection broker"
)]
pub struct Cli {
    /// Sign approval requests with this bsv-approver key file
    #[arg(long, global = true, env = "BSV_APPROVER_KEY", value_name = "FILE")]
    pub approver_key: Option<PathBuf>,
    /// Exchange approval requests and signatures through this directory
    #[arg(long, global = true, env = "BSV_APPROVAL_DIR", value_name = "DIR")]
    pub approval_dir: Option<PathBuf>,
    /// Use a grant previously obtained with `bsv approve`
    #[arg(long, global = true, value_name = "ID")]
    pub approval_grant: Option<String>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Create the vault
    Init,
    /// Unlock the vault for 15 minutes
    Unlock,
    /// Lock the vault and end every running session
    Lock,
    /// Show vault and daemon status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Import credentials from gh, env, key or ssh
    Import {
        source: String,
        path: Option<String>,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        shred: bool,
        #[arg(long)]
        name: Option<String>,
        /// Provider of a key: github, openai, anthropic, gemini or openrouter
        #[arg(long)]
        kind: Option<String>,
        #[arg(long = "allow-ssh-host")]
        allow_ssh_host: Vec<String>,
        /// known_hosts file with host keys to pin for an SSH key
        #[arg(long, value_name = "FILE")]
        known_hosts: Option<PathBuf>,
    },
    /// Import a GitHub App limited to one repository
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
    },
    /// Run a command in the sandbox with vault credentials
    Run {
        /// github, llm, pkg, ssh, a comma-separated mix, or `agent` (github,llm)
        #[arg(long)]
        profile: String,
        /// Use this stored credential when several of one kind exist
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
        /// Queue the approval request for another terminal or the desktop app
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
    /// Internal SSH relay used inside the sandbox
    SshRelay {
        #[arg(long)]
        socket: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
    },
    /// Run the offline self-test
    Drill {
        /// Refuse to prompt or read BSV_PASSPHRASE when the vault is locked; exit non-zero immediately.
        #[arg(long = "no-unlock")]
        no_unlock: bool,
    },
    #[command(args_conflicts_with_subcommands = true)]
    /// Show, verify or export the audit log
    Audit {
        #[command(subcommand)]
        command: Option<AuditCmd>,
        /// Verify the live ledger, or an exported bundle when a path is given
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "BUNDLE")]
        verify: Option<String>,
        /// Public key (hex or file) that must have signed the bundle
        #[arg(long, requires = "verify")]
        pubkey: Option<String>,
        #[arg(long = "export-signed")]
        export_signed: Option<String>,
        #[arg(long)]
        out: Option<String>,
    },
    /// Manage signed organization policy
    Policy {
        #[command(subcommand)]
        command: PolicyCmd,
    },
    /// Install organization policy, license and SIEM settings (root)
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
    /// Back up or restore the vault
    Vault {
        #[command(subcommand)]
        command: VaultCmd,
    },
    /// List stored credentials
    List,
    /// Delete a stored credential
    Rm { name: String },
    /// Show or install a license
    License {
        #[command(subcommand)]
        command: LicenseCmd,
    },
    /// Manage paired approvers
    Approver {
        #[command(subcommand)]
        command: ApproverCmd,
    },
    /// Submit a signature from bsv-approver
    Approve {
        /// `bsvs1.…` signature, or a challenge id with --key-id and --signature
        challenge_id: String,
        #[arg(long = "key-id", requires = "signature")]
        key_id: Option<String>,
        #[arg(long, requires = "key_id")]
        signature: Option<String>,
    },
    /// List sessions waiting for approval (`bsv run --require-approval`)
    Pending,
    /// Request a challenge for a hand-built scope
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
    /// Run a signed CI Guard lease
    Ci {
        #[command(subcommand)]
        command: CiCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum CiCmd {
    Preflight,
    Pubkey,
    SignLease {
        #[arg(long)]
        lease: String,
        #[arg(long = "key-file")]
        key_file: String,
        #[arg(long)]
        out: String,
    },
    InitPolicy {
        #[arg(long, value_enum)]
        preset: crate::ci::CiPolicyPreset,
        #[arg(long)]
        out: String,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        branch: String,
        #[arg(long = "job-id")]
        job_id: String,
        #[arg(long = "approval-key-id")]
        approval_key_id: String,
        #[arg(long = "agent-config")]
        agent_config: String,
        #[arg(long, default_value_t = 900)]
        max_duration_secs: u64,
        #[arg(long, default_value_t = 1000)]
        max_requests: u64,
        #[arg(long, default_value_t = 100)]
        max_usd_cents: u64,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    Run {
        #[arg(long)]
        lease: String,
        #[arg(long)]
        entitlement: Option<String>,
        #[arg(long = "proof-out")]
        proof_out: String,
        #[arg(long = "github-app")]
        github_app: Option<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    VerifyProof {
        file: String,
        #[arg(long)]
        pubkey: String,
        #[arg(long = "expect-repo")]
        expect_repo: Option<String>,
        #[arg(long = "expect-policy")]
        expect_policy: Option<String>,
        #[arg(long = "expect-command-sha256")]
        expect_command_sha256: Option<String>,
        #[arg(long = "expect-lease-sha256")]
        expect_lease_sha256: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ApproverCmd {
    /// Trust an approver public key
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
    /// List paired approvers
    List,
    /// Remove a paired approver
    Remove {
        key_id: String,
        #[arg(long, requires_all = ["signer_key_id", "signature"])]
        challenge: Option<String>,
        #[arg(long = "signer-key-id", requires = "challenge")]
        signer_key_id: Option<String>,
        #[arg(long, requires = "challenge")]
        signature: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum LicenseCmd {
    /// Show the installed license
    Status,
    /// Install a license file
    Set { path: String },
}

#[derive(Subcommand, Debug)]
pub enum PolicyCmd {
    /// Create an organization signing key
    Keygen {
        #[arg(long = "out-dir")]
        out_dir: String,
    },
    /// Sign a policy
    Sign {
        #[arg(long)]
        input: String,
        #[arg(long)]
        key: String,
        #[arg(long)]
        out: String,
    },
    /// Verify a signed policy
    Verify {
        file: String,
        #[arg(long)]
        pubkey: String,
    },
    /// Show the active policy
    Show,
}

#[derive(Subcommand, Debug)]
pub enum AuditCmd {
    /// Write a signed export into a new directory
    Export {
        #[arg(long)]
        out: String,
        /// First day (YYYY-MM-DD, UTC) or Unix timestamp to include
        #[arg(long)]
        since: Option<String>,
        /// Last day (YYYY-MM-DD, UTC) or Unix timestamp to include
        #[arg(long)]
        until: Option<String>,
    },
    /// Emit a checkpoint of the chain head
    Checkpoint,
    /// Print the public key that signs this vault's audit exports
    Pubkey,
    /// Verify an exported bundle with a given key
    VerifyBundle {
        path: String,
        #[arg(long)]
        pubkey: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum VaultCmd {
    /// Write an encrypted backup
    Export {
        #[arg(long)]
        out: String,
    },
    /// Restore credentials from an encrypted backup
    Restore {
        #[arg(long = "in")]
        input: String,
        #[arg(long)]
        overwrite: bool,
    },
}

pub async fn dispatch(cli: Cli) -> Result<i32> {
    approval::configure(ApprovalOpts {
        key: cli.approver_key,
        dir: cli.approval_dir,
        grant: cli.approval_grant,
    });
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
            kind,
            allow_ssh_host,
            known_hosts,
        } => {
            cmd_import(
                &source,
                path,
                yes,
                shred,
                name,
                kind,
                allow_ssh_host,
                known_hosts,
            )
            .await
        }
        Commands::ImportGithubApp {
            name,
            app_id,
            installation_id,
            repo,
            permissions,
            key_file,
        } => {
            cmd_import_github_app(
                &name,
                &app_id,
                &installation_id,
                &repo,
                permissions,
                &key_file,
            )
            .await
        }
        Commands::Run {
            profile,
            secret,
            allow,
            allow_ssh_host,
            ssh_key,
            github_app,
            require_approval,
            timeout,
            cmd,
        } => {
            cmd_run(
                &profile,
                secret,
                allow,
                allow_ssh_host,
                ssh_key,
                github_app,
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
            pubkey,
            export_signed,
            out,
        } => cmd_audit(command, verify, pubkey, export_signed, out).await,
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
        } => match (key_id, signature) {
            (Some(key_id), Some(signature)) => {
                cmd_approve(&challenge_id, &key_id, &signature).await
            }
            _ => {
                let sub = bsv_core::signer::decode_signature(&challenge_id)?;
                cmd_approve(&sub.challenge_id, &sub.key_id, &sub.signature).await
            }
        },
        Commands::Pending => cmd_pending().await,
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
        Commands::Ci { command } => match command {
            CiCmd::Preflight => crate::ci::preflight().await,
            CiCmd::Pubkey => crate::ci::pubkey().await,
            CiCmd::SignLease {
                lease,
                key_file,
                out,
            } => crate::ci::sign_lease(&lease, &key_file, &out),
            CiCmd::InitPolicy {
                preset,
                out,
                repo,
                branch,
                job_id,
                approval_key_id,
                agent_config,
                max_duration_secs,
                max_requests,
                max_usd_cents,
                cmd,
            } => crate::ci::init_policy(crate::ci::CiPolicyOptions {
                preset,
                out,
                repo,
                branch,
                job_id,
                approval_key_id,
                agent_config,
                max_duration_secs,
                max_requests,
                max_usd_cents,
                argv: cmd,
            }),
            CiCmd::Run {
                lease,
                entitlement,
                proof_out,
                github_app,
                cmd,
            } => {
                crate::ci::run(crate::ci::CiRunOptions {
                    lease_path: lease,
                    entitlement_path: entitlement,
                    proof_out,
                    github_app,
                    argv: cmd,
                })
                .await
            }
            CiCmd::VerifyProof {
                file,
                pubkey,
                expect_repo,
                expect_policy,
                expect_command_sha256,
                expect_lease_sha256,
            } => Ok(crate::ci::verify(
                &file,
                &pubkey,
                expect_repo.as_deref(),
                expect_policy.as_deref(),
                expect_command_sha256.as_deref(),
                expect_lease_sha256.as_deref(),
            )),
        },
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

#[allow(clippy::too_many_arguments)]
async fn cmd_import(
    source: &str,
    path: Option<String>,
    yes: bool,
    shred: bool,
    name: Option<String>,
    kind: Option<String>,
    allow_ssh_host: Vec<String>,
    known_hosts: Option<PathBuf>,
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
            known_hosts,
        )
        .await;
    }
    if !matches!(source, "gh" | "env" | "key") {
        return Err(BsvError::msg(format!("unknown import source `{source}`")));
    }
    let cwd = default_cwd()?;
    let plans = match source {
        "gh" => match plan_gh() {
            Ok(plans) => plans,
            // Newer gh keeps the token in the system keyring.
            Err(error) => match bsv_sandbox::gh_auth_token() {
                Ok(token) => vec![plan_named_key_as("gh", Some("github"), token)?],
                Err(fallback) => return Err(BsvError::msg(format!("{error}; {fallback}"))),
            },
        },
        "env" => plan_env(&cwd)?,
        "key" => {
            let key_name = name.ok_or_else(|| BsvError::msg("bsv import key requires --name"))?;
            let value = zeroize::Zeroizing::new(if let Ok(v) = std::env::var("BSV_IMPORT_VALUE") {
                v
            } else {
                rpassword::prompt_password("Secret value: ")
                    .map_err(|error| BsvError::msg(format!("secret prompt failed: {error}")))?
            });
            vec![plan_named_key_as(
                &key_name,
                kind.as_deref(),
                value.to_string(),
            )?]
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
    let imported = call_gated(
        &client,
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
    known_hosts: Option<PathBuf>,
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
    if let Some(file) = known_hosts {
        body["known_hosts"] = json!(std::fs::read_to_string(file)?);
    }
    let imported = call_gated(client, "ImportSsh", body).await?;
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
) -> Result<i32> {
    let (client, _guard) = client().await?;
    let passphrase = passphrase_from_env_or_prompt(false)?;
    ensure_unlocked(&client, &passphrase).await?;
    let pem = zeroize::Zeroizing::new(std::fs::read_to_string(key_file)?);
    let parsed_perms = bsv_core::github_app::parse_permissions(&permissions)?;
    let body = json!({
        "name": name,
        "app_id": app_id,
        "installation_id": installation_id,
        "repo": repo,
        "permissions": parsed_perms,
        "pem": pem.as_str(),
        "vault_passphrase": passphrase.as_str()
    });
    let imported = call_gated(&client, "ImportGithubApp", body).await?;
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
    secret: Option<String>,
    allow: Vec<String>,
    allow_ssh_host: Vec<String>,
    ssh_key: Option<String>,
    github_app: Option<String>,
    require_approval: bool,
    timeout: u64,
    cmd: Vec<String>,
) -> Result<i32> {
    let profiles = Profile::parse_set(profile)?;
    if profiles.contains(&Profile::Drill) {
        return Err(BsvError::msg("use `bsv drill` for the drill profile"));
    }
    let (client, _guard) = client().await?;
    ensure_unlocked_prompt(&client).await?;
    let outcome = run_session(
        &client,
        RunOpts {
            profile: Profile::set_name(&profiles),
            allow,
            allow_ssh_host,
            ssh_key,
            github_app,
            approval_grant: None,
            argv: cmd,
            cwd: default_cwd()?,
            timeout_s: timeout,
            require_approval,
        },
        secret,
        bsv_sandbox::IoMode::detect(),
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
    let profiles = Profile::parse_set(profile)?;
    if profiles.contains(&Profile::Drill) {
        return Err(BsvError::msg("use `bsv drill` for the drill profile"));
    }
    let (client, _guard) = client().await?;
    ensure_unlocked_prompt(&client).await?;
    let outcome = broker_via_daemon(
        &client,
        BrokerOpts {
            profile: Profile::set_name(&profiles),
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
    verify: Option<String>,
    pubkey: Option<String>,
    export_signed: Option<String>,
    out: Option<String>,
) -> Result<i32> {
    let mut export = export_signed.or(out).map(|path| (path, None, None));
    match command {
        Some(AuditCmd::VerifyBundle { path, pubkey }) => {
            return cmd_audit_verify_bundle(&path, Some(&pubkey)).await;
        }
        Some(AuditCmd::Checkpoint) => {
            let (client, _guard) = client().await?;
            let cp = client.call("AuditCheckpoint", json!({})).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&cp)
                    .map_err(|error| BsvError::msg(error.to_string()))?
            );
            return Ok(0);
        }
        Some(AuditCmd::Pubkey) => {
            println!("{}", audit_pubkey().await?);
            return Ok(0);
        }
        Some(AuditCmd::Export { out, since, until }) => {
            let since = since
                .map(|t| audit_export::parse_time(&t, false))
                .transpose()?;
            let until = until
                .map(|t| audit_export::parse_time(&t, true))
                .transpose()?;
            export = Some((out, since, until));
        }
        None => {}
    }
    if let Some(path) = verify.as_deref() {
        if !path.is_empty() {
            return cmd_audit_verify_bundle(path, pubkey.as_deref()).await;
        }
        if pubkey.is_some() {
            return Err(BsvError::msg("--pubkey needs a bundle path after --verify"));
        }
    }
    let (client, _guard) = client().await?;
    if let Some((path, since, until)) = export {
        warn_if_license_expired(&client).await?;
        let done = audit_export::download(&client, Path::new(&path), since, until).await?;
        println!(
            "wrote signed audit bundle to {path} rows={} segments={} tip={}",
            done.rows, done.segments, done.chain_tail
        );
        return Ok(0);
    }
    if verify.is_some() {
        let checked = client.call("AuditVerify", json!({})).await?;
        println!(
            "audit chain ok rows={}",
            checked.get("rows").and_then(|v| v.as_i64()).unwrap_or(0)
        );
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
    ensure_unlocked_prompt(&client).await?;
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
                let hosts: Vec<&str> = item
                    .get("hosts")
                    .and_then(|v| v.as_array())
                    .map(|h| h.iter().filter_map(|h| h.as_str()).collect())
                    .unwrap_or_default();
                let scope = match item.get("repo").and_then(|v| v.as_str()) {
                    Some(repo) => format!("repo={repo}"),
                    None if hosts.is_empty() => "hosts=none (unusable)".into(),
                    None => format!("hosts={}", hosts.join(",")),
                };
                println!(
                    "{}\tkind={}\t{scope}",
                    item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    item.get("kind").and_then(|v| v.as_str()).unwrap_or("")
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
    call_gated(
        &client,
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
            let rec = call_gated(&client, "ApproverPair", body).await?;
            println!(
                "paired approver {} key_id={}",
                rec.get("label").and_then(|v| v.as_str()).unwrap_or(&label),
                rec.get("key_id").and_then(|v| v.as_str()).unwrap_or("-")
            );
            eprintln!("Every session and vault change now needs a signature from a paired approver. Keep a backup of the key; see APPROVALS.md.");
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
            let mut body = json!({ "key_id": key_id });
            if let (Some(challenge_id), Some(signer), Some(signature)) =
                (challenge, signer_key_id, signature)
            {
                body["approval"] = json!({
                    "challenge_id": challenge_id,
                    "key_id": signer,
                    "signature": signature
                });
            }
            call_gated(&client, "ApproverRemove", body).await?;
            println!("removed approver {key_id}");
            Ok(0)
        }
    }
}

async fn cmd_pending() -> Result<i32> {
    let (client, _guard) = client().await?;
    let resp = client.call("ApprovalList", json!({})).await?;
    let items = resp
        .get("approvals")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        println!("no pending approval requests");
        return Ok(0);
    }
    for item in items {
        let encoded = item.get("encoded").and_then(|v| v.as_str()).unwrap_or("");
        let challenge = bsv_core::signer::decode_challenge(encoded)?;
        print!("{}", bsv_core::signer::describe(&challenge));
        println!("  bsv-approver sign {encoded}\n");
    }
    println!("Then submit the signature with `bsv approve <signature>`.");
    Ok(0)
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

async fn audit_pubkey() -> Result<String> {
    let (client, _guard) = client().await?;
    let resp = client.call("AuditPubkey", json!({})).await?;
    resp.get("pubkey")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| BsvError::msg("daemon did not return an audit key"))
}

async fn cmd_audit_verify_bundle(path: &str, pubkey: Option<&str>) -> Result<i32> {
    // The key embedded in a bundle proves nothing, so trust comes from the
    // caller or from the local daemon.
    let pubkey_hex = match pubkey {
        Some(key) if Path::new(key).is_file() => std::fs::read_to_string(key)?,
        Some(key) => key.to_string(),
        None => audit_pubkey().await.map_err(|error| {
            BsvError::msg(format!(
                "cannot read this vault's audit key ({error}); pass --pubkey HEX"
            ))
        })?,
    };
    let verifying = bsv_core::license::parse_pubkey_hex(pubkey_hex.trim())?;
    let done = audit_export::verify_path(Path::new(path), &verifying)?;
    println!(
        "audit bundle ok rows={} segments={} format=v{} tip={}",
        done.rows, done.segments, done.version, done.chain_tail
    );
    Ok(0)
}

async fn cmd_policy(command: PolicyCmd) -> Result<i32> {
    match command {
        PolicyCmd::Keygen { out_dir } => {
            std::fs::create_dir_all(&out_dir)?;
            let (seed, pubkey) = bsv_core::policy::generate_org_keypair();
            let key_path = std::path::Path::new(&out_dir).join("org.ed25519");
            let pub_path = std::path::Path::new(&out_dir).join("org-pubkey");
            if key_path.exists() {
                return Err(BsvError::msg(format!(
                    "{} already exists; refusing to overwrite it",
                    key_path.display()
                )));
            }
            let seed_hex = zeroize::Zeroizing::new(hex_encode(seed.as_slice()));
            write_private(&key_path, seed_hex.as_bytes())?;
            std::fs::write(&pub_path, hex_encode(&pubkey))?;
            println!("wrote org keypair to {out_dir}");
            Ok(0)
        }
        PolicyCmd::Sign { input, key, out } => {
            let raw = std::fs::read_to_string(&input)?;
            let policy = bsv_core::policy::parse_policy_for_signing(&raw)?;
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
        bsv_core::siem::parse_config(text)?;
        // Webhook URLs and HMAC keys are secrets that developers must not read.
        let dest = etc.join("siem.toml");
        if bsv_core::paths::packaged() {
            atomic_install_with(&dest, &raw, |file| {
                Ok(bsv_core::paths::restrict_to_daemon(file)?)
            })?;
        } else {
            atomic_install(&dest, &raw, 0o600)?;
        }
    }
    client.call("ConfigReload", json!({})).await?;
    println!("enrolled");
    Ok(0)
}

fn atomic_install(dest: &std::path::Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    atomic_install_with(dest, bytes, |file| {
        Ok(file.set_permissions(std::fs::Permissions::from_mode(mode))?)
    })
}

fn atomic_install_with(
    dest: &std::path::Path,
    bytes: &[u8],
    protect: impl FnOnce(&std::fs::File) -> Result<()>,
) -> Result<()> {
    let tmp = dest.with_file_name(format!(
        "{}.tmp",
        dest.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("install")
    ));
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::remove_file(&tmp) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let written = (|| -> Result<()> {
        file.write_all(bytes)?;
        protect(&file)?;
        file.sync_all()?;
        Ok(std::fs::rename(&tmp, dest)?)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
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
            let backup = call_gated(
                &client,
                "VaultExport",
                json!({
                    "vault_passphrase": passphrase.as_str(),
                    "export_passphrase": export_pass.as_str()
                }),
            )
            .await?;
            let bytes = serde_json::to_vec_pretty(&backup)
                .map_err(|error| BsvError::msg(error.to_string()))?;
            write_private(Path::new(&out), &bytes)?;
            println!("wrote encrypted vault backup to {out}");
            Ok(0)
        }
        VaultCmd::Restore { input, overwrite } => {
            let export_pass = export_passphrase()?;
            let raw = std::fs::read_to_string(&input)?;
            let backup: serde_json::Value =
                serde_json::from_str(&raw).map_err(|error| BsvError::msg(error.to_string()))?;
            call_gated(
                &client,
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

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bsv_core::ci_guard::{JobLease, ProofExpectations};
use bsv_core::client::read_event;
use bsv_core::session::default_cwd;
use bsv_sandbox::{
    git_repo_state, notify_send, preflight_ci, sha256_file, VaultSession, VaultSessionConfig,
};
use serde_json::json;
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::error::{BsvError, Result};
use crate::run::ensure_daemon;

pub struct CiRunOptions {
    pub lease_path: String,
    pub entitlement_path: Option<String>,
    pub proof_out: String,
    pub github_app: Option<String>,
    pub argv: Vec<String>,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum CiPolicyPreset {
    GithubSelfHostedReadonly,
    GithubSelfHostedPrBot,
    AgentStrictHooks,
}

pub struct CiPolicyOptions {
    pub preset: CiPolicyPreset,
    pub out: String,
    pub repo: String,
    pub branch: String,
    pub job_id: String,
    pub approval_key_id: String,
    pub agent_config: String,
    pub max_duration_secs: u64,
    pub max_requests: u64,
    pub max_usd_cents: u64,
    pub argv: Vec<String>,
}

pub fn init_policy(options: CiPolicyOptions) -> Result<i32> {
    if options.max_duration_secs == 0 || options.max_requests == 0 || options.max_usd_cents == 0 {
        return Err(BsvError::msg(
            "CI policy duration, request, and budget limits must be greater than zero",
        ));
    }
    let cwd = default_cwd()?;
    let agent_path = canonical_agent_path(&cwd, &options.agent_config)?;
    let agent_hash = sha256_file(&agent_path)?;
    let allowed = match options.preset {
        CiPolicyPreset::GithubSelfHostedReadonly => {
            vec![
                (
                    "api.github.com",
                    &["GET", "POST"][..],
                    vec!["/repos/*", "/graphql"],
                ),
                ("github.com", &["GET"][..], vec!["/*"]),
            ]
        }
        CiPolicyPreset::GithubSelfHostedPrBot => {
            vec![
                (
                    "api.github.com",
                    &["GET", "POST", "PUT", "PATCH"][..],
                    vec!["/repos/*", "/graphql"],
                ),
                ("github.com", &["GET"][..], vec!["/*"]),
            ]
        }
        CiPolicyPreset::AgentStrictHooks => {
            vec![
                (
                    "api.github.com",
                    &["GET", "POST", "PUT", "PATCH"][..],
                    vec!["/repos/*", "/graphql"],
                ),
                ("github.com", &["GET"][..], vec!["/*"]),
                ("api.openai.com", &["POST"][..], vec!["/v1/*"]),
                ("api.anthropic.com", &["POST"][..], vec!["/v1/*"]),
            ]
        }
    };
    let mut allowed_hosts = Vec::new();
    let mut allowed_methods_paths = Vec::new();
    for (host, methods, paths) in allowed {
        allowed_hosts.push(host.to_string());
        for method in methods {
            for path in &paths {
                let rule = bsv_core::ci_guard::MethodPathRule {
                    host: host.to_string(),
                    method: (*method).to_string(),
                    path: (*path).to_string(),
                };
                if !allowed_methods_paths.contains(&rule) {
                    allowed_methods_paths.push(rule);
                }
            }
        }
    }
    let now = bsv_core::ci_guard::now_ts();
    let lease = JobLease {
        schema_version: bsv_core::ci_guard::CI_LEASE_SCHEMA_VERSION,
        policy_version: format!("ci-policy-{}", env!("CARGO_PKG_VERSION")),
        lease_id: uuid::Uuid::new_v4().to_string(),
        repo: options.repo,
        branch: options.branch,
        job_id: options.job_id,
        command_sha256: bsv_core::ci_guard::command_sha256(&options.argv)?,
        agent_config_path: options.agent_config,
        agent_config_sha256: agent_hash,
        allowed_hosts,
        allowed_methods_paths,
        workflow_write_deny: true,
        cross_repo_deny: true,
        additional_immutable_paths: vec![
            ".claude/settings.local.json".into(),
            ".vscode/tasks.json".into(),
            "CLAUDE.md".into(),
            "AGENTS.md".into(),
        ],
        max_duration_secs: options.max_duration_secs,
        max_requests: options.max_requests,
        max_usd_cents: options.max_usd_cents,
        expires_at: now + options.max_duration_secs as i64,
        approval: bsv_core::ci_guard::LeaseApproval {
            key_id: options.approval_key_id,
            signature_ed25519: "00".repeat(64),
        },
    };
    lease.validate()?;
    write_private_file(
        &options.out,
        &serde_json::to_vec_pretty(&lease).map_err(|error| BsvError::msg(error.to_string()))?,
    )?;
    println!(
        "created unsigned CI lease {}; sign it with bsv ci sign-lease before use",
        options.out
    );
    Ok(0)
}

pub async fn preflight() -> Result<i32> {
    let local = preflight_ci()?;
    let (client, _guard) = ensure_daemon().await?;
    let daemon = client.call("CiPreflight", json!({})).await?;
    println!(
        "bubblewrap={} cgroup_v2={} pid_group_tools={}",
        local.bubblewrap, local.cgroup_v2_wrapper, local.pid_group_tools_ready
    );
    println!(
        "daemon_uid={} runner_uid={} socket={} mode={}",
        daemon
            .get("daemon_uid")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        daemon
            .get("runner_uid")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        daemon
            .get("socket")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-"),
        daemon
            .get("socket_mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-")
    );
    Ok(0)
}

pub async fn pubkey() -> Result<i32> {
    let (client, _guard) = ensure_daemon().await?;
    let response = client.call("CiProofPubkey", json!({})).await?;
    println!(
        "{}",
        response
            .get("pubkey")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| BsvError::msg("daemon returned no CI proof public key"))?
    );
    Ok(0)
}

pub fn sign_lease(lease_path: &str, key_file: &str, out: &str) -> Result<i32> {
    let raw = std::fs::read_to_string(lease_path)?;
    let mut lease = JobLease::parse(&raw)?;
    let key_raw = std::fs::read(key_file)?;
    let seed: [u8; 32] = if key_raw.len() == 32 {
        key_raw
            .as_slice()
            .try_into()
            .map_err(|_| BsvError::msg("approver key file has the wrong length"))?
    } else if let Ok(text) = std::str::from_utf8(&key_raw) {
        if text.trim().len() == 64 && text.trim().bytes().all(|b| b.is_ascii_hexdigit()) {
            bsv_core::license::parse_seed_hex(text.trim())?
        } else {
            *bsv_core::signer::ApproverKey::load(
                std::path::Path::new(key_file),
                &crate::approval::approver_passphrase(false)?,
            )?
            .seed_bytes()
        }
    } else {
        return Err(BsvError::msg(
            "approver key file must contain raw 32 bytes, hex, or an encrypted approver key",
        ));
    };
    let seed = Zeroizing::new(seed);
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pubkey = hex::encode(signing.verifying_key().to_bytes());
    if lease.approval.key_id.trim_matches('0').is_empty() {
        lease.approval.key_id = pubkey;
    }
    lease.approval.signature_ed25519 = bsv_core::ci_guard::sign_lease_approval(&lease, &seed)?;
    let bytes =
        serde_json::to_vec_pretty(&lease).map_err(|error| BsvError::msg(error.to_string()))?;
    write_private_file(out, &bytes)?;
    println!("signed lease written to {out}");
    Ok(0)
}

pub async fn run(options: CiRunOptions) -> Result<i32> {
    preflight().await?;
    if options.argv.is_empty() {
        return Err(BsvError::msg("missing command after --"));
    }
    let lease_raw = std::fs::read_to_string(&options.lease_path)?;
    let lease = JobLease::parse(&lease_raw)?;
    let entitlement = options
        .entitlement_path
        .as_deref()
        .map(std::fs::read_to_string)
        .transpose()?;
    let cwd = default_cwd()?;
    let agent_path = canonical_agent_path(&cwd, &lease.agent_config_path)?;
    let agent_hash = sha256_file(&agent_path)?;
    if !agent_hash.eq_ignore_ascii_case(&lease.agent_config_sha256) {
        return Err(BsvError::msg(
            "DENIED_POLICY: agent/config hash changed before launch",
        ));
    }
    let command_hash = bsv_core::ci_guard::command_sha256(&options.argv)?;
    if command_hash != lease.command_sha256 {
        return Err(BsvError::msg(
            "DENIED_POLICY: CI command hash does not match exact argv",
        ));
    }
    let before = git_repo_state(&cwd)?;
    let immutable = immutable_paths(&cwd, &lease);
    let (client, daemon_guard) = ensure_daemon().await?;
    let start = client
        .call(
            "CiRunStart",
            json!({
                "lease": lease_raw,
                "entitlement": entitlement,
                "argv": options.argv,
                "agent_config_sha256": agent_hash,
                "repo_state_before": {
                    "commit": before.commit,
                    "tree": before.tree
                },
                "cwd": cwd,
                "github_app": options.github_app
            }),
        )
        .await?;
    let session_id = start
        .get("session_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| BsvError::msg("CiRunStart missing session_id"))?
        .to_string();
    let session_dir = PathBuf::from(
        start
            .get("session_dir")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| BsvError::msg("CiRunStart missing session_dir"))?,
    );
    let phantom_env = start
        .get("phantom_env")
        .and_then(serde_json::Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(key, value)| value.as_str().map(|v| (key.clone(), v.to_string())))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let phantom_values = phantom_env
        .iter()
        .map(|(_, value)| value.clone())
        .collect::<Vec<_>>();
    let ssh_enabled = start
        .get("ssh_enabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if ssh_enabled {
        client
            .call(
                "CiRevoke",
                json!({ "session_id": session_id, "reason": "ssh-not-permitted" }),
            )
            .await?;
        return Err(BsvError::msg(
            "DENIED_POLICY: SSH is not permitted for an immutable CI Guard lease",
        ));
    }
    let mut subscribe = client.subscribe(&session_id).await?;
    let session = VaultSession::spawn_with_read_only(
        VaultSessionConfig {
            argv: options.argv.clone(),
            cwd: cwd.clone(),
            session_dir,
            phantom_env,
            timeout_s: lease.max_duration_secs,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        },
        &immutable,
    )
    .await;
    let session = match session {
        Ok(session) => session,
        Err(error) => {
            let _ = client
                .call(
                    "CiRevoke",
                    json!({ "session_id": session_id, "reason": "sandbox-spawn-failed" }),
                )
                .await;
            return Err(error.into());
        }
    };
    let killer = session.killer();
    let killed = Arc::new(AtomicBool::new(false));
    let kill_started = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let monitor_done = Arc::new(Notify::new());
    let event_killer = killer.clone();
    let event_killed = Arc::clone(&killed);
    let event_kill_started = Arc::clone(&kill_started);
    let event_done = Arc::clone(&monitor_done);
    let event_watch = tokio::spawn(async move {
        loop {
            match read_event(&mut subscribe).await {
                Ok(event) if event.event == "tripwire" => {
                    *event_kill_started
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
                    event_killer.kill();
                    event_killed.store(true, Ordering::SeqCst);
                    notify_send("Buttersauce CI Guard", "CI lease tripwire: child killed");
                    return Some("tripwire".to_string());
                }
                Ok(event) if event.event == "end" => return None,
                Ok(_) => {}
                Err(_) => {
                    *event_kill_started
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
                    event_killer.kill();
                    event_killed.store(true, Ordering::SeqCst);
                    event_done.notify_waiters();
                    return Some("daemon-disconnected".to_string());
                }
            }
        }
    });
    let lease_killer = killer.clone();
    let lease_killed = Arc::clone(&killed);
    let lease_kill_started = Arc::clone(&kill_started);
    let monitor_client = client.clone();
    let monitor_session = session_id.clone();
    let monitor_path = agent_path.clone();
    let expected_hash = lease.agent_config_sha256.clone();
    let expires_at = lease.expires_at;
    let max_duration = lease.max_duration_secs;
    let started = Instant::now();
    let lease_watch = tokio::spawn(async move {
        loop {
            let reason = if bsv_core::ci_guard::now_ts() >= expires_at {
                Some("lease-expired")
            } else if started.elapsed() >= Duration::from_secs(max_duration) {
                Some("duration-limit")
            } else {
                match sha256_file(&monitor_path) {
                    Ok(current) if !current.eq_ignore_ascii_case(&expected_hash) => {
                        Some("agent-config-drift")
                    }
                    Err(_) => Some("agent-config-unreadable"),
                    _ => None,
                }
            };
            if let Some(reason) = reason {
                *lease_kill_started
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
                lease_killer.kill();
                lease_killed.store(true, Ordering::SeqCst);
                let _ = monitor_client
                    .call(
                        "CiRevoke",
                        json!({ "session_id": monitor_session, "reason": reason }),
                    )
                    .await;
                return reason.to_string();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    let wait = session.wait().await;
    lease_watch.abort();
    event_watch.abort();
    let kill_latency_us = if killed.load(Ordering::SeqCst) {
        kill_started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map(elapsed_us_ceil)
    } else {
        None
    };
    let kill_latency_ms = kill_latency_us.map(ceiling_ms_from_us);
    let (child_code, stdout, stderr) = match wait {
        Ok(output) => (output.code, output.stdout, output.stderr),
        Err(error) => (1, String::new(), error.to_string()),
    };
    let clean_stdout = scrub_ci_output(&stdout, &phantom_values);
    let clean_stderr = scrub_ci_output(&stderr, &phantom_values);
    if !clean_stdout.is_empty() {
        io::stdout().write_all(&clean_stdout)?;
    }
    if !clean_stderr.is_empty() {
        io::stderr().write_all(&clean_stderr)?;
    }
    let after = git_repo_state(&cwd)?;
    let workflow_violation = after
        .changed_files
        .iter()
        .chain(before.changed_files.iter())
        .any(|path| is_immutable_relative(path, &lease));
    let proof = client
        .call(
            "CiEnd",
            json!({
                "session_id": session_id,
                "exit_code": child_code,
                "repo_state_after": {
                    "commit": after.commit,
                    "tree": after.tree
                },
                "changed_files": after.changed_files,
                "workflow_violation": workflow_violation,
                "kill_latency_ms": kill_latency_ms
                ,"kill_latency_us": kill_latency_us
            }),
        )
        .await?;
    write_private_file(
        &options.proof_out,
        &serde_json::to_vec_pretty(&proof).map_err(|error| BsvError::msg(error.to_string()))?,
    )?;
    drop(daemon_guard);
    let proof_rejected = proof
        .get("payload")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|payload| {
            payload
                .get("tripwire")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                || payload
                    .get("revocation_reason")
                    .and_then(serde_json::Value::as_str)
                    .is_some()
        });
    if workflow_violation || proof_rejected || killed.load(Ordering::SeqCst) || child_code != 0 {
        return Ok(2);
    }
    Ok(0)
}

pub fn verify(
    file: &str,
    pubkey: &str,
    expect_repo: Option<&str>,
    expect_policy: Option<&str>,
    expect_command_sha256: Option<&str>,
    expect_lease_sha256: Option<&str>,
) -> i32 {
    let raw = match std::fs::read_to_string(file) {
        Ok(raw) => raw,
        Err(error) => {
            eprintln!("proof read failed: {error}");
            return 26;
        }
    };
    match bsv_core::ci_guard::verify_proof(
        &raw,
        pubkey,
        ProofExpectations {
            repo: expect_repo,
            policy: expect_policy,
            command_sha256: expect_command_sha256,
            lease_sha256: expect_lease_sha256,
        },
    ) {
        Ok(proof) => {
            println!(
                "proof=valid receipt_id={} repo={} lease_sha256={} audit_seq={} audit_hash={}",
                proof.receipt_id, proof.repo, proof.lease_sha256, proof.audit_seq, proof.audit_hash
            );
            0
        }
        Err(error) => {
            eprintln!("proof verification failed: {}", error.message());
            error.exit_code()
        }
    }
}

fn canonical_agent_path(cwd: &Path, relative: &str) -> Result<PathBuf> {
    let watched = cwd.join(relative);
    let path = std::fs::canonicalize(&watched)?;
    let cwd = std::fs::canonicalize(cwd)?;
    if !path.starts_with(&cwd)
        || !path.is_file()
        || std::fs::symlink_metadata(&watched)?
            .file_type()
            .is_symlink()
    {
        return Err(BsvError::msg(
            "DENIED_POLICY: agent config path is outside the repository, a symlink, or not a file",
        ));
    }
    Ok(watched)
}

fn immutable_paths(cwd: &Path, lease: &JobLease) -> Vec<PathBuf> {
    [
        ".github",
        ".claude",
        ".gemini",
        ".cursor",
        ".vscode/tasks.json",
        "CLAUDE.md",
        "AGENTS.md",
    ]
    .into_iter()
    .map(str::to_string)
    .chain(lease.additional_immutable_paths.iter().cloned())
    .map(|path| cwd.join(path))
    .filter(|path| path.exists())
    .collect()
}

fn is_immutable_relative(path: &str, lease: &JobLease) -> bool {
    let lower = path.trim_start_matches('/').to_ascii_lowercase();
    bsv_core::ci_guard::is_mandatory_immutable_path(&lower)
        || lease
            .additional_immutable_paths
            .iter()
            .any(|immutable| bsv_core::ci_guard::path_matches_immutable(&lower, immutable))
}

fn scrub_ci_output(output: &str, phantoms: &[String]) -> Vec<u8> {
    let mut text = output.to_string();
    for phantom in phantoms {
        let encodings = [
            phantom.clone(),
            hex::encode(phantom.as_bytes()),
            hex::encode(phantom.as_bytes()).to_ascii_uppercase(),
            bsv_core::phantom::encode_base64_std(phantom.as_bytes()),
            phantom
                .bytes()
                .map(|byte| format!("%{byte:02x}"))
                .collect::<String>(),
            phantom
                .bytes()
                .map(|byte| format!("%{byte:02X}"))
                .collect::<String>(),
        ];
        for needle in encodings {
            if !needle.is_empty() {
                text = text.replace(&needle, "[BSV-REDACTED]");
            }
        }
    }
    let refs = phantoms.iter().map(String::as_str).collect::<Vec<_>>();
    let matcher = bsv_core::phantom::SecretMatcher::new(&refs);
    if matcher.contains(text.as_bytes()) {
        return b"[BSV-REDACTED]".to_vec();
    }
    text.into_bytes()
}

fn write_private_file(path: &str, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn elapsed_us_ceil(start: Instant) -> u64 {
    let nanos = start.elapsed().as_nanos() as u64;
    nanos.saturating_add(999).saturating_div(1_000).max(1)
}

fn ceiling_ms_from_us(micros: u64) -> u64 {
    micros.saturating_add(999).saturating_div(1_000).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_core::phantom::encode_base64_std;

    #[test]
    fn output_sink_scrubs_raw_encoded_and_split_reflections() {
        let phantom = "ghp_BSVOutputCanary0123456789".to_string();
        let percent = phantom
            .bytes()
            .map(|byte| format!("%{byte:02x}"))
            .collect::<String>();
        let output = format!(
            "raw={phantom}\nbase64={}\nhex={}\nurl={percent}\n",
            encode_base64_std(phantom.as_bytes()),
            hex::encode(phantom.as_bytes())
        );
        let clean = String::from_utf8(scrub_ci_output(&output, &[phantom])).expect("utf8");
        assert!(!clean.contains("BSVOutputCanary"));
        assert_eq!(clean.matches("[BSV-REDACTED]").count(), 4);
    }
}

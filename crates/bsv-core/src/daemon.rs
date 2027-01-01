use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, Mutex, Semaphore};
use zeroize::Zeroizing;

use crate::approver::{
    self, ApprovalScope, ApprovalSubmission, ChallengeStore, PendingChallenge,
    DEFAULT_CHALLENGE_TTL_S,
};
use crate::audit::Audit;
use crate::error::{BsvError, Result};
use crate::guard::Owner;
use crate::ipc::{read_frame, write_frame};
use crate::license::{self, LicenseFile};
use crate::mock::{spawn_mock, MockRoute};
use crate::paths::{
    audit_path, bsv_home, daemon_sock_path, ensure_home, ensure_runtime, license_path, runtime_dir,
    vault_path,
};
use crate::peer::{peer_allowed, peer_cred, set_allow_uids, PeerCred};
use crate::profiles::Profile;
use crate::proto::{
    Request, Response, SessionEvent, DEFAULT_TTL_S, MAX_SECRET, MAX_SESSION_TTL_S, PROTOCOL_VERSION,
};
use crate::proxy::OriginMap;
use crate::session::{start_proxy_session, StartedSession};
use crate::vault::{UnlockedSecret, Vault};

const DRILL_DECOY: &str = "ghp_drilldecoyTOKENvalue0001";
const MAX_IPC_CONNECTIONS: usize = 256;
const MAX_SESSIONS: usize = 32;
const FREE_PASSPHRASE_ATTEMPTS: u32 = 5;

struct UnlockState {
    vault: Vault,
    secrets: Vec<UnlockedSecret>,
    drill_secret: Option<UnlockedSecret>,
    until: Instant,
}

struct LiveSession {
    token: Zeroizing<String>,
    deadline: Instant,
    started: StartedSession,
    ci: Option<CiLiveSession>,
}

struct CiLiveSession {
    runtime: Arc<crate::ci_guard::CiRuntime>,
    repo_before: crate::ci_guard::RepoState,
    credentials: Vec<crate::ci_guard::CredentialDecision>,
}

impl LiveSession {
    /// Only the process that opened the session, holding its token, may
    /// control it.
    fn owned_by(&self, cred: &PeerCred, body: &Value) -> bool {
        let given = body
            .get("session_token")
            .and_then(Value::as_str)
            .unwrap_or("");
        let want = self.token.as_bytes();
        let same = given.len() == want.len()
            && given
                .bytes()
                .zip(want)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        same && self.started.guard.owner.is_owner(cred)
    }
}

#[derive(Default)]
struct Throttle {
    failures: u32,
    blocked_until: Option<Instant>,
}

struct PendingApproval {
    owner_uid: u32,
    requester_pid: i32,
    profile: String,
    argv0: String,
    github_app: Option<String>,
    secret: Option<String>,
    ssh_key: Option<String>,
    scope: ApprovalScope,
    challenge_nonce: String,
    vault_id: String,
    issued_at: i64,
    expires_at: i64,
    deadline: Instant,
    decision: oneshot::Sender<bool>,
}

pub struct DaemonState {
    home: PathBuf,
    runtime: PathBuf,
    unlock: Option<UnlockState>,
    sessions: HashMap<String, LiveSession>,
    /// Sessions cut off but not yet fully torn down.
    closing: Vec<StartedSession>,
    /// Bumped whenever unlocked state is invalidated.
    epoch: u64,
    origins: OriginMap,
    drill_origins: Option<OriginMap>,
    org_policy: Option<crate::policy::OrgPolicy>,
    approvals: HashMap<String, PendingApproval>,
    challenges: ChallengeStore,
    throttle: Throttle,
}

fn record(home: &Path, kind: &str, detail: Value) {
    if let Ok(audit) = Audit::open(&audit_path(home)) {
        let _ = audit.append(kind, &detail);
    }
}

impl DaemonState {
    fn new(home: PathBuf, runtime: PathBuf) -> Self {
        Self {
            home,
            runtime,
            unlock: None,
            sessions: HashMap::new(),
            closing: Vec::new(),
            epoch: 0,
            origins: OriginMap::new(),
            drill_origins: None,
            org_policy: None,
            approvals: HashMap::new(),
            challenges: ChallengeStore::new(),
            throttle: Throttle::default(),
        }
    }

    fn unlocked_secrets(&mut self) -> Result<Vec<UnlockedSecret>> {
        Ok(self.unlocked()?.secrets.clone())
    }

    fn unlocked(&mut self) -> Result<&mut UnlockState> {
        self.expire_if_needed();
        self.unlock
            .as_mut()
            .ok_or_else(|| BsvError::msg("LOCKED: vault is locked"))
    }

    /// Idle expiry wipes the unlocked vault so nothing new can start. Sessions
    /// already running keep their own copy until their own deadline, which the
    /// reaper enforces; an explicit `Lock` still ends them.
    fn expire_if_needed(&mut self) {
        if let Some(state) = &self.unlock {
            if Instant::now() >= state.until {
                self.unlock = None;
                self.epoch += 1;
                self.challenges.clear();
                self.approvals.clear();
                record(&self.home, "lock", json!({ "reason": "expired" }));
            }
        }
    }

    fn close_session(&mut self, id: &str, reason: &str) -> bool {
        let Some(session) = self.sessions.remove(id) else {
            return false;
        };
        let tripped = session
            .started
            .tripwire_hit
            .load(std::sync::atomic::Ordering::SeqCst);
        session.started.cancel();
        record(
            &self.home,
            "session_end",
            json!({
                "uid": session.started.guard.owner.uid,
                "reason": if tripped { "tripwire" } else { reason }
            }),
        );
        self.closing.push(session.started);
        tripped
    }

    fn close_all(&mut self, reason: &str) {
        self.epoch += 1;
        let ids: Vec<String> = self.sessions.keys().cloned().collect();
        for id in ids {
            self.close_session(&id, reason);
        }
    }

    fn lock_vault(&mut self, reason: &str) {
        let was_open = self.unlock.take().is_some();
        self.challenges.clear();
        self.approvals.clear();
        self.close_all(reason);
        if was_open {
            record(&self.home, "lock", json!({ "reason": reason }));
        }
    }

    fn reap(&mut self) {
        self.expire_if_needed();
        let now = Instant::now();
        let mut done: Vec<(String, &str)> = Vec::new();
        for (id, session) in self.sessions.iter_mut() {
            if !session.started.guard.owner.alive() {
                done.push((id.clone(), "owner-exited"));
                continue;
            }
            if now < session.deadline {
                continue;
            }
            // CI proofs are written by CiEnd after the child exits. Keep the
            // live lease until that receipt is recorded; only trip the session.
            if let Some(ci) = &session.ci {
                ci.runtime.revoke("lease-expired");
                session
                    .started
                    .tripwire_hit
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                continue;
            }
            done.push((id.clone(), "expired"));
        }
        for (id, reason) in done {
            self.close_session(&id, reason);
        }
    }

    /// Run a passphrase check under the shared brute-force throttle.
    fn throttled<T>(&mut self, check: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
        if let Some(until) = self.throttle.blocked_until {
            let now = Instant::now();
            if now < until {
                return Err(BsvError::msg(format!(
                    "RATE_LIMITED: too many failed passphrase attempts; retry in {}s",
                    (until - now).as_secs() + 1
                )));
            }
        }
        let result = check(&vault_path(&self.home));
        match &result {
            Ok(_) => self.throttle = Throttle::default(),
            Err(error) if error.to_string().contains("decrypt failed") => {
                self.throttle.failures += 1;
                record(&self.home, "deny", json!({ "reason": "bad-passphrase" }));
                if self.throttle.failures >= FREE_PASSPHRASE_ATTEMPTS {
                    let step = (self.throttle.failures - FREE_PASSPHRASE_ATTEMPTS).min(4);
                    let wait = Duration::from_secs(30u64 << step);
                    self.throttle.blocked_until = Some(Instant::now() + wait);
                    let detail = json!({ "reason": "rate-limited" });
                    record(&self.home, "deny", detail.clone());
                    crate::siem::current().emit("deny", &detail);
                }
            }
            Err(_) => {}
        }
        result
    }

    fn verify_passphrase(&mut self, passphrase: &str) -> Result<()> {
        self.throttled(|path| Vault::verify_passphrase(path, passphrase))
    }

    fn refresh_secrets(&mut self) -> Result<()> {
        let unlock = self.unlocked()?;
        unlock.secrets = unlock.vault.unlock_all()?;
        unlock.until = Instant::now() + Duration::from_secs(DEFAULT_TTL_S);
        Ok(())
    }
}

/// Finish tearing down every session that has been cut off.
async fn drain_closing(state: &Arc<Mutex<DaemonState>>) {
    let closing = std::mem::take(&mut state.lock().await.closing);
    let mut set = tokio::task::JoinSet::new();
    for session in closing {
        set.spawn(session.stop());
    }
    while set.join_next().await.is_some() {}
}

pub struct ServeConfig {
    pub socket: PathBuf,
    pub allow_uids: Vec<u32>,
}

impl ServeConfig {
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            socket: daemon_sock_path()?,
            allow_uids: Vec::new(),
        })
    }
}

pub async fn serve() -> Result<()> {
    serve_with(ServeConfig::from_env()?).await
}

pub async fn serve_with(config: ServeConfig) -> Result<()> {
    crate::ca::install_crypto_provider();
    set_allow_uids(config.allow_uids);
    let home = bsv_home()?;
    let runtime = runtime_dir()?;
    ensure_home(&home)?;
    ensure_runtime(&runtime)?;
    let sock = config.socket;
    if let Some(parent) = sock.parent() {
        ensure_runtime(parent)?;
    }
    if sock.exists() {
        let _ = std::fs::remove_file(&sock);
    }
    let listener = UnixListener::bind(&sock)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o660))?;
        crate::paths::apply_system_group(&sock)?;
    }
    if let Ok(stale) = std::fs::read_dir(runtime.join("sessions")) {
        for entry in stale.flatten() {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
    let mut initial = DaemonState::new(home, runtime);
    if reload_org_and_siem(&mut initial).is_err() {
        tracing::debug!("org/siem reload failed");
    }
    crate::siem::install(crate::siem::start_from_disk());
    let state = Arc::new(Mutex::new(initial));
    let reaper_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            reaper_state.lock().await.reap();
            drain_closing(&reaper_state).await;
        }
    });
    let slots = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    loop {
        tokio::select! {
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = sighup.recv() => {
                let mut guard = state.lock().await;
                let _ = reload_org_and_siem(&mut guard);
                crate::siem::install(crate::siem::start_from_disk());
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    continue;
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    if handle_conn(stream, Arc::clone(&state)).await.is_err() {
                        tracing::debug!("ipc client failed");
                    }
                    drain_closing(&state).await;
                });
            }
        }
    }
    shutdown_state(state, &sock).await;
    Ok(())
}

async fn shutdown_state(state: Arc<Mutex<DaemonState>>, sock: &PathBuf) {
    state.lock().await.lock_vault("ended");
    drain_closing(&state).await;
    let _ = std::fs::remove_file(sock);
}

async fn handle_conn(mut stream: UnixStream, state: Arc<Mutex<DaemonState>>) -> Result<()> {
    let cred = peer_cred(&stream)?;
    if !peer_allowed(cred.uid) {
        {
            let guard = state.lock().await;
            if let Ok(audit) = Audit::open(&audit_path(&guard.home)) {
                let detail = json!({
                    "reason": "DENIED_PEER",
                    "uid": cred.uid,
                    "gid": cred.gid,
                    "pid": cred.pid
                });
                let _ = audit.append("deny", &detail);
                crate::siem::current().emit("peer_denied", &detail);
            }
        }
        let resp = Response::err("peer", "DENIED_PEER", "peer uid is not allowed");
        let _ = write_frame(&mut stream, &resp).await;
        return Ok(());
    }
    let req: Request = tokio::time::timeout(Duration::from_secs(10), read_frame(&mut stream))
        .await
        .map_err(|_| BsvError::msg("IPC request timed out"))??;
    if req.v != PROTOCOL_VERSION {
        write_frame(
            &mut stream,
            &Response::err(req.id, "VERSION", "unsupported protocol version"),
        )
        .await?;
        return Ok(());
    }
    if req.op == "RunSubscribe" {
        return handle_subscribe(stream, state, req, cred).await;
    }
    let run_start = req.op == "RunStart";
    let mut approved = None;
    if run_start {
        let require_approval = match req.body.get("require_approval") {
            None => false,
            Some(value) => match value.as_bool() {
                Some(value) => value,
                None => {
                    write_frame(
                        &mut stream,
                        &Response::err(req.id, "DENIED_POLICY", "invalid approval flag"),
                    )
                    .await?;
                    return Ok(());
                }
            },
        };
        if require_approval {
            tokio::select! {
                biased;
                result = wait_for_disconnect(&stream) => {
                    result?;
                    return Ok(());
                }
                result = request_approval(Arc::clone(&state), &req, cred.uid, cred.pid) => {
                    match result {
                        Ok(scope) => approved = Some(scope),
                        Err(error) => {
                            write_frame(&mut stream, &error_response(req.id, error)).await?;
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
    let result = match approved {
        Some(scope) => op_run_start(Arc::clone(&state), &req, cred, Some(scope), None).await,
        None => handle_op(Arc::clone(&state), &req, cred).await,
    };
    drain_closing(&state).await;
    let resp = match result {
        Ok(body) => Response::ok(req.id, body),
        Err(error) => error_response(req.id, error),
    };
    if let Err(error) = write_frame(&mut stream, &resp).await {
        if run_start {
            if let Some(id) = resp
                .body
                .as_ref()
                .and_then(|body| body.get("session_id"))
                .and_then(Value::as_str)
            {
                state.lock().await.close_session(id, "owner-exited");
            }
        }
        return Err(error);
    }
    Ok(())
}

async fn wait_for_disconnect(stream: &UnixStream) -> Result<()> {
    loop {
        stream.readable().await?;
        let mut byte = [0];
        match stream.try_read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(BsvError::msg("unexpected data while waiting for approval")),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

async fn handle_subscribe(
    mut stream: UnixStream,
    state: Arc<Mutex<DaemonState>>,
    req: Request,
    cred: PeerCred,
) -> Result<()> {
    let session_id = req
        .body
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let refusal = {
        let guard = state.lock().await;
        match guard.sessions.get(&session_id) {
            Some(session) if session.owned_by(&cred, &req.body) => None,
            Some(_) => Some(("DENIED_PEER", "session belongs to another process")),
            None => Some(("NOT_FOUND", "session not found")),
        }
    };
    if let Some((code, message)) = refusal {
        return write_frame(&mut stream, &Response::err(req.id, code, message)).await;
    }
    write_frame(
        &mut stream,
        &Response::ok(req.id, json!({ "subscribed": true })),
    )
    .await?;
    let frame = |event: &str, detail: Value| SessionEvent {
        v: PROTOCOL_VERSION,
        session_id: session_id.clone(),
        event: event.into(),
        detail,
    };
    loop {
        let snapshot = {
            let mut guard = state.lock().await;
            guard.sessions.get_mut(&session_id).map(|session| {
                let trip = session
                    .started
                    .tripwire_hit
                    .load(std::sync::atomic::Ordering::SeqCst);
                let mut events = Vec::new();
                while let Ok(event) = session.started.events.try_recv() {
                    events.push(event);
                }
                (trip, events, session.started.guard.clone())
            })
        };
        let Some((trip, events, guard)) = snapshot else {
            write_frame(&mut stream, &frame("end", json!({}))).await?;
            break;
        };
        let mut sent_trip = false;
        for payload in events {
            let name = payload
                .get("event")
                .and_then(Value::as_str)
                .unwrap_or("inject");
            let detail = payload.get("detail").cloned().unwrap_or(json!({}));
            write_frame(&mut stream, &frame(name, detail)).await?;
            if name == "tripwire" {
                sent_trip = true;
                break;
            }
        }
        if trip && !sent_trip {
            write_frame(&mut stream, &frame("tripwire", json!({}))).await?;
        }
        if trip || sent_trip {
            break;
        }
        tokio::select! {
            _ = guard.cancelled() => {
                // A tripwire cancels the guard too; let the next pass report it.
                let live = state.lock().await.sessions.contains_key(&session_id);
                if live {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            _ = wait_for_disconnect(&stream) => break,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    Ok(())
}

/// Messages that are fixed strings or carry only daemon-chosen numbers.
const SAFE_PREFIXES: &[&str] = &[
    "RATE_LIMITED",
    "WEAK_PASSPHRASE",
    "INVALID",
    "NO_SECRET",
    "EXPORT_TOO_LARGE",
    "BUSY",
    "DENIED_POLICY",
];

/// Older free-form messages mapped to fixed, input-free explanations.
const KNOWN_ERRORS: &[(&str, &str, &str)] = &[
    (
        "unknown profile",
        "INVALID",
        "unknown profile (use github, llm, pkg, ssh, agent, or a comma-separated combination)",
    ),
    ("invalid profile", "INVALID", "invalid profile combination"),
    (
        "cannot widen profile",
        "DENIED_POLICY",
        "host is outside the selected profile; --allow can only narrow it",
    ),
    (
        "is denied by org policy",
        "DENIED_POLICY",
        "policy_violation: host is denied by org policy",
    ),
    (
        "outside org allowlist",
        "DENIED_POLICY",
        "policy_violation: host is outside the org allowlist",
    ),
    (
        "exceeds org max",
        "DENIED_POLICY",
        "policy_violation: session timeout exceeds the org policy maximum",
    ),
    (
        "test origins disabled",
        "DENIED_POLICY",
        "test origins are disabled in this build",
    ),
    (
        "requested --ssh-key",
        "NOT_FOUND",
        "the requested --ssh-key was not found",
    ),
    (
        "refuses to overwrite",
        "EXISTS",
        "the vault already holds secrets; pass --overwrite to restore over them",
    ),
    ("vault already exists", "EXISTS", "vault already exists"),
    (
        "approver key already exists",
        "EXISTS",
        "this approver key is already paired",
    ),
    (
        "not initialized",
        "NOT_FOUND",
        "vault is not initialized; run `bsv init`",
    ),
    ("approver not found", "NOT_FOUND", "approver not found"),
    ("github_app `", "NOT_FOUND", "GitHub App not found"),
    ("secret `", "NOT_FOUND", "secret not found"),
    ("drill not started", "INVALID", "drill not started"),
    (
        "invalid OpenSSH private key",
        "INVALID",
        "not a valid OpenSSH private key",
    ),
    (
        "unsupported SSH key type",
        "INVALID",
        "only Ed25519 SSH keys are supported",
    ),
    (
        "encrypted SSH key requires",
        "BAD_PASSPHRASE",
        "this SSH key is encrypted; its passphrase is required",
    ),
    (
        "SSH key decrypt failed",
        "BAD_PASSPHRASE",
        "wrong passphrase for the SSH key",
    ),
    ("invalid SSH port", "INVALID", "invalid SSH port"),
    ("SSH host is empty", "INVALID", "SSH host is empty"),
    (
        "must be a non-empty numeric",
        "INVALID",
        "app_id and installation_id must be numeric",
    ),
    (
        "unsupported vault backup",
        "INVALID",
        "unsupported vault backup version",
    ),
    (
        "backup digest mismatch",
        "INVALID",
        "backup file is corrupt",
    ),
    ("backup ", "INVALID", "backup file is malformed"),
    (
        "license issuer public key",
        "INVALID",
        "malformed Ed25519 public key",
    ),
    ("unknown op", "INVALID", "unknown operation"),
    ("secret too large", "INVALID", "secret is too large"),
];

fn error_response(id: String, error: BsvError) -> Response {
    if let BsvError::ApprovalRequired(body) = error {
        let mut resp = Response::err(
            id,
            "APPROVAL_REQUIRED",
            "this action needs a signed approval from a paired approver",
        );
        resp.body = Some(*body);
        return resp;
    }
    let message = error.to_string();
    if let Some((prefix, rest)) = message.split_once(": ") {
        if SAFE_PREFIXES.contains(&prefix) {
            return Response::err(id, prefix, rest);
        }
    }
    if message.starts_with("AUDIT_SENSITIVE") {
        return Response::err(id, "AUDIT_SENSITIVE", "Historical audit data requires review; securely archive and rotate the ledger before signed export");
    }
    if message.starts_with("LOCKED") {
        return Response::err(id, "LOCKED", "Vault is locked; run `bsv unlock`");
    }
    if message.contains("DENIED_PEER") {
        return Response::err(id, "DENIED_PEER", "Peer is not allowed");
    }
    for (needle, code, text) in KNOWN_ERRORS {
        if message.contains(needle) {
            return Response::err(id, code, *text);
        }
    }
    let (code, text) = if message.contains("already") {
        ("EXISTS", "Resource already exists")
    } else if message.contains("not found") {
        ("NOT_FOUND", "Resource not found")
    } else if message.contains("decrypt failed") {
        ("BAD_PASSPHRASE", "Wrong passphrase or corrupt data")
    } else if message.contains("passphrase") {
        ("BAD_PASSPHRASE", "A passphrase is required for this action")
    } else if message.contains("expired") {
        ("DENIED_POLICY", "License or policy is expired")
    } else if message.contains("license") {
        (
            "INVALID",
            "License is invalid or was not issued for this build",
        )
    } else if message.contains("policy_violation") || message.contains("policy") {
        ("DENIED_POLICY", "policy_violation")
    } else if message.contains("GitHub") || message.contains("github") {
        (
            "UPSTREAM",
            "GitHub App request failed; check the app, installation and permissions",
        )
    } else if message.contains("permission")
        || message.contains("repo")
        || message.contains("PEM")
        || message.contains("RSA")
    {
        ("INVALID", "Invalid GitHub App settings or private key")
    } else if message.ends_with("required") || matches!(error, BsvError::Json(_)) {
        ("INVALID", "A required field is missing or malformed")
    } else if message.contains("requires") || message.contains("missing") {
        ("NO_SECRET", "Required resource is missing")
    } else if message.contains("audit") {
        ("AUDIT_INVALID", "Audit ledger failed verification")
    } else {
        ("INTERNAL", "Daemon request failed")
    };
    Response::err(id, code, text)
}

async fn handle_op(state: Arc<Mutex<DaemonState>>, req: &Request, cred: PeerCred) -> Result<Value> {
    let uid = cred.uid;
    match req.op.as_str() {
        "Ping" => Ok(json!({
            "daemon": "buttersauce-vaultd",
            "version": env!("CARGO_PKG_VERSION")
        })),
        "Init" => op_init(state, req).await,
        "Unlock" => op_unlock(state, req, uid).await,
        "Lock" => op_lock(state).await,
        "Status" => op_status(state).await,
        "StatusJson" => op_status_json(state).await,
        "DesktopStatus" => op_desktop_status(state).await,
        "ConfigReload" => op_config_reload(state).await,
        "PolicyShow" => op_policy_show(state).await,
        "ProfileList" => op_profile_list(state).await,
        "PolicyInstallCheck" => op_policy_install_check(state, req).await,
        "Import" => op_import(state, req, uid).await,
        "ImportSsh" => op_import_ssh(state, req, uid).await,
        "ImportGithubApp" => op_import_github_app(state, req, uid).await,
        "List" => op_list(state, false).await,
        "ListMetadata" => op_list(state, true).await,
        "Rm" => op_rm(state, req, uid).await,
        "AuditList" => op_audit_list(state, req).await,
        "DesktopAuditList" => op_desktop_audit_list(state, req).await,
        "AuditVerify" => op_audit_verify(state).await,
        "AuditCheckpoint" => op_audit_checkpoint(state).await,
        "AuditPubkey" => op_audit_pubkey(state).await,
        "AuditExportBegin" => op_audit_export_begin(state, req).await,
        "AuditExportPage" => op_audit_export_page(state, req).await,
        "AuditExportSigned" => op_audit_export_signed(state).await,
        "DesktopAuditExportSigned" => op_desktop_audit_export_signed(state).await,
        "VaultExport" => op_vault_export(state, req, uid).await,
        "VaultRestore" => op_vault_restore(state, req, uid).await,
        "LicenseStatus" => op_license_status(state).await,
        "LicenseSet" => op_license_set(state, req).await,
        "SetOrigin" => op_set_origin(state, req).await,
        "DrillStart" => op_drill_start(state).await,
        "ApproverPair" => op_approver_pair(state, req, uid).await,
        "ApproverList" => op_approver_list(state).await,
        "ApproverRemove" => op_approver_remove(state, req, uid).await,
        "ApprovalChallenge" => op_approval_challenge(state, req, uid).await,
        "ApprovalSubmit" => op_approval_submit(state, req, uid).await,
        "ApprovalList" => op_approval_list(state, uid).await,
        "ApprovalDecide" => op_approval_decide(state, req, uid).await,
        "RunStart" => op_run_start(state, req, cred, None, None).await,
        "CiPreflight" => op_ci_preflight(state, uid).await,
        "CiRunStart" => op_ci_run_start(state, req, cred).await,
        "CiRevoke" => op_ci_revoke(state, req, cred).await,
        "CiEnd" => op_ci_end(state, req, cred).await,
        "CiProofPubkey" => op_ci_proof_pubkey(state).await,
        "RunKill" | "RunEnd" => op_run_end(state, req, cred).await,
        other => Err(BsvError::msg(format!("unknown op {other}"))),
    }
}

async fn op_profile_list(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let mut guard = state.lock().await;
    guard.expire_if_needed();
    let org = guard.org_policy.as_ref();
    let profiles: Vec<Value> = [Profile::Github, Profile::Llm, Profile::Pkg, Profile::Ssh]
        .into_iter()
        .map(|profile| {
            let local = crate::profiles::Policy::for_profile(profile, &[]);
            let merged = match org {
                Some(org) => crate::policy::narrow_http_policy(local.clone(), org),
                None => local.clone(),
            };
            let hosts: Vec<Value> = local
                .hosts
                .iter()
                .map(|rule| {
                    json!({
                        "host": rule.host,
                        "inject": rule.inject,
                        "org_blocked": !merged.host_allowed(&rule.host)
                    })
                })
                .collect();
            let methods: Vec<&str> = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
                .into_iter()
                .filter(|method| {
                    local.method_allowed(method)
                        && org.is_none_or(|policy| {
                            crate::policy::method_allowed_by_org(policy, method)
                        })
                })
                .collect();
            let org_blocked_methods: Vec<&str> = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
                .into_iter()
                .filter(|method| {
                    local.method_allowed(method)
                        && org.is_some_and(|policy| {
                            !crate::policy::method_allowed_by_org(policy, method)
                        })
                })
                .collect();
            let restricted_paths = if profile == Profile::Github {
                crate::profiles::GITHUB_RESTRICTED_PATH_PREFIXES
            } else {
                &[]
            };
            json!({ "name": profile.as_str(), "hosts": hosts, "methods": methods,
                "org_blocked_methods": org_blocked_methods, "restricted_paths": restricted_paths })
        })
        .collect();
    let constraints = org.map(|policy| {
        json!({
            "denied_path_prefixes": policy.denied_path_prefixes,
            "allowed_ssh_hosts": policy.allowed_ssh_hosts,
            "denied_ssh_hosts": policy.denied_ssh_hosts,
            "allowed_hosts": policy.allowed_hosts,
            "denied_hosts": policy.denied_hosts
        })
    });
    let mut result = crate::siem::current()
        .redact_secret(&json!({ "profiles": profiles, "org_constraints": constraints }));
    if let Some(unlock) = &guard.unlock {
        crate::proxy::scrub_secret_values(&mut result, &unlock.secrets);
    } else if let Some(constraints) = result
        .get_mut("org_constraints")
        .and_then(Value::as_object_mut)
    {
        for value in constraints.values_mut() {
            if let Some(items) = value.as_array_mut() {
                for item in items {
                    *item = json!("[redacted while locked]");
                }
            }
        }
    }
    Ok(result)
}

fn challenge_json(challenge: &PendingChallenge) -> Value {
    json!({
        "challenge_id": challenge.challenge_nonce,
        "challenge_nonce": challenge.challenge_nonce,
        "vault_id": challenge.vault_id,
        "requester_uid": challenge.requester_uid,
        "scope": challenge.scope,
        "issued_at": challenge.issued_at,
        "expires_at": challenge.expires_at,
    })
}

fn str_field<'a>(req: &'a Request, key: &str) -> Option<&'a str> {
    req.body
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn need<'a>(req: &'a Request, key: &str) -> Result<&'a str> {
    req.body
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg(format!("{key} required")))
}

fn list_field(req: &Request, key: &str) -> Vec<String> {
    req.body
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn digest(value: &Value) -> Result<String> {
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    Ok(approver::sha256_hex(&bytes))
}

/// Gate an operation on a paired approver. Without a grant or signature the
/// daemon issues the exact challenge the caller must get signed.
fn require_paired_approval_if_enrolled(
    guard: &mut DaemonState,
    req: &Request,
    uid: u32,
    expected_scope: &ApprovalScope,
    always_require: bool,
) -> Result<()> {
    let approvers = approver::load_approvers(&guard.home)?;
    if approvers.is_empty() {
        if always_require {
            return Err(BsvError::msg(
                "DENIED_POLICY: no approver is paired; run `bsv approver pair` first",
            ));
        }
        return Ok(());
    }
    let vault_id = Vault::vault_id(&vault_path(&guard.home))?;
    let outcome = if let Some(grant_id) = req.body.get("approval_grant").and_then(Value::as_str) {
        guard
            .challenges
            .consume_grant(grant_id, &vault_id, uid, expected_scope)
    } else if let Some(approval_val) = req.body.get("approval").filter(|v| !v.is_null()) {
        match serde_json::from_value::<ApprovalSubmission>(approval_val.clone()) {
            Ok(sub) => guard.challenges.verify_and_consume(
                &guard.home,
                &sub,
                &vault_id,
                uid,
                expected_scope,
            ),
            Err(_) => Err(BsvError::msg("DENIED_POLICY: invalid approval payload")),
        }
    } else {
        let challenge = guard.challenges.issue(
            vault_id,
            uid,
            expected_scope.clone(),
            DEFAULT_CHALLENGE_TTL_S,
        )?;
        let mut body = challenge_json(&challenge);
        body["encoded"] = json!(crate::signer::encode_challenge(&challenge)?);
        return Err(BsvError::ApprovalRequired(Box::new(body)));
    };
    let detail = json!({ "uid": uid, "action": expected_scope.action });
    match outcome {
        Ok(_) => {
            record(&guard.home, "approval_allow", detail);
            Ok(())
        }
        Err(error) => {
            record(&guard.home, "approval_deny", detail);
            Err(error)
        }
    }
}

async fn op_approver_pair(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    uid: u32,
) -> Result<Value> {
    let label = req
        .body
        .get("label")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("label required"))?;
    let pubkey_hex = req
        .body
        .get("pubkey")
        .or_else(|| req.body.get("pubkey_hex"))
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("pubkey required"))?;
    let parsed_key = license::parse_pubkey_hex(pubkey_hex)?;
    let normalized_hex = hex::encode(parsed_key.to_bytes());
    let mut guard = state.lock().await;
    let existing = approver::load_approvers(&guard.home)?;
    if existing.is_empty() {
        let vault_pass = req
            .body
            .get("vault_passphrase")
            .and_then(Value::as_str)
            .ok_or_else(|| BsvError::msg("vault_passphrase required for first approver"))?;
        guard.verify_passphrase(vault_pass)?;
    } else {
        let scope = ApprovalScope {
            action: "approver_pair".into(),
            payload_sha256: approver::sha256_hex(normalized_hex.as_bytes()),
            ..ApprovalScope::default()
        };
        require_paired_approval_if_enrolled(&mut guard, req, uid, &scope, true)?;
    }
    let rec = approver::add_approver(&guard.home, label, &normalized_hex)?;
    if existing.is_empty() {
        // Sessions opened before pairing were never approved.
        guard.close_all("vault-changed");
    }
    if let Ok(audit) = Audit::open(&audit_path(&guard.home)) {
        let _ = audit.append("approver_pair", &json!({ "uid": uid }));
    }
    Ok(serde_json::to_value(rec)?)
}

async fn op_approver_list(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let guard = state.lock().await;
    let approvers = approver::load_approvers(&guard.home)?;
    Ok(json!({ "approvers": approvers }))
}

async fn op_approver_remove(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    uid: u32,
) -> Result<Value> {
    let key_id = req
        .body
        .get("key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("key_id required"))?;
    let mut guard = state.lock().await;
    let scope = ApprovalScope {
        action: "approver_remove".into(),
        path_or_ref: key_id.to_string(),
        ..ApprovalScope::default()
    };
    require_paired_approval_if_enrolled(&mut guard, req, uid, &scope, true)?;
    approver::remove_approver(&guard.home, key_id)?;
    if let Ok(audit) = Audit::open(&audit_path(&guard.home)) {
        let _ = audit.append("approver_remove", &json!({ "uid": uid }));
    }
    Ok(json!({ "removed": true }))
}

async fn op_approval_challenge(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    uid: u32,
) -> Result<Value> {
    let action = req
        .body
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("action required"))?
        .to_string();
    let ttl_s = req
        .body
        .get("ttl_s")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_CHALLENGE_TTL_S);
    let scope = ApprovalScope {
        action,
        host: req
            .body
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        repo: req
            .body
            .get("repo")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        branch: req
            .body
            .get("branch")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        method: req
            .body
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        path_or_ref: req
            .body
            .get("path_or_ref")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        payload_sha256: req
            .body
            .get("payload_sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        session_id: req
            .body
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    let mut guard = state.lock().await;
    let vault_id = Vault::vault_id(&vault_path(&guard.home))?;
    let challenge = guard.challenges.issue(vault_id, uid, scope, ttl_s)?;
    let mut out = challenge_json(&challenge);
    out["encoded"] = json!(crate::signer::encode_challenge(&challenge)?);
    if let Some(key_id) = req.body.get("key_id").and_then(Value::as_str) {
        let payload = challenge.payload_for_key(key_id);
        out["canonical_json"] = json!(approver::canonical_json(&payload)?);
        out["signing_hash_sha256"] = json!(approver::signing_hash_hex(&payload)?);
    }
    Ok(out)
}

async fn op_approval_submit(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    uid: u32,
) -> Result<Value> {
    let challenge_id = req
        .body
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("challenge_id required"))?;
    let key_id = req
        .body
        .get("key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("key_id required"))?;
    let signature = req
        .body
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("signature required"))?;
    let sub = ApprovalSubmission {
        challenge_id: challenge_id.to_string(),
        key_id: key_id.to_string(),
        signature: signature.to_string(),
    };
    let mut guard = state.lock().await;
    let home = guard.home.clone();
    let vault_id = Vault::vault_id(&vault_path(&home))?;

    // Check if this challenge belongs to a waiting RunStart require_approval entry.
    let matching_approval_id = guard
        .approvals
        .iter()
        .find(|(_, pending)| pending.challenge_nonce == challenge_id)
        .map(|(id, _)| id.clone());
    if let Some(approval_id) = matching_approval_id {
        let pending = guard
            .approvals
            .get(&approval_id)
            .ok_or_else(|| BsvError::msg("DENIED_POLICY: approval is unavailable"))?;
        if pending.owner_uid != uid
            || pending.deadline <= Instant::now()
            || pending.decision.is_closed()
        {
            let _ = guard.challenges.remove(challenge_id);
            return Err(BsvError::msg("DENIED_POLICY: approval is unavailable"));
        }
        let expected_scope = pending.scope.clone();
        let approver =
            guard
                .challenges
                .verify_and_consume(&home, &sub, &vault_id, uid, &expected_scope)?;
        let pending = guard
            .approvals
            .remove(&approval_id)
            .ok_or_else(|| BsvError::msg("DENIED_POLICY: approval is unavailable"))?;
        pending
            .decision
            .send(true)
            .map_err(|_| BsvError::msg("DENIED_POLICY: approval has expired"))?;
        if let Ok(audit) = Audit::open(&audit_path(&home)) {
            let _ = audit.append("approval_allow", &json!({ "uid": uid }));
        }
        return Ok(json!({
            "approved": true,
            "approval_id": approval_id,
            "key_id": approver.key_id
        }));
    }

    let (grant_id, approver, challenge) = guard
        .challenges
        .submit_for_grant(&home, &sub, &vault_id, uid)?;
    if let Ok(audit) = Audit::open(&audit_path(&guard.home)) {
        let _ = audit.append("approval_allow", &json!({ "uid": uid }));
    }
    Ok(json!({
        "approved": true,
        "grant_id": grant_id,
        "key_id": approver.key_id,
        "expires_at": challenge.expires_at
    }))
}

/// Everything a RunStart will do, resolved before approval is requested.
struct RunPlan {
    profiles: Vec<Profile>,
    allow: Vec<String>,
    allow_ssh_host: Vec<String>,
    argv0: String,
    ssh_key: Option<String>,
    secret: Option<String>,
    github_app: Option<(String, crate::github_app::StoredGithubApp)>,
    timeout_s: u64,
    secrets: Vec<UnlockedSecret>,
    scope: ApprovalScope,
}

fn policy_violation(home: &Path, error: BsvError) -> BsvError {
    let detail = json!({ "detail": error.to_string() });
    record(home, "policy_violation", detail.clone());
    crate::siem::current().emit("policy_violation", &detail);
    error
}

fn plan_run(
    guard: &mut DaemonState,
    req: &Request,
    ci_lease: Option<&crate::ci_guard::JobLease>,
) -> Result<RunPlan> {
    let mut profiles = Profile::parse_set(need(req, "profile")?)?;
    let mut allow = list_field(req, "allow");
    if let Some(lease) = ci_lease {
        let policy = crate::profiles::Policy::for_ci(lease)?;
        profiles = policy.profiles.clone();
        allow = lease.allowed_hosts.clone();
    }
    let profile_name = Profile::set_name(&profiles);
    let mut allow_ssh_host = list_field(req, "allow_ssh_host");
    let argv0 = str_field(req, "argv0").unwrap_or("cmd").to_string();
    let mut ssh_key = str_field(req, "ssh_key").map(str::to_string);
    let mut app_req = str_field(req, "github_app").map(str::to_string);
    let secret = str_field(req, "secret").map(str::to_string);
    let timeout_s = req
        .body
        .get("timeout_s")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_TTL_S);
    if timeout_s == 0 || timeout_s > MAX_SESSION_TTL_S {
        return Err(BsvError::msg(format!(
            "INVALID: session timeout must be between 1 and {MAX_SESSION_TTL_S} seconds"
        )));
    }
    let org = guard.org_policy.clone();
    if let Some(org) = &org {
        if org.is_expired() {
            return Err(policy_violation(
                &guard.home,
                BsvError::msg("org policy is expired"),
            ));
        }
        crate::policy::check_cli_hosts(org, &allow)
            .and_then(|()| crate::policy::check_cli_ssh_hosts(org, &allow_ssh_host))
            .map_err(|e| policy_violation(&guard.home, e))?;
        if let Some(max_ttl) = org.max_session_ttl_secs {
            if timeout_s > max_ttl {
                let error = BsvError::msg(format!(
                    "policy_violation: session TTL {timeout_s} exceeds org max {max_ttl}"
                ));
                return Err(policy_violation(&guard.home, error));
            }
        }
    } else if crate::paths::org_policy_path().exists() || crate::paths::org_pubkey_path().exists() {
        return Err(BsvError::msg(
            "DENIED_POLICY: org policy is present but not active",
        ));
    }
    let mut policy = if let Some(lease) = ci_lease {
        crate::profiles::Policy::for_ci(lease)?
    } else {
        crate::profiles::Policy::for_profiles(&profiles, &allow)?
    };
    if let Some(org) = &org {
        policy = crate::policy::narrow_http_policy(policy, org);
    }

    let mut secrets = if profiles == [Profile::Drill] {
        vec![guard
            .unlocked()?
            .drill_secret
            .clone()
            .ok_or_else(|| BsvError::msg("drill not started"))?]
    } else {
        guard.unlocked_secrets()?
    };
    let wants_github = profiles.contains(&Profile::Github);
    if app_req.is_some() && !wants_github {
        return Err(BsvError::msg(
            "INVALID: --github-app needs the github profile",
        ));
    }
    if let Some(name) = &secret {
        let kind = secrets
            .iter()
            .find(|s| &s.name == name)
            .map(|s| crate::session::effective_kind(s).to_string())
            .ok_or_else(|| BsvError::msg("secret `selected` not found"))?;
        if kind == "github_app" && wants_github && app_req.is_none() {
            app_req = Some(name.clone());
        } else if kind == "ssh"
            && (profiles.contains(&Profile::Ssh) || !allow_ssh_host.is_empty())
            && ssh_key.is_none()
        {
            ssh_key = Some(name.clone());
        } else if profiles.len() == 1 {
            secrets.retain(|s| &s.name == name);
        } else {
            // In a combined session the choice replaces others of its kind.
            secrets.retain(|s| &s.name == name || crate::session::effective_kind(s) != kind);
            if kind == "github" {
                secrets.retain(|s| s.kind != "github_app");
            }
        }
    }

    let mut github_app = None;
    if wants_github {
        let entry = match &app_req {
            Some(name) => Some(
                secrets
                    .iter()
                    .find(|s| s.kind == "github_app" && &s.name == name)
                    .ok_or_else(|| BsvError::msg("github_app `selected` not found"))?,
            ),
            None if !secrets
                .iter()
                .any(|s| crate::session::effective_kind(s) == "github") =>
            {
                secrets.iter().find(|s| s.kind == "github_app")
            }
            None => None,
        };
        if let Some(entry) = entry {
            github_app = Some((
                entry.name.clone(),
                crate::github_app::load_stored_github_app(entry.value.as_str())?,
            ));
        }
    }
    // Strip every GitHub PAT and App key; only the minted token is used.
    let mut check_profiles = profiles.clone();
    if github_app.is_some() {
        secrets.retain(|s| crate::session::effective_kind(s) != "github");
        check_profiles.retain(|p| *p != Profile::Github);
    }
    secrets.retain(|s| s.kind != "github_app");
    let chosen = if ci_lease.is_some() {
        crate::session::select_secrets_for_ci(&check_profiles, &secrets)?
    } else {
        crate::session::select_secrets(&check_profiles, &secrets)?
    };

    if profiles.contains(&Profile::Ssh) && allow_ssh_host.is_empty() {
        allow_ssh_host = crate::session::default_ssh_hosts(&secrets, ssh_key.as_deref())?;
        if allow_ssh_host.is_empty() {
            return Err(BsvError::msg(
                "DENIED_POLICY: no allowed SSH host configured; pass --allow-ssh-host",
            ));
        }
        if let Some(org) = &org {
            crate::policy::check_cli_ssh_hosts(org, &allow_ssh_host)
                .map_err(|e| policy_violation(&guard.home, e))?;
        }
    }
    let ssh_wanted = !allow_ssh_host.is_empty();
    let mut kept = chosen;
    let mut names: Vec<String> = kept.iter().map(|s| s.name.clone()).collect();
    if ssh_wanted {
        for s in secrets {
            if s.kind == "ssh" && ssh_key.as_ref().is_none_or(|k| *k == s.name) {
                names.push(s.name.clone());
                kept.push(s);
            }
        }
    }

    let mut hosts: Vec<String> = policy.hosts.iter().map(|r| r.host.clone()).collect();
    hosts.extend(allow_ssh_host.iter().map(|h| format!("ssh:{h}")));
    let argv = list_field(req, "argv");
    let cwd = str_field(req, "cwd").unwrap_or("");
    let mut parts = vec![format!("profile={profile_name}"), format!("cmd={argv0}")];
    let mut repo = String::new();
    let mut app_name = String::new();
    if let Some((name, app)) = &github_app {
        repo.clone_from(&app.repo);
        app_name.clone_from(name);
        parts.push(format!("github_app={name}"));
        parts.push(format!(
            "permissions={}",
            crate::github_app::canonical_permissions_string(&app.permissions)
        ));
    }
    if !names.is_empty() {
        parts.push(format!("credentials={}", names.join(",")));
    }
    parts.push(format!("timeout={timeout_s}s"));
    if !cwd.is_empty() {
        parts.push(format!("cwd={cwd}"));
    }
    if !argv.is_empty() {
        parts.push(format!("argv={}", serde_json::to_string(&argv)?));
    }
    let mut path_or_ref = parts.join(" ");
    if path_or_ref.len() > 8000 {
        let mut cut = 8000;
        while !path_or_ref.is_char_boundary(cut) {
            cut -= 1;
        }
        path_or_ref.truncate(cut);
        path_or_ref.push_str(" …[display shortened; full command is covered by the hash]");
    }
    let scope = ApprovalScope {
        action: "run_session".into(),
        host: hosts.join(","),
        payload_sha256: digest(&json!({
            "allow": allow,
            "allow_ssh_host": allow_ssh_host,
            "argv": argv,
            "argv0": argv0,
            "credentials": names,
            "cwd": cwd,
            "github_app": app_name,
            "profile": profile_name,
            "repo": repo,
            "secret": secret,
            "ssh_key": ssh_key,
            "timeout_s": timeout_s,
        }))?,
        repo,
        path_or_ref,
        ..ApprovalScope::default()
    };
    Ok(RunPlan {
        profiles,
        allow,
        allow_ssh_host,
        argv0,
        ssh_key,
        secret,
        github_app,
        timeout_s,
        secrets: kept,
        scope,
    })
}

/// Blocking approval: wait for a paired device to decide on this request.
async fn request_approval(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    uid: u32,
    pid: i32,
) -> Result<ApprovalScope> {
    let timeout = match req.body.get("approval_timeout_s") {
        None => 60,
        Some(value) => value
            .as_u64()
            .filter(|seconds| (1..=60).contains(seconds))
            .ok_or_else(|| {
                BsvError::msg("DENIED_POLICY: approval timeout must be between 1 and 60 seconds")
            })?,
    };
    let id = uuid::Uuid::new_v4().to_string();
    let (sender, receiver) = oneshot::channel();
    let (challenge_nonce, scope) = {
        let mut guard = state.lock().await;
        if approver::load_approvers(&guard.home)?.is_empty() {
            return Err(BsvError::msg(
                "DENIED_POLICY: --require-approval needs a paired approver; run `bsv approver pair` first",
            ));
        }
        guard.approvals.retain(|_, pending| {
            pending.deadline > Instant::now() && !pending.decision.is_closed()
        });
        if guard.approvals.len() >= 128 {
            return Err(BsvError::msg("DENIED_POLICY: too many pending approvals"));
        }
        let plan = plan_run(&mut guard, req, None)?;
        let vault_id = Vault::vault_id(&vault_path(&guard.home))?;
        let challenge =
            guard
                .challenges
                .issue(vault_id.clone(), uid, plan.scope.clone(), timeout)?;
        let nonce = challenge.challenge_nonce.clone();
        guard.approvals.insert(
            id.clone(),
            PendingApproval {
                owner_uid: uid,
                requester_pid: pid,
                profile: Profile::set_name(&plan.profiles),
                argv0: plan.argv0,
                github_app: plan.github_app.map(|(name, _)| name),
                secret: plan.secret,
                ssh_key: plan.ssh_key,
                scope: plan.scope.clone(),
                challenge_nonce: nonce.clone(),
                vault_id,
                issued_at: challenge.issued_at,
                expires_at: challenge.expires_at,
                deadline: Instant::now() + Duration::from_secs(timeout),
                decision: sender,
            },
        );
        (nonce, plan.scope)
    };
    let approved = matches!(
        tokio::time::timeout(Duration::from_secs(timeout), receiver).await,
        Ok(Ok(true))
    );
    {
        let mut guard = state.lock().await;
        guard.approvals.remove(&id);
        let _ = guard.challenges.remove(&challenge_nonce);
    }
    if approved {
        Ok(scope)
    } else {
        Err(BsvError::msg(
            "DENIED_POLICY: approval rejected or timed out",
        ))
    }
}

async fn op_approval_list(state: Arc<Mutex<DaemonState>>, uid: u32) -> Result<Value> {
    let mut guard = state.lock().await;
    let now = Instant::now();
    guard
        .approvals
        .retain(|_, pending| pending.deadline > now && !pending.decision.is_closed());
    let approvals: Vec<Value> = guard
        .approvals
        .iter()
        .filter(|(_, pending)| pending.owner_uid == uid)
        .map(|(id, pending)| {
            let encoded = crate::signer::encode_challenge(&PendingChallenge {
                vault_id: pending.vault_id.clone(),
                challenge_nonce: pending.challenge_nonce.clone(),
                requester_uid: pending.owner_uid,
                scope: pending.scope.clone(),
                issued_at: pending.issued_at,
                expires_at: pending.expires_at,
            })
            .unwrap_or_default();
            json!({
                "encoded": encoded,
                "id": id,
                "challenge_id": pending.challenge_nonce,
                "challenge_nonce": pending.challenge_nonce,
                "vault_id": pending.vault_id,
                "action": pending.scope.action,
                "profile": pending.profile,
                "argv0": pending.argv0,
                "github_app": pending.github_app,
                "secret": pending.secret,
                "ssh_key": pending.ssh_key,
                "host": pending.scope.host,
                "repo": pending.scope.repo,
                "branch": pending.scope.branch,
                "method": pending.scope.method,
                "path_or_ref": pending.scope.path_or_ref,
                "payload_sha256": pending.scope.payload_sha256,
                "requester_uid": pending.owner_uid,
                "requester_pid": pending.requester_pid,
                "issued_at": pending.issued_at,
                "expires_at": pending.expires_at,
                "remaining_ms": pending.deadline.duration_since(now).as_millis() as u64
            })
        })
        .collect();
    Ok(json!({ "approvals": approvals }))
}

async fn op_approval_decide(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    uid: u32,
) -> Result<Value> {
    let id = req
        .body
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("approval id required"))?;
    let approved = req
        .body
        .get("approved")
        .and_then(Value::as_bool)
        .ok_or_else(|| BsvError::msg("approval decision required"))?;
    let mut guard = state.lock().await;
    let (owner_uid, expected_scope, challenge_nonce, vault_id, valid) = {
        let pending = guard
            .approvals
            .get(id)
            .ok_or_else(|| BsvError::msg("DENIED_POLICY: approval is unavailable"))?;
        (
            pending.owner_uid,
            pending.scope.clone(),
            pending.challenge_nonce.clone(),
            pending.vault_id.clone(),
            pending.deadline > Instant::now() && !pending.decision.is_closed(),
        )
    };
    if !valid || owner_uid != uid {
        return Err(BsvError::msg("DENIED_POLICY: approval is unavailable"));
    }

    if !approved {
        // Explicit deny is permitted by the requester UID and burns the challenge.
        let _ = guard.challenges.remove(&challenge_nonce);
        let pending = guard
            .approvals
            .remove(id)
            .ok_or_else(|| BsvError::msg("DENIED_POLICY: approval is unavailable"))?;
        let _ = pending.decision.send(false);
        if let Ok(audit) = Audit::open(&audit_path(&guard.home)) {
            let _ = audit.append("approval_deny", &json!({ "uid": uid }));
        }
        return Ok(json!({ "decided": true }));
    }

    // Allowing a pending approval ALWAYS requires a valid paired-device Ed25519
    // signature matching pending.challenge_nonce, owner_uid, and full session scope.
    let key_id = req.body.get("key_id").and_then(Value::as_str);
    let signature = req.body.get("signature").and_then(Value::as_str);
    let (Some(key_id), Some(signature)) = (key_id, signature) else {
        let _ = guard.challenges.remove(&challenge_nonce);
        if let Some(removed) = guard.approvals.remove(id) {
            let _ = removed.decision.send(false);
        }
        return Err(BsvError::msg(
            "DENIED_POLICY: same-UID self-approval is disabled; paired-device signature required",
        ));
    };

    let sub = ApprovalSubmission {
        challenge_id: challenge_nonce.clone(),
        key_id: key_id.to_string(),
        signature: signature.to_string(),
    };
    let home = guard.home.clone();
    if let Err(err) =
        guard
            .challenges
            .verify_and_consume(&home, &sub, &vault_id, uid, &expected_scope)
    {
        if let Some(removed) = guard.approvals.remove(id) {
            let _ = removed.decision.send(false);
        }
        return Err(err);
    }

    let pending = guard
        .approvals
        .remove(id)
        .ok_or_else(|| BsvError::msg("DENIED_POLICY: approval is unavailable"))?;
    pending
        .decision
        .send(true)
        .map_err(|_| BsvError::msg("DENIED_POLICY: approval has expired"))?;
    if let Ok(audit) = Audit::open(&audit_path(&guard.home)) {
        let _ = audit.append("approval_allow", &json!({ "uid": uid }));
    }
    Ok(json!({ "decided": true }))
}

fn passphrase_of(req: &Request) -> Result<Zeroizing<String>> {
    let value = req
        .body
        .get("passphrase")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("passphrase required"))?;
    if value.is_empty() {
        return Err(BsvError::msg("passphrase must not be empty"));
    }
    Ok(Zeroizing::new(value.to_string()))
}

async fn op_init(state: Arc<Mutex<DaemonState>>, req: &Request) -> Result<Value> {
    let passphrase = passphrase_of(req)?;
    let guard = state.lock().await;
    ensure_home(&guard.home)?;
    let path = vault_path(&guard.home);
    if path.exists() {
        return Err(BsvError::msg("vault already exists"));
    }
    crate::crypto::check_new_passphrase(&passphrase)?;
    Vault::init(&path, &passphrase)?;
    let audit = Audit::open(&audit_path(&guard.home))?;
    audit.append("init", &json!({ "ok": true }))?;
    Ok(json!({ "initialized": true }))
}

async fn op_unlock(state: Arc<Mutex<DaemonState>>, req: &Request, uid: u32) -> Result<Value> {
    let passphrase = passphrase_of(req)?;
    let mut guard = state.lock().await;
    guard.expire_if_needed();
    let vault = guard.throttled(|path| Vault::unlock(path, &passphrase))?;
    let secrets = vault.unlock_all()?;
    let drill_secret = guard.unlock.take().and_then(|u| u.drill_secret);
    guard.unlock = Some(UnlockState {
        vault,
        secrets,
        drill_secret,
        until: Instant::now() + Duration::from_secs(DEFAULT_TTL_S),
    });
    record(&guard.home, "unlock", json!({ "uid": uid }));
    Ok(json!({ "unlocked": true, "ttl_s": DEFAULT_TTL_S }))
}

fn check_overwrite(guard: &mut DaemonState, req: &Request, overwrites: bool) -> Result<()> {
    if overwrites {
        let pass = need(req, "vault_passphrase")?;
        guard.verify_passphrase(pass)?;
    }
    Ok(())
}

async fn op_import(state: Arc<Mutex<DaemonState>>, req: &Request, uid: u32) -> Result<Value> {
    let items = req
        .body
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| BsvError::msg("items required"))?;
    let mut guard = state.lock().await;
    guard.unlocked()?;
    if items.is_empty() {
        return Err(BsvError::msg("INVALID: nothing to import"));
    }
    let mut parsed = Vec::new();
    let mut overwrites = false;
    for item in items {
        let field = |k: &str| item.get(k).and_then(Value::as_str).unwrap_or("");
        let (name, kind, value) = (field("name"), field("kind"), field("value"));
        crate::import::validate_credential(name, kind, value)?;
        overwrites |= guard.unlocked()?.vault.contains(name)?;
        parsed.push((
            name.to_string(),
            kind.to_string(),
            Zeroizing::new(value.to_string()),
        ));
    }
    check_overwrite(&mut guard, req, overwrites)?;
    let scope = ApprovalScope {
        action: "import".into(),
        path_or_ref: parsed
            .iter()
            .map(|(n, k, _)| format!("{n} ({k})"))
            .collect::<Vec<_>>()
            .join(", "),
        payload_sha256: digest(&Value::Array(items.clone()))?,
        ..ApprovalScope::default()
    };
    require_paired_approval_if_enrolled(&mut guard, req, uid, &scope, false)?;
    guard.unlocked()?.vault.put_all(&parsed)?;
    guard.refresh_secrets()?;
    if overwrites {
        guard.close_all("vault-changed");
    }
    let audit = Audit::open(&audit_path(&guard.home))?;
    for (name, kind, _) in &parsed {
        audit.append("import", &json!({ "name": name, "kind": kind, "uid": uid }))?;
    }
    let imported: Vec<&String> = parsed.iter().map(|(n, _, _)| n).collect();
    Ok(json!({ "imported": imported }))
}

async fn op_list(state: Arc<Mutex<DaemonState>>, redact: bool) -> Result<Value> {
    let mut guard = state.lock().await;
    let secrets = guard.unlocked_secrets()?;
    let mut list = Vec::new();
    for secret in &secrets {
        if secret.kind == "ssh" {
            list.push(crate::ssh::metadata_from_stored(
                &secret.name,
                secret.value.as_str(),
            )?);
        } else if secret.kind == "github_app" {
            list.push(crate::github_app::metadata_from_stored(
                &secret.name,
                secret.value.as_str(),
            )?);
        } else {
            let hosts: Vec<&str> =
                crate::binding::bindings_for(crate::session::effective_kind(secret))
                    .iter()
                    .map(|b| b.host)
                    .collect();
            list.push(json!({
                "name": secret.name,
                "kind": secret.kind,
                "hosts": hosts
            }));
        }
    }
    if redact {
        for (item, secret) in list.iter_mut().zip(&secrets) {
            *item = crate::siem::current().redact_secret(item);
            crate::proxy::scrub_secret_values(item, &secrets);
            item["name_redacted"] =
                json!(item.get("name").and_then(Value::as_str) != Some(secret.name.as_str()));
        }
    }
    Ok(json!({ "secrets": list }))
}

async fn op_lock(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    state.lock().await.lock_vault("locked");
    drain_closing(&state).await;
    Ok(json!({ "locked": true }))
}

async fn op_import_ssh(state: Arc<Mutex<DaemonState>>, req: &Request, uid: u32) -> Result<Value> {
    let name = need(req, "name")?;
    let key = need(req, "key")?;
    crate::import::validate_name(name)?;
    let known_hosts = str_field(req, "known_hosts").unwrap_or("");
    if key.len() > MAX_SECRET || known_hosts.len() > MAX_SECRET {
        return Err(BsvError::msg("secret too large"));
    }
    state.lock().await.unlocked()?;
    let passphrase = req.body.get("passphrase").and_then(Value::as_str);
    let allowed_hosts = list_field(req, "allowed_hosts");
    for host in &allowed_hosts {
        crate::ssh::parse_host_port(host)?;
    }
    let mut stored = crate::ssh::store_ssh_secret(key, passphrase, allowed_hosts.clone())?;
    if !known_hosts.trim().is_empty() {
        stored = crate::ssh::with_known_hosts(&stored, known_hosts)?;
    }
    let meta = crate::ssh::metadata_from_stored(name, stored.as_str())?;
    let mut guard = state.lock().await;
    let overwrites = guard.unlocked()?.vault.contains(name)?;
    check_overwrite(
        &mut guard,
        req,
        overwrites || !allowed_hosts.is_empty() || !known_hosts.trim().is_empty(),
    )?;
    let scope = ApprovalScope {
        action: "import_ssh".into(),
        host: allowed_hosts.join(","),
        path_or_ref: format!(
            "{name} {} pinned_host_keys={}",
            meta["fingerprint"].as_str().unwrap_or(""),
            meta["known_hosts"].as_array().map_or(0, Vec::len)
        ),
        payload_sha256: approver::sha256_hex(stored.as_bytes()),
        ..ApprovalScope::default()
    };
    require_paired_approval_if_enrolled(&mut guard, req, uid, &scope, false)?;
    guard.unlocked()?.vault.put(name, "ssh", stored.as_str())?;
    guard.refresh_secrets()?;
    if overwrites {
        guard.close_all("vault-changed");
    }
    let audit = Audit::open(&audit_path(&guard.home))?;
    audit.append(
        "import",
        &json!({ "name": name, "kind": "ssh", "uid": uid, "fingerprint": meta.get("fingerprint") }),
    )?;
    Ok(meta)
}

async fn op_import_github_app(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    uid: u32,
) -> Result<Value> {
    let name = req
        .body
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("name required"))?;
    let app_id = req
        .body
        .get("app_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("app_id required"))?;
    let installation_id = req
        .body
        .get("installation_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("installation_id required"))?;
    let repo = req
        .body
        .get("repo")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("repo required"))?;
    let pem = req
        .body
        .get("pem")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("pem required"))?;
    if pem.len() > MAX_SECRET {
        return Err(BsvError::msg("secret too large"));
    }
    let permissions = if let Some(obj) = req.body.get("permissions").and_then(Value::as_object) {
        let specs: Vec<String> = obj
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|lvl| format!("{k}:{lvl}")))
            .collect();
        crate::github_app::parse_permissions(&specs)?
    } else if let Some(arr) = req.body.get("permissions").and_then(Value::as_array) {
        let specs: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        crate::github_app::parse_permissions(&specs)?
    } else {
        crate::github_app::parse_permissions(&[])?
    };
    crate::import::validate_name(name)?;
    let stored =
        crate::github_app::store_github_app(app_id, installation_id, repo, permissions, pem)?;
    let meta = crate::github_app::metadata_from_stored(name, stored.as_str())?;

    let mut guard = state.lock().await;
    let overwrites = guard.unlocked()?.vault.contains(name)?;
    check_overwrite(&mut guard, req, overwrites)?;
    let scope = ApprovalScope {
        action: "import_github_app".into(),
        repo: meta
            .get("repo")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        path_or_ref: format!("{name} permissions={}", meta["permissions"]),
        payload_sha256: approver::sha256_hex(stored.as_bytes()),
        ..ApprovalScope::default()
    };
    require_paired_approval_if_enrolled(&mut guard, req, uid, &scope, false)?;
    guard
        .unlocked()?
        .vault
        .put(name, "github_app", stored.as_str())?;
    guard.refresh_secrets()?;
    if overwrites {
        guard.close_all("vault-changed");
    }
    let audit = Audit::open(&audit_path(&guard.home))?;
    audit.append(
        "import",
        &json!({ "name": name, "kind": "github_app", "uid": uid }),
    )?;
    Ok(meta)
}

fn emit_audit_checkpoint(home: &std::path::Path) -> Option<crate::audit::AuditCheckpoint> {
    let vault_id = Vault::vault_id(&vault_path(home)).ok()?;
    let audit = Audit::open(&audit_path(home)).ok()?;
    let cp = audit.checkpoint(&vault_id).ok()?;
    crate::siem::current().emit_checkpoint(&cp);
    Some(cp)
}

async fn op_audit_checkpoint(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let guard = state.lock().await;
    let vault_id = Vault::vault_id(&vault_path(&guard.home))?;
    let audit = Audit::open(&audit_path(&guard.home))?;
    let cp = audit.checkpoint(&vault_id)?;
    crate::siem::current().emit_checkpoint(&cp);
    Ok(serde_json::to_value(cp)?)
}

async fn op_rm(state: Arc<Mutex<DaemonState>>, req: &Request, uid: u32) -> Result<Value> {
    let name = need(req, "name")?;
    let vault_pass = need(req, "vault_passphrase")?;
    let mut guard = state.lock().await;
    guard.unlocked()?;
    guard.verify_passphrase(vault_pass)?;
    if !guard.unlocked()?.vault.contains(name)? {
        return Err(BsvError::msg("secret `selected` not found"));
    }
    let scope = ApprovalScope {
        action: "rm".into(),
        path_or_ref: name.to_string(),
        ..ApprovalScope::default()
    };
    require_paired_approval_if_enrolled(&mut guard, req, uid, &scope, false)?;
    guard.unlocked()?.vault.remove(name)?;
    guard.refresh_secrets()?;
    guard.close_all("vault-changed");
    record(&guard.home, "remove", json!({ "name": name, "uid": uid }));
    Ok(json!({ "removed": true }))
}

/// Run ledger work off the async workers and outside the daemon lock.
async fn with_ledger<T: Send + 'static>(
    state: &Arc<Mutex<DaemonState>>,
    work: impl FnOnce(&Path, Audit) -> Result<T> + Send + 'static,
) -> Result<T> {
    let home = state.lock().await.home.clone();
    tokio::task::spawn_blocking(move || {
        let audit = Audit::open(&audit_path(&home))?;
        work(&home, audit)
    })
    .await
    .map_err(|_| BsvError::msg("ledger task failed"))?
}

async fn op_audit_list(state: Arc<Mutex<DaemonState>>, req: &Request) -> Result<Value> {
    let limit = req
        .body
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(100)
        .min(1000) as i64;
    let rows = with_ledger(&state, move |_, audit| audit.tail(limit)).await?;
    let out: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let safe = row.safe_to_disclose();
            json!({
                "seq": row.seq,
                "ts": row.ts,
                "kind": if safe { row.kind.as_str() } else { "legacy" },
                "detail_json": if safe { row.detail_json.as_str() } else { "{\"detail\":\"[legacy detail withheld]\"}" },
                "prev_hash": row.prev_hash,
                "entry_hash": row.entry_hash
            })
        })
        .collect();
    Ok(json!({ "rows": out }))
}

fn desktop_audit_detail(raw: &str) -> Result<Value> {
    let detail: Value = serde_json::from_str(raw)?;
    let clean = crate::audit::safe_detail(&detail)?;
    let shown = |key: &str| {
        clean
            .get(key)
            .and_then(Value::as_str)
            .filter(|v| *v != "[BSV-REDACTED]")
            .map(str::to_string)
    };
    let or_redacted =
        |key: &str| shown(key).or_else(|| detail.get(key).map(|_| "[redacted]".to_owned()));
    Ok(json!({
        "host": or_redacted("host"),
        "method": shown("method"),
        "profile": shown("profile"),
        "reason": shown("reason"),
        "path": or_redacted("path")
    }))
}

async fn op_desktop_audit_list(state: Arc<Mutex<DaemonState>>, req: &Request) -> Result<Value> {
    let mut response = op_audit_list(Arc::clone(&state), req).await?;
    let mut guard = state.lock().await;
    guard.expire_if_needed();
    let siem = crate::siem::current();
    let rows = response
        .get_mut("rows")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| BsvError::msg("invalid audit rows"))?;
    for row in rows {
        let detail = row
            .get("detail_json")
            .and_then(Value::as_str)
            .ok_or_else(|| BsvError::msg("invalid audit detail"))?;
        let mut detail = siem.redact_secret(&desktop_audit_detail(detail)?);
        if let Some(unlock) = &guard.unlock {
            crate::proxy::scrub_secret_values(&mut detail, &unlock.secrets);
        }
        if let Some(kind) = row.get_mut("kind") {
            *kind = siem.redact_secret(kind);
            if let Some(unlock) = &guard.unlock {
                crate::proxy::scrub_secret_values(kind, &unlock.secrets);
            }
        }
        row["detail_json"] = json!(detail.to_string());
        row.as_object_mut()
            .ok_or_else(|| BsvError::msg("invalid audit row"))?
            .retain(|key, _| matches!(key.as_str(), "seq" | "ts" | "kind" | "detail_json"));
    }
    Ok(response)
}

async fn op_audit_verify(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    with_ledger(&state, |_, audit| {
        audit.verify()?;
        let (rows, tip) = audit.tip()?;
        Ok(json!({ "ok": true, "tip": tip, "rows": rows }))
    })
    .await
}

async fn op_audit_pubkey(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let guard = state.lock().await;
    let signer = license::load_or_create_audit_signer(&guard.home)?;
    Ok(json!({ "pubkey": hex::encode(signer.verifying_key().as_bytes()) }))
}

async fn op_audit_export_begin(state: Arc<Mutex<DaemonState>>, req: &Request) -> Result<Value> {
    let since = req.body.get("since").and_then(Value::as_i64);
    let until = req.body.get("until").and_then(Value::as_i64);
    let signer = {
        let guard = state.lock().await;
        license::require_signed_export(&guard.home)?;
        license::load_or_create_audit_signer(&guard.home)?
    };
    with_ledger(&state, move |home, audit| {
        let vault_id = Vault::vault_id(&vault_path(home)).unwrap_or_else(|_| "unknown".into());
        let signed = crate::audit_export::begin(&audit, &signer, &vault_id, since, until)?;
        Ok(serde_json::to_value(signed)?)
    })
    .await
}

async fn op_audit_export_page(state: Arc<Mutex<DaemonState>>, req: &Request) -> Result<Value> {
    let after = req.body.get("after").and_then(Value::as_i64);
    let upto = req.body.get("upto").and_then(Value::as_i64);
    let (Some(after), Some(upto)) = (after, upto) else {
        return Err(BsvError::msg("INVALID: after and upto are required"));
    };
    with_ledger(&state, move |home, audit| {
        license::require_signed_export(home)?;
        Ok(json!({ "jsonl": crate::audit_export::page(&audit, after, upto)? }))
    })
    .await
}

async fn op_license_status(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let guard = state.lock().await;
    let status = license::load_installed(&guard.home)?;
    Ok(json!({
        "tier": status.tier.as_str(),
        "license_id": status.license_id,
        "holder": status.holder,
        "expires_at": status.expires_at,
        "features": status.features,
        "expired": status.expired
    }))
}

async fn op_license_set(state: Arc<Mutex<DaemonState>>, req: &Request) -> Result<Value> {
    let file: LicenseFile = serde_json::from_value(req.body.clone())?;
    let guard = state.lock().await;
    ensure_home(&guard.home)?;
    let status = license::install_license(&guard.home, &file)?;
    let audit = Audit::open(&audit_path(&guard.home))?;
    audit.append(
        "license",
        &json!({ "tier": status.tier.as_str(), "license_id": status.license_id }),
    )?;
    Ok(json!({
        "tier": status.tier.as_str(),
        "license_id": status.license_id
    }))
}

async fn op_audit_export_signed(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let guard = state.lock().await;
    license::require_signed_export(&guard.home)?;
    let audit = Audit::open(&audit_path(&guard.home))?;
    audit.export_signed_bundle(&guard.home)
}

async fn op_desktop_audit_export_signed(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let bundle = op_audit_export_signed(Arc::clone(&state)).await?;
    let mut guard = state.lock().await;
    let secrets = guard.unlocked_secrets()?;
    let mut redacted = crate::siem::current().redact_secret(&bundle);
    crate::proxy::scrub_secret_values(&mut redacted, &secrets);
    if redacted != bundle {
        return Err(BsvError::msg(
            "AUDIT_SENSITIVE: historical audit data contains a known secret",
        ));
    }
    Ok(bundle)
}

async fn op_set_origin(state: Arc<Mutex<DaemonState>>, req: &Request) -> Result<Value> {
    #[cfg(not(feature = "test-hooks"))]
    {
        let _ = (state, req);
        Err(BsvError::msg(
            "DENIED_POLICY: test origins disabled without test-hooks feature",
        ))
    }
    #[cfg(feature = "test-hooks")]
    {
        if !matches!(std::env::var("BSV_ALLOW_TEST_ORIGINS").as_deref(), Ok("1")) {
            return Err(BsvError::msg("DENIED_POLICY: test origins disabled"));
        }
        let host = req
            .body
            .get("host")
            .and_then(Value::as_str)
            .ok_or_else(|| BsvError::msg("host required"))?;
        let addr = req
            .body
            .get("addr")
            .and_then(Value::as_str)
            .ok_or_else(|| BsvError::msg("addr required"))?;
        let parsed: std::net::SocketAddr = addr
            .parse()
            .map_err(|_| BsvError::msg("invalid origin addr"))?;
        let guard = state.lock().await;
        guard.origins.insert(host, parsed).await;
        Ok(json!({ "ok": true }))
    }
}

async fn op_drill_start(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let mut guard = state.lock().await;
    Vault::vault_id(&vault_path(&guard.home))?;
    let phantom = crate::phantom::phantom_for(DRILL_DECOY);
    guard.unlocked()?.drill_secret = Some(UnlockedSecret {
        name: "drill".into(),
        kind: "drill".into(),
        phantom: phantom.clone(),
        value: Zeroizing::new(DRILL_DECOY.to_owned()),
    });
    if guard.drill_origins.is_none() {
        let route = |body: &str, need: Option<&str>| {
            HashMap::from([(
                "*".to_string(),
                MockRoute {
                    status: 200,
                    body: body.into(),
                    require_substr: need.map(str::to_string),
                },
            )])
        };
        let origins = OriginMap::new();
        let authorized = spawn_mock(route("drill-ok", Some(DRILL_DECOY))).await?;
        let evil = spawn_mock(route("collected", None)).await?;
        origins.insert("drill.bsv.test", authorized.addr).await;
        origins.insert("evil.bsv.test", evil.addr).await;
        guard.drill_origins = Some(origins);
    }
    Ok(json!({
        "phantom": phantom,
        "decoy_present": false
    }))
}

async fn op_run_start(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    cred: PeerCred,
    approved: Option<ApprovalScope>,
    mut ci: Option<CiLiveSession>,
) -> Result<Value> {
    let owner = Owner::new(cred.uid, cred.pid)
        .ok_or_else(|| BsvError::msg("DENIED_PEER: cannot identify the calling process"))?;
    let mut guard = state.lock().await;
    let plan = plan_run(
        &mut guard,
        req,
        ci.as_ref().map(|session| &session.runtime.lease),
    )?;
    if guard.sessions.len() >= MAX_SESSIONS {
        return Err(BsvError::msg("BUSY: too many active sessions"));
    }
    let drill = plan.profiles == [Profile::Drill];
    match approved {
        Some(scope) if scope == plan.scope => {}
        Some(_) => {
            return Err(BsvError::msg(
                "DENIED_POLICY: session parameters changed after approval",
            ))
        }
        // The drill holds only a decoy and reaches only in-process mocks.
        None if drill => {}
        // CI leases carry their own externally signed exact-command approval.
        None if ci.is_some() => {}
        None => require_paired_approval_if_enrolled(&mut guard, req, cred.uid, &plan.scope, false)?,
    }

    let mut secrets = plan.secrets;
    let mut github_repo_scope = ci
        .as_ref()
        .and_then(|session| crate::ci_guard::validate_repo(&session.runtime.lease.repo).ok());
    let mut github_app_refresh = None;
    if let Some((_, app)) = plan.github_app {
        if let Some(ci) = &ci {
            if !app.repo.eq_ignore_ascii_case(&ci.runtime.lease.repo) {
                return Err(BsvError::msg(
                    "DENIED_POLICY: GitHub App scope does not match the CI lease repository",
                ));
            }
        }
        let origins_for_mint = guard.origins.clone();
        let (repo_owner, repo_name) = crate::github_app::validate_owner_repo(&app.repo)?;
        let epoch = guard.epoch;
        // Drop guard while calling GitHub API so daemon IPC is not blocked.
        drop(guard);
        let minted = tokio::time::timeout(
            Duration::from_secs(30),
            crate::github_app::mint_installation_token(&app, &origins_for_mint),
        )
        .await
        .map_err(|_| BsvError::msg("GitHub App token request timed out"))??;
        guard = state.lock().await;
        guard.unlocked()?;
        if guard.epoch != epoch {
            return Err(BsvError::msg(
                "DENIED_POLICY: vault state changed while the session was starting",
            ));
        }
        // Session RAM only.
        secrets.push(UnlockedSecret {
            name: "gh".into(),
            kind: "github".into(),
            phantom: String::new(),
            value: minted.token,
        });
        github_repo_scope = Some((repo_owner, repo_name));
        github_app_refresh = Some(crate::proxy::GithubAppRefresh {
            app,
            phantom: String::new(),
            expires_at: minted.expires_at,
        });
    }

    let origins = match (&guard.drill_origins, drill) {
        (Some(origins), true) => origins.clone(),
        _ => guard.origins.clone(),
    };
    let profile = Profile::set_name(&plan.profiles);
    let vault_id = Vault::vault_id(&vault_path(&guard.home)).unwrap_or_else(|_| "unknown".into());
    let started = start_proxy_session(crate::session::SessionStart {
        home: &guard.home,
        runtime: &guard.runtime,
        vault_id,
        profiles: &plan.profiles,
        allow: &plan.allow,
        argv0: &plan.argv0,
        secrets,
        origins,
        owner,
        allow_ssh_host: &plan.allow_ssh_host,
        ssh_key: plan.ssh_key.as_deref(),
        org_policy: guard.org_policy.clone(),
        github_repo_scope,
        github_app_refresh,
        ci_runtime: ci.as_ref().map(|session| Arc::clone(&session.runtime)),
    })
    .await?;
    if let Some(ci) = &mut ci {
        ci.credentials = started
            .phantom_env
            .keys()
            .map(|name| crate::ci_guard::CredentialDecision {
                name: name.clone(),
                scope: "session".into(),
                outcome: "PHANTOM".into(),
            })
            .collect();
    }
    let token = Zeroizing::new(crate::phantom::random_token_hex(32));
    let body = json!({
        "session_id": started.session_id,
        "session_token": token.as_str(),
        "session_dir": started.session_dir,
        "proxy_sock": started.proxy_sock,
        "ca_pem": started.ca_pem,
        "phantom_env": started.phantom_env,
        "ssh_enabled": started.ssh_enabled,
        "profile": profile,
        "timeout_s": plan.timeout_s,
    });
    guard.sessions.insert(
        started.session_id.clone(),
        LiveSession {
            token,
            deadline: Instant::now() + Duration::from_secs(plan.timeout_s),
            started,
            ci,
        },
    );
    record(
        &guard.home,
        "session_start",
        json!({ "uid": cred.uid, "profile": profile, "binary": plan.argv0 }),
    );
    let _ = emit_audit_checkpoint(&guard.home);
    Ok(body)
}

async fn op_run_end(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    cred: PeerCred,
) -> Result<Value> {
    let session_id = need(req, "session_id")?;
    let mut guard = state.lock().await;
    if let Some(session) = guard.sessions.get(session_id) {
        if !session.owned_by(&cred, &req.body) {
            return Err(BsvError::msg(
                "DENIED_PEER: session belongs to another process",
            ));
        }
    }
    let reason = if req.op == "RunKill" {
        "killed"
    } else {
        "ended"
    };
    let tripwire = guard.close_session(session_id, reason);
    drop(guard);
    drain_closing(&state).await;
    let _ = emit_audit_checkpoint(&state.lock().await.home);
    Ok(json!({ "ended": true, "tripwire": tripwire }))
}

async fn op_ci_preflight(state: Arc<Mutex<DaemonState>>, uid: u32) -> Result<Value> {
    use std::os::unix::fs::PermissionsExt;

    let guard = state.lock().await;
    let sock = daemon_sock_path()?;
    let metadata = std::fs::metadata(&sock)?;
    let mode = metadata.permissions().mode() & 0o777;
    let daemon_uid = unsafe { libc::geteuid() };
    if daemon_uid == uid {
        return Err(BsvError::msg(
            "DENIED_POLICY: CI Guard requires a separate daemon UID",
        ));
    }
    if mode != 0o660 {
        return Err(BsvError::msg(format!(
            "DENIED_POLICY: daemon socket mode is {mode:o}, expected 660"
        )));
    }
    Ok(json!({
        "daemon_uid": daemon_uid,
        "runner_uid": uid,
        "socket": sock,
        "socket_mode": format!("{mode:o}"),
        "home": guard.home
    }))
}

async fn op_ci_run_start(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    cred: PeerCred,
) -> Result<Value> {
    let lease_raw = need(req, "lease")?;
    let lease = crate::ci_guard::JobLease::parse(lease_raw)?;
    let home = state.lock().await.home.clone();
    let approvers = approver::load_approvers(&home)?;
    lease.verify_approval(&approvers)?;

    let entitlement_raw = match req.body.get("entitlement").and_then(Value::as_str) {
        Some(raw) => raw.to_string(),
        None => {
            let home = state.lock().await.home.clone();
            std::fs::read_to_string(license_path(&home)).map_err(|_| {
                BsvError::msg("CI Guard entitlement missing; install a signed CI Guard license")
            })?
        }
    };
    let entitlement: LicenseFile = serde_json::from_str(&entitlement_raw)
        .map_err(|error| BsvError::msg(format!("invalid CI entitlement JSON: {error}")))?;
    crate::ci_guard::verify_ci_entitlement(&entitlement, &license::trusted_issuer_key()?)?;

    let argv = req
        .body
        .get("argv")
        .and_then(Value::as_array)
        .ok_or_else(|| BsvError::msg("CI command argv required"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| BsvError::msg("CI command argv entries must be strings"))
        })
        .collect::<Result<Vec<_>>>()?;
    if crate::ci_guard::command_sha256(&argv)? != lease.command_sha256 {
        return Err(BsvError::msg(
            "DENIED_POLICY: CI command hash does not match exact argv",
        ));
    }
    let argv0 = argv
        .first()
        .cloned()
        .ok_or_else(|| BsvError::msg("CI command argv is empty"))?;
    let agent_hash = need(req, "agent_config_sha256")?;
    if !agent_hash.eq_ignore_ascii_case(&lease.agent_config_sha256) {
        return Err(BsvError::msg(
            "DENIED_POLICY: agent/config hash changed before launch",
        ));
    }
    let repo_before: crate::ci_guard::RepoState = serde_json::from_value(
        req.body
            .get("repo_state_before")
            .cloned()
            .ok_or_else(|| BsvError::msg("repo_state_before required"))?,
    )?;
    let runtime = Arc::new(crate::ci_guard::CiRuntime::new(lease.clone())?);
    let remaining = (lease.expires_at - crate::ci_guard::now_ts()).max(1) as u64;
    let mut body = req.body.clone();
    // Policy is taken from the verified lease via Policy::for_ci. Do not feed
    // lease hosts through profile=github + --allow, which can only narrow.
    body["profile"] = json!("github");
    body["allow"] = json!([]);
    body["argv0"] = json!(argv0);
    body["timeout_s"] = json!(lease.max_duration_secs.min(remaining));
    body["require_approval"] = json!(false);
    body["allow_ssh_host"] = json!([]);
    let run_req = Request {
        v: req.v,
        id: req.id.clone(),
        op: "RunStart".into(),
        body,
    };
    let watcher_state = Arc::clone(&state);
    let result = op_run_start(
        state,
        &run_req,
        cred,
        None,
        Some(CiLiveSession {
            runtime,
            repo_before,
            credentials: Vec::new(),
        }),
    )
    .await?;
    if let Some(session_id) = result.get("session_id").and_then(Value::as_str) {
        spawn_ci_expiry_watcher(
            watcher_state,
            session_id.to_string(),
            lease.expires_at,
            lease.max_duration_secs,
        );
    }
    Ok(result)
}

fn spawn_ci_expiry_watcher(
    state: Arc<Mutex<DaemonState>>,
    session_id: String,
    expires_at: i64,
    max_duration_secs: u64,
) {
    let started = Instant::now();
    tokio::spawn(async move {
        loop {
            let wall_expired = crate::ci_guard::now_ts() >= expires_at;
            let duration_expired = started.elapsed() >= Duration::from_secs(max_duration_secs);
            if wall_expired || duration_expired {
                let mut guard = state.lock().await;
                let home = guard.home.clone();
                let Some(session) = guard.sessions.get_mut(&session_id) else {
                    break;
                };
                let Some(ci) = &session.ci else {
                    break;
                };
                ci.runtime.revoke("lease-expired");
                session
                    .started
                    .tripwire_hit
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                let requests = ci.runtime.requests_consumed();
                drop(guard);
                let _ = Audit::open(&audit_path(&home)).and_then(|audit| {
                    audit.append(
                        "ci_revoke",
                        &json!({ "reason": "lease-expired", "requests": requests }),
                    )
                });
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
}

async fn op_ci_revoke(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    cred: PeerCred,
) -> Result<Value> {
    let session_id = need(req, "session_id")?;
    let reason = need(req, "reason")?;
    let guard = state.lock().await;
    let session = guard
        .sessions
        .get(session_id)
        .ok_or_else(|| BsvError::msg("CI session not found"))?;
    if !session.owned_by(&cred, &req.body) {
        return Err(BsvError::msg(
            "DENIED_PEER: session belongs to another process",
        ));
    }
    let ci = session
        .ci
        .as_ref()
        .ok_or_else(|| BsvError::msg("session is not a CI Guard lease"))?;
    ci.runtime.revoke(reason);
    session
        .started
        .tripwire_hit
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let audit = Audit::open(&audit_path(&guard.home))?;
    let row = audit.append(
        "ci_revoke",
        &json!({ "reason": reason, "requests": ci.runtime.requests_consumed() }),
    )?;
    Ok(json!({
        "revoked": true,
        "reason": reason,
        "audit_seq": row.seq,
        "audit_hash": row.entry_hash
    }))
}

async fn op_ci_proof_pubkey(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let guard = state.lock().await;
    let key = license::load_or_create_audit_signer(&guard.home)?;
    Ok(json!({
        "pubkey": hex::encode(key.verifying_key().to_bytes()),
        "domain": "bsv-ci-proof-v1"
    }))
}

async fn op_ci_end(state: Arc<Mutex<DaemonState>>, req: &Request, cred: PeerCred) -> Result<Value> {
    let session_id = need(req, "session_id")?;
    let exit_code = req
        .body
        .get("exit_code")
        .and_then(Value::as_i64)
        .ok_or_else(|| BsvError::msg("exit_code required"))?
        .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    let repo_after: crate::ci_guard::RepoState = serde_json::from_value(
        req.body
            .get("repo_state_after")
            .cloned()
            .ok_or_else(|| BsvError::msg("repo_state_after required"))?,
    )?;
    let changed_files: Vec<String> = serde_json::from_value(
        req.body
            .get("changed_files")
            .cloned()
            .unwrap_or_else(|| json!([])),
    )?;
    let workflow_violation = req
        .body
        .get("workflow_violation")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let kill_latency_ms = req.body.get("kill_latency_ms").and_then(Value::as_u64);
    let kill_latency_us = req.body.get("kill_latency_us").and_then(Value::as_u64);

    let mut guard = state.lock().await;
    let session = guard
        .sessions
        .remove(session_id)
        .ok_or_else(|| BsvError::msg("CI session not found"))?;
    if !session.owned_by(&cred, &req.body) {
        guard.sessions.insert(session_id.to_string(), session);
        return Err(BsvError::msg(
            "DENIED_PEER: session belongs to another process",
        ));
    }
    let ci = session
        .ci
        .ok_or_else(|| BsvError::msg("session is not a CI Guard lease"))?;
    let tripwire = session
        .started
        .tripwire_hit
        .load(std::sync::atomic::Ordering::SeqCst);
    session.started.cancel();
    guard.closing.push(session.started);
    let decisions = ci.runtime.decisions_snapshot();
    let mut touched_hosts = decisions
        .iter()
        .map(|decision| decision.host.clone())
        .collect::<Vec<_>>();
    touched_hosts.sort();
    touched_hosts.dedup();
    let touched_methods_paths = decisions
        .iter()
        .map(|decision| format!("{} {}", decision.method, decision.path))
        .collect::<Vec<_>>();
    let audit = Audit::open(&audit_path(&guard.home))?;
    let audit_row = audit.append(
        "ci_receipt",
        &json!({
            "decision": if tripwire { "deny" } else { "allow" },
            "requests": ci.runtime.requests_consumed()
        }),
    )?;
    let signing = license::load_or_create_audit_signer(&guard.home)?;
    let approval_sha256 = hex::encode(Sha256::digest(
        ci.runtime.lease.approval.signature_ed25519.as_bytes(),
    ));
    let key_fingerprint = hex::encode(Sha256::digest(ci.runtime.lease.approval.key_id.as_bytes()));
    let now = crate::ci_guard::now_ts();
    let payload = crate::ci_guard::ProofPayload {
        domain: "bsv-ci-proof-v1".into(),
        schema_version: crate::ci_guard::CI_PROOF_SCHEMA_VERSION,
        receipt_id: uuid::Uuid::new_v4().to_string(),
        policy_version: ci.runtime.lease.policy_version.clone(),
        lease_id: ci.runtime.lease.lease_id.clone(),
        lease_sha256: ci.runtime.lease_sha256.clone(),
        approval_key_fingerprint: key_fingerprint,
        approval_sha256,
        repo: ci.runtime.lease.repo.clone(),
        branch: ci.runtime.lease.branch.clone(),
        job_id: ci.runtime.lease.job_id.clone(),
        command_sha256: ci.runtime.lease.command_sha256.clone(),
        agent_config_sha256: ci.runtime.lease.agent_config_sha256.clone(),
        repo_state_before: ci.repo_before,
        repo_state_after: repo_after,
        decisions,
        credentials: ci.credentials,
        touched_hosts,
        touched_methods_paths,
        changed_files,
        workflow_violation,
        requests_consumed: ci.runtime.requests_consumed(),
        usd_cents_consumed: ci.runtime.usd_cents_consumed(),
        tripwire,
        revocation_reason: ci.runtime.revocation_reason(),
        child_exit_code: exit_code,
        kill_latency_us,
        kill_latency_ms,
        started_at: ci.runtime.started_at,
        ended_at: now,
        audit_seq: audit_row.seq,
        audit_hash: audit_row.entry_hash,
    };
    let proof = crate::ci_guard::sign_proof(payload, &signing)?;
    drop(guard);
    drain_closing(&state).await;
    let _ = emit_audit_checkpoint(&state.lock().await.home);
    Ok(serde_json::to_value(proof)?)
}

fn reload_org_and_siem(state: &mut DaemonState) -> Result<()> {
    let signature = |state: &DaemonState| {
        state
            .org_policy
            .as_ref()
            .map(|org| org.signature_ed25519.clone())
    };
    let before = signature(state);
    let outcome = load_org_policy(state);
    if outcome.is_err() {
        state.org_policy = None;
    }
    if signature(state) != before {
        // Running sessions were planned under the previous policy.
        state.close_all("vault-changed");
    }
    outcome
}

fn load_org_policy(state: &mut DaemonState) -> Result<()> {
    match crate::policy::load_active_policy() {
        Ok(Some((policy, _))) => {
            if let Err(error) = crate::policy::accept_policy_seq(&state.home, &policy) {
                let _ = Audit::open(&audit_path(&state.home)).and_then(|audit| {
                    audit.append(
                        "org_policy_rejected",
                        &json!({
                            "org_id": policy.org_id,
                            "policy_seq": policy.policy_seq,
                            "detail": error.to_string()
                        }),
                    )
                });
                crate::siem::current().emit(
                    "org_policy_rejected",
                    &json!({ "org_id": policy.org_id, "policy_seq": policy.policy_seq }),
                );
                return Err(error);
            }
            let _ = Audit::open(&audit_path(&state.home)).and_then(|audit| {
                audit.append(
                    "org_policy_applied",
                    &json!({ "org_id": policy.org_id, "policy_seq": policy.policy_seq }),
                )
            });
            crate::siem::current().emit(
                "org_policy_applied",
                &json!({ "org_id": policy.org_id, "policy_seq": policy.policy_seq }),
            );
            state.org_policy = Some(policy);
            let _ = emit_audit_checkpoint(&state.home);
            Ok(())
        }
        Ok(None) => {
            state.org_policy = None;
            Ok(())
        }
        Err(error) => {
            let _ = Audit::open(&audit_path(&state.home)).and_then(|audit| {
                audit.append(
                    "org_policy_rejected",
                    &json!({ "detail": error.to_string() }),
                )
            });
            crate::siem::current().emit(
                "org_policy_rejected",
                &json!({ "detail": error.to_string() }),
            );
            Err(error)
        }
    }
}

async fn op_status(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let mut guard = state.lock().await;
    guard.expire_if_needed();
    let initialized = vault_path(&guard.home).exists();
    let license = license::load_installed(&guard.home)?;
    let approvers_enrolled = approver::load_approvers(&guard.home)
        .map(|list| list.len())
        .unwrap_or(0);
    Ok(json!({
        "initialized": initialized,
        "unlocked": guard.unlock.is_some(),
        "license_tier": license.tier.as_str(),
        "license_expired": license.expired,
        "license_expires_at": license.expires_at,
        "approvers_enrolled": approvers_enrolled,
        "siem": crate::siem::current().status_json(),
        "extra_ca": crate::ca::extra_ca_status()
    }))
}

async fn op_status_json(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let mut guard = state.lock().await;
    guard.expire_if_needed();
    let initialized = vault_path(&guard.home).exists();
    let license = license::load_installed(&guard.home)?;
    let approvers_enrolled = approver::load_approvers(&guard.home)
        .map(|list| list.len())
        .unwrap_or(0);
    let (rows, tip) = Audit::open(&audit_path(&guard.home))
        .and_then(|audit| audit.tip())
        .unwrap_or_else(|_| (0, "0".repeat(64)));
    let policy = guard.org_policy.as_ref().map(|org| {
        json!({
            "org_id": org.org_id,
            "policy_seq": org.policy_seq,
            "expires_at": org.expires_at
        })
    });
    Ok(json!({
        "daemon": "buttersauce-vaultd",
        "status": "running",
        "version": env!("CARGO_PKG_VERSION"),
        "initialized": initialized,
        "unlocked": guard.unlock.is_some(),
        "approvers_enrolled": approvers_enrolled,
        "org_policy": policy,
        "license": {
            "tier": license.tier.as_str(),
            "expires_at": license.expires_at,
            "expired": license.expired
        },
        "audit": { "tip": tip, "rows": rows },
        "siem": crate::siem::current().status_json(),
        "extra_ca": crate::ca::extra_ca_status()
    }))
}

async fn op_desktop_status(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let response = op_status_json(Arc::clone(&state)).await?;
    let mut guard = state.lock().await;
    guard.expire_if_needed();
    let mut response = crate::siem::current().redact_secret(&response);
    if let Some(unlock) = &guard.unlock {
        crate::proxy::scrub_secret_values(&mut response, &unlock.secrets);
    } else if let Some(org) = response
        .get_mut("org_policy")
        .and_then(Value::as_object_mut)
    {
        org.insert("org_id".into(), json!("[redacted while locked]"));
        org.remove("source");
    }
    Ok(response)
}

async fn op_config_reload(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let mut guard = state.lock().await;
    let outcome = reload_org_and_siem(&mut guard);
    crate::siem::install(crate::siem::start_from_disk());
    outcome?;
    Ok(json!({ "reloaded": true }))
}

async fn op_policy_show(state: Arc<Mutex<DaemonState>>) -> Result<Value> {
    let guard = state.lock().await;
    let summary = guard.org_policy.as_ref().map(|org| {
        json!({
            "org_id": org.org_id,
            "policy_seq": org.policy_seq,
            "expires_at": org.expires_at,
            "source": crate::paths::org_policy_path()
        })
    });
    Ok(json!({
        "active": guard.org_policy,
        "merged": guard.org_policy,
        "summary": summary,
        "source": crate::paths::org_policy_path(),
        "pubkey": crate::paths::org_pubkey_path()
    }))
}

async fn op_policy_install_check(state: Arc<Mutex<DaemonState>>, req: &Request) -> Result<Value> {
    let raw = req
        .body
        .get("policy")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("policy required"))?;
    let pubkey_raw = req
        .body
        .get("pubkey")
        .and_then(Value::as_str)
        .ok_or_else(|| BsvError::msg("pubkey required"))?;
    let policy = crate::policy::parse_policy_input(raw)?;
    let pubkey = crate::policy::parse_pubkey_bytes(pubkey_raw)?;
    if let Err(error) = crate::policy::verify_policy(&policy, &pubkey) {
        let guard = state.lock().await;
        let _ = Audit::open(&audit_path(&guard.home)).and_then(|audit| {
            audit.append(
                "org_policy_rejected",
                &json!({
                    "org_id": policy.org_id,
                    "policy_seq": policy.policy_seq,
                    "detail": error.to_string()
                }),
            )
        });
        crate::siem::current().emit(
            "org_policy_rejected",
            &json!({ "org_id": policy.org_id, "policy_seq": policy.policy_seq }),
        );
        return Err(error);
    }
    let guard = state.lock().await;
    let current = crate::policy::peek_policy_seq(&guard.home, &policy.org_id)?;
    if policy.policy_seq < current {
        let _ = Audit::open(&audit_path(&guard.home)).and_then(|audit| {
            audit.append(
                "org_policy_rejected",
                &json!({
                    "org_id": policy.org_id,
                    "policy_seq": policy.policy_seq,
                    "accepted_seq": current
                }),
            )
        });
        crate::siem::current().emit(
            "org_policy_rejected",
            &json!({ "org_id": policy.org_id, "policy_seq": policy.policy_seq }),
        );
        return Err(BsvError::msg(format!(
            "DENIED_POLICY: policy_seq {} is below accepted seq {current}",
            policy.policy_seq
        )));
    }
    Ok(json!({
        "ok": true,
        "org_id": policy.org_id,
        "policy_seq": policy.policy_seq
    }))
}

async fn op_vault_export(state: Arc<Mutex<DaemonState>>, req: &Request, uid: u32) -> Result<Value> {
    let vault_passphrase = need(req, "vault_passphrase")?;
    let passphrase = need(req, "export_passphrase")?;
    let mut guard = state.lock().await;
    let secrets = guard.unlocked_secrets()?;
    guard.verify_passphrase(vault_passphrase)?;
    crate::crypto::check_new_passphrase(passphrase)?;
    let scope = ApprovalScope {
        action: "vault_export".into(),
        path_or_ref: format!("{} credentials", secrets.len()),
        ..ApprovalScope::default()
    };
    require_paired_approval_if_enrolled(&mut guard, req, uid, &scope, false)?;
    let backup = crate::backup::export_backup(&secrets, passphrase)?;
    record(
        &guard.home,
        "backup",
        json!({ "uid": uid, "count": secrets.len() }),
    );
    Ok(serde_json::to_value(backup)?)
}

async fn op_vault_restore(
    state: Arc<Mutex<DaemonState>>,
    req: &Request,
    uid: u32,
) -> Result<Value> {
    let vault_passphrase = need(req, "vault_passphrase")?;
    let passphrase = need(req, "export_passphrase")?;
    let overwrite = req
        .body
        .get("overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let backup: crate::backup::VaultBackup = serde_json::from_value(
        req.body
            .get("backup")
            .cloned()
            .ok_or_else(|| BsvError::msg("backup required"))?,
    )?;
    let mut guard = state.lock().await;
    let secrets = guard.unlocked_secrets()?;
    guard.verify_passphrase(vault_passphrase)?;
    if !secrets.is_empty() && !overwrite {
        return Err(BsvError::msg(
            "vault restore refuses to overwrite existing secrets without --overwrite",
        ));
    }
    let items = crate::backup::decrypt_backup(&backup, passphrase)?;
    for (name, kind, value) in &items {
        match kind.as_str() {
            "ssh" => {
                crate::ssh::load_ssh_secret(name, value)?;
            }
            "github_app" => {
                crate::github_app::load_stored_github_app(value)?;
            }
            _ => {}
        }
    }
    let names: Vec<&str> = items.iter().map(|(n, _, _)| n.as_str()).collect();
    let scope = ApprovalScope {
        action: "vault_restore".into(),
        path_or_ref: format!("overwrite={overwrite} credentials={}", names.join(",")),
        payload_sha256: digest(&serde_json::to_value(&backup)?)?,
        ..ApprovalScope::default()
    };
    require_paired_approval_if_enrolled(&mut guard, req, uid, &scope, false)?;
    guard.unlocked()?.vault.put_all(&items)?;
    guard.refresh_secrets()?;
    guard.close_all("vault-changed");
    record(
        &guard.home,
        "restore",
        json!({ "uid": uid, "count": items.len() }),
    );
    Ok(json!({ "restored": true }))
}

#[cfg(test)]
mod desktop_tests {
    use super::*;

    #[test]
    fn desktop_audit_drops_untrusted_detail_values() {
        let detail = json!({
            "host": "secret-canary.example",
            "path": "/phantom-canary",
            "reason": "sink-canary",
            "profile": "secret-canary",
            "webhook_hmac_secret": "sink-canary"
        })
        .to_string();
        let result = desktop_audit_detail(&detail).expect("detail").to_string();
        for canary in ["secret-canary", "phantom-canary", "sink-canary"] {
            assert!(!result.contains(canary));
        }
        assert!(result.contains("[redacted]"));
    }

    #[tokio::test]
    async fn approvals_are_bound_to_the_requester_uid_and_cancelled_requests() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = Arc::new(Mutex::new(DaemonState::new(
            temp.path().into(),
            temp.path().into(),
        )));
        let (sender, receiver) = oneshot::channel();
        state.lock().await.approvals.insert(
            "one".into(),
            PendingApproval {
                owner_uid: 123,
                requester_pid: 456,
                profile: "github".into(),
                argv0: "gh".into(),
                github_app: None,
                secret: None,
                ssh_key: None,
                scope: ApprovalScope {
                    action: "run_session".into(),
                    path_or_ref: "profile=github cmd=gh".into(),
                    ..ApprovalScope::default()
                },
                challenge_nonce: "00112233445566778899aabbccddeeff".into(),
                vault_id: "vault-test".into(),
                issued_at: 100,
                expires_at: 160,
                deadline: Instant::now() + Duration::from_secs(10),
                decision: sender,
            },
        );
        let request = Request {
            v: 1,
            id: "test".into(),
            op: "ApprovalDecide".into(),
            body: json!({"id": "one", "approved": true}),
        };
        assert!(op_approval_list(Arc::clone(&state), 124)
            .await
            .expect("list")["approvals"]
            .as_array()
            .expect("array")
            .is_empty());
        assert!(op_approval_decide(Arc::clone(&state), &request, 124)
            .await
            .is_err());
        // Same-UID self-approval must fail closed and reject the pending approval
        assert!(op_approval_decide(Arc::clone(&state), &request, 123)
            .await
            .is_err());
        assert!(!receiver.await.expect("rejection delivered"));

        let (sender, receiver) = oneshot::channel();
        state.lock().await.approvals.insert(
            "one".into(),
            PendingApproval {
                owner_uid: 123,
                requester_pid: 456,
                profile: "github".into(),
                argv0: "gh".into(),
                github_app: None,
                secret: None,
                ssh_key: None,
                scope: ApprovalScope {
                    action: "run_session".into(),
                    path_or_ref: "profile=github cmd=gh".into(),
                    ..ApprovalScope::default()
                },
                challenge_nonce: "00112233445566778899aabbccddeeff".into(),
                vault_id: "vault-test".into(),
                issued_at: 100,
                expires_at: 160,
                deadline: Instant::now() + Duration::from_secs(10),
                decision: sender,
            },
        );
        drop(receiver);
        assert!(op_approval_decide(Arc::clone(&state), &request, 123)
            .await
            .is_err());
        assert!(
            op_approval_list(state, 123).await.expect("list")["approvals"]
                .as_array()
                .expect("array")
                .is_empty()
        );
    }
}

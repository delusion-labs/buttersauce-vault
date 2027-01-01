use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use tokio::net::UnixListener;
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::task::JoinHandle;

use crate::audit::Audit;
use crate::binding;
use crate::ca::{self, SessionCa};
use crate::error::{BsvError, Result};
use crate::guard::{Owner, SessionGuard};
use crate::paths::audit_path;
use crate::profiles::{Policy, Profile};
use crate::proxy::{serve_unix, GithubAppRefresh, OriginMap, ProxyState, TokenMap};
use crate::ssh::{
    load_ssh_secret, parse_host_port, test_ssh_allowed, HostPort, LoadedSshKey,
    GITHUB_ED25519_HOST_KEY,
};
use crate::ssh_agent::{serve_agent, AgentState};
use crate::ssh_tunnel::{serve_tunnel, TunnelState};
use crate::vault::UnlockedSecret;

pub struct StartedSession {
    pub session_id: String,
    pub session_dir: PathBuf,
    pub proxy_sock: PathBuf,
    pub ca_pem: PathBuf,
    pub phantom_env: HashMap<String, String>,
    pub ssh_enabled: bool,
    pub tripwire_hit: Arc<AtomicBool>,
    pub events: mpsc::Receiver<serde_json::Value>,
    pub guard: SessionGuard,
    tokens: Arc<RwLock<TokenMap>>,
    tasks: Vec<JoinHandle<()>>,
}

impl StartedSession {
    /// Stop accepting and serving traffic now. `stop` finishes the teardown.
    pub fn cancel(&self) {
        self.guard.cancel();
        for name in ["proxy.sock", "ssh-agent.sock", "ssh-tunnel.sock"] {
            let _ = std::fs::remove_file(self.session_dir.join(name));
        }
    }

    /// Close every connection, wipe credentials and remove session files.
    pub async fn stop(mut self) {
        self.cancel();
        for mut task in std::mem::take(&mut self.tasks) {
            if tokio::time::timeout(std::time::Duration::from_secs(3), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        self.tokens.write().await.clear();
        let _ = std::fs::remove_dir_all(&self.session_dir);
    }
}

impl Drop for StartedSession {
    fn drop(&mut self) {
        self.guard.cancel();
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub struct SessionStart<'a> {
    pub home: &'a Path,
    pub runtime: &'a Path,
    pub vault_id: String,
    pub profiles: &'a [Profile],
    pub allow: &'a [String],
    pub argv0: &'a str,
    pub secrets: Vec<UnlockedSecret>,
    pub origins: OriginMap,
    pub owner: Owner,
    pub allow_ssh_host: &'a [String],
    pub ssh_key: Option<&'a str>,
    pub org_policy: Option<crate::policy::OrgPolicy>,
    pub github_repo_scope: Option<(String, String)>,
    pub github_app_refresh: Option<GithubAppRefresh>,
    pub ci_runtime: Option<Arc<crate::ci_guard::CiRuntime>>,
}

/// Removes a half-built session directory if startup fails.
struct DirGuard(Option<PathBuf>);

impl Drop for DirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// The credential kind a stored secret is usable as. v1.0.0 accepted a
/// secret named `gh` for GitHub whatever its kind.
pub fn effective_kind(secret: &UnlockedSecret) -> &str {
    if secret.kind == "generic" && secret.name == "gh" {
        "github"
    } else {
        &secret.kind
    }
}

/// Pick the credentials a session may hold: at most one per kind, and only
/// for the requested profiles.
pub fn select_secrets(
    profiles: &[Profile],
    secrets: &[UnlockedSecret],
) -> Result<Vec<UnlockedSecret>> {
    let mut chosen: Vec<UnlockedSecret> = Vec::new();
    for profile in profiles {
        let before = chosen.len();
        let mut candidates: Vec<&UnlockedSecret> = secrets
            .iter()
            .filter(|s| binding::profile_for_kind(effective_kind(s)) == Some(*profile))
            .filter(|s| s.value.len() >= crate::phantom::MIN_SECRET_LEN)
            .collect();
        candidates.sort_by_key(|s| s.name != "gh");
        for secret in candidates {
            let kind = effective_kind(secret);
            if chosen.iter().any(|c| c.kind == kind) {
                continue;
            }
            let mut secret = secret.clone();
            secret.kind = kind.to_string();
            chosen.push(secret);
        }
        if chosen.len() == before {
            match profile {
                Profile::Github => {
                    return Err(BsvError::msg(
                        "NO_SECRET: github profile requires an imported GitHub token or GitHub App",
                    ))
                }
                Profile::Llm => {
                    return Err(BsvError::msg(
                        "NO_SECRET: llm profile requires an imported LLM key",
                    ))
                }
                Profile::Drill => return Err(BsvError::msg("NO_SECRET: drill secret missing")),
                Profile::Pkg | Profile::Ssh => {}
            }
        }
    }
    Ok(chosen)
}

/// CI sessions always need a GitHub credential. LLM keys are included when
/// present so a multi-host lease can inject them on their bound hosts, but a
/// missing LLM key does not block a GitHub-only vault.
pub fn select_secrets_for_ci(
    profiles: &[Profile],
    secrets: &[UnlockedSecret],
) -> Result<Vec<UnlockedSecret>> {
    let mut chosen = select_secrets(&[Profile::Github], secrets)?;
    if profiles.contains(&Profile::Llm) {
        let mut llm_secrets = secrets.to_vec();
        llm_secrets.retain(|s| binding::profile_for_kind(effective_kind(s)) == Some(Profile::Llm));
        if !llm_secrets.is_empty() {
            chosen.extend(select_secrets(&[Profile::Llm], &llm_secrets)?);
        }
    }
    Ok(chosen)
}

/// Hosts a `--profile ssh` session uses when none are given: the hosts
/// recorded on the selected keys.
pub fn default_ssh_hosts(secrets: &[UnlockedSecret], ssh_key: Option<&str>) -> Result<Vec<String>> {
    let keys = load_session_keys(secrets, ssh_key)?;
    let mut out: Vec<String> = Vec::new();
    for key in &keys {
        for host in &key.allowed_hosts {
            let hp = parse_host_port(host)?;
            if !out.contains(host)
                && keys
                    .iter()
                    .all(|k| crate::ssh::key_allows_host(k, &hp.host, hp.port))
            {
                out.push(host.clone());
            }
        }
    }
    Ok(out)
}

pub async fn start_proxy_session(cfg: SessionStart<'_>) -> Result<StartedSession> {
    let SessionStart {
        home,
        runtime,
        vault_id,
        profiles,
        allow,
        argv0,
        secrets,
        origins,
        owner,
        allow_ssh_host,
        ssh_key,
        org_policy,
        github_repo_scope,
        mut github_app_refresh,
        ci_runtime,
    } = cfg;
    ca::install_crypto_provider();

    let mut http_secrets = if ci_runtime.is_some() {
        select_secrets_for_ci(profiles, &secrets)?
    } else {
        select_secrets(profiles, &secrets)?
    };
    for secret in &mut http_secrets {
        secret.phantom = crate::phantom::phantom_for(&secret.value);
        if secret.kind == "github" {
            if let Some(refresh) = github_app_refresh.as_mut() {
                refresh.phantom.clone_from(&secret.phantom);
            }
        }
    }
    let phantom_env = inject_env(&http_secrets);
    let mut policy = if let Some(runtime) = &ci_runtime {
        Policy::for_ci(&runtime.lease)?
    } else {
        Policy::for_profiles(profiles, allow)?
    };
    if let Some((owner, repo)) = github_repo_scope {
        policy = policy.with_github_repo_scope(owner, repo);
    }
    if let Some(org) = &org_policy {
        policy = crate::policy::narrow_http_policy(policy, org);
    }

    let ssh_wanted = profiles.contains(&Profile::Ssh) || !allow_ssh_host.is_empty();
    let mut ssh = None;
    if ssh_wanted {
        if allow_ssh_host.is_empty() {
            return Err(BsvError::msg(
                "DENIED_POLICY: no allowed SSH host configured; pass --allow-ssh-host",
            ));
        }
        let keys = load_session_keys(&secrets, ssh_key)?;
        if keys.is_empty() {
            return Err(BsvError::msg(
                "NO_SECRET: ssh profile requires an imported Ed25519 key; run `bsv import ssh <path>`",
            ));
        }
        let allow_hosts = parse_allow_hosts(allow_ssh_host)?;
        // Enforce per-key allowed_hosts restrictions (fail closed if any selected
        // SSH key forbids any requested host:port).
        for key in &keys {
            for hp in &allow_hosts {
                if !crate::ssh::key_allows_host(key, &hp.host, hp.port) {
                    return Err(BsvError::msg(
                        "DENIED_POLICY: the selected SSH key is not permitted for a requested host",
                    ));
                }
            }
        }
        ssh = Some((keys, allow_hosts));
    }
    drop(secrets);

    let session_id = uuid::Uuid::new_v4().to_string();
    let session_dir = runtime.join("sessions").join(&session_id);
    std::fs::create_dir_all(&session_dir)?;
    let mut cleanup = DirGuard(Some(session_dir.clone()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Keep session_dir non-writable by bsv-users peers (0750 packaged, 0700 unpackaged)
        // so another bsv-users member cannot unlink or replace ssh_config/known_hosts/ca.pem.
        let dir_mode = if crate::paths::packaged() {
            0o750
        } else {
            0o700
        };
        std::fs::set_permissions(&session_dir, std::fs::Permissions::from_mode(dir_mode))?;
        crate::paths::apply_system_group(&session_dir)?;
    }
    let ca = SessionCa::generate()?;
    let ca_pem = session_dir.join("ca.pem");
    ca.write_pem(&ca_pem)?;
    if crate::paths::packaged() {
        crate::paths::restrict_shared_file(&ca_pem, 0o640)?;
    }
    let proxy_sock = session_dir.join("proxy.sock");
    let listener = UnixListener::bind(&proxy_sock)?;
    set_session_sock_mode(&proxy_sock)?;

    let audit = Arc::new(Mutex::new(Audit::open(&audit_path(home))?));
    let tripwire_hit = Arc::new(AtomicBool::new(false));
    let guard = SessionGuard::new(owner);
    let (tx, rx) = mpsc::channel(256);
    let mut tasks = Vec::new();

    if let Some((keys, allow_hosts)) = ssh {
        write_ssh_session_files(&session_dir, &keys, &allow_hosts)?;
        let agent_path = session_dir.join("ssh-agent.sock");
        let tunnel_path = session_dir.join("ssh-tunnel.sock");
        let agent_listener = UnixListener::bind(&agent_path)?;
        let tunnel_listener = UnixListener::bind(&tunnel_path)?;
        set_session_sock_mode(&agent_path)?;
        set_session_sock_mode(&tunnel_path)?;
        let agent_state = Arc::new(AgentState {
            keys,
            guard: guard.clone(),
            sock: agent_path,
            audit: Arc::clone(&audit),
        });
        let tunnel_state = Arc::new(TunnelState {
            allow: allow_hosts,
            guard: guard.clone(),
            sock: tunnel_path,
            audit: Arc::clone(&audit),
        });
        tasks.push(tokio::spawn(async move {
            let _ = serve_agent(agent_listener, agent_state).await;
        }));
        tasks.push(tokio::spawn(async move {
            let _ = serve_tunnel(tunnel_listener, tunnel_state).await;
        }));
    }

    let tokens = Arc::new(RwLock::new(TokenMap::new(http_secrets)));
    let state = Arc::new(ProxyState {
        ca: Arc::new(ca),
        policy,
        tokens: Arc::clone(&tokens),
        github_app_refresh: github_app_refresh.map(|r| Arc::new(Mutex::new(r))),
        origins,
        audit,
        vault_id,
        tripwire_hit: Arc::clone(&tripwire_hit),
        guard: guard.clone(),
        proxy_sock: proxy_sock.clone(),
        binary: argv0.to_string(),
        events: Some(tx),
        org_policy,
        ci_runtime,
    });
    tasks.push(tokio::spawn(async move {
        let _ = serve_unix(listener, state).await;
    }));
    cleanup.0 = None;

    Ok(StartedSession {
        session_id,
        session_dir,
        proxy_sock,
        ca_pem,
        phantom_env,
        ssh_enabled: ssh_wanted,
        tripwire_hit,
        events: rx,
        guard,
        tokens,
        tasks,
    })
}

fn set_session_sock_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sock_mode = if crate::paths::packaged() {
            0o660
        } else {
            0o600
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(sock_mode))?;
        crate::paths::apply_system_group(path)?;
    }
    let _ = path;
    Ok(())
}

fn load_session_keys(
    secrets: &[UnlockedSecret],
    ssh_key: Option<&str>,
) -> Result<Vec<LoadedSshKey>> {
    let mut keys = Vec::new();
    for secret in secrets {
        if secret.kind != "ssh" {
            continue;
        }
        if let Some(want) = ssh_key {
            if secret.name != want {
                continue;
            }
        }
        keys.push(load_ssh_secret(&secret.name, secret.value.as_str())?);
    }
    if ssh_key.is_some() && keys.is_empty() {
        return Err(BsvError::msg("requested --ssh-key label was not found"));
    }
    Ok(keys)
}

fn parse_allow_hosts(specs: &[String]) -> Result<Vec<HostPort>> {
    let mut out = Vec::new();
    for spec in specs {
        out.push(parse_host_port(spec)?);
    }
    Ok(out)
}

fn write_ssh_session_files(
    session_dir: &Path,
    keys: &[LoadedSshKey],
    allow: &[HostPort],
) -> Result<()> {
    let mut pubs = String::new();
    let mut created_files = Vec::new();
    for key in keys {
        pubs.push_str(&key.public_openssh);
        pubs.push('\n');
        if crate::import::validate_name(&key.label).is_ok() {
            let pub_path = session_dir.join(format!("{}.pub", key.label));
            std::fs::write(&pub_path, format!("{}\n", key.public_openssh))?;
            created_files.push(pub_path);
        }
    }
    let id_pub = session_dir.join("id.pub");
    std::fs::write(&id_pub, pubs)?;
    created_files.push(id_pub);
    let strict = if test_ssh_allowed() {
        "accept-new"
    } else {
        "yes"
    };
    let config = format!(
        "Host *\n\
         \tUserKnownHostsFile /run/bsv/known_hosts\n\
         \tGlobalKnownHostsFile /dev/null\n\
         \tStrictHostKeyChecking {strict}\n\
         \tHashKnownHosts no\n\
         \tIdentitiesOnly yes\n\
         \tIdentityFile /run/bsv/id.pub\n\
         \tIdentityAgent /run/bsv/ssh-agent.sock\n\
         \tForwardAgent no\n\
         \tCanonicalizeHostname no\n\
         \tProxyCommand /run/bsv-helper/bsv ssh-relay --socket /run/bsv/ssh-tunnel.sock --host %n --port %p\n"
    );
    let ssh_config = session_dir.join("ssh_config");
    std::fs::write(&ssh_config, config)?;
    created_files.push(ssh_config);
    let mut known = String::new();
    for line in crate::ssh::known_hosts_for(keys, allow) {
        known.push_str(&line);
        known.push('\n');
    }
    if allow.iter().any(|rule| rule.host == "github.com") {
        known.push_str(GITHUB_ED25519_HOST_KEY);
        known.push('\n');
    }
    let known_hosts = session_dir.join("known_hosts");
    std::fs::write(&known_hosts, known)?;
    created_files.push(known_hosts);
    let mut hosts = String::from("127.0.0.1 localhost\n");
    for rule in allow {
        hosts.push_str(&format!("127.0.0.1 {}\n", rule.host));
    }
    let hosts_path = session_dir.join("hosts");
    std::fs::write(&hosts_path, hosts)?;
    created_files.push(hosts_path);
    if crate::paths::packaged() {
        for path in &created_files {
            crate::paths::restrict_shared_file(path, 0o640)?;
        }
    }
    Ok(())
}

fn inject_env(secrets: &[UnlockedSecret]) -> HashMap<String, String> {
    let mut env = HashMap::new();
    for secret in secrets {
        for name in binding::env_names(&secret.kind) {
            env.insert((*name).to_string(), secret.phantom.clone());
        }
    }
    env
}

pub fn default_cwd() -> Result<PathBuf> {
    std::env::current_dir().map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::{ensure_home, ensure_runtime};
    use crate::ssh::store_ssh_secret;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zeroize::Zeroizing;

    const PLAIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACC8tBeuUsUt09uf0o/TsV2cCVSaIJWH3+5a547Zsr8j4gAAAJhRA2syUQNr\nMgAAAAtzc2gtZWQyNTUxOQAAACC8tBeuUsUt09uf0o/TsV2cCVSaIJWH3+5a547Zsr8j4g\nAAAEBmo5DIkUwyNB9ZCm1PgOMje40SSGsySx4/k8SsediOq7y0F65SxS3T25/Sj9OxXZwJ\nVJoglYff7lrnjtmyvyPiAAAADmJzdi10ZXN0LXBsYWluAQIDBAUGBw==\n-----END OPENSSH PRIVATE KEY-----\n";

    #[tokio::test]
    async fn session_sockets_reject_second_uid() {
        let tmp = tempfile::tempdir().expect("tmp");
        let home = tmp.path().join("home");
        let runtime = tmp.path().join("run");
        ensure_home(&home).expect("home");
        ensure_runtime(&runtime).expect("runtime");
        let stored = store_ssh_secret(PLAIN, None, Vec::new()).expect("store");
        let secrets = vec![UnlockedSecret {
            name: "laptop".into(),
            kind: "ssh".into(),
            phantom: "unused".into(),
            value: Zeroizing::new(stored.to_string()),
        }];
        let self_uid = unsafe { libc::geteuid() };
        let allow_ssh_host = vec!["127.0.0.1:22".into()];
        let started = start_proxy_session(SessionStart {
            home: &home,
            runtime: &runtime,
            vault_id: "test-vault".into(),
            profiles: &[Profile::Ssh],
            allow: &[],
            argv0: "ssh",
            secrets,
            origins: OriginMap::new(),
            owner: Owner {
                uid: self_uid.saturating_add(1),
                ..Owner::current()
            },
            allow_ssh_host: &allow_ssh_host,
            ssh_key: None,
            org_policy: None,
            github_repo_scope: None,
            github_app_refresh: None,
            ci_runtime: None,
        })
        .await
        .expect("session");
        for name in ["proxy.sock", "ssh-agent.sock", "ssh-tunnel.sock"] {
            let path = started.session_dir.join(name);
            let mut stream = tokio::net::UnixStream::connect(&path)
                .await
                .expect("connect");
            let _ = stream.write_all(&[0, 0, 0, 1, 11]).await;
            let mut buf = vec![0u8; 128];
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
                    .await;
            match (name, read) {
                ("ssh-tunnel.sock", Ok(Ok(n))) if n > 0 => {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    assert!(
                        text.contains("DENIED_PEER"),
                        "tunnel replied without peer denial: {text:?}"
                    );
                }
                (_, Ok(Ok(0)) | Ok(Err(_)) | Err(_)) => {}
                (_, Ok(Ok(n))) => panic!("{name} answered a second UID with {n} bytes"),
            }
        }
        started.stop().await;
    }
}

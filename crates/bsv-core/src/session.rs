use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use tokio::net::UnixListener;
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::task::JoinHandle;

use crate::audit::Audit;
use crate::ca::{self, SessionCa};
use crate::error::{BsvError, Result};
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
    pub events: mpsc::UnboundedReceiver<serde_json::Value>,
    live: Arc<AtomicBool>,
    shutdown: Arc<Notify>,
    proxy_task: JoinHandle<()>,
    agent_task: Option<JoinHandle<()>>,
    tunnel_task: Option<JoinHandle<()>>,
    agent_sock: Option<PathBuf>,
    tunnel_sock: Option<PathBuf>,
}

impl StartedSession {
    pub fn stop(self) {
        self.live.store(false, std::sync::atomic::Ordering::SeqCst);
        self.shutdown.notify_waiters();
        self.proxy_task.abort();
        if let Some(task) = self.agent_task {
            task.abort();
        }
        if let Some(task) = self.tunnel_task {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.proxy_sock);
        if let Some(path) = self.agent_sock {
            let _ = std::fs::remove_file(path);
        }
        if let Some(path) = self.tunnel_sock {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub struct SessionStart<'a> {
    pub home: &'a Path,
    pub runtime: &'a Path,
    pub vault_id: String,
    pub profile: Profile,
    pub allow: &'a [String],
    pub argv0: &'a str,
    pub secrets: Vec<UnlockedSecret>,
    pub origins: OriginMap,
    pub owner_uid: u32,
    pub allow_ssh_host: &'a [String],
    pub ssh_key: Option<&'a str>,
    pub org_policy: Option<crate::policy::OrgPolicy>,
    pub github_repo_scope: Option<(String, String)>,
    pub github_app_refresh: Option<GithubAppRefresh>,
}

pub async fn start_proxy_session(cfg: SessionStart<'_>) -> Result<StartedSession> {
    let SessionStart {
        home,
        runtime,
        vault_id,
        profile,
        allow,
        argv0,
        secrets,
        origins,
        owner_uid,
        allow_ssh_host,
        ssh_key,
        org_policy,
        github_repo_scope,
        github_app_refresh,
    } = cfg;
    ca::install_crypto_provider();
    let session_id = uuid::Uuid::new_v4().to_string();
    let session_dir = runtime.join("sessions").join(&session_id);
    std::fs::create_dir_all(&session_dir)?;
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

    let http_secrets: Vec<UnlockedSecret> = secrets
        .iter()
        .filter(|secret| secret.kind != "ssh" && secret.kind != "github_app")
        .cloned()
        .collect();
    let phantom_env = inject_env(profile, &http_secrets)?;
    let mut policy = Policy::for_profile_narrowed(profile, allow)?;
    if let Some((owner, repo)) = github_repo_scope {
        policy = policy.with_github_repo_scope(owner, repo);
    }
    if let Some(org) = &org_policy {
        policy = crate::policy::narrow_http_policy(policy, org);
    }
    let audit = Audit::open(&audit_path(home))?;
    let audit = Arc::new(Mutex::new(audit));
    let tripwire = Arc::new(Notify::new());
    let tripwire_hit = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(Notify::new());
    let live = Arc::new(AtomicBool::new(true));
    let (tx, rx) = mpsc::unbounded_channel();
    let state = Arc::new(ProxyState {
        ca: Arc::new(ca),
        policy,
        tokens: Arc::new(tokio::sync::RwLock::new(TokenMap {
            secrets: http_secrets,
        })),
        github_app_refresh: github_app_refresh.map(|r| Arc::new(Mutex::new(r))),
        origins,
        audit: Arc::clone(&audit),
        vault_id,
        tripwire,
        tripwire_hit: Arc::clone(&tripwire_hit),
        shutdown: Arc::clone(&shutdown),
        proxy_sock: proxy_sock.clone(),
        binary: argv0.to_string(),
        events: Some(tx),
        owner_uid,
        org_policy: org_policy.clone(),
    });
    let proxy_task = tokio::spawn(async move {
        let _ = serve_unix(listener, state).await;
    });

    let ssh_wanted = profile == Profile::Ssh || !allow_ssh_host.is_empty();
    let mut agent_task = None;
    let mut tunnel_task = None;
    let mut agent_sock = None;
    let mut tunnel_sock = None;
    if ssh_wanted {
        if allow_ssh_host.is_empty() {
            return Err(BsvError::msg(
                "DENIED_POLICY: no allowed SSH host configured; pass --allow-ssh-host",
            ));
        }
        let keys = load_session_keys(&secrets, ssh_key)?;
        if keys.is_empty() {
            return Err(BsvError::msg(
                "ssh profile requires an imported Ed25519 key; run `bsv import ssh <path>`",
            ));
        }
        let allow_hosts = parse_allow_hosts(allow_ssh_host)?;
        // Enforce per-key allowed_hosts restrictions (fail closed if any selected
        // SSH key forbids any requested host:port).
        for key in &keys {
            for hp in &allow_hosts {
                if !crate::ssh::key_allows_host(key, &hp.host, hp.port) {
                    return Err(BsvError::msg(format!(
                        "DENIED_POLICY: SSH key `{}` is not permitted for `{}:{}`",
                        key.label, hp.host, hp.port
                    )));
                }
            }
        }
        write_ssh_session_files(&session_dir, &keys, &allow_hosts)?;
        let agent_path = session_dir.join("ssh-agent.sock");
        let tunnel_path = session_dir.join("ssh-tunnel.sock");
        let agent_listener = UnixListener::bind(&agent_path)?;
        let tunnel_listener = UnixListener::bind(&tunnel_path)?;
        set_session_sock_mode(&agent_path)?;
        set_session_sock_mode(&tunnel_path)?;
        let agent_state = Arc::new(AgentState {
            keys,
            owner_uid,
            sock: agent_path.clone(),
            audit: Arc::clone(&audit),
            shutdown: Arc::clone(&shutdown),
            live: Arc::clone(&live),
        });
        let tunnel_state = Arc::new(TunnelState {
            allow: allow_hosts,
            owner_uid,
            sock: tunnel_path.clone(),
            audit,
            shutdown: Arc::clone(&shutdown),
            live: Arc::clone(&live),
        });
        agent_task = Some(tokio::spawn(async move {
            let _ = serve_agent(agent_listener, agent_state).await;
        }));
        tunnel_task = Some(tokio::spawn(async move {
            let _ = serve_tunnel(tunnel_listener, tunnel_state).await;
        }));
        agent_sock = Some(agent_path);
        tunnel_sock = Some(tunnel_path);
    }

    Ok(StartedSession {
        session_id,
        session_dir,
        proxy_sock,
        ca_pem,
        phantom_env,
        ssh_enabled: ssh_wanted,
        tripwire_hit,
        events: rx,
        live,
        shutdown,
        proxy_task,
        agent_task,
        tunnel_task,
        agent_sock,
        tunnel_sock,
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
        let pub_path = session_dir.join(format!("{}.pub", key.label));
        std::fs::write(&pub_path, format!("{}\n", key.public_openssh))?;
        created_files.push(pub_path);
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

pub fn inject_env(profile: Profile, secrets: &[UnlockedSecret]) -> Result<HashMap<String, String>> {
    let mut env = HashMap::new();
    match profile {
        Profile::Github => {
            let secret = secrets
                .iter()
                .find(|secret| secret.kind == "github" || secret.name == "gh")
                .ok_or_else(|| BsvError::msg("github profile requires an imported gh secret"))?;
            env.insert("GH_TOKEN".into(), secret.phantom.clone());
            env.insert("GITHUB_TOKEN".into(), secret.phantom.clone());
        }
        Profile::Llm => {
            for secret in secrets {
                match secret.kind.as_str() {
                    "openai" => {
                        env.insert("OPENAI_API_KEY".into(), secret.phantom.clone());
                    }
                    "anthropic" => {
                        env.insert("ANTHROPIC_API_KEY".into(), secret.phantom.clone());
                    }
                    "gemini" => {
                        env.insert("GEMINI_API_KEY".into(), secret.phantom.clone());
                    }
                    "openrouter" => {
                        env.insert("OPENROUTER_API_KEY".into(), secret.phantom.clone());
                    }
                    _ => {}
                }
            }
            if env.is_empty() {
                return Err(BsvError::msg("llm profile requires an imported LLM key"));
            }
        }
        Profile::Pkg | Profile::Ssh => {}
        Profile::Drill => {
            let secret = secrets
                .iter()
                .find(|secret| secret.name == "drill" || secret.kind == "github")
                .ok_or_else(|| BsvError::msg("drill secret missing"))?;
            env.insert("GH_TOKEN".into(), secret.phantom.clone());
            env.insert("GITHUB_TOKEN".into(), secret.phantom.clone());
            env.insert("BSV_DRILL_TOKEN".into(), secret.phantom.clone());
        }
    }
    Ok(env)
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
            profile: Profile::Ssh,
            allow: &[],
            argv0: "ssh",
            secrets,
            origins: OriginMap::new(),
            owner_uid: self_uid.saturating_add(1),
            allow_ssh_host: &allow_ssh_host,
            ssh_key: None,
            org_policy: None,
            github_repo_scope: None,
            github_app_refresh: None,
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
        started.stop();
    }
}

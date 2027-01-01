//! Fail-closed process-spawn gate for Buttersauce Vault sessions.
//!
//! Every wrapped command runs under Bubblewrap with `--unshare-net`, a cleared
//! environment, bounded stdout/stderr capture, `prlimit` file/CPU caps, and a
//! cgroup v2 memory/pids/cpu wrapper. Missing limit tooling is an error, never
//! a silent fallback. The in-sandbox relay and user-command spawn live here.

mod pty_io;
mod sandbox_fs;

use std::fmt;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Notify;
use tracing::debug;

pub use pty_io::IoMode;
#[cfg(test)]
use sandbox_fs::{
    collect_masked_dotenv_files_with_limits, render_guest_gitconfig, DOTENV_SCAN_MAX_DEPTH,
};

/// Loopback TCP port used by the in-sandbox HTTP proxy relay.
pub const RELAY_PORT: u16 = 17890;
/// Guest path of the session directory (socket + CA).
pub const GUEST_SESSION_DIR: &str = "/run/bsv";
/// Guest path of the session CA certificate.
pub const GUEST_CA_PATH: &str = "/run/bsv/ca.pem";
/// Guest path of the parent Unix proxy socket.
pub const GUEST_SOCK_PATH: &str = "/run/bsv/proxy.sock";
/// Guest path of the caller-owned read-only helper directory (`inner.py`, `bsv`).
pub const GUEST_HELPER_DIR: &str = "/run/bsv-helper";
/// Guest path of the in-sandbox relay supervisor.
pub const GUEST_INNER_PATH: &str = "/run/bsv-helper/inner.py";
/// Maximum session timeout in seconds.
pub const MAX_SESSION_TIMEOUT_S: u64 = 14400;

const INNER_PY: &str = include_str!("inner.py");
const NODE_PROXY_CJS: &str = include_str!("node_proxy.cjs");

const EXCERPT_CAP: usize = 1024 * 1024;
const HARD_READ_CAP: usize = 16 * 1024 * 1024;
const TMPFS_TMP_BYTES: u64 = 1024 * 1024 * 1024;
const TMPFS_HOME_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_MEMORY_MAX: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_TASKS_MAX: u64 = 8192;
const NOFILE_LIMIT: u64 = 4096;
const SAFE_EXTRA_ENV: &[&str] = &[
    "CARGO_NET_OFFLINE",
    "GOPROXY",
    "GOFLAGS",
    "npm_config_offline",
    "npm_config_fund",
    "npm_config_audit",
    "BSV_DRILL",
];

/// Error returned when a binary, argument, or isolation requirement fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxError(pub String);

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SandboxError {}

impl From<SandboxError> for String {
    fn from(error: SandboxError) -> Self {
        error.0
    }
}

/// Bounded execution result. Receipts must use the stream hashes, not the excerpt.
#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub success: bool,
}

/// Configuration for one wrapped vault session.
#[derive(Debug, Clone)]
pub struct VaultSessionConfig {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub session_dir: PathBuf,
    pub phantom_env: Vec<(String, String)>,
    pub timeout_s: u64,
    pub extra_env: Vec<(String, String)>,
    pub session_env: Vec<(String, String)>,
}

enum SessionIo {
    Capture,
    Pipe,
    Pty {
        master: std::fs::File,
        _termios: pty_io::TermiosGuard,
        winch_stop: Arc<AtomicBool>,
    },
}

/// Live sandbox process that the parent can kill on tripwire.
pub struct VaultSession {
    child: tokio::process::Child,
    helper_dir: PathBuf,
    timeout_s: u64,
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
    io: SessionIo,
    guarded: Vec<PathBuf>,
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        for path in &self.guarded {
            if std::fs::symlink_metadata(path).is_ok() {
                let _ = std::fs::remove_file(path);
                eprintln!(
                    "bsv: removed {} because the sandboxed command created it",
                    path.display()
                );
            }
        }
        pty_io::restore_host_termios();
        pty_io::uninstall_signal_restores();
        pty_io::set_signal_child_pid(None);
        if let SessionIo::Pty { winch_stop, .. } = &self.io {
            winch_stop.store(true, Ordering::SeqCst);
        }
        let _ = std::fs::remove_dir_all(&self.helper_dir);
    }
}

impl VaultSession {
    /// Spawn the isolated session. The parent proxy must already be listening.
    /// Captures bounded stdout/stderr.
    pub async fn spawn(cfg: VaultSessionConfig) -> Result<Self, SandboxError> {
        Self::spawn_with_io(cfg, IoMode::Capture).await
    }

    /// Spawn with an explicit I/O mode.
    pub async fn spawn_with_io(cfg: VaultSessionConfig, io: IoMode) -> Result<Self, SandboxError> {
        Self::spawn_with_io_and_read_only(cfg, io, &[]).await
    }

    /// Spawn a session with selected repository paths over-mounted read-only.
    pub async fn spawn_with_read_only(
        cfg: VaultSessionConfig,
        read_only_paths: &[PathBuf],
    ) -> Result<Self, SandboxError> {
        Self::spawn_with_io_and_read_only(cfg, IoMode::Capture, read_only_paths).await
    }

    async fn spawn_with_io_and_read_only(
        cfg: VaultSessionConfig,
        io: IoMode,
        read_only_paths: &[PathBuf],
    ) -> Result<Self, SandboxError> {
        let spawned = spawn_vault_child(&cfg, io, read_only_paths)?;
        Ok(Self {
            child: spawned.child,
            helper_dir: spawned.helper_dir,
            guarded: spawned.guarded,
            timeout_s: cfg.timeout_s.clamp(1, MAX_SESSION_TIMEOUT_S),
            killed: Arc::new(AtomicBool::new(false)),
            kill_notify: Arc::new(Notify::new()),
            io: spawned.io,
        })
    }

    /// Cloneable tripwire handle.
    pub fn killer(&self) -> SessionKiller {
        SessionKiller {
            killed: Arc::clone(&self.killed),
            kill_notify: Arc::clone(&self.kill_notify),
            pid: self.child.id(),
        }
    }

    /// Wait for the child, enforcing timeout and the selected I/O mode.
    pub async fn wait(mut self) -> Result<ExecOutput, SandboxError> {
        match &mut self.io {
            SessionIo::Capture => {
                wait_bounded(
                    &mut self.child,
                    self.timeout_s,
                    Arc::clone(&self.killed),
                    Arc::clone(&self.kill_notify),
                )
                .await
            }
            SessionIo::Pipe => {
                wait_pipe(
                    &mut self.child,
                    self.timeout_s,
                    Arc::clone(&self.killed),
                    Arc::clone(&self.kill_notify),
                )
                .await
            }
            SessionIo::Pty {
                master, winch_stop, ..
            } => {
                let result = wait_pty(
                    &mut self.child,
                    master,
                    self.timeout_s,
                    Arc::clone(&self.killed),
                    Arc::clone(&self.kill_notify),
                )
                .await;
                winch_stop.store(true, Ordering::SeqCst);
                pty_io::restore_host_termios();
                result
            }
        }
    }
}

/// Parent-side kill switch for a running vault session.
#[derive(Clone)]
pub struct SessionKiller {
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
    pid: Option<u32>,
}

impl SessionKiller {
    /// Kill the sandbox process tree.
    pub fn kill(&self) {
        self.killed.store(true, Ordering::SeqCst);
        pty_io::restore_host_termios();
        if let Some(pid) = self.pid {
            kill_pid_tree(pid);
        }
        self.kill_notify.notify_one();
    }
}

fn kill_pid_tree(pid: u32) {
    #[cfg(unix)]
    {
        let _ = nix_kill_group(pid);
        let _ = nix_kill(pid);
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

#[cfg(unix)]
fn nix_kill(pid: u32) -> std::io::Result<()> {
    let rc = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn nix_kill_group(pid: u32) -> std::io::Result<()> {
    let rc = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Disable core dumps for the current process.
pub fn harden_current_process() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// Return a trimmed GitHub token from `gh auth token --hostname github.com`.
pub fn gh_auth_token() -> Result<String, SandboxError> {
    let gh = resolve_tool("gh")?;
    #[expect(clippy::disallowed_methods)]
    let output = std::process::Command::new(gh)
        .args(["auth", "token", "--hostname", "github.com"])
        .output()
        .map_err(|error| SandboxError(format!("gh auth token failed: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(SandboxError(format!(
            "bsv-sandbox: gh auth token failed: {}",
            if stderr.is_empty() {
                output.status.to_string()
            } else {
                stderr
            }
        )));
    }
    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if token.is_empty() {
        return Err(SandboxError(
            "bsv-sandbox: gh auth token returned an empty token".into(),
        ));
    }
    Ok(token)
}

pub(crate) fn host_home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn forbidden_prefixes() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(home) = host_home() {
        for rel in [
            ".ssh",
            ".config",
            ".aws",
            ".gnupg",
            ".cargo/credentials",
            ".cargo/credentials.toml",
            ".npmrc",
            ".netrc",
            ".pypirc",
            ".kube",
            ".docker",
            ".bsv-approver",
            ".local/share/bsv-approver",
        ] {
            out.push(home.join(rel));
        }
    }
    if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        if !cargo_home.is_empty() {
            let cargo_dir = PathBuf::from(cargo_home);
            out.push(cargo_dir.join("credentials"));
            out.push(cargo_dir.join("credentials.toml"));
        }
    }
    for env_path in [
        "NPM_CONFIG_USERCONFIG",
        "DOCKER_CONFIG",
        "KUBECONFIG",
        "GNUPGHOME",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_CONFIG_FILE",
        "BSV_APPROVER_KEY",
        "BSV_APPROVAL_DIR",
    ] {
        if let Ok(val) = std::env::var(env_path) {
            for part in val.split(':').filter(|s| !s.is_empty()) {
                out.push(PathBuf::from(part));
            }
        }
    }
    if let Ok(bsv_home) = std::env::var("BSV_HOME") {
        if !bsv_home.is_empty() {
            out.push(PathBuf::from(bsv_home));
        }
    } else if let Some(home) = host_home() {
        out.push(home.join(".local/share/buttersauce-vault"));
    }
    out
}

fn is_forbidden(path: &Path) -> bool {
    forbidden_prefixes()
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

pub(crate) fn is_forbidden_or_ancestor(path: &Path) -> bool {
    forbidden_prefixes()
        .iter()
        .any(|prefix| path.starts_with(prefix) || prefix.starts_with(path))
}

fn path_has_nul(value: &str) -> bool {
    value.as_bytes().contains(&0)
}

/// Resolve argv[0] from an absolute path or PATH. Vault wraps developer commands.
pub fn resolve_bin(bin: &str, cwd: &Path) -> Result<PathBuf, SandboxError> {
    if bin.is_empty() {
        return Err(SandboxError("bsv-sandbox: empty binary name".into()));
    }
    if path_has_nul(bin) {
        return Err(SandboxError("bsv-sandbox: binary name contains NUL".into()));
    }
    let candidate = if bin.contains('/') {
        let path = PathBuf::from(bin);
        if path.is_absolute() {
            path
        } else {
            cwd.join(path)
        }
    } else {
        search_path(bin)?
    };
    let canon = std::fs::canonicalize(&candidate)
        .map_err(|_| SandboxError(format!("bsv-sandbox: `{bin}` is missing or unresolvable")))?;
    if is_forbidden(&canon) {
        return Err(SandboxError(format!(
            "bsv-sandbox: `{bin}` resolves inside a forbidden credential directory"
        )));
    }
    Ok(preserve_name(&candidate, &canon))
}

fn preserve_name(original: &Path, canon: &Path) -> PathBuf {
    if original
        .parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok())
        .as_deref()
        == canon.parent()
    {
        original.to_path_buf()
    } else {
        canon.to_path_buf()
    }
}

fn search_path(name: &str) -> Result<PathBuf, SandboxError> {
    let path = std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    for fallback in ["/usr/bin", "/bin", "/usr/local/bin"] {
        let cand = Path::new(fallback).join(name);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(SandboxError(format!(
        "bsv-sandbox: `{name}` not found on PATH"
    )))
}

pub(crate) fn resolve_tool(name: &str) -> Result<PathBuf, SandboxError> {
    for cand in [
        PathBuf::from(format!("/usr/bin/{name}")),
        PathBuf::from(format!("/bin/{name}")),
        PathBuf::from(format!("/usr/local/bin/{name}")),
    ] {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    search_path(name)
}

/// Reject NUL in argv. Isolation still depends on Bubblewrap and cgroups.
pub fn validate_argv(argv: &[String]) -> Result<(), SandboxError> {
    if argv.is_empty() {
        return Err(SandboxError("bsv-sandbox: empty argv".into()));
    }
    if argv.iter().any(|arg| path_has_nul(arg)) {
        return Err(SandboxError("bsv-sandbox: argv contains a NUL byte".into()));
    }
    Ok(())
}

fn probe_bwrap_tmpfs_size_for(bwrap: &Path) -> Result<bool, SandboxError> {
    #[expect(clippy::disallowed_methods)]
    let output = std::process::Command::new(bwrap)
        .arg("--help")
        .env_clear()
        .output()
        .map_err(|err| {
            SandboxError(format!(
                "bsv-sandbox: failed to execute `{}` --help: {err}",
                bwrap.display()
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        } else {
            stderr
        };
        return Err(SandboxError(format!(
            "bsv-sandbox: `{}` --help failed ({}): {}",
            bwrap.display(),
            output.status,
            if detail.is_empty() {
                "no error output"
            } else {
                &detail
            }
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).contains("--size")
        || String::from_utf8_lossy(&output.stderr).contains("--size"))
}

fn bwrap_supports_tmpfs_size() -> Result<bool, SandboxError> {
    static SUPPORTS: OnceLock<Result<bool, String>> = OnceLock::new();
    match SUPPORTS.get_or_init(|| {
        let bwrap = resolve_tool("bwrap").map_err(|err| err.to_string())?;
        probe_bwrap_tmpfs_size_for(&bwrap).map_err(|err| err.to_string())
    }) {
        Ok(supported) => Ok(*supported),
        Err(msg) => Err(SandboxError(msg.clone())),
    }
}

fn push_ro_bind_try(args: &mut Vec<String>, path: &str) {
    args.extend(["--ro-bind-try".into(), path.into(), path.into()]);
}

fn push_ro_bind_if_present(args: &mut Vec<String>, path: &str) {
    if Path::new(path).exists() {
        args.extend(["--ro-bind".into(), path.into(), path.into()]);
    }
}

fn push_tmpfs(args: &mut Vec<String>, path: &str, bytes: u64) -> Result<(), SandboxError> {
    if bwrap_supports_tmpfs_size()? {
        args.extend(["--size".into(), bytes.to_string()]);
    }
    args.extend(["--tmpfs".into(), path.into()]);
    Ok(())
}

fn push_guest_dirs(args: &mut Vec<String>, path: &Path) {
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(part) => {
                current.push(part);
                args.extend(["--dir".into(), current.display().to_string()]);
            }
            _ => {}
        }
    }
}

pub fn parse_bwrap_version(text: &str) -> Option<(u32, u32, u32)> {
    let token = text.split_whitespace().nth(1)?;
    let mut parts = token.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts
        .next()
        .unwrap_or("0")
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0);
    Some((major, minor, patch))
}

pub fn bwrap_meets_floor(version: (u32, u32, u32)) -> bool {
    version >= (0, 12, 0)
}

fn running_usr_bin_bsv() -> bool {
    std::env::current_exe()
        .ok()
        .map(|exe| std::fs::canonicalize(&exe).unwrap_or(exe))
        .map(|exe| exe == Path::new("/usr/bin/bsv"))
        .unwrap_or(false)
}

fn packaged_floor_required() -> bool {
    matches!(std::env::var("BSV_REQUIRE_BWRAP_FLOOR").as_deref(), Ok("1"))
        || matches!(std::env::var("BSV_SYSTEM").as_deref(), Ok("1"))
        || running_usr_bin_bsv()
        || (std::env::var_os("BSV_HOME").is_none() && Path::new("/usr/bin/bsv").is_file())
}

pub fn current_bwrap_version() -> Option<(u32, u32, u32)> {
    let bwrap = resolve_tool("bwrap").ok()?;
    #[expect(clippy::disallowed_methods)]
    let output = std::process::Command::new(&bwrap)
        .arg("--version")
        .env_clear()
        .output()
        .ok()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    parse_bwrap_version(&text)
}

pub fn enforce_bwrap_floor() -> Result<(), SandboxError> {
    if !packaged_floor_required() {
        return Ok(());
    }
    let bwrap = resolve_tool("bwrap")?;
    #[expect(clippy::disallowed_methods)]
    let output = std::process::Command::new(&bwrap)
        .arg("--version")
        .env_clear()
        .output()
        .map_err(|error| SandboxError(format!("bwrap --version failed: {error}")))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let version = parse_bwrap_version(&text)
        .ok_or_else(|| SandboxError("bsv-sandbox: could not parse bubblewrap version".into()))?;
    if !bwrap_meets_floor(version) {
        return Err(SandboxError(format!(
            "bsv-sandbox: bubblewrap {}.{}.{} is below the CVE-2026-87766 floor 0.12.0",
            version.0, version.1, version.2
        )));
    }
    Ok(())
}

fn bwrap_prefix() -> Result<Vec<String>, SandboxError> {
    enforce_bwrap_floor()?;
    let bwrap = resolve_tool("bwrap")?;
    let mut args = vec![
        bwrap.display().to_string(),
        "--unshare-user".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
        "--unshare-pid".into(),
        "--unshare-cgroup-try".into(),
        "--unshare-net".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--hostname".into(),
        "bsv".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
        "--ro-bind".into(),
        "/bin".into(),
        "/bin".into(),
    ];
    push_ro_bind_try(&mut args, "/lib");
    push_ro_bind_try(&mut args, "/lib64");
    push_ro_bind_try(&mut args, "/sbin");
    push_tmpfs(&mut args, "/tmp", TMPFS_TMP_BYTES)?;
    push_tmpfs(&mut args, "/home", TMPFS_HOME_BYTES)?;
    args.extend([
        "--dir".into(),
        "/home/bsv".into(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--dir".into(),
        "/run".into(),
        "--dir".into(),
        "/run/bsv".into(),
        "--dir".into(),
        "/etc".into(),
        "--clearenv".into(),
    ]);
    push_ro_bind_try(&mut args, "/etc/passwd");
    push_ro_bind_try(&mut args, "/etc/group");
    push_ro_bind_try(&mut args, "/etc/nsswitch.conf");
    push_ro_bind_if_present(&mut args, "/etc/alternatives");
    push_ro_bind_if_present(&mut args, "/etc/localtime");
    Ok(args)
}

fn memory_max_bytes() -> u64 {
    std::env::var("BSV_SANDBOX_MEMORY_MAX")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_MEMORY_MAX)
}

fn memory_high_bytes() -> u64 {
    memory_max_bytes().saturating_mul(95) / 100
}

fn systemd_run_user_works() -> bool {
    static WORKS: OnceLock<bool> = OnceLock::new();
    *WORKS.get_or_init(|| probe_systemd_run(true) || probe_systemd_run(false))
}

fn probe_systemd_run(user: bool) -> bool {
    let Ok(systemd_run) = resolve_tool("systemd-run") else {
        return false;
    };
    let Ok(true_bin) = resolve_tool("true") else {
        return false;
    };
    #[expect(clippy::disallowed_methods)]
    let mut cmd = std::process::Command::new(systemd_run);
    if user {
        cmd.arg("--user");
    }
    cmd.args([
        "--scope",
        "--quiet",
        "-p",
        "MemoryMax=64M",
        "-p",
        "TasksMax=32",
        "--",
    ])
    .arg(true_bin)
    .env_clear()
    .env("PATH", "/usr/bin:/bin")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    if user {
        if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
            cmd.env("XDG_RUNTIME_DIR", runtime);
        }
        if let Ok(dbus) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", dbus);
        }
    }
    cmd.status().map(|status| status.success()).unwrap_or(false)
}

fn wrap_with_cgroup(
    inner_bin: PathBuf,
    inner_args: Vec<String>,
) -> Result<(PathBuf, Vec<String>), SandboxError> {
    if !bwrap_supports_tmpfs_size()? && !systemd_run_user_works() {
        return Err(SandboxError(
            "bsv-sandbox: refusing to run without tmpfs --size or cgroup v2 memory caps".into(),
        ));
    }
    if !systemd_run_user_works() {
        return Err(SandboxError(
            "bsv-sandbox: systemd-run cgroup wrapper is required and failed closed".into(),
        ));
    }
    let systemd_run = resolve_tool("systemd-run")?;
    let mut args = Vec::new();
    if probe_systemd_run(true) {
        args.push("--user".into());
    }
    args.extend([
        "--scope".into(),
        "--quiet".into(),
        "-p".into(),
        format!("MemoryMax={}", memory_max_bytes()),
        "-p".into(),
        format!("MemoryHigh={}", memory_high_bytes()),
        "-p".into(),
        "MemorySwapMax=0".into(),
        "-p".into(),
        format!("TasksMax={DEFAULT_TASKS_MAX}"),
        "-p".into(),
        "CPUQuota=400%".into(),
        "--".into(),
        inner_bin.display().to_string(),
    ]);
    args.extend(inner_args);
    Ok((systemd_run, args))
}

fn wrap_with_prlimit(
    bwrap_bin: String,
    bwrap_args: Vec<String>,
    timeout_s: u64,
) -> Result<(PathBuf, Vec<String>), SandboxError> {
    let prlimit = resolve_tool("prlimit")
        .map_err(|_| SandboxError("bsv-sandbox: prlimit is required and was not found".into()))?;
    let cpu_secs = timeout_s.saturating_mul(4).max(1);
    let mut args = vec![
        format!("--nofile={NOFILE_LIMIT}"),
        format!("--cpu={cpu_secs}"),
        "--".to_string(),
        bwrap_bin,
    ];
    args.extend(bwrap_args);
    wrap_with_cgroup(prlimit, args)
}

fn apply_host_wrapper_env(cmd: &mut tokio::process::Command, systemd_user: bool) {
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8");
    if systemd_user {
        if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
            cmd.env("XDG_RUNTIME_DIR", runtime);
        }
        if let Ok(dbus) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", dbus);
        }
    }
}

fn guest_argv0(resolved: &Path) -> String {
    resolved.display().to_string()
}

fn allow_extra_env(extra_env: &[(String, String)]) -> Result<Vec<(String, String)>, SandboxError> {
    let mut allowed = Vec::new();
    for (key, value) in extra_env {
        if key.starts_with("LD_") || key == "LD_PRELOAD" {
            return Err(SandboxError(format!(
                "bsv-sandbox: extra env `{key}` is not allowlisted"
            )));
        }
        if !SAFE_EXTRA_ENV.contains(&key.as_str()) {
            return Err(SandboxError(format!(
                "bsv-sandbox: extra env `{key}` is not allowlisted"
            )));
        }
        allowed.push((key.clone(), value.clone()));
    }
    Ok(allowed)
}

fn proxy_env() -> Vec<(String, String)> {
    let proxy = format!("http://127.0.0.1:{RELAY_PORT}");
    let ca = GUEST_CA_PATH.to_string();
    vec![
        ("HTTPS_PROXY".into(), proxy.clone()),
        ("HTTP_PROXY".into(), proxy.clone()),
        ("https_proxy".into(), proxy.clone()),
        ("http_proxy".into(), proxy),
        ("NO_PROXY".into(), String::new()),
        ("no_proxy".into(), String::new()),
        ("SSL_CERT_FILE".into(), ca.clone()),
        ("REQUESTS_CA_BUNDLE".into(), ca.clone()),
        ("CURL_CA_BUNDLE".into(), ca.clone()),
        ("NODE_EXTRA_CA_CERTS".into(), ca.clone()),
        ("GIT_SSL_CAINFO".into(), ca.clone()),
        ("CARGO_HTTP_CAINFO".into(), ca.clone()),
        ("PIP_CERT".into(), ca),
        ("NODE_USE_ENV_PROXY".into(), "1".into()),
        (
            "NODE_OPTIONS".into(),
            format!("--require {GUEST_HELPER_DIR}/node_proxy.cjs"),
        ),
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
    ]
}

async fn read_stream_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    excerpt_cap: usize,
    hard_read_cap: usize,
) -> std::io::Result<(Vec<u8>, String, bool)> {
    let mut kept = Vec::new();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    let mut truncated = false;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n);
        if kept.len() < excerpt_cap {
            let take = (excerpt_cap - kept.len()).min(n);
            kept.extend_from_slice(&buf[..take]);
        }
        if total >= hard_read_cap {
            truncated = true;
            break;
        }
    }
    Ok((kept, hex::encode(hasher.finalize()), truncated))
}

async fn kill_child(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        kill_pid_tree(pid);
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
}

fn tripwire_error() -> SandboxError {
    SandboxError("bsv-sandbox: session killed by tripwire".into())
}

async fn wait_bounded(
    child: &mut tokio::process::Child,
    timeout_s: u64,
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
) -> Result<ExecOutput, SandboxError> {
    if killed.load(Ordering::SeqCst) {
        kill_child(child).await;
        return Err(tripwire_error());
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SandboxError("bsv-sandbox: child stdout was not piped".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SandboxError("bsv-sandbox: child stderr was not piped".into()))?;
    let stdout_task = tokio::spawn(read_stream_bounded(stdout, EXCERPT_CAP, HARD_READ_CAP));
    let stderr_task = tokio::spawn(read_stream_bounded(stderr, EXCERPT_CAP, HARD_READ_CAP));

    let timed = tokio::time::timeout(std::time::Duration::from_secs(timeout_s), async {
        tokio::select! {
            _ = kill_notify.notified() => {
                kill_child(child).await;
                Err(tripwire_error())
            }
            result = async {
                let stdout = stdout_task
                    .await
                    .map_err(|error| SandboxError(format!("stdout reader join: {error}")))?
                    .map_err(|error| SandboxError(format!("stdout read: {error}")))?;
                let stderr = stderr_task
                    .await
                    .map_err(|error| SandboxError(format!("stderr reader join: {error}")))?
                    .map_err(|error| SandboxError(format!("stderr read: {error}")))?;
                if stdout.2 || stderr.2 {
                    kill_child(child).await;
                    return Err(SandboxError(
                        "bsv-sandbox: output exceeded hard read cap".into(),
                    ));
                }
                let status = child
                    .wait()
                    .await
                    .map_err(|error| SandboxError(format!("wait failed: {error}")))?;
                Ok((stdout, stderr, status))
            } => result,
        }
    })
    .await;

    match timed {
        Ok(Ok((
            (stdout, stdout_sha256, stdout_truncated),
            (stderr, stderr_sha256, stderr_truncated),
            status,
        ))) => {
            let code = status.code().unwrap_or(-1);
            Ok(ExecOutput {
                code,
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
                stdout_sha256,
                stderr_sha256,
                stdout_truncated,
                stderr_truncated,
                success: status.success() && !stdout_truncated && !stderr_truncated,
            })
        }
        Ok(Err(error)) => {
            kill_child(child).await;
            if killed.load(Ordering::SeqCst) {
                Err(tripwire_error())
            } else {
                Err(error)
            }
        }
        Err(_) => {
            kill_child(child).await;
            Err(SandboxError(format!(
                "bsv-sandbox: isolated session timed out ({timeout_s}s limit)"
            )))
        }
    }
}

fn spawn_hash_copy<R, W>(
    reader: R,
    writer: W,
) -> std::thread::JoinHandle<std::io::Result<(String, u64)>>
where
    R: std::io::Read + Send + 'static,
    W: std::io::Write + Send + 'static,
{
    std::thread::spawn(move || pty_io::copy_uncapped_hash(reader, writer))
}

async fn wait_live_child(
    child: &mut tokio::process::Child,
    timeout_s: u64,
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
    watch_sigint: bool,
) -> Result<std::process::ExitStatus, SandboxError> {
    pty_io::install_signal_restores(watch_sigint);
    pty_io::clear_signal_trip();
    pty_io::set_signal_child_pid(child.id());
    if killed.load(Ordering::SeqCst) {
        kill_child(child).await;
        return Err(tripwire_error());
    }
    let deadline = std::time::Duration::from_secs(timeout_s);
    let timed = tokio::time::timeout(deadline, async {
        loop {
            if killed.load(Ordering::SeqCst) {
                kill_child(child).await;
                return Err(tripwire_error());
            }
            if pty_io::signal_tripped() {
                kill_child(child).await;
                pty_io::restore_host_termios();
                return Err(SandboxError(
                    "bsv-sandbox: session terminated by host signal".into(),
                ));
            }
            tokio::select! {
                _ = kill_notify.notified() => {
                    kill_child(child).await;
                    return Err(tripwire_error());
                }
                status = child.wait() => {
                    return status.map_err(|error| SandboxError(format!("wait failed: {error}")));
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
        }
    })
    .await;
    pty_io::set_signal_child_pid(None);
    pty_io::uninstall_signal_restores();
    match timed {
        Ok(result) => result,
        Err(_) => {
            kill_child(child).await;
            Err(SandboxError(format!(
                "bsv-sandbox: isolated session timed out ({timeout_s}s limit)"
            )))
        }
    }
}

async fn wait_pipe(
    child: &mut tokio::process::Child,
    timeout_s: u64,
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
) -> Result<ExecOutput, SandboxError> {
    if let Some(stdin) = child.stdin.take() {
        let file = pty_io::child_stdin_file(stdin)?;
        pty_io::spawn_stdin_forwarder(file);
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SandboxError("bsv-sandbox: child stdout was not piped".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SandboxError("bsv-sandbox: child stderr was not piped".into()))?;
    let stdout_file = std::fs::File::from(
        stdout
            .into_owned_fd()
            .map_err(|error| SandboxError(format!("child stdout fd: {error}")))?,
    );
    let stderr_file = std::fs::File::from(
        stderr
            .into_owned_fd()
            .map_err(|error| SandboxError(format!("child stderr fd: {error}")))?,
    );
    let stdout_thread = spawn_hash_copy(stdout_file, std::io::stdout());
    let stderr_thread = spawn_hash_copy(stderr_file, std::io::stderr());
    let status = wait_live_child(child, timeout_s, killed, kill_notify, true).await;
    let stdout_hash = stdout_thread
        .join()
        .unwrap_or_else(|_| Ok((pty_io::empty_sha256(), 0)))
        .unwrap_or_else(|_| (pty_io::empty_sha256(), 0));
    let stderr_hash = stderr_thread
        .join()
        .unwrap_or_else(|_| Ok((pty_io::empty_sha256(), 0)))
        .unwrap_or_else(|_| (pty_io::empty_sha256(), 0));
    let status = status?;
    Ok(ExecOutput {
        code: status.code().unwrap_or(-1),
        stdout: String::new(),
        stderr: String::new(),
        stdout_sha256: stdout_hash.0,
        stderr_sha256: stderr_hash.0,
        stdout_truncated: false,
        stderr_truncated: false,
        success: status.success(),
    })
}

async fn wait_pty(
    child: &mut tokio::process::Child,
    master: &mut std::fs::File,
    timeout_s: u64,
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
) -> Result<ExecOutput, SandboxError> {
    let master_in = master
        .try_clone()
        .map_err(|error| SandboxError(format!("dup pty master: {error}")))?;
    let master_out = master
        .try_clone()
        .map_err(|error| SandboxError(format!("dup pty master: {error}")))?;
    pty_io::spawn_pty_host_to_master(master_in);
    let stdout_thread = spawn_hash_copy(master_out, std::io::stdout());
    let status = wait_live_child(child, timeout_s, killed, kill_notify, false).await;
    let stdout_hash = stdout_thread
        .join()
        .unwrap_or_else(|_| Ok((pty_io::empty_sha256(), 0)))
        .unwrap_or_else(|_| (pty_io::empty_sha256(), 0));
    let status = status?;
    Ok(ExecOutput {
        code: status.code().unwrap_or(-1),
        stdout: String::new(),
        stderr: String::new(),
        stdout_sha256: stdout_hash.0,
        stderr_sha256: pty_io::empty_sha256(),
        stdout_truncated: false,
        stderr_truncated: false,
        success: status.success(),
    })
}

fn create_private_helper_dir() -> Result<PathBuf, SandboxError> {
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("bsv-helper-{}-{seq}-{nanos}", std::process::id()));
    std::fs::create_dir(&dir)
        .map_err(|error| SandboxError(format!("create helper dir: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| SandboxError(format!("chmod helper dir: {error}")))?;
    }
    Ok(dir)
}

struct HelperDirGuard {
    path: Option<PathBuf>,
}

impl HelperDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("helper dir")
    }

    fn take(mut self) -> PathBuf {
        self.path.take().expect("helper dir")
    }
}

impl Drop for HelperDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

struct SpawnedSession {
    child: tokio::process::Child,
    helper_dir: PathBuf,
    io: SessionIo,
    guarded: Vec<PathBuf>,
}

fn write_helper_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), SandboxError> {
    std::fs::write(path, bytes)
        .map_err(|error| SandboxError(format!("write {}: {error}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|error| SandboxError(format!("chmod {}: {error}", path.display())))?;
    }
    let _ = mode;
    Ok(())
}

fn spawn_vault_child(
    cfg: &VaultSessionConfig,
    io: IoMode,
    read_only_paths: &[PathBuf],
) -> Result<SpawnedSession, SandboxError> {
    validate_argv(&cfg.argv)?;
    let cwd = std::fs::canonicalize(&cfg.cwd)
        .map_err(|error| SandboxError(format!("canonicalize cwd: {error}")))?;
    if is_forbidden_or_ancestor(&cwd) {
        return Err(SandboxError(
            "bsv-sandbox: refusing to bind a forbidden credential directory (or ancestor such as HOME) as cwd"
                .into(),
        ));
    }
    let session_dir = std::fs::canonicalize(&cfg.session_dir)
        .map_err(|error| SandboxError(format!("canonicalize session dir: {error}")))?;
    // Keep inner.py (and optional bsv SSH relay binary) in a caller-owned 0700
    // helper dir rather than writing into the daemon's session_dir, so session_dir
    // can stay 0750 (non-writable by bsv-users peers).
    let helper = HelperDirGuard::new(create_private_helper_dir()?);
    let inner_host = helper.path().join("inner.py");
    write_helper_file(&inner_host, INNER_PY.as_bytes(), 0o600)?;
    write_helper_file(
        &helper.path().join("node_proxy.cjs"),
        NODE_PROXY_CJS.as_bytes(),
        0o600,
    )?;
    let ssh_enabled = cfg.session_env.iter().any(|(k, _)| k == "SSH_AUTH_SOCK");
    if ssh_enabled {
        let bsv_bin = locate_sibling_bin("bsv")?;
        let dest = helper.path().join("bsv");
        std::fs::copy(&bsv_bin, &dest)
            .map_err(|error| SandboxError(format!("copy helper bsv: {error}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o700))
                .map_err(|error| SandboxError(format!("chmod helper bsv: {error}")))?;
        }
    }
    let gitconfig = sandbox_fs::render_guest_gitconfig(&cfg.phantom_env);
    let gitconfig_host = helper.path().join("gitconfig");
    write_helper_file(&gitconfig_host, gitconfig.as_bytes(), 0o600)?;

    let resolved = resolve_bin(&cfg.argv[0], &cwd)?;
    let term = pty_io::host_term_for(io);
    let mut layout = sandbox_fs::layout_for_session(&cwd, &term)?;
    sandbox_fs::extra_bind_for_bin(&resolved, &mut layout);
    let extra = allow_extra_env(&cfg.extra_env)?;

    let mut rewritten = cfg.argv.clone();
    rewritten[0] = guest_argv0(&resolved);

    let masked_paths = sandbox_fs::collect_masked_dotenv_files(&cwd)?;
    let masked_env_source = if !masked_paths.is_empty() {
        let p = helper.path().join("masked-env");
        write_helper_file(&p, b"", 0o000)?;
        Some(p)
    } else {
        None
    };
    let git_mounts = sandbox_fs::collect_git_mounts(&cwd)?;

    let mut args = bwrap_prefix()?;
    push_guest_dirs(&mut args, &cwd);
    args.extend([
        "--bind".into(),
        cwd.display().to_string(),
        cwd.display().to_string(),
        "--chdir".into(),
        cwd.display().to_string(),
        "--bind".into(),
        session_dir.display().to_string(),
        GUEST_SESSION_DIR.into(),
        "--ro-bind".into(),
        helper.path().display().to_string(),
        GUEST_HELPER_DIR.into(),
        "--ro-bind".into(),
        gitconfig_host.display().to_string(),
        "/home/bsv/.gitconfig".into(),
    ]);
    // Tools such as Debian's pip read the system bundle path directly.
    let ca_host = session_dir.join("ca.pem");
    if ca_host.is_file() {
        args.extend([
            "--ro-bind".into(),
            ca_host.display().to_string(),
            "/etc/ssl/certs/ca-certificates.crt".into(),
        ]);
    }
    // Plain `ssh` and `scp` read only the system config, so route them through
    // the tunnel too. The copy is owned by the caller, which OpenSSH accepts.
    let ssh_config = session_dir.join("ssh_config");
    if ssh_enabled && ssh_config.is_file() {
        let bytes = std::fs::read(&ssh_config)
            .map_err(|error| SandboxError(format!("read ssh_config: {error}")))?;
        let copy = helper.path().join("ssh_config");
        write_helper_file(&copy, &bytes, 0o644)?;
        args.extend([
            "--ro-bind".into(),
            copy.display().to_string(),
            "/etc/ssh/ssh_config".into(),
        ]);
    }
    sandbox_fs::apply_git_mounts(&mut args, &git_mounts);
    if let Some(mask_src) = &masked_env_source {
        let src_str = mask_src.display().to_string();
        for target in &masked_paths {
            args.extend([
                "--ro-bind".into(),
                src_str.clone(),
                target.display().to_string(),
            ]);
        }
    }
    for requested in read_only_paths {
        let target = std::fs::canonicalize(requested).map_err(|error| {
            SandboxError(format!(
                "CI immutable path `{}` is missing or ambiguous: {error}",
                requested.display()
            ))
        })?;
        if !target.starts_with(&cwd) {
            return Err(SandboxError(format!(
                "CI immutable path `{}` is outside cwd",
                requested.display()
            )));
        }
        args.extend([
            "--ro-bind".into(),
            target.display().to_string(),
            target.display().to_string(),
        ]);
    }
    let guest_hosts = session_dir.join("hosts");
    if guest_hosts.is_file() {
        args.extend([
            "--ro-bind".into(),
            guest_hosts.display().to_string(),
            "/etc/hosts".into(),
        ]);
    } else {
        let hosts_host = helper.path().join("hosts");
        write_helper_file(
            &hosts_host,
            sandbox_fs::default_hosts_file().as_bytes(),
            0o644,
        )?;
        args.extend([
            "--ro-bind".into(),
            hosts_host.display().to_string(),
            "/etc/hosts".into(),
        ]);
    }
    for (host, guest) in &layout.binds {
        if let Ok(canon) = std::fs::canonicalize(host) {
            if is_forbidden_or_ancestor(&canon) {
                continue;
            }
            if guest.is_file() || canon.is_file() {
                if let Some(parent) = guest.parent() {
                    push_guest_dirs(&mut args, parent);
                }
            } else if let Some(parent) = guest.parent() {
                push_guest_dirs(&mut args, parent);
            }
            args.extend([
                "--ro-bind".into(),
                canon.display().to_string(),
                guest.display().to_string(),
            ]);
        }
    }
    for (key, value) in layout
        .setenvs
        .iter()
        .chain(proxy_env().iter())
        .chain(cfg.phantom_env.iter())
        .chain(cfg.session_env.iter())
        .chain(extra.iter())
    {
        if key.starts_with("LD_") {
            return Err(SandboxError(format!(
                "bsv-sandbox: refusing to set `{key}`"
            )));
        }
        if cfg
            .session_env
            .iter()
            .any(|(session_key, _)| session_key == key)
            && !matches!(
                key.as_str(),
                "SSH_AUTH_SOCK" | "GIT_SSH_COMMAND" | "GIT_SSH"
            )
        {
            return Err(SandboxError(format!(
                "bsv-sandbox: session env `{key}` is not allowlisted"
            )));
        }
        args.extend(["--setenv".into(), key.clone(), value.clone()]);
    }
    args.push("--".into());
    args.push("/usr/bin/python3".into());
    args.push(GUEST_INNER_PATH.into());
    args.extend([
        "--sock".into(),
        GUEST_SOCK_PATH.into(),
        "--port".into(),
        RELAY_PORT.to_string(),
        "--".into(),
    ]);
    args.extend(rewritten);

    let bwrap_bin = args.remove(0);
    let limit = cfg.timeout_s.clamp(1, MAX_SESSION_TIMEOUT_S);
    let (spawn_bin, spawn_args) = wrap_with_prlimit(bwrap_bin, args, limit)?;
    debug!(bin = %spawn_bin.display(), "vault session spawn");

    let mut pty_master = None;
    let mut termios = None;
    let mut slave_fds: Option<(OwnedFd, OwnedFd, OwnedFd)> = None;
    if io == IoMode::Pty {
        let pair = pty_io::open_pty()?;
        let slave_in = pty_io::dup_owned(&pair.slave)?;
        let slave_out = pty_io::dup_owned(&pair.slave)?;
        slave_fds = Some((slave_in, slave_out, pair.slave));
        pty_master = Some(pair.master);
        termios = Some(pty_io::TermiosGuard::enter_raw()?);
    }

    #[expect(clippy::disallowed_methods)]
    let mut cmd = tokio::process::Command::new(&spawn_bin);
    cmd.args(&spawn_args).kill_on_drop(true);
    match io {
        IoMode::Capture => {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }
        IoMode::Pipe => {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }
        IoMode::Pty => {
            let (stdin_fd, stdout_fd, stderr_fd) = slave_fds.take().expect("pty slave");
            cmd.stdin(pty_io::owned_fd_to_stdio(stdin_fd))
                .stdout(pty_io::owned_fd_to_stdio(stdout_fd))
                .stderr(pty_io::owned_fd_to_stdio(stderr_fd));
        }
    }
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    apply_host_wrapper_env(&mut cmd, probe_systemd_run(true));

    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            pty_io::restore_host_termios();
            pty_io::uninstall_signal_restores();
            return Err(SandboxError(format!("vault session spawn failed: {error}")));
        }
    };

    let session_io = match io {
        IoMode::Capture => SessionIo::Capture,
        IoMode::Pipe => SessionIo::Pipe,
        IoMode::Pty => {
            let master = pty_master.expect("pty master");
            let winch_stop = Arc::new(AtomicBool::new(false));
            pty_io::spawn_winch_forwarder(pty_io::raw_fd(&master), Arc::clone(&winch_stop));
            SessionIo::Pty {
                master,
                _termios: termios.expect("termios"),
                winch_stop,
            }
        }
    };

    Ok(SpawnedSession {
        child,
        helper_dir: helper.take(),
        io: session_io,
        guarded: sandbox_fs::absent_git_redirects(&git_mounts),
    })
}

/// Isolated vault session with fail-closed limits and bounded output.
pub async fn run_vault_session(cfg: VaultSessionConfig) -> Result<ExecOutput, SandboxError> {
    let session = VaultSession::spawn(cfg).await?;
    session.wait().await
}

/// Configuration for `bsv broker` child execution without invoking Bubblewrap.
/// Filesystem and network isolation are provided by an external sandbox runtime
/// (such as `nono`, `srt`, or Docker Sandboxes) wrapped as `argv`.
#[cfg(feature = "broker")]
#[derive(Debug, Clone)]
pub struct BrokerProcessConfig {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub extra_env: Vec<(String, String)>,
    pub timeout_s: u64,
}

/// Running child process launched by `bsv broker` in its own process group.
#[cfg(feature = "broker")]
pub struct BrokerProcess {
    child: tokio::process::Child,
    timeout_s: u64,
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
}

#[cfg(feature = "broker")]
impl BrokerProcess {
    /// Spawn the brokered child directly without invoking `bwrap`.
    pub async fn spawn(cfg: BrokerProcessConfig) -> Result<Self, SandboxError> {
        validate_argv(&cfg.argv)?;
        for (key, _) in &cfg.extra_env {
            if key.starts_with("LD_") {
                return Err(SandboxError(format!(
                    "bsv-sandbox: refusing to set `{key}`"
                )));
            }
        }
        let (bin, args) = cfg
            .argv
            .split_first()
            .ok_or_else(|| SandboxError("bsv-sandbox: empty argv".into()))?;
        #[expect(clippy::disallowed_methods)]
        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(args)
            .current_dir(&cfg.cwd)
            .envs(cfg.extra_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }
        #[cfg(target_os = "linux")]
        {
            // Async-signal-safe PR_SET_PDEATHSIG so a SIGKILL to `bsv broker`
            // terminates the wrapped child process immediately instead of
            // leaving an orphan behind.
            const PR_SET_PDEATHSIG: i32 = 1;
            const SIGKILL_NUM: usize = 9;
            let parent_pid = std::process::id() as i32;
            unsafe {
                cmd.pre_exec(move || {
                    if libc::prctl(PR_SET_PDEATHSIG, SIGKILL_NUM, 0, 0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // Close the fork/prctl race: if parent already died, exit immediately.
                    if libc::getppid() != parent_pid {
                        libc::_exit(1);
                    }
                    Ok(())
                });
            }
        }
        let child = cmd
            .spawn()
            .map_err(|error| SandboxError(format!("broker child spawn failed: {error}")))?;
        Ok(Self {
            child,
            timeout_s: cfg.timeout_s.clamp(1, MAX_SESSION_TIMEOUT_S),
            killed: Arc::new(AtomicBool::new(false)),
            kill_notify: Arc::new(Notify::new()),
        })
    }

    /// Cloneable kill switch targeting the brokered child's process group.
    pub fn killer(&self) -> SessionKiller {
        SessionKiller {
            killed: Arc::clone(&self.killed),
            kill_notify: Arc::clone(&self.kill_notify),
            pid: self.child.id(),
        }
    }

    /// Wait for the brokered child with bounded output capture and timeout.
    pub async fn wait(mut self) -> Result<ExecOutput, SandboxError> {
        wait_bounded(
            &mut self.child,
            self.timeout_s,
            Arc::clone(&self.killed),
            Arc::clone(&self.kill_notify),
        )
        .await
    }
}

/// Locate a sibling helper binary such as `buttersauce-vaultd`.
pub fn locate_sibling_bin(name: &str) -> Result<PathBuf, SandboxError> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(Path::to_path_buf);
        for _ in 0..8 {
            let Some(current) = dir else { break };
            candidates.push(current.join(name));
            dir = current.parent().map(Path::to_path_buf);
        }
    }
    if let Ok(target) = std::env::var("CARGO_TARGET_DIR") {
        let target = PathBuf::from(target);
        candidates.push(target.join("debug").join(name));
        candidates.push(target.join("release").join(name));
    }
    if let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") {
        let manifest = PathBuf::from(manifest);
        candidates.push(manifest.join("../../target/debug").join(name));
        candidates.push(manifest.join("../../target/release").join(name));
    }
    candidates.push(PathBuf::from("target/debug").join(name));
    for cand in candidates {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(SandboxError(format!(
        "bsv-sandbox: helper `{name}` not found; build the workspace first"
    )))
}

/// Spawn the vault daemon. This is not a user command and is not wrapped in bwrap.
pub fn spawn_daemon(
    bin: &Path,
    env: &[(String, String)],
) -> Result<std::process::Child, SandboxError> {
    #[expect(clippy::disallowed_methods)]
    let mut cmd = std::process::Command::new(bin);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for key in [
        "HOME",
        "BSV_HOME",
        "BSV_RUNTIME_DIR",
        "BSV_SOCKET",
        "BSV_KDF_FAST",
        "BSV_ALLOW_TEST_ORIGINS",
        "BSV_PEER_DENY_SELF",
        "BSV_PEER_ALLOW_UIDS",
        "BSV_LICENSE_PUBKEY",
        "BSV_ALLOW_TEST_SSH",
        "BSV_GITHUB_API_CA",
        "BSV_ETC_DIR",
        "BSV_ORG_PUBKEY",
        "BSV_ORG_POLICY",
        "BSV_SIEM_CONFIG",
        "BSV_ALLOW_TEST_WEBHOOK",
        "XDG_DATA_HOME",
    ] {
        if let Ok(value) = std::env::var(key) {
            cmd.env(key, value);
        }
    }
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.spawn()
        .map_err(|error| SandboxError(format!("spawn vaultd: {error}")))
}

/// Spawn a host helper for tests. Not a vault session and not wrapped in bwrap.
pub fn spawn_host(argv: &[&str]) -> Result<std::process::Child, SandboxError> {
    let (bin, args) = argv
        .split_first()
        .ok_or_else(|| SandboxError("spawn_host requires argv".into()))?;
    #[expect(clippy::disallowed_methods)]
    let mut cmd = std::process::Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.spawn()
        .map_err(|error| SandboxError(format!("spawn host helper: {error}")))
}

/// Spawn the `bsv` CLI for isolation tests. Not a user workload; not wrapped in bwrap.
pub fn spawn_cli(bin: &Path, args: &[&str]) -> Result<std::process::Child, SandboxError> {
    spawn_cli_with_env(bin, args, &[])
}

pub fn spawn_cli_with_env(
    bin: &Path,
    args: &[&str],
    env: &[(String, String)],
) -> Result<std::process::Child, SandboxError> {
    #[expect(clippy::disallowed_methods)]
    let mut cmd = std::process::Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.envs(env.iter().map(|(key, value)| (key, value)));
    cmd.spawn()
        .map_err(|error| SandboxError(format!("spawn bsv: {error}")))
}

pub struct CiPreflight {
    pub bubblewrap: String,
    pub cgroup_v2_wrapper: bool,
    pub pid_group_tools_ready: bool,
}

pub fn preflight_ci() -> Result<CiPreflight, SandboxError> {
    enforce_bwrap_floor()?;
    let version = current_bwrap_version()
        .ok_or_else(|| SandboxError("CI Guard cannot determine Bubblewrap version".into()))?;
    let cgroup_v2_wrapper = bwrap_supports_tmpfs_size()? || systemd_run_user_works();
    let pid_group_tools_ready = resolve_tool("prlimit").is_ok() && systemd_run_user_works();
    if !cgroup_v2_wrapper || !pid_group_tools_ready {
        return Err(SandboxError(
            "CI Guard cgroup/PID cleanup prerequisites are unavailable".into(),
        ));
    }
    let bwrap = resolve_tool("bwrap")?;
    #[expect(clippy::disallowed_methods)]
    let output = std::process::Command::new(&bwrap)
        .args([
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "/bin/true",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .map_err(|error| SandboxError(format!("CI Bubblewrap probe failed: {error}")))?;
    if !output.status.success() {
        return Err(SandboxError(format!(
            "CI Bubblewrap/AppArmor probe failed (exit {}): {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(CiPreflight {
        bubblewrap: format!("{}.{}.{}", version.0, version.1, version.2),
        cgroup_v2_wrapper,
        pid_group_tools_ready,
    })
}

pub struct GitRepoState {
    pub commit: String,
    pub tree: String,
    pub changed_files: Vec<String>,
}

pub fn git_repo_state(cwd: &Path) -> Result<GitRepoState, SandboxError> {
    let git = resolve_tool("git")?;
    let commit = git_output(&git, cwd, &["rev-parse", "HEAD"])?;
    let tree = git_output(&git, cwd, &["rev-parse", "HEAD^{tree}"])?;
    let status = git_output_bytes(
        &git,
        cwd,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    let mut changed_files = Vec::new();
    let mut entries = status
        .split(|byte| *byte == 0)
        .filter(|item| !item.is_empty());
    while let Some(entry) = entries.next() {
        if entry.len() < 4 {
            return Err(SandboxError("CI Guard could not parse git status".into()));
        }
        let raw = String::from_utf8_lossy(&entry[3..]).into_owned();
        if entry.starts_with(b"R ") || entry.starts_with(b"C ") {
            if let Some(target) = entries.next() {
                changed_files.push(String::from_utf8_lossy(target).into_owned());
            }
        }
        changed_files.push(raw);
    }
    changed_files.sort();
    changed_files.dedup();
    Ok(GitRepoState {
        commit,
        tree,
        changed_files,
    })
}

pub fn sha256_file(path: &Path) -> Result<String, SandboxError> {
    const MAX_WATCH_FILE: u64 = 4 * 1024 * 1024;
    let link_metadata = std::fs::symlink_metadata(path)
        .map_err(|error| SandboxError(format!("stat `{}`: {error}", path.display())))?;
    if link_metadata.file_type().is_symlink() {
        return Err(SandboxError(format!(
            "CI watched file `{}` must not be a symlink",
            path.display()
        )));
    }
    if !link_metadata.is_file() || link_metadata.len() > MAX_WATCH_FILE {
        return Err(SandboxError(format!(
            "CI watched file `{}` must be a regular file no larger than {MAX_WATCH_FILE} bytes",
            path.display()
        )));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| SandboxError(format!("read `{}`: {error}", path.display())))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn git_output(git: &Path, cwd: &Path, args: &[&str]) -> Result<String, SandboxError> {
    let bytes = git_output_bytes(git, cwd, args)?;
    Ok(String::from_utf8_lossy(&bytes).trim().to_string())
}

fn git_output_bytes(git: &Path, cwd: &Path, args: &[&str]) -> Result<Vec<u8>, SandboxError> {
    #[expect(clippy::disallowed_methods)]
    let output = std::process::Command::new(git)
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .map_err(|error| SandboxError(format!("git execution failed: {error}")))?;
    if !output.status.success() {
        return Err(SandboxError(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}

/// Best-effort desktop notification from the developer session.
pub fn notify_send(summary: &str, body: &str) {
    let Ok(bin) = resolve_tool("notify-send") else {
        return;
    };
    #[expect(clippy::disallowed_methods)]
    let _ = std::process::Command::new(bin)
        .args([summary, body])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Run argv inside Bubblewrap with the developer cwd bound at the same path.
pub async fn run_bwrap_argv(
    argv: &[String],
    cwd: &Path,
    session_dir: &Path,
    timeout_s: u64,
) -> Result<ExecOutput, SandboxError> {
    run_vault_session(VaultSessionConfig {
        argv: argv.to_vec(),
        cwd: cwd.to_path_buf(),
        session_dir: session_dir.to_path_buf(),
        phantom_env: Vec::new(),
        timeout_s,
        extra_env: Vec::new(),
        session_env: Vec::new(),
    })
    .await
}
#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write script");
        path
    }

    fn session_dir() -> TempDir {
        let dir = TempDir::new().expect("session");
        std::fs::write(dir.path().join("ca.pem"), "dummy-ca\n").expect("ca");
        dir
    }

    #[tokio::test]
    async fn isolated_session_runs_python_c_and_blocks_network() {
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        let output = run_vault_session(VaultSessionConfig {
            argv: vec!["python3".into(), "-c".into(), "print('ok')".into()],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 15,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("python -c job");
        assert!(output.success, "stderr={}", output.stderr);
        assert!(output.stdout.contains("ok"));
        assert_eq!(output.stdout_sha256.len(), 64);

        write_script(
            scratch.path(),
            "net.py",
            "import socket\ns=socket.socket(); s.settimeout(2)\ntry:\n    s.connect(('1.1.1.1', 80))\n    print('connected')\nexcept Exception as exc:\n    print(type(exc).__name__)\n    raise SystemExit(2)\n",
        );
        let net = run_vault_session(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                scratch.path().join("net.py").display().to_string(),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 15,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("network probe spawned");
        assert!(!net.success, "sandbox must block outbound sockets");
        assert!(!net.stdout.contains("connected"), "stdout={}", net.stdout);
    }

    #[tokio::test]
    async fn isolated_session_truncates_stdout_flood_and_kills() {
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        write_script(
            scratch.path(),
            "flood.py",
            "import sys\nchunk='x'*65536\nwhile True:\n    sys.stdout.write(chunk)\n    sys.stdout.flush()\n",
        );
        let result = run_vault_session(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                scratch.path().join("flood.py").display().to_string(),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 20,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await;
        assert!(result.is_err(), "stdout flood must fail closed");
        let message = result.err().unwrap().0;
        assert!(
            message.contains("hard read cap") || message.contains("timed out"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn isolated_session_hides_host_canary_and_kills_on_timeout() {
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        let canary_dir = TempDir::new().expect("canary dir");
        let canary = canary_dir.path().join("secret.txt");
        std::fs::write(&canary, "CANARY-SECRET-VALUE\n").expect("canary");
        write_script(
            scratch.path(),
            "canary.py",
            &format!(
                "import pathlib\np=pathlib.Path({:?})\nprint(p.read_text() if p.exists() else 'missing')\n",
                canary.display().to_string()
            ),
        );
        let output = run_vault_session(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                scratch.path().join("canary.py").display().to_string(),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 15,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("canary job");
        assert!(
            !output.stdout.contains("CANARY-SECRET-VALUE"),
            "host canary leaked: {}",
            output.stdout
        );

        write_script(scratch.path(), "sleep.py", "import time\ntime.sleep(30)\n");
        let timed = run_vault_session(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                scratch.path().join("sleep.py").display().to_string(),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 1,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await;
        assert!(timed.is_err());
        assert!(timed.err().unwrap().0.contains("timed out"));
    }

    #[tokio::test]
    async fn extra_env_rejects_ld_preload() {
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        let denied = run_vault_session(VaultSessionConfig {
            argv: vec!["true".into()],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 5,
            extra_env: vec![("LD_PRELOAD".into(), "/tmp/evil.so".into())],
            session_env: Vec::new(),
        })
        .await;
        assert!(denied.is_err());
    }

    #[test]
    fn rejects_nul_and_missing_bin() {
        assert!(validate_argv(&["true".into(), "a\0b".into()]).is_err());
        assert!(resolve_bin("definitely-not-a-bsv-bin", Path::new("/tmp")).is_err());
        assert!(validate_argv(&["python3".into(), "-c".into(), "print(1)".into()]).is_ok());
    }

    #[test]
    fn bubblewrap_floor_parses_and_rejects_old_versions() {
        assert_eq!(parse_bwrap_version("bubblewrap 0.6.1\n"), Some((0, 6, 1)));
        assert_eq!(parse_bwrap_version("bubblewrap 0.12.0"), Some((0, 12, 0)));
        assert!(!bwrap_meets_floor((0, 9, 0)));
        assert!(bwrap_meets_floor((0, 12, 0)));
        assert!(bwrap_meets_floor((0, 13, 1)));
    }

    #[tokio::test]
    async fn bwrap_blocks_writes_outside_cwd() {
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        let probe = run_bwrap_argv(&["true".into()], scratch.path(), session.path(), 15)
            .await
            .expect("bwrap probe");
        assert!(probe.success, "stderr={}", probe.stderr);

        let write = run_vault_session(VaultSessionConfig {
            argv: vec!["mkdir".into(), "/usr/bsv_forbidden_dir".into()],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 10,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("mkdir spawn");
        assert!(!write.success, "writes outside cwd must fail");

        let ok_dir = scratch.path().join("ok_sub");
        let ok = run_vault_session(VaultSessionConfig {
            argv: vec!["mkdir".into(), ok_dir.display().to_string()],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 10,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("scratch mkdir");
        assert!(ok.success, "stderr={}", ok.stderr);
    }

    #[tokio::test]
    async fn sandbox_hides_cargo_credentials_and_refuses_home_cwd() {
        let home = host_home().expect("HOME");
        let session = session_dir();
        // Running with cwd = HOME must fail closed because HOME contains forbidden dirs
        let refused = run_vault_session(VaultSessionConfig {
            argv: vec!["true".into()],
            cwd: home.clone(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 10,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await;
        assert!(refused.is_err(), "HOME cwd must be refused");

        // Host ~/.cargo/credentials* must not be bound into the sandbox
        let scratch = TempDir::new().expect("scratch");
        let probe = run_vault_session(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                "-c".into(),
                format!(
                    "import os; print(os.path.exists({:?}), os.path.exists({:?}))",
                    home.join(".cargo/credentials").display().to_string(),
                    home.join(".cargo/credentials.toml").display().to_string()
                ),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 10,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("probe");
        assert!(probe.success, "stderr={}", probe.stderr);
        assert_eq!(probe.stdout.trim(), "False False");
    }

    #[tokio::test]
    async fn sandbox_masks_dotenv_and_variants_while_leaving_examples_readable() {
        let scratch = TempDir::new().expect("scratch");
        let sub = scratch.path().join("sub");
        std::fs::create_dir_all(&sub).expect("sub");
        std::fs::write(scratch.path().join(".env"), "DB_SECRET=topsecret_root\n").expect(".env");
        std::fs::write(
            scratch.path().join(".env.local"),
            "DB_SECRET=topsecret_local\n",
        )
        .expect(".env.local");
        std::fs::write(
            scratch.path().join(".env.production"),
            "DB_SECRET=topsecret_prod\n",
        )
        .expect(".env.production");
        std::fs::write(sub.join(".env"), "DB_SECRET=topsecret_sub\n").expect("sub/.env");
        std::fs::write(
            scratch.path().join(".env.example"),
            "DB_SECRET=placeholder_example\n",
        )
        .expect(".env.example");
        std::fs::write(
            scratch.path().join(".env.sample"),
            "DB_SECRET=placeholder_sample\n",
        )
        .expect(".env.sample");
        std::fs::write(
            scratch.path().join(".env.template"),
            "DB_SECRET=placeholder_template\n",
        )
        .expect(".env.template");

        let session = session_dir();
        let script = r#"
import json, pathlib
out = {}
for name in ['.env', '.env.local', '.env.production', 'sub/.env', '.env.example', '.env.sample', '.env.template']:
    try:
        out[name] = pathlib.Path(name).read_text().strip()
    except Exception as e:
        out[name] = 'BLOCKED:' + type(e).__name__
print(json.dumps(out))
"#;
        let res = run_vault_session(VaultSessionConfig {
            argv: vec!["python3".into(), "-c".into(), script.into()],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 15,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("probe");
        assert!(res.success, "stderr={}", res.stderr);
        for canary in [
            "topsecret_root",
            "topsecret_local",
            "topsecret_prod",
            "topsecret_sub",
        ] {
            assert!(
                !res.stdout.contains(canary),
                "leaked {canary}: {}",
                res.stdout
            );
        }
        assert!(
            res.stdout.contains("BLOCKED:PermissionError"),
            "{}",
            res.stdout
        );
        assert!(res.stdout.contains("placeholder_example"), "{}", res.stdout);
        assert!(res.stdout.contains("placeholder_sample"), "{}", res.stdout);
        assert!(
            res.stdout.contains("placeholder_template"),
            "{}",
            res.stdout
        );
    }

    #[tokio::test]
    async fn sandbox_dotenv_scan_fails_closed_on_depth_and_entry_limits() {
        // Depth limit exceeded -> fail closed with clear error
        let deep_root = TempDir::new().expect("deep");
        let mut cur = deep_root.path().to_path_buf();
        for i in 0..=DOTENV_SCAN_MAX_DEPTH {
            cur = cur.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&cur).expect("mkdir deep");
        std::fs::write(cur.join(".env"), "DEEP_SECRET=1\n").expect("write deep .env");
        let session = session_dir();
        let err = run_vault_session(VaultSessionConfig {
            argv: vec!["true".into()],
            cwd: deep_root.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 10,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect_err("deep cwd must fail closed");
        assert!(
            err.to_string().contains("exceeded max directory depth"),
            "{err}"
        );

        // Entry limit exceeded -> fail closed with clear error
        let wide_root = TempDir::new().expect("wide");
        for i in 0..12 {
            std::fs::write(wide_root.path().join(format!("f{i}.txt")), "x").expect("write file");
        }
        let err = collect_masked_dotenv_files_with_limits(wide_root.path(), 8, 5)
            .expect_err("entry limit must fail closed");
        assert!(err.to_string().contains("exceeded entry limit"), "{err}");
    }

    #[test]
    fn bwrap_help_failure_surfaces_stderr() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().expect("tempdir");
        let fake_bwrap = dir.path().join("bwrap");
        std::fs::write(
            &fake_bwrap,
            "#!/bin/sh\necho \"bwrap: Can't read /proc/sys/kernel/overflowuid: Permission denied\" >&2\nexit 1\n",
        )
        .expect("write fake bwrap");
        std::fs::set_permissions(&fake_bwrap, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake bwrap");
        let err = probe_bwrap_tmpfs_size_for(&fake_bwrap).expect_err("must surface bwrap error");
        let msg = err.to_string();
        assert!(
            msg.contains("Can't read /proc/sys/kernel/overflowuid: Permission denied"),
            "expected stderr in error, got: {msg}"
        );
    }

    #[tokio::test]
    async fn sandbox_kills_child_and_grandchild_on_tripwire_and_preserves_signal_exit_code() {
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();

        // 1. Signal exit code preservation (SIGTERM -> 128 + 15 = 143) and zero fork DeprecationWarning
        let sig_res = run_vault_session(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                "-c".into(),
                "import os, signal; os.kill(os.getpid(), signal.SIGTERM)".into(),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 10,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("sigterm run");
        assert_eq!(sig_res.code, 143, "stderr={}", sig_res.stderr);
        assert!(
            !sig_res.stderr.contains("DeprecationWarning"),
            "unexpected Python fork warning: {}",
            sig_res.stderr
        );

        // 2. Child spawns a long-running grandchild writing a heartbeat file in a new session;
        // triggering KillSwitch must tear down BOTH child and grandchild cleanly.
        let ready_file = scratch.path().join("grandchild.ready");
        let beat_file = scratch.path().join("grandchild.beat");
        let script = format!(
            "import subprocess, time\n\
             grand = subprocess.Popen(['python3', '-c', \
             'import pathlib, time\\npathlib.Path({ready:?}).write_text(\"ok\")\\nwhile True:\\n  with open({beat:?}, \"a\") as f: f.write(\"x\")\\n  time.sleep(0.05)'], \
             start_new_session=True)\n\
             time.sleep(60)\n",
            ready = ready_file.to_string_lossy(),
            beat = beat_file.to_string_lossy(),
        );
        let vs = VaultSession::spawn(VaultSessionConfig {
            argv: vec!["python3".into(), "-c".into(), script],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 30,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("spawn vault session");
        let kill_trigger = vs.killer();
        let ready_watch = ready_file.clone();
        let killer = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            while !ready_watch.exists() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "grandchild did not start"
                );
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            kill_trigger.kill();
        });
        let err = vs
            .wait()
            .await
            .expect_err("tripwire kill must terminate session");
        killer.await.expect("killer task");
        assert!(err.to_string().contains("tripwire"), "{err}");

        // Confirm grandchild stopped writing (no orphaned background process)
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let len_after_kill = std::fs::metadata(&beat_file).map(|m| m.len()).unwrap_or(0);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let len_later = std::fs::metadata(&beat_file).map(|m| m.len()).unwrap_or(0);
        assert_eq!(
            len_after_kill, len_later,
            "grandchild must not continue running after tripwire teardown"
        );
    }

    #[test]
    fn io_mode_detect_and_timeout_constant() {
        assert_eq!(MAX_SESSION_TIMEOUT_S, 14400);
        assert_eq!(IoMode::detect(), IoMode::Pipe);
        assert_eq!(pty_io::sanitize_term("xterm-256color"), "xterm-256color");
        assert_eq!(pty_io::sanitize_term("bad term"), "dumb");
    }

    #[test]
    fn harden_current_process_clears_dumpable() {
        harden_current_process();
        #[cfg(target_os = "linux")]
        unsafe {
            assert_eq!(libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0), 0);
        }
    }

    #[test]
    fn pipe_pump_copies_bytes_exactly() {
        let input = b"hello\0world\n\xff";
        let mut output = Vec::new();
        let (hash, total) = pty_io::copy_uncapped_hash(&input[..], &mut output).expect("pump");
        assert_eq!(output, input);
        assert_eq!(total, input.len() as u64);
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn gitconfig_copies_identity_and_github_helper() {
        struct RestoreEnv {
            vars: Vec<(&'static str, Option<std::ffi::OsString>)>,
        }
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                for (key, value) in &self.vars {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }

        const TEST_NAME: &str = "bsv-gitconfig-identity-test";
        const TEST_EMAIL: &str = "bsv-gitconfig-identity@example.invalid";

        let dir = TempDir::new().expect("gitconfig home");
        let gitconfig = dir.path().join(".gitconfig");
        std::fs::write(
            &gitconfig,
            format!("[user]\n\tname = {TEST_NAME}\n\temail = {TEST_EMAIL}\n"),
        )
        .expect("write gitconfig");

        let _restore = RestoreEnv {
            vars: [
                "HOME",
                "GIT_CONFIG_GLOBAL",
                "GIT_AUTHOR_NAME",
                "GIT_AUTHOR_EMAIL",
            ]
            .into_iter()
            .map(|key| (key, std::env::var_os(key)))
            .collect(),
        };
        std::env::set_var("HOME", dir.path());
        std::env::set_var("GIT_CONFIG_GLOBAL", &gitconfig);
        std::env::remove_var("GIT_AUTHOR_NAME");
        std::env::remove_var("GIT_AUTHOR_EMAIL");

        let rendered = render_guest_gitconfig(&[("GH_TOKEN".into(), "phantom".into())]);
        assert!(rendered.contains("[user]"), "{rendered}");
        assert!(rendered.contains(TEST_NAME), "{rendered}");
        assert!(rendered.contains(TEST_EMAIL), "{rendered}");
        assert!(
            rendered.contains("credential \"https://github.com\""),
            "{rendered}"
        );
        assert!(rendered.contains("x-access-token"), "{rendered}");
        assert!(rendered.contains("$GH_TOKEN"), "{rendered}");
        assert!(!rendered.contains("phantom"), "{rendered}");
    }

    #[test]
    fn forbidden_prefixes_include_approver_dirs() {
        let home = host_home().expect("HOME");
        assert!(is_forbidden(&home.join(".bsv-approver/secret")));
        assert!(is_forbidden(&home.join(".local/share/bsv-approver/x")));
    }

    #[test]
    fn packaged_floor_required_when_running_usr_bin_bsv() {
        // current_exe in tests is not /usr/bin/bsv; the helper still compiles.
        let _ = packaged_floor_required();
        assert!(!running_usr_bin_bsv() || Path::new("/usr/bin/bsv").is_file());
    }

    #[tokio::test]
    async fn killer_before_wait_does_not_lose_notification() {
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        let vs = VaultSession::spawn(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                "-c".into(),
                "import time; time.sleep(30)".into(),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 20,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("spawn");
        vs.killer().kill();
        let err = vs.wait().await.expect_err("kill before wait");
        assert!(err.to_string().contains("tripwire"), "{err}");
    }

    #[tokio::test]
    async fn spawn_error_cleans_helper_dir() {
        let before: Vec<_> = std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().starts_with("bsv-helper-"))
            .collect();
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        let denied = run_vault_session(VaultSessionConfig {
            argv: vec!["true".into()],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 5,
            extra_env: vec![("LD_PRELOAD".into(), "/tmp/evil.so".into())],
            session_env: Vec::new(),
        })
        .await;
        assert!(denied.is_err());
        let after: Vec<_> = std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().starts_with("bsv-helper-"))
            .collect();
        for name in after {
            if name
                .to_string_lossy()
                .contains(&std::process::id().to_string())
            {
                assert!(
                    before.contains(&name),
                    "helper dir leaked after spawn error: {name:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn sandbox_raises_nofile_and_masks_extra_secrets() {
        let scratch = TempDir::new().expect("scratch");
        std::fs::write(
            scratch.path().join(".netrc"),
            "machine example login u password p\n",
        )
        .expect("netrc");
        std::fs::write(
            scratch.path().join(".npmrc"),
            "//registry.npmjs.org/:_authToken=sekrit\n",
        )
        .expect("npmrc");
        std::fs::write(scratch.path().join("id_rsa"), "PRIVATE KEY\n").expect("id_rsa");
        std::fs::hard_link(
            scratch.path().join(".netrc"),
            scratch.path().join("netrc.alias"),
        )
        .expect("hardlink");
        let session = session_dir();
        let probe = run_vault_session(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                "-c".into(),
                "import resource, pathlib\nprint(resource.getrlimit(resource.RLIMIT_NOFILE)[0])\nfor name in ['.netrc', '.npmrc', 'id_rsa', 'netrc.alias']:\n    try:\n        print(name, pathlib.Path(name).read_text())\n    except Exception as exc:\n        print(name, type(exc).__name__)\n".into(),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 15,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("probe");
        assert!(probe.success, "stderr={}", probe.stderr);
        assert!(
            probe.stdout.lines().next() == Some("4096"),
            "nofile stdout={}",
            probe.stdout
        );
        assert!(!probe.stdout.contains("sekrit"), "{}", probe.stdout);
        assert!(!probe.stdout.contains("PRIVATE KEY"), "{}", probe.stdout);
        assert!(!probe.stdout.contains("password p"), "{}", probe.stdout);
    }

    #[tokio::test]
    async fn sandbox_git_persistence_and_guest_files() {
        let scratch = TempDir::new().expect("scratch");
        let git = scratch.path().join(".git");
        std::fs::create_dir(&git).expect("git");
        std::fs::write(git.join("config"), "[core]\n\tbare = false\n").expect("config");
        let session = session_dir();
        let probe = run_vault_session(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                "-c".into(),
                "import os, pathlib\nprint('rename', end=' ')\ntry:\n    os.rename('.git', '.git.bak')\n    print('renamed')\nexcept Exception as exc:\n    print(type(exc).__name__)\nprint('config-write', end=' ')\ntry:\n    pathlib.Path('.git/config').write_text('x')\n    print('wrote')\nexcept Exception as exc:\n    print(type(exc).__name__)\nprint('gitconfig', pathlib.Path('/home/bsv/.gitconfig').exists())\nprint('hosts', pathlib.Path('/etc/hosts').read_text())\nprint('hooks', pathlib.Path('.git/hooks').is_dir())\n".into(),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 15,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("probe");
        assert!(
            probe.success,
            "stderr={} stdout={}",
            probe.stderr, probe.stdout
        );
        assert!(
            !probe.stdout.contains("renamed"),
            "git dir must not be renameable: {}",
            probe.stdout
        );
        assert!(
            !probe.stdout.contains("wrote"),
            "git config must be read-only: {}",
            probe.stdout
        );
        assert!(probe.stdout.contains("gitconfig True"), "{}", probe.stdout);
        assert!(probe.stdout.contains("localhost"), "{}", probe.stdout);
        assert!(probe.stdout.contains("hooks True"), "{}", probe.stdout);
    }

    #[tokio::test]
    async fn pipe_mode_streams_and_returns_empty_capture() {
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        let vs = VaultSession::spawn_with_io(
            VaultSessionConfig {
                argv: vec!["python3".into(), "-c".into(), "print('pipe-ok')".into()],
                cwd: scratch.path().to_path_buf(),
                session_dir: session.path().to_path_buf(),
                phantom_env: Vec::new(),
                timeout_s: 15,
                extra_env: Vec::new(),
                session_env: Vec::new(),
            },
            IoMode::Pipe,
        )
        .await
        .expect("pipe spawn");
        let output = vs.wait().await.expect("pipe wait");
        assert!(output.success, "code={}", output.code);
        assert!(output.stdout.is_empty());
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout_sha256.len(), 64);
    }

    #[tokio::test]
    async fn sandbox_sets_rustup_home_and_proxy_env() {
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        let probe = run_vault_session(VaultSessionConfig {
            argv: vec![
                "python3".into(),
                "-c".into(),
                "import os\nprint(os.environ.get('NODE_USE_ENV_PROXY'))\nprint(os.environ.get('GIT_TERMINAL_PROMPT'))\nprint(os.environ.get('PIP_CERT'))\nprint(os.environ.get('RUSTUP_HOME', ''))\nprint(os.path.exists('/etc/localtime'))\n".into(),
            ],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 15,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("probe");
        assert!(probe.success, "stderr={}", probe.stderr);
        assert!(probe.stdout.contains("1\n"), "{}", probe.stdout);
        assert!(probe.stdout.contains("0\n"), "{}", probe.stdout);
        assert!(probe.stdout.contains("/run/bsv/ca.pem"), "{}", probe.stdout);
        if std::env::var_os("RUSTUP_HOME").is_some()
            || host_home()
                .map(|h| h.join(".rustup").is_dir())
                .unwrap_or(false)
        {
            assert!(
                probe.stdout.contains(".rustup")
                    || !probe.stdout.lines().nth(3).unwrap_or("").is_empty(),
                "{}",
                probe.stdout
            );
        }
    }

    #[tokio::test]
    async fn sandbox_runs_nvm_node_when_present() {
        if resolve_bin("node", Path::new("/tmp")).is_err() {
            return;
        }
        let scratch = TempDir::new().expect("scratch");
        let session = session_dir();
        let probe = run_vault_session(VaultSessionConfig {
            argv: vec!["node".into(), "-e".into(), "console.log('node-ok')".into()],
            cwd: scratch.path().to_path_buf(),
            session_dir: session.path().to_path_buf(),
            phantom_env: Vec::new(),
            timeout_s: 15,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        })
        .await
        .expect("node");
        assert!(
            probe.success,
            "stderr={} stdout={}",
            probe.stderr, probe.stdout
        );
        assert!(probe.stdout.contains("node-ok"), "{}", probe.stdout);
    }
}

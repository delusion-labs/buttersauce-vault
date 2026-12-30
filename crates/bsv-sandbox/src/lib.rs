//! Fail-closed process-spawn gate for Buttersauce Vault sessions.
//!
//! Every wrapped command runs under Bubblewrap with `--unshare-net`, a cleared
//! environment, bounded stdout/stderr capture, `prlimit` file/CPU caps, and a
//! cgroup v2 memory/pids/cpu wrapper. Missing limit tooling is an error, never
//! a silent fallback. The in-sandbox relay and user-command spawn live here.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Notify;
use tracing::debug;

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

const INNER_PY: &str = r#"#!/usr/bin/python3
import signal, socket, subprocess, sys, threading

def copy_stream(src, dst):
    try:
        while True:
            data = src.recv(8192)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except Exception:
        pass

def relay_one(client, sock_path):
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    upstream.connect(sock_path)
    t1 = threading.Thread(target=copy_stream, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=copy_stream, args=(upstream, client), daemon=True)
    t1.start(); t2.start(); t1.join(); t2.join()
    client.close(); upstream.close()

def relay_loop(server, sock_path):
    while True:
        client, _ = server.accept()
        threading.Thread(target=relay_one, args=(client, sock_path), daemon=True).start()

def main():
    args = sys.argv[1:]
    sock = "/run/bsv/proxy.sock"
    port = 17890
    cmd = []
    i = 0
    while i < len(args):
        if args[i] == "--sock":
            sock = args[i+1]; i += 2
        elif args[i] == "--port":
            port = int(args[i+1]); i += 2
        elif args[i] == "--":
            cmd = args[i+1:]; break
        else:
            sys.stderr.write("bsv-inner: unknown argument\n"); sys.exit(127)
    if not cmd:
        sys.stderr.write("bsv-inner: missing user command\n"); sys.exit(127)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(64)
    threading.Thread(target=relay_loop, args=(server, sock), daemon=True).start()
    try:
        proc = subprocess.Popen(cmd)
    except OSError as exc:
        sys.stderr.write(f"bsv-inner: exec failed: {exc}\n")
        sys.exit(127)
    def forward_signal(signum, _frame):
        try:
            proc.send_signal(signum)
        except Exception:
            pass
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, forward_signal)
        except Exception:
            pass
    rc = proc.wait()
    sys.exit(rc if rc >= 0 else 128 + (-rc))

if __name__ == "__main__":
    main()
"#;

const EXCERPT_CAP: usize = 1024 * 1024;
const HARD_READ_CAP: usize = 16 * 1024 * 1024;
const TIMEOUT_MAX_S: u64 = 3600;
const TMPFS_TMP_BYTES: u64 = 256 * 1024 * 1024;
const TMPFS_HOME_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_MEMORY_MAX: u64 = 2 * 1024 * 1024 * 1024;
const DEFAULT_TASKS_MAX: u64 = 8192;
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

/// Live sandbox process that the parent can kill on tripwire.
pub struct VaultSession {
    child: tokio::process::Child,
    helper_dir: PathBuf,
    timeout_s: u64,
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.helper_dir);
    }
}

impl VaultSession {
    /// Spawn the isolated session. The parent proxy must already be listening.
    pub async fn spawn(cfg: VaultSessionConfig) -> Result<Self, SandboxError> {
        let (child, helper_dir) = spawn_vault_child(&cfg)?;
        Ok(Self {
            child,
            helper_dir,
            timeout_s: cfg.timeout_s.clamp(1, TIMEOUT_MAX_S),
            killed: Arc::new(AtomicBool::new(false)),
            kill_notify: Arc::new(Notify::new()),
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

    /// Wait for the child, enforcing timeout and bounded output.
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
        if let Some(pid) = self.pid {
            kill_pid_tree(pid);
        }
        self.kill_notify.notify_waiters();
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
    let rc = unsafe { libc_kill(pid as i32, 9) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn nix_kill_group(pid: u32) -> std::io::Result<()> {
    let rc = unsafe { libc_kill(-(pid as i32), 9) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
unsafe extern "C" {
    #[link_name = "kill"]
    fn libc_kill(pid: i32, sig: i32) -> i32;
    #[cfg(all(feature = "broker", target_os = "linux"))]
    #[link_name = "getppid"]
    fn libc_getppid() -> i32;
    #[cfg(all(feature = "broker", target_os = "linux"))]
    #[link_name = "_exit"]
    fn libc_exit(status: i32) -> !;
    #[cfg(all(feature = "broker", target_os = "linux"))]
    #[link_name = "prctl"]
    fn libc_prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
}

fn host_home() -> Option<PathBuf> {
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

fn is_forbidden_or_ancestor(path: &Path) -> bool {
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

fn resolve_tool(name: &str) -> Result<PathBuf, SandboxError> {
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

fn packaged_floor_required() -> bool {
    matches!(std::env::var("BSV_REQUIRE_BWRAP_FLOOR").as_deref(), Ok("1"))
        || matches!(std::env::var("BSV_SYSTEM").as_deref(), Ok("1"))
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
    cpu_secs: u64,
) -> Result<(PathBuf, Vec<String>), SandboxError> {
    let prlimit = resolve_tool("prlimit")
        .map_err(|_| SandboxError("bsv-sandbox: prlimit is required and was not found".into()))?;
    let mut args = vec![
        "--nofile=256".to_string(),
        format!("--cpu={}", cpu_secs.max(1)),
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

struct ToolchainLayout {
    setenvs: Vec<(String, String)>,
    binds: Vec<(PathBuf, PathBuf)>,
}

fn layout_for_session(cwd: &Path) -> Result<ToolchainLayout, SandboxError> {
    let mut path = String::from("/usr/local/bin:/usr/bin:/bin");
    let mut binds = Vec::new();
    if let Ok(cargo) = resolve_bin("cargo", cwd) {
        if !cargo.starts_with("/usr") && !cargo.starts_with("/bin") {
            if let Some(bin_dir) = cargo.parent() {
                binds.push((bin_dir.to_path_buf(), bin_dir.to_path_buf()));
                path = format!("{}:{path}", bin_dir.display());
            }
            let rustup = std::env::var("RUSTUP_HOME")
                .ok()
                .map(PathBuf::from)
                .or_else(|| host_home().map(|home| home.join(".rustup")));
            if let Some(rustup) = rustup {
                if rustup.is_dir() {
                    binds.push((rustup.clone(), rustup));
                }
            }
            // Never bind the entire $CARGO_HOME root (which may contain
            // ~/.cargo/credentials or credentials.toml). Only cargo's bin_dir
            // above is bound.
        }
    }
    for tool in ["python3", "node", "npm", "npx", "gh"] {
        if let Ok(resolved) = resolve_bin(tool, cwd) {
            if resolved.starts_with("/usr") || resolved.starts_with("/bin") {
                continue;
            }
            if let Some(parent) = resolved.parent() {
                if !binds.iter().any(|(host, _)| host == parent) {
                    binds.push((parent.to_path_buf(), parent.to_path_buf()));
                }
                path = format!("{}:{path}", parent.display());
            }
        }
    }
    let setenvs = vec![
        ("PATH".into(), format!("{GUEST_HELPER_DIR}:{path}")),
        ("HOME".into(), "/home/bsv".into()),
        ("TERM".into(), "dumb".into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("USER".into(), "bsv".into()),
    ];
    Ok(ToolchainLayout { setenvs, binds })
}

fn guest_argv0(resolved: &Path) -> String {
    resolved.display().to_string()
}

fn extra_bind_for_bin(resolved: &Path, layout: &mut ToolchainLayout) {
    if resolved.starts_with("/usr")
        || resolved.starts_with("/bin")
        || resolved.starts_with("/lib")
        || resolved.starts_with("/sbin")
    {
        return;
    }
    if let Some(parent) = resolved.parent() {
        if !layout
            .binds
            .iter()
            .any(|(host, _)| resolved.starts_with(host) || host == parent)
        {
            layout
                .binds
                .push((parent.to_path_buf(), parent.to_path_buf()));
        }
    }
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
        ("CARGO_HTTP_CAINFO".into(), ca),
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

async fn wait_bounded(
    child: &mut tokio::process::Child,
    timeout_s: u64,
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
) -> Result<ExecOutput, SandboxError> {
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
                Err(SandboxError("bsv-sandbox: session killed by tripwire".into()))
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
                Err(SandboxError(
                    "bsv-sandbox: session killed by tripwire".into(),
                ))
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

fn is_masked_dotenv_name(name: &str) -> bool {
    if name == ".env" {
        return true;
    }
    if name.starts_with(".env.") {
        let lower = name.to_ascii_lowercase();
        return !matches!(
            lower.as_str(),
            ".env.example" | ".env.sample" | ".env.template"
        );
    }
    false
}

const DOTENV_SCAN_MAX_DEPTH: usize = 16;
const DOTENV_SCAN_MAX_ENTRIES: usize = 50_000;

fn collect_masked_dotenv_files(cwd: &Path) -> Result<Vec<PathBuf>, SandboxError> {
    collect_masked_dotenv_files_with_limits(cwd, DOTENV_SCAN_MAX_DEPTH, DOTENV_SCAN_MAX_ENTRIES)
}

fn collect_masked_dotenv_files_with_limits(
    cwd: &Path,
    max_depth: usize,
    max_entries: usize,
) -> Result<Vec<PathBuf>, SandboxError> {
    let mut out = Vec::new();
    let mut stack = vec![(cwd.to_path_buf(), 0usize)];
    let mut seen_entries = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen_entries += 1;
            if seen_entries > max_entries {
                return Err(SandboxError(format!(
                    "bsv-sandbox: refusing to launch — .env scan in `{}` exceeded entry limit ({max_entries}); narrow cwd to a smaller directory so hidden .env files cannot slip past masking",
                    cwd.display()
                )));
            }
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() {
                if matches!(
                    name.as_ref(),
                    ".git" | "node_modules" | "target" | ".venv" | "venv" | "dist" | "build"
                ) {
                    continue;
                }
                if depth >= max_depth {
                    return Err(SandboxError(format!(
                        "bsv-sandbox: refusing to launch — .env scan in `{}` exceeded max directory depth ({max_depth}) at `{}`; narrow cwd so deep .env files cannot slip past masking",
                        cwd.display(),
                        path.display()
                    )));
                }
                stack.push((path, depth + 1));
            } else if meta.file_type().is_file() && is_masked_dotenv_name(&name) {
                out.push(path);
            } else if meta.file_type().is_symlink() && is_masked_dotenv_name(&name) {
                // bwrap >= 0.12.0 refuses to mount over a symlink target (CVE-2026-87766).
                // If the symlink points to a regular file inside `cwd`, mask that target.
                if let Ok(canon) = std::fs::canonicalize(&path) {
                    if canon.starts_with(cwd)
                        && canon.is_file()
                        && !out.iter().any(|existing| existing == &canon)
                    {
                        out.push(canon);
                    }
                }
            }
        }
    }
    Ok(out)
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

fn spawn_vault_child(
    cfg: &VaultSessionConfig,
) -> Result<(tokio::process::Child, PathBuf), SandboxError> {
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
    let helper_dir = create_private_helper_dir()?;
    let inner_host = helper_dir.join("inner.py");
    std::fs::write(&inner_host, INNER_PY)
        .map_err(|error| SandboxError(format!("write inner supervisor: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&inner_host, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| SandboxError(format!("chmod inner supervisor: {error}")))?;
    }
    let ssh_enabled = cfg.session_env.iter().any(|(k, _)| k == "SSH_AUTH_SOCK");
    let helper_bsv = if ssh_enabled {
        let bsv_bin = locate_sibling_bin("bsv")?;
        let dest = helper_dir.join("bsv");
        std::fs::copy(&bsv_bin, &dest)
            .map_err(|error| SandboxError(format!("copy helper bsv: {error}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o700))
                .map_err(|error| SandboxError(format!("chmod helper bsv: {error}")))?;
        }
        Some(dest)
    } else {
        None
    };
    let resolved = resolve_bin(&cfg.argv[0], &cwd)?;
    let mut layout = layout_for_session(&cwd)?;
    extra_bind_for_bin(&resolved, &mut layout);
    let extra = allow_extra_env(&cfg.extra_env)?;

    let mut rewritten = cfg.argv.clone();
    rewritten[0] = guest_argv0(&resolved);

    let masked_dotenv_paths = collect_masked_dotenv_files(&cwd)?;
    let masked_env_source = if !masked_dotenv_paths.is_empty() {
        let p = helper_dir.join("masked-env");
        std::fs::write(&p, b"")
            .map_err(|error| SandboxError(format!("write dotenv mask: {error}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000))
                .map_err(|error| SandboxError(format!("chmod dotenv mask: {error}")))?;
        }
        Some(p)
    } else {
        None
    };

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
        helper_dir.display().to_string(),
        GUEST_HELPER_DIR.into(),
    ]);
    if let Some(mask_src) = &masked_env_source {
        let src_str = mask_src.display().to_string();
        for target in &masked_dotenv_paths {
            args.extend([
                "--ro-bind".into(),
                src_str.clone(),
                target.display().to_string(),
            ]);
        }
    }
    let _ = helper_bsv;
    let guest_hosts = session_dir.join("hosts");
    if guest_hosts.is_file() {
        args.extend([
            "--ro-bind".into(),
            guest_hosts.display().to_string(),
            "/etc/hosts".into(),
        ]);
    }
    for (host, guest) in &layout.binds {
        if let Ok(canon) = std::fs::canonicalize(host) {
            if is_forbidden_or_ancestor(&canon) {
                continue;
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
    let limit = cfg.timeout_s.clamp(1, TIMEOUT_MAX_S);
    let (spawn_bin, spawn_args) = wrap_with_prlimit(bwrap_bin, args, limit)?;
    debug!(bin = %spawn_bin.display(), "vault session spawn");

    #[expect(clippy::disallowed_methods)]
    let mut cmd = tokio::process::Command::new(&spawn_bin);
    cmd.args(&spawn_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    apply_host_wrapper_env(&mut cmd, probe_systemd_run(true));

    let child = cmd.spawn().map_err(|error| {
        let _ = std::fs::remove_dir_all(&helper_dir);
        SandboxError(format!("vault session spawn failed: {error}"))
    })?;
    Ok((child, helper_dir))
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
                    if libc_prctl(PR_SET_PDEATHSIG, SIGKILL_NUM, 0, 0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // Close the fork/prctl race: if parent already died, exit immediately.
                    if libc_getppid() != parent_pid {
                        libc_exit(1);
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
            timeout_s: cfg.timeout_s.clamp(1, TIMEOUT_MAX_S),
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
}

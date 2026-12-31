//! Filesystem policy: toolchain binds, secret masking, git persistence, guest files.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::{
    host_home, is_forbidden_or_ancestor, resolve_bin, SandboxError, GUEST_CA_PATH, GUEST_HELPER_DIR,
};

pub const DOTENV_SCAN_MAX_DEPTH: usize = 16;
pub const DOTENV_SCAN_MAX_ENTRIES: usize = 50_000;

pub struct ToolchainLayout {
    pub setenvs: Vec<(String, String)>,
    pub binds: Vec<(PathBuf, PathBuf)>,
}

fn skip_scan_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "node_modules" | "target" | ".venv" | "venv" | "dist" | "build"
    )
}

pub fn is_masked_dotenv_name(name: &str) -> bool {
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

pub fn is_masked_secret_name(name: &str) -> bool {
    is_masked_dotenv_name(name)
        || matches!(
            name,
            ".netrc" | ".pypirc" | ".git-credentials" | ".npmrc" | "id_rsa" | "id_ed25519"
        )
}

pub fn collect_masked_dotenv_files(cwd: &Path) -> Result<Vec<PathBuf>, SandboxError> {
    collect_masked_dotenv_files_with_limits(cwd, DOTENV_SCAN_MAX_DEPTH, DOTENV_SCAN_MAX_ENTRIES)
}

pub fn collect_masked_dotenv_files_with_limits(
    cwd: &Path,
    max_depth: usize,
    max_entries: usize,
) -> Result<Vec<PathBuf>, SandboxError> {
    collect_masked_files_with_limits(cwd, max_depth, max_entries)
}

pub fn collect_masked_files_with_limits(
    cwd: &Path,
    max_depth: usize,
    max_entries: usize,
) -> Result<Vec<PathBuf>, SandboxError> {
    let mut named = Vec::new();
    let mut files = Vec::new();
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
                if skip_scan_dir(&name) {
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
            } else if meta.file_type().is_file() {
                files.push((path.clone(), meta.dev(), meta.ino()));
                if is_masked_secret_name(&name) {
                    named.push(path);
                }
            } else if meta.file_type().is_symlink() && is_masked_secret_name(&name) {
                // bwrap >= 0.12.0 refuses to mount over a symlink target (CVE-2026-87766).
                // If the symlink points to a regular file inside `cwd`, mask that target.
                if let Ok(canon) = std::fs::canonicalize(&path) {
                    if canon.starts_with(cwd)
                        && canon.is_file()
                        && !named.iter().any(|existing| existing == &canon)
                    {
                        named.push(canon);
                    }
                }
            }
        }
    }
    let mut masked_ids = HashSet::new();
    for path in &named {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_file() {
                masked_ids.insert((meta.dev(), meta.ino()));
            }
        }
    }
    let mut out = named;
    for (path, dev, ino) in files {
        if masked_ids.contains(&(dev, ino)) && !out.iter().any(|existing| existing == &path) {
            out.push(path);
        }
    }
    Ok(out)
}

pub struct GitMount {
    pub path: PathBuf,
    pub is_file: bool,
    pub hooks: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub commondir: Option<PathBuf>,
    pub config_worktree: Option<PathBuf>,
}

pub fn collect_git_mounts(cwd: &Path) -> Result<Vec<GitMount>, SandboxError> {
    collect_git_mounts_with_limits(cwd, DOTENV_SCAN_MAX_DEPTH, DOTENV_SCAN_MAX_ENTRIES)
}

fn collect_git_mounts_with_limits(
    cwd: &Path,
    max_depth: usize,
    max_entries: usize,
) -> Result<Vec<GitMount>, SandboxError> {
    let mut out = Vec::new();
    let mut stack = vec![(cwd.to_path_buf(), 0usize)];
    let mut seen_entries = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let git_path = dir.join(".git");
        if let Ok(meta) = std::fs::symlink_metadata(&git_path) {
            if meta.file_type().is_file() {
                out.push(GitMount {
                    path: git_path,
                    is_file: true,
                    hooks: None,
                    config: None,
                    commondir: None,
                    config_worktree: None,
                });
            } else if meta.file_type().is_dir() {
                let hooks = git_path.join("hooks");
                if !hooks.exists() {
                    std::fs::create_dir_all(&hooks).map_err(|error| {
                        SandboxError(format!("create .git/hooks {}: {error}", hooks.display()))
                    })?;
                }
                out.push(GitMount {
                    path: git_path.clone(),
                    is_file: false,
                    hooks: hooks.is_dir().then_some(hooks),
                    config: git_path
                        .join("config")
                        .is_file()
                        .then_some(git_path.join("config")),
                    commondir: git_path
                        .join("commondir")
                        .is_file()
                        .then_some(git_path.join("commondir")),
                    config_worktree: git_path
                        .join("config.worktree")
                        .is_file()
                        .then_some(git_path.join("config.worktree")),
                });
            }
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen_entries += 1;
            if seen_entries > max_entries {
                return Err(SandboxError(format!(
                    "bsv-sandbox: refusing to launch — git scan in `{}` exceeded entry limit ({max_entries})",
                    cwd.display()
                )));
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() {
                if name == ".git" || skip_scan_dir(&name) {
                    continue;
                }
                if depth >= max_depth {
                    return Err(SandboxError(format!(
                        "bsv-sandbox: refusing to launch — git scan in `{}` exceeded max directory depth ({max_depth}) at `{}`",
                        cwd.display(),
                        path.display()
                    )));
                }
                stack.push((path, depth + 1));
            }
        }
    }
    Ok(out)
}

fn is_system_path(path: &Path) -> bool {
    path.starts_with("/usr")
        || path.starts_with("/bin")
        || path.starts_with("/lib")
        || path.starts_with("/sbin")
}

fn node_prefix_root(bin: &Path) -> Option<PathBuf> {
    let bin_dir = bin.parent()?;
    if bin_dir.file_name()?.to_str()? != "bin" {
        return None;
    }
    let prefix = bin_dir.parent()?;
    if prefix.join("lib").join("node_modules").is_dir() {
        Some(prefix.to_path_buf())
    } else {
        None
    }
}

fn python_venv_root(bin: &Path) -> Option<PathBuf> {
    let bin_dir = bin.parent()?;
    let root = bin_dir.parent()?;
    if root.join("pyvenv.cfg").is_file() {
        Some(root.to_path_buf())
    } else {
        None
    }
}

fn node_modules_package_dir(bin: &Path) -> Option<PathBuf> {
    let mut current = bin.parent();
    while let Some(dir) = current {
        if dir.file_name().and_then(|n| n.to_str()) == Some("node_modules") {
            let pkg = bin.strip_prefix(dir).ok()?;
            let mut comps = pkg.components();
            let first = comps.next()?;
            let first_name = first.as_os_str().to_str()?;
            if first_name.starts_with('@') {
                let second = comps.next()?;
                return Some(dir.join(first_name).join(second.as_os_str()));
            }
            return Some(dir.join(first_name));
        }
        current = dir.parent();
    }
    None
}

fn push_bind(binds: &mut Vec<(PathBuf, PathBuf)>, host: PathBuf) {
    if is_system_path(&host) {
        return;
    }
    if let Ok(canon) = std::fs::canonicalize(&host) {
        if is_forbidden_or_ancestor(&canon) {
            return;
        }
    } else if is_forbidden_or_ancestor(&host) {
        return;
    }
    if !binds.iter().any(|(existing, _)| existing == &host) {
        binds.push((host.clone(), host));
    }
}

fn bind_resolved_tool(resolved: &Path, binds: &mut Vec<(PathBuf, PathBuf)>, path: &mut String) {
    if is_system_path(resolved) {
        return;
    }
    if let Some(prefix) = node_prefix_root(resolved) {
        push_bind(binds, prefix.clone());
        let bin_dir = prefix.join("bin");
        *path = format!("{}:{path}", bin_dir.display());
        return;
    }
    if let Some(venv) = python_venv_root(resolved) {
        push_bind(binds, venv.clone());
        *path = format!("{}:{path}", venv.join("bin").display());
        return;
    }
    if let Some(pkg) = node_modules_package_dir(resolved) {
        push_bind(binds, pkg);
        if let Some(parent) = resolved.parent() {
            *path = format!("{}:{path}", parent.display());
        }
        return;
    }
    // Bind only the binary file itself, never its parent directory.
    let invocation = resolved.to_path_buf();
    push_bind(binds, invocation.clone());
    if let Ok(canon) = std::fs::canonicalize(resolved) {
        if canon != invocation {
            push_bind(binds, canon);
        }
    }
    if let Some(parent) = resolved.parent() {
        *path = format!("{}:{path}", parent.display());
    }
}

pub fn layout_for_session(cwd: &Path, term: &str) -> Result<ToolchainLayout, SandboxError> {
    let mut path = String::from("/usr/local/bin:/usr/bin:/bin");
    let mut binds = Vec::new();
    let mut rustup_home = None;
    if let Ok(cargo) = resolve_bin("cargo", cwd) {
        if !is_system_path(&cargo) {
            bind_resolved_tool(&cargo, &mut binds, &mut path);
            if let Ok(rustc) = resolve_bin("rustc", cwd) {
                bind_resolved_tool(&rustc, &mut binds, &mut path);
            }
            let rustup = std::env::var("RUSTUP_HOME")
                .ok()
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .or_else(|| host_home().map(|home| home.join(".rustup")));
            if let Some(rustup) = rustup {
                if rustup.is_dir() && !is_forbidden_or_ancestor(&rustup) {
                    push_bind(&mut binds, rustup.clone());
                    rustup_home = Some(rustup);
                }
            }
            // Never bind the entire $CARGO_HOME root (which may contain
            // ~/.cargo/credentials or credentials.toml).
        }
    }
    for tool in ["python3", "node", "npm", "npx", "gh"] {
        if let Ok(resolved) = resolve_bin(tool, cwd) {
            bind_resolved_tool(&resolved, &mut binds, &mut path);
        }
    }
    let mut setenvs = vec![
        ("PATH".into(), format!("{GUEST_HELPER_DIR}:{path}")),
        ("HOME".into(), "/home/bsv".into()),
        ("TERM".into(), term.to_string()),
        ("LANG".into(), "C.UTF-8".into()),
        ("USER".into(), "bsv".into()),
        ("NODE_USE_ENV_PROXY".into(), "1".into()),
        ("PIP_CERT".into(), GUEST_CA_PATH.into()),
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
    ];
    if let Some(rustup) = rustup_home {
        setenvs.push(("RUSTUP_HOME".into(), rustup.display().to_string()));
    }
    Ok(ToolchainLayout { setenvs, binds })
}

pub fn extra_bind_for_bin(resolved: &Path, layout: &mut ToolchainLayout) {
    if is_system_path(resolved) {
        return;
    }
    if layout
        .binds
        .iter()
        .any(|(host, _)| resolved.starts_with(host) || host == resolved)
    {
        return;
    }
    let mut path = String::new();
    bind_resolved_tool(resolved, &mut layout.binds, &mut path);
}

pub fn git_config_get(key: &str) -> Option<String> {
    let git = crate::resolve_tool("git").ok()?;
    #[expect(clippy::disallowed_methods)]
    let mut cmd = std::process::Command::new(git);
    cmd.args(["config", "--get", key])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env(
            "HOME",
            host_home()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        )
        .env("LANG", "C.UTF-8");
    for var in ["GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME"] {
        if let Some(value) = std::env::var_os(var) {
            cmd.env(var, value);
        }
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn gitconfig_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn render_guest_gitconfig(phantom_env: &[(String, String)]) -> String {
    let name = std::env::var("GIT_AUTHOR_NAME")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| git_config_get("user.name"));
    let email = std::env::var("GIT_AUTHOR_EMAIL")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| git_config_get("user.email"));
    let mut out = String::new();
    if name.is_some() || email.is_some() {
        out.push_str("[user]\n");
        if let Some(name) = name {
            out.push_str(&format!("\tname = \"{}\"\n", gitconfig_escape(&name)));
        }
        if let Some(email) = email {
            out.push_str(&format!("\temail = \"{}\"\n", gitconfig_escape(&email)));
        }
    }
    if phantom_env.iter().any(|(key, _)| key == "GH_TOKEN") {
        out.push_str("[credential \"https://github.com\"]\n");
        out.push_str("\thelper = \n");
        out.push_str(
            "\thelper = \"!f() { echo username=x-access-token; echo password=$GH_TOKEN; }; f\"\n",
        );
    }
    out
}

pub fn default_hosts_file() -> &'static str {
    "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n"
}

/// Files that would redirect git to another config directory and do not
/// exist yet, so they cannot be mounted read-only.
pub fn absent_git_redirects(mounts: &[GitMount]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for mount in mounts.iter().filter(|m| !m.is_file) {
        for name in ["commondir", "config.worktree"] {
            let path = mount.path.join(name);
            if std::fs::symlink_metadata(&path).is_err() {
                out.push(path);
            }
        }
    }
    out
}

pub fn apply_git_mounts(args: &mut Vec<String>, mounts: &[GitMount]) {
    for mount in mounts {
        if mount.is_file {
            args.extend([
                "--ro-bind".into(),
                mount.path.display().to_string(),
                mount.path.display().to_string(),
            ]);
            continue;
        }
        args.extend([
            "--bind".into(),
            mount.path.display().to_string(),
            mount.path.display().to_string(),
        ]);
        if let Some(hooks) = &mount.hooks {
            args.extend([
                "--ro-bind".into(),
                hooks.display().to_string(),
                hooks.display().to_string(),
            ]);
        }
        if let Some(config) = &mount.config {
            args.extend([
                "--ro-bind".into(),
                config.display().to_string(),
                config.display().to_string(),
            ]);
        }
        if let Some(commondir) = &mount.commondir {
            args.extend([
                "--ro-bind".into(),
                commondir.display().to_string(),
                commondir.display().to_string(),
            ]);
        }
        if let Some(config_worktree) = &mount.config_worktree {
            args.extend([
                "--ro-bind".into(),
                config_worktree.display().to_string(),
                config_worktree.display().to_string(),
            ]);
        }
    }
}

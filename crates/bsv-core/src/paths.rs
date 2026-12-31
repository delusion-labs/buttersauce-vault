use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::error::{BsvError, Result};

pub const SYSTEM_GROUP: &str = "bsv-users";
/// Private group of the daemon account. Developers are not members.
pub const DAEMON_GROUP: &str = "_bsvault";
pub const SYSTEM_HOME: &str = "/var/lib/buttersauce-vault";
pub const SYSTEM_RUNTIME: &str = "/run/buttersauce-vault";
pub const SYSTEM_ETC: &str = "/etc/buttersauce-vault";

pub fn packaged() -> bool {
    matches!(std::env::var("BSV_SYSTEM").as_deref(), Ok("1"))
        || (std::env::var_os("BSV_HOME").is_none()
            && Path::new("/usr/bin/buttersauce-vaultd").is_file())
}

pub fn bsv_home() -> Result<PathBuf> {
    if let Ok(override_home) = std::env::var("BSV_HOME") {
        if override_home.is_empty() {
            return Err(BsvError::msg("BSV_HOME is empty"));
        }
        return Ok(PathBuf::from(override_home));
    }
    if packaged() {
        return Ok(PathBuf::from(SYSTEM_HOME));
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("buttersauce-vault"));
        }
    }
    let home = std::env::var("HOME").map_err(|_| BsvError::msg("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".local/share/buttersauce-vault"))
}

pub fn runtime_dir() -> Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("BSV_RUNTIME_DIR") {
        if override_dir.is_empty() {
            return Err(BsvError::msg("BSV_RUNTIME_DIR is empty"));
        }
        return Ok(PathBuf::from(override_dir));
    }
    if let Ok(home) = std::env::var("BSV_HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home).join("run"));
        }
    }
    if packaged() {
        return Ok(PathBuf::from(SYSTEM_RUNTIME));
    }
    Ok(bsv_home()?.join("run"))
}

pub fn daemon_sock_path() -> Result<PathBuf> {
    if let Ok(override_sock) = std::env::var("BSV_SOCKET") {
        if override_sock.is_empty() {
            return Err(BsvError::msg("BSV_SOCKET is empty"));
        }
        return Ok(PathBuf::from(override_sock));
    }
    Ok(runtime_dir()?.join("vaultd.sock"))
}

pub fn etc_dir() -> PathBuf {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    resolve_etc_dir(
        var("BSV_ETC_DIR").as_deref(),
        var("BSV_HOME").as_deref(),
        var("BSV_SYSTEM").as_deref() == Some("1"),
    )
}

/// The packaged unit sets both `BSV_SYSTEM=1` and `BSV_HOME`; its config must
/// still come from the root-owned directory that `bsv enroll` writes.
fn resolve_etc_dir(etc: Option<&str>, home: Option<&str>, system: bool) -> PathBuf {
    match (etc, home) {
        (Some(etc), _) => PathBuf::from(etc),
        (None, Some(home)) if !system && Path::new(home) != Path::new(SYSTEM_HOME) => {
            PathBuf::from(home).join("etc")
        }
        _ => PathBuf::from(SYSTEM_ETC),
    }
}

pub fn org_pubkey_path() -> PathBuf {
    if let Ok(path) = std::env::var("BSV_ORG_PUBKEY") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    etc_dir().join("org-pubkey")
}

pub fn org_policy_path() -> PathBuf {
    if let Ok(path) = std::env::var("BSV_ORG_POLICY") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    etc_dir().join("org-policy.bsvpolicy")
}

pub fn siem_config_path() -> PathBuf {
    if let Ok(path) = std::env::var("BSV_SIEM_CONFIG") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    etc_dir().join("siem.toml")
}

pub fn policy_state_path(home: &Path) -> PathBuf {
    home.join("policy_state.sqlite")
}

pub fn approvers_db_path(home: &Path) -> PathBuf {
    home.join("approvers.sqlite")
}

pub fn approvers_config_path() -> PathBuf {
    if let Ok(path) = std::env::var("BSV_APPROVERS_CONFIG") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    etc_dir().join("approvers.toml")
}

/// Fixed root-owned extra CA bundle path for upstream daemon TLS.
/// Never reads dev-UID environment variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, etc.).
pub fn extra_ca_path() -> PathBuf {
    PathBuf::from(SYSTEM_ETC).join("extra-ca.pem")
}

pub fn license_path(home: &Path) -> PathBuf {
    home.join("license.json")
}

pub fn audit_sign_key_path(home: &Path) -> PathBuf {
    home.join("audit-sign.ed25519")
}

pub fn vault_path(home: &Path) -> PathBuf {
    home.join("vault.sqlite")
}

pub fn audit_path(home: &Path) -> PathBuf {
    home.join("audit.sqlite")
}

pub fn ensure_home(home: &Path) -> Result<()> {
    fs::create_dir_all(home)?;
    fs::set_permissions(home, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub fn ensure_runtime(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let mode = if packaged() { 0o750 } else { 0o700 };
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))?;
    apply_system_group(dir)?;
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions)?;
    fs::set_permissions(&sessions, fs::Permissions::from_mode(mode))?;
    apply_system_group(&sessions)?;
    Ok(())
}

pub fn restrict_file(path: &Path) -> Result<()> {
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn restrict_shared_file(path: &Path, mode: u32) -> Result<()> {
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        apply_system_group(path)?;
    }
    Ok(())
}

pub fn lookup_gid(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let grp = unsafe { libc::getgrnam(cname.as_ptr()) };
    if grp.is_null() {
        None
    } else {
        Some(unsafe { (*grp).gr_gid })
    }
}

/// Make an open file owned by root and readable only through the daemon group.
pub fn restrict_to_daemon(file: &fs::File) -> Result<()> {
    let gid = lookup_gid(DAEMON_GROUP)
        .ok_or_else(|| BsvError::msg(format!("group {DAEMON_GROUP} does not exist")))?;
    std::os::unix::fs::fchown(file, Some(0), Some(gid))?;
    file.set_permissions(fs::Permissions::from_mode(0o640))?;
    Ok(())
}

pub fn apply_system_group(path: &Path) -> Result<()> {
    let Some(gid) = lookup_gid(SYSTEM_GROUP) else {
        return Ok(());
    };
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| BsvError::msg("path contains a NUL byte"))?;
    let rc = unsafe { libc::chown(cpath.as_ptr(), u32::MAX, gid) };
    if rc != 0 {
        return Err(BsvError::msg(format!(
            "chgrp {SYSTEM_GROUP} failed for {}",
            path.display()
        )));
    }
    Ok(())
}

pub fn uid_in_system_group(uid: u32) -> bool {
    uid_in_named_group(uid, SYSTEM_GROUP)
}

pub fn uid_in_named_group(uid: u32, group: &str) -> bool {
    let Some(target) = lookup_gid(group) else {
        return false;
    };
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return false;
    }
    let pw_gid = unsafe { (*pw).pw_gid };
    if pw_gid == target {
        return true;
    }
    let name = unsafe { (*pw).pw_name };
    let mut ngroups: libc::c_int = 32;
    loop {
        let mut groups = vec![0 as libc::gid_t; ngroups as usize];
        let rc = unsafe { libc::getgrouplist(name, pw_gid, groups.as_mut_ptr(), &mut ngroups) };
        if rc >= 0 {
            groups.truncate(ngroups as usize);
            return groups.into_iter().any(|gid| gid == target);
        }
        if ngroups <= 0 {
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_daemon_reads_system_etc() {
        let system = PathBuf::from(SYSTEM_ETC);
        assert_eq!(resolve_etc_dir(None, Some(SYSTEM_HOME), true), system);
        assert_eq!(resolve_etc_dir(None, Some("/srv/vault"), true), system);
        assert_eq!(resolve_etc_dir(None, Some(SYSTEM_HOME), false), system);
        assert_eq!(resolve_etc_dir(None, None, false), system);
        assert_eq!(
            resolve_etc_dir(None, Some("/tmp/v"), false),
            PathBuf::from("/tmp/v/etc")
        );
        assert_eq!(
            resolve_etc_dir(Some("/tmp/e"), Some("/tmp/v"), false),
            PathBuf::from("/tmp/e")
        );
    }
}

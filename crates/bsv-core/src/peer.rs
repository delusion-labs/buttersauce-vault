use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream as StdUnixStream;

use crate::error::{BsvError, Result};

#[derive(Debug, Clone, Copy)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

pub fn peer_cred(stream: &tokio::net::UnixStream) -> Result<PeerCred> {
    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(BsvError::msg("SO_PEERCRED failed"));
    }
    Ok(PeerCred {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

static EXTRA_ALLOW_UIDS: std::sync::OnceLock<Vec<u32>> = std::sync::OnceLock::new();

pub fn set_allow_uids(uids: Vec<u32>) {
    let _ = EXTRA_ALLOW_UIDS.set(uids);
}

pub fn peer_allowed(uid: u32) -> bool {
    peer_uid_allowed(uid, current_allow_uids())
}

pub fn peer_uid_allowed(uid: u32, extra: &[u32]) -> bool {
    if cfg!(any(test, feature = "test-hooks"))
        && matches!(std::env::var("BSV_PEER_DENY_SELF").as_deref(), Ok("1"))
    {
        return false;
    }
    if uid == 0 {
        return true;
    }
    if extra.contains(&uid) {
        return true;
    }
    if crate::paths::packaged() {
        return crate::paths::uid_in_system_group(uid);
    }
    let self_uid = unsafe { libc::geteuid() };
    uid == self_uid
}

fn current_allow_uids() -> &'static [u32] {
    EXTRA_ALLOW_UIDS.get_or_init(|| {
        std::env::var("BSV_PEER_ALLOW_UIDS")
            .ok()
            .map(|list| {
                list.split(',')
                    .filter_map(|part| part.trim().parse::<u32>().ok())
                    .collect()
            })
            .unwrap_or_default()
    })
}

pub fn std_peer_cred(stream: &StdUnixStream) -> Result<PeerCred> {
    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(BsvError::msg("SO_PEERCRED failed"));
    }
    Ok(PeerCred {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn matcher_allows_root_self_and_explicit_uids() {
        std::env::remove_var("BSV_PEER_DENY_SELF");
        let self_uid = unsafe { libc::geteuid() };
        assert!(peer_uid_allowed(0, &[]));
        assert!(peer_uid_allowed(self_uid, &[]));
        assert!(!peer_uid_allowed(self_uid.saturating_add(12345), &[]));
        assert!(peer_uid_allowed(4242, &[4242]));
    }

    #[test]
    fn reads_peercred_from_unix_socketpair() {
        let (left, right) = UnixStream::pair().expect("pair");
        let cred = std_peer_cred(&left).expect("cred");
        let self_uid = unsafe { libc::geteuid() };
        assert_eq!(cred.uid, self_uid);
        drop(right);
    }
}

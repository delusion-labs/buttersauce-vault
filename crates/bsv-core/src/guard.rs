//! Lifetime and ownership controls shared by every socket of one session.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::peer::PeerCred;

pub const MAX_CONNECTIONS_PER_SESSION: usize = 128;

/// Identity of the process that opened a session. The start time guards
/// against PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub pid: i32,
    pub start_time: u64,
}

/// `(parent pid, start time)` from `/proc/<pid>/stat`.
fn proc_stat(pid: i32) -> Option<(i32, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if matches!(fields.first(), Some(&"Z") | Some(&"X")) {
        return None;
    }
    Some((fields.get(1)?.parse().ok()?, fields.get(19)?.parse().ok()?))
}

impl Owner {
    pub fn new(uid: u32, pid: i32) -> Option<Self> {
        let (_, start_time) = proc_stat(pid)?;
        Some(Self {
            uid,
            pid,
            start_time,
        })
    }

    pub fn current() -> Self {
        let uid = unsafe { libc::geteuid() };
        let pid = std::process::id() as i32;
        Self {
            uid,
            pid,
            start_time: proc_stat(pid).map(|s| s.1).unwrap_or(0),
        }
    }

    pub fn alive(&self) -> bool {
        proc_stat(self.pid).is_some_and(|(_, start)| start == self.start_time)
    }

    /// True only for the owning process itself.
    pub fn is_owner(&self, cred: &PeerCred) -> bool {
        cred.uid == self.uid && cred.pid == self.pid && self.alive()
    }

    /// True for the owning process and any of its descendants.
    pub fn covers(&self, cred: &PeerCred) -> bool {
        if cred.uid != self.uid || cred.pid <= 0 {
            return false;
        }
        let mut pid = cred.pid;
        for _ in 0..256 {
            let Some((parent, start)) = proc_stat(pid) else {
                return false;
            };
            if pid == self.pid {
                return start == self.start_time;
            }
            if parent <= 1 || parent == pid {
                return false;
            }
            pid = parent;
        }
        false
    }
}

#[derive(Clone)]
pub struct SessionGuard {
    pub owner: Owner,
    cancel: Arc<watch::Sender<bool>>,
    slots: Arc<Semaphore>,
}

impl SessionGuard {
    pub fn new(owner: Owner) -> Self {
        Self {
            owner,
            cancel: Arc::new(watch::channel(false).0),
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS_PER_SESSION)),
        }
    }

    pub fn cancel(&self) {
        self.cancel.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancel.borrow()
    }

    pub async fn cancelled(&self) {
        let mut rx = self.cancel.subscribe();
        let _ = rx.wait_for(|c| *c).await;
    }

    /// Run `fut` until it finishes or the session is cancelled.
    pub async fn run<F: Future>(&self, fut: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            _ = self.cancelled() => None,
            out = fut => Some(out),
        }
    }

    /// Spawn a connection handler owned by `set`. Returns false when the
    /// session is at its connection limit.
    pub fn spawn<F>(&self, set: &mut JoinSet<()>, fut: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        while set.try_join_next().is_some() {}
        let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() else {
            return false;
        };
        let guard = self.clone();
        set.spawn(async move {
            let _permit = permit;
            guard.run(fut).await;
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_covers_self_but_not_parent_or_reused_pid() {
        let me = Owner::current();
        let cred = |pid| PeerCred {
            pid,
            uid: me.uid,
            gid: 0,
        };
        assert!(me.covers(&cred(me.pid)));
        let parent = unsafe { libc::getppid() };
        assert!(!me.covers(&cred(parent)));
        let stale = Owner {
            start_time: me.start_time + 1,
            ..me
        };
        assert!(!stale.covers(&cred(me.pid)));
        assert!(!stale.alive());
        if let Some(up) = Owner::new(me.uid, parent) {
            assert!(up.covers(&cred(me.pid)));
            assert!(!up.is_owner(&cred(me.pid)));
        }
    }

    #[tokio::test]
    async fn cancel_stops_running_and_later_work() {
        let guard = SessionGuard::new(Owner::current());
        let mut set = JoinSet::new();
        assert!(guard.spawn(&mut set, std::future::pending()));
        guard.cancel();
        assert!(set.join_next().await.is_some());
        assert!(guard.run(async { 1 }).await.is_none());
    }
}

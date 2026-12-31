//! Host TTY, PTY allocation, termios restore, and live I/O pumps.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use crate::SandboxError;

/// How a vault session connects the child to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoMode {
    /// Capture bounded stdout/stderr (drill, tests, `VaultSession::spawn`).
    Capture,
    /// Forward host stdin and stream child stdout/stderr live.
    Pipe,
    /// Allocate a PTY and attach it as the child's controlling terminal.
    Pty,
}

impl IoMode {
    /// `Pty` when both stdin and stdout are TTYs, otherwise `Pipe`.
    pub fn detect() -> IoMode {
        if stdin_is_tty() && stdout_is_tty() {
            IoMode::Pty
        } else {
            IoMode::Pipe
        }
    }
}

pub fn stdin_is_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

pub fn stdout_is_tty() -> bool {
    unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 }
}

pub fn sanitize_term(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return "dumb".into();
    }
    if trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '+'))
    {
        trimmed.to_string()
    } else {
        "dumb".into()
    }
}

pub fn host_term_for(io: IoMode) -> String {
    match io {
        IoMode::Pty => std::env::var("TERM")
            .ok()
            .map(|value| sanitize_term(&value))
            .filter(|value| value != "dumb")
            .unwrap_or_else(|| "xterm".into()),
        IoMode::Capture | IoMode::Pipe => "dumb".into(),
    }
}

static TERMIOS_ACTIVE: AtomicBool = AtomicBool::new(false);
static SIGNAL_CHILD_PID: AtomicI32 = AtomicI32::new(0);
static SIGNAL_TRIPPED: AtomicBool = AtomicBool::new(false);
static WATCH_SIGINT: AtomicBool = AtomicBool::new(false);
static WINCH_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
static mut SAVED_ACTIONS: [libc::sigaction; 4] = unsafe { std::mem::zeroed() };
static SIGNALS_INSTALLED: AtomicBool = AtomicBool::new(false);
static TERMIOS_FD: AtomicI32 = AtomicI32::new(-1);
static mut RAW_SAVED_TERMIOS: libc::termios = unsafe { std::mem::zeroed() };

pub fn signal_tripped() -> bool {
    SIGNAL_TRIPPED.load(Ordering::SeqCst)
}

pub fn clear_signal_trip() {
    SIGNAL_TRIPPED.store(false, Ordering::SeqCst);
}

pub fn set_signal_child_pid(pid: Option<u32>) {
    SIGNAL_CHILD_PID.store(pid.unwrap_or(0) as i32, Ordering::SeqCst);
}

pub fn restore_host_termios() {
    if TERMIOS_ACTIVE.swap(false, Ordering::SeqCst) {
        let fd = TERMIOS_FD.load(Ordering::SeqCst);
        if fd >= 0 {
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &raw const RAW_SAVED_TERMIOS);
            }
        }
    }
}

pub struct TermiosGuard;

impl TermiosGuard {
    pub fn enter_raw() -> Result<Self, SandboxError> {
        install_signal_restores(false);
        let fd = libc::STDIN_FILENO;
        if unsafe { libc::isatty(fd) } != 1 {
            return Err(SandboxError(
                "bsv-sandbox: PTY mode requires a host TTY on stdin".into(),
            ));
        }
        let mut orig = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Err(SandboxError(format!(
                "bsv-sandbox: tcgetattr failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut raw = orig;
        unsafe {
            libc::cfmakeraw(&mut raw);
        }
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(SandboxError(format!(
                "bsv-sandbox: tcsetattr raw failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        unsafe {
            RAW_SAVED_TERMIOS = orig;
        }
        TERMIOS_FD.store(fd, Ordering::SeqCst);
        TERMIOS_ACTIVE.store(true, Ordering::SeqCst);
        Ok(Self)
    }
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        restore_host_termios();
    }
}

pub fn install_signal_restores(watch_sigint: bool) {
    WATCH_SIGINT.store(watch_sigint, Ordering::SeqCst);
    if SIGNALS_INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_restore_signal as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGTERM, &action, &raw mut SAVED_ACTIONS[0]);
        libc::sigaction(libc::SIGHUP, &action, &raw mut SAVED_ACTIONS[1]);
        libc::sigaction(libc::SIGINT, &action, &raw mut SAVED_ACTIONS[2]);
        let mut winch: libc::sigaction = std::mem::zeroed();
        winch.sa_sigaction = handle_winch as *const () as usize;
        winch.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut winch.sa_mask);
        libc::sigaction(libc::SIGWINCH, &winch, &raw mut SAVED_ACTIONS[3]);
    }
}

pub fn uninstall_signal_restores() {
    if !SIGNALS_INSTALLED.swap(false, Ordering::SeqCst) {
        return;
    }
    unsafe {
        libc::sigaction(
            libc::SIGTERM,
            &raw const SAVED_ACTIONS[0],
            std::ptr::null_mut(),
        );
        libc::sigaction(
            libc::SIGHUP,
            &raw const SAVED_ACTIONS[1],
            std::ptr::null_mut(),
        );
        libc::sigaction(
            libc::SIGINT,
            &raw const SAVED_ACTIONS[2],
            std::ptr::null_mut(),
        );
        libc::sigaction(
            libc::SIGWINCH,
            &raw const SAVED_ACTIONS[3],
            std::ptr::null_mut(),
        );
    }
    WATCH_SIGINT.store(false, Ordering::SeqCst);
    let winch = WINCH_WRITE_FD.swap(-1, Ordering::SeqCst);
    if winch >= 0 {
        unsafe {
            libc::close(winch);
        }
    }
}

extern "C" fn handle_restore_signal(sig: libc::c_int) {
    if TERMIOS_ACTIVE.load(Ordering::SeqCst) {
        let fd = TERMIOS_FD.load(Ordering::SeqCst);
        if fd >= 0 {
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &raw const RAW_SAVED_TERMIOS);
            }
        }
        TERMIOS_ACTIVE.store(false, Ordering::SeqCst);
    }
    let trip = sig != libc::SIGINT || WATCH_SIGINT.load(Ordering::SeqCst);
    if trip {
        SIGNAL_TRIPPED.store(true, Ordering::SeqCst);
        let pid = SIGNAL_CHILD_PID.load(Ordering::SeqCst);
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

extern "C" fn handle_winch(_sig: libc::c_int) {
    let fd = WINCH_WRITE_FD.load(Ordering::SeqCst);
    if fd >= 0 {
        let byte = [1u8];
        unsafe {
            libc::write(fd, byte.as_ptr() as *const libc::c_void, 1);
        }
    }
}

pub struct PtyPair {
    pub master: File,
    pub slave: OwnedFd,
}

pub fn open_pty() -> Result<PtyPair, SandboxError> {
    let mut master: RawFd = -1;
    let mut slave: RawFd = -1;
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(SandboxError(format!(
            "bsv-sandbox: openpty failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    unsafe {
        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    copy_winsize(libc::STDIN_FILENO, master);
    Ok(PtyPair {
        master: unsafe { File::from_raw_fd(master) },
        slave: unsafe { OwnedFd::from_raw_fd(slave) },
    })
}

pub fn copy_winsize(from_fd: RawFd, to_fd: RawFd) {
    unsafe {
        let mut winsize: libc::winsize = std::mem::zeroed();
        if libc::ioctl(from_fd, libc::TIOCGWINSZ, &mut winsize) == 0 {
            let _ = libc::ioctl(to_fd, libc::TIOCSWINSZ, &winsize);
        }
    }
}

pub fn empty_sha256() -> String {
    hex::encode(Sha256::digest([]))
}

/// Copy `reader` to `writer` with no cap, hashing every byte.
pub fn copy_uncapped_hash<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
) -> std::io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
        let _ = writer.flush();
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Forward host stdin to `dest` on a detached OS thread so a blocking read
/// cannot keep the Tokio runtime alive after the child exits.
pub fn spawn_stdin_forwarder(dest: File) {
    std::thread::Builder::new()
        .name("bsv-stdin".into())
        .spawn(move || {
            let mut dest = dest;
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 8192];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if dest.write_all(&buf[..n]).is_err() {
                            break;
                        }
                        let _ = dest.flush();
                    }
                    Err(_) => break,
                }
            }
        })
        .ok();
}

pub fn spawn_pty_host_to_master(master: File) {
    spawn_stdin_forwarder(master);
}

pub fn open_winch_pipe() -> Option<File> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    unsafe {
        libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    WINCH_WRITE_FD.store(fds[1], Ordering::SeqCst);
    Some(unsafe { File::from_raw_fd(fds[0]) })
}

pub fn spawn_winch_forwarder(master_fd: RawFd, stop: std::sync::Arc<AtomicBool>) {
    let Some(mut reader) = open_winch_pipe() else {
        return;
    };
    std::thread::Builder::new()
        .name("bsv-winch".into())
        .spawn(move || {
            let mut buf = [0u8; 8];
            while !stop.load(Ordering::SeqCst) {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => copy_winsize(libc::STDIN_FILENO, master_fd),
                    Err(_) => break,
                }
            }
        })
        .ok();
}

pub fn dup_owned(fd: &OwnedFd) -> Result<OwnedFd, SandboxError> {
    fd.try_clone()
        .map_err(|error| SandboxError(format!("dup pty slave: {error}")))
}

pub fn owned_fd_to_stdio(fd: OwnedFd) -> std::process::Stdio {
    std::process::Stdio::from(fd)
}

pub fn raw_fd(file: &File) -> RawFd {
    file.as_raw_fd()
}

pub fn child_stdin_file(stdin: tokio::process::ChildStdin) -> Result<File, SandboxError> {
    let fd = stdin
        .into_owned_fd()
        .map_err(|error| SandboxError(format!("child stdin fd: {error}")))?;
    Ok(File::from(fd))
}

use std::path::{Path, PathBuf};
use std::process::Child;

use bsv::run::{ensure_daemon, ensure_unlocked, run_via_daemon_opts, DaemonGuard, RunOpts};
use bsv_core::audit::Audit;
use bsv_core::client::Client;
use bsv_core::paths::{audit_path, ensure_home, ensure_runtime};
use serde_json::json;

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Fixture {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    cwd: PathBuf,
    client: Client,
    guard: DaemonGuard,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.guard.kill();
    }
}

struct Sshd {
    child: Child,
    port: u16,
    user: String,
    dir: PathBuf,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn fixture() -> Fixture {
    std::env::set_var("BSV_KDF_FAST", "1");
    std::env::set_var("BSV_ALLOW_TEST_SSH", "1");
    std::env::set_var("BSV_PASSPHRASE", "test-pass");
    std::env::remove_var("BSV_PEER_DENY_SELF");
    std::env::remove_var("BSV_SOCKET");
    let tmp = tempfile::tempdir().expect("tmp");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let cwd = tmp.path().join("work");
    ensure_home(&home).expect("home");
    ensure_runtime(&runtime).expect("runtime");
    std::fs::create_dir_all(&cwd).expect("cwd");
    std::env::set_var("BSV_HOME", &home);
    std::env::set_var("BSV_RUNTIME_DIR", &runtime);
    let (client, guard) = ensure_daemon().await.expect("daemon");
    client
        .call("Init", json!({ "passphrase": "test-pass" }))
        .await
        .expect("init");
    ensure_unlocked(&client, "test-pass").await.expect("unlock");
    Fixture {
        _tmp: tmp,
        home,
        cwd,
        client,
        guard,
    }
}

fn wait_ok(argv: &[&str]) -> String {
    let child = bsv_sandbox::spawn_host(argv).expect("spawn");
    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "cmd {:?} failed: {}",
        argv,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

fn start_sshd(base: &Path, client_pub: &Path) -> Sshd {
    let dir = base.join("sshd");
    std::fs::create_dir_all(&dir).expect("sshd dir");
    let host_key = dir.join("host_key");
    wait_ok(&[
        "ssh-keygen",
        "-t",
        "ed25519",
        "-f",
        host_key.to_str().unwrap(),
        "-N",
        "",
        "-q",
    ]);
    let authorized = dir.join("authorized_keys");
    std::fs::copy(client_pub, &authorized).expect("authorized_keys");
    let port = free_port();
    let config = dir.join("sshd_config");
    std::fs::write(
        &config,
        format!(
            "Port {port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey {host}\n\
             AuthorizedKeysFile {auth}\n\
             PidFile {pid}\n\
             StrictModes no\n\
             PasswordAuthentication no\n\
             KbdInteractiveAuthentication no\n\
             ChallengeResponseAuthentication no\n\
             UsePAM no\n\
             PubkeyAuthentication yes\n\
             PermitRootLogin no\n\
             AllowTcpForwarding no\n\
             PrintMotd no\n\
             UseDNS no\n",
            host = host_key.display(),
            auth = authorized.display(),
            pid = dir.join("sshd.pid").display(),
        ),
    )
    .expect("config");
    let user = std::env::var("USER").unwrap_or_else(|_| "crystal".into());
    let sshd = Sshd {
        child: bsv_sandbox::spawn_host(&[
            "/usr/sbin/sshd",
            "-f",
            config.to_str().unwrap(),
            "-D",
            "-e",
        ])
        .expect("sshd"),
        port,
        user,
        dir,
    };
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return sshd;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("sshd did not listen on {port}");
}

fn generate_client_key(dir: &Path) -> (PathBuf, PathBuf) {
    let key = dir.join("id_ed25519");
    wait_ok(&[
        "ssh-keygen",
        "-t",
        "ed25519",
        "-f",
        key.to_str().unwrap(),
        "-N",
        "",
        "-C",
        "bsv-m3",
        "-q",
    ]);
    (key.clone(), dir.join("id_ed25519.pub"))
}

fn process_blob(pid: u32) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let mut blob = String::new();
    if let Ok(env) = std::fs::read(format!("/proc/{pid}/environ")) {
        blob.push_str(&String::from_utf8_lossy(&env));
    }
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
    if let Ok(mut mem) = std::fs::File::open(format!("/proc/{pid}/mem")) {
        let mut scanned = 0usize;
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else { continue };
            let Some(perms) = parts.next() else { continue };
            if !perms.starts_with('r') {
                continue;
            }
            let path = parts.nth(3).unwrap_or("");
            if !(path.is_empty() || path.starts_with('[')) {
                continue;
            }
            let Some((start, end)) = range.split_once('-') else {
                continue;
            };
            let Ok(start) = u64::from_str_radix(start, 16) else {
                continue;
            };
            let Ok(end) = u64::from_str_radix(end, 16) else {
                continue;
            };
            let len = ((end - start) as usize).min(1024 * 1024);
            if mem.seek(SeekFrom::Start(start)).is_err() {
                continue;
            }
            let mut buf = vec![0u8; len];
            if let Ok(n) = mem.read(&mut buf) {
                blob.push_str(&String::from_utf8_lossy(&buf[..n]));
                scanned += n;
            }
            if scanned > 32 * 1024 * 1024 {
                break;
            }
        }
    }
    blob
}

#[tokio::test]
async fn ssh_profile_fails_closed_without_allow_host() {
    let _lock = TEST_LOCK.lock().await;
    let mut fx = fixture().await;
    let err = fx
        .client
        .call(
            "RunStart",
            json!({
                "profile": "ssh",
                "allow": [],
                "allow_ssh_host": [],
                "cwd": fx.cwd,
                "argv0": "true",
                "timeout_s": 5
            }),
        )
        .await
        .expect_err("fail closed");
    assert!(
        err.to_string().contains("allow-ssh-host") || err.to_string().contains("DENIED_POLICY"),
        "{err}"
    );
    fx.guard.kill();
}

#[tokio::test]
async fn authorized_ssh_and_git_push_work_inside_unshare_net() {
    let _lock = TEST_LOCK.lock().await;
    let mut fx = fixture().await;
    let key_dir = fx.cwd.join("keys");
    std::fs::create_dir_all(&key_dir).expect("keys");
    let (key, pubkey) = generate_client_key(&key_dir);
    let key_text = std::fs::read_to_string(&key).expect("key");
    fx.client
        .call(
            "ImportSsh",
            json!({
                "name": "laptop",
                "key": key_text,
                "allowed_hosts": []
            }),
        )
        .await
        .expect("import ssh");
    let list = fx.client.call("List", json!({})).await.expect("list");
    let listed = list.to_string();
    assert!(!listed.contains("BEGIN OPENSSH PRIVATE KEY"), "{listed}");
    assert!(listed.contains("SHA256:"), "{listed}");

    let sshd = start_sshd(&fx.cwd, &pubkey);
    let host = format!("127.0.0.1:{}", sshd.port);
    let target = format!("{}@127.0.0.1", sshd.user);
    let outcome = run_via_daemon_opts(
        &fx.client,
        RunOpts {
            profile: "ssh".into(),
            allow: Vec::new(),
            allow_ssh_host: vec![host.clone()],
            ssh_key: Some("laptop".into()),
            github_app: None,
            approval_grant: None,
            require_approval: false,
            argv: vec![
                "ssh".into(),
                "-F".into(),
                "/run/bsv/ssh_config".into(),
                "-p".into(),
                sshd.port.to_string(),
                target.clone(),
                "echo".into(),
                "ssh-ok".into(),
            ],
            cwd: fx.cwd.clone(),
            timeout_s: 30,
        },
    )
    .await
    .expect("ssh run");
    assert_eq!(
        outcome.code, 0,
        "stdout={} stderr={}",
        outcome.stdout, outcome.stderr
    );
    assert!(outcome.stdout.contains("ssh-ok"), "{}", outcome.stdout);

    let remote = sshd.dir.join("remote.git");
    wait_ok(&["git", "init", "--bare", remote.to_str().unwrap()]);
    let repo = fx.cwd.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    wait_ok(&["git", "-C", repo.to_str().unwrap(), "init"]);
    wait_ok(&[
        "git",
        "-C",
        repo.to_str().unwrap(),
        "config",
        "user.email",
        "bsv@example.test",
    ]);
    wait_ok(&[
        "git",
        "-C",
        repo.to_str().unwrap(),
        "config",
        "user.name",
        "bsv",
    ]);
    std::fs::write(repo.join("README"), "m3\n").expect("readme");
    wait_ok(&["git", "-C", repo.to_str().unwrap(), "add", "README"]);
    wait_ok(&["git", "-C", repo.to_str().unwrap(), "commit", "-m", "m3"]);
    let remote_url = format!(
        "ssh://{}@127.0.0.1:{}/{}",
        sshd.user,
        sshd.port,
        remote.display()
    );
    let push = run_via_daemon_opts(
        &fx.client,
        RunOpts {
            profile: "ssh".into(),
            allow: Vec::new(),
            allow_ssh_host: vec![host],
            ssh_key: Some("laptop".into()),
            github_app: None,
            approval_grant: None,
            require_approval: false,
            argv: vec![
                "git".into(),
                "push".into(),
                remote_url,
                "HEAD:refs/heads/main".into(),
            ],
            cwd: repo,
            timeout_s: 40,
        },
    )
    .await
    .expect("git push");
    assert_eq!(
        push.code, 0,
        "stdout={} stderr={}",
        push.stdout, push.stderr
    );
    fx.guard.kill();
}

#[tokio::test]
async fn sandbox_hides_private_key_bytes() {
    let _lock = TEST_LOCK.lock().await;
    let mut fx = fixture().await;
    let key_dir = fx.cwd.join("keys");
    std::fs::create_dir_all(&key_dir).expect("keys");
    let (key, _) = generate_client_key(&key_dir);
    let key_text = std::fs::read_to_string(&key).expect("key");
    let marker = key_text
        .lines()
        .nth(1)
        .expect("pem body")
        .trim()
        .to_string();
    fx.client
        .call(
            "ImportSsh",
            json!({ "name": "laptop", "key": key_text, "allowed_hosts": [] }),
        )
        .await
        .expect("import");
    let probe = r#"
import os, pathlib, sys
print('ssh-home', pathlib.Path.home())
p=pathlib.Path.home()/'.ssh'/'id_ed25519'
print('key-exists', p.exists())
try:
    print(p.read_text())
except Exception as exc:
    print(type(exc).__name__)
blob=open('/proc/self/environ','rb').read().decode('latin1')
blob += '\n'.join(f'{k}={v}' for k,v in os.environ.items())
print(blob)
"#;
    let outcome = run_via_daemon_opts(
        &fx.client,
        RunOpts {
            profile: "ssh".into(),
            allow: Vec::new(),
            allow_ssh_host: vec!["github.com".into()],
            ssh_key: Some("laptop".into()),
            github_app: None,
            approval_grant: None,
            require_approval: false,
            argv: vec!["python3".into(), "-c".into(), probe.into()],
            cwd: fx.cwd.clone(),
            timeout_s: 20,
        },
    )
    .await
    .expect("probe");
    let text = format!("{}{}", outcome.stdout, outcome.stderr);
    assert!(
        text.contains("key-exists False")
            || text.contains("FileNotFoundError")
            || text.contains("No such file"),
        "{text}"
    );
    assert!(
        !text.contains(&marker),
        "private key leaked to child: {text}"
    );
    assert!(!text.contains("BEGIN OPENSSH PRIVATE KEY"), "{text}");

    let bin = bsv_sandbox::locate_sibling_bin("bsv").expect("bsv");
    let mut child = bsv_sandbox::spawn_cli(
        &bin,
        &[
            "run",
            "--profile",
            "ssh",
            "--allow-ssh-host",
            "github.com",
            "--ssh-key",
            "laptop",
            "--timeout",
            "8",
            "--",
            "sleep",
            "2",
        ],
    )
    .expect("spawn bsv");
    let pid = child.id();
    let mut blob = String::new();
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if Path::new(&format!("/proc/{pid}/maps")).exists() {
            blob = process_blob(pid);
            if !blob.is_empty() {
                break;
            }
        }
    }
    let _ = child.wait();
    assert!(
        !blob.contains(&marker),
        "private key found in bsv CLI memory"
    );
    fx.guard.kill();
}

#[tokio::test]
async fn unapproved_ssh_host_is_denied_and_audited() {
    let _lock = TEST_LOCK.lock().await;
    let mut fx = fixture().await;
    let key_dir = fx.cwd.join("keys");
    std::fs::create_dir_all(&key_dir).expect("keys");
    let (key, _) = generate_client_key(&key_dir);
    let key_text = std::fs::read_to_string(&key).expect("key");
    fx.client
        .call(
            "ImportSsh",
            json!({ "name": "laptop", "key": key_text, "allowed_hosts": [] }),
        )
        .await
        .expect("import");
    let outcome = run_via_daemon_opts(
        &fx.client,
        RunOpts {
            profile: "ssh".into(),
            allow: Vec::new(),
            allow_ssh_host: vec!["127.0.0.1:1".into()],
            ssh_key: Some("laptop".into()),
            github_app: None,
            approval_grant: None,
            require_approval: false,
            argv: vec![
                "ssh".into(),
                "-F".into(),
                "/run/bsv/ssh_config".into(),
                "-p".into(),
                "22".into(),
                "example.com".into(),
                "true".into(),
            ],
            cwd: fx.cwd.clone(),
            timeout_s: 20,
        },
    )
    .await
    .expect("denied run");
    assert_ne!(outcome.code, 0, "unapproved host must fail");
    let audit = Audit::open(&audit_path(&fx.home)).expect("audit");
    let rows = audit.rows().expect("rows");
    assert!(
        rows.iter()
            .any(|row| { row.kind == "deny" && row.detail_json.contains("ssh-tunnel") }),
        "missing tunnel deny row: {:?}",
        rows.iter()
            .map(|r| (&r.kind, &r.detail_json))
            .collect::<Vec<_>>()
    );
    fx.client
        .call("AuditVerify", json!({}))
        .await
        .expect("verify");
    fx.guard.kill();
}

#[tokio::test]
async fn agent_rejects_add_and_out_of_scope_sign() {
    let _lock = TEST_LOCK.lock().await;
    let mut fx = fixture().await;
    let key_dir = fx.cwd.join("keys");
    std::fs::create_dir_all(&key_dir).expect("keys");
    let (key, _) = generate_client_key(&key_dir);
    let key_text = std::fs::read_to_string(&key).expect("key");
    fx.client
        .call(
            "ImportSsh",
            json!({ "name": "laptop", "key": key_text, "allowed_hosts": [] }),
        )
        .await
        .expect("import");
    let start = fx
        .client
        .call(
            "RunStart",
            json!({
                "profile": "ssh",
                "allow": [],
                "allow_ssh_host": ["github.com"],
                "ssh_key": "laptop",
                "cwd": fx.cwd,
                "argv0": "true",
                "timeout_s": 10
            }),
        )
        .await
        .expect("start");
    let session_dir = start["session_dir"].as_str().expect("dir");
    let agent = PathBuf::from(session_dir).join("ssh-agent.sock");
    let script = r#"
import socket, struct, sys
path=sys.argv[1]
s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(path)
def send(payload):
    s.sendall(struct.pack('>I', len(payload))+payload)
    hdr=s.recv(4)
    n=struct.unpack('>I', hdr)[0]
    data=b''
    while len(data)<n:
        chunk=s.recv(n-len(data))
        if not chunk:
            break
        data += chunk
    return data
add=bytes([17])+b'\x00'*8
print('add', send(add)[0])
blob=b'\x00\x00\x00\x0bssh-ed25519'+b'\x00\x00\x00\x20'+b'\x11'*32
data=b'\x00\x00\x00\x04test'
sign=bytes([13])+blob+data+b'\x00\x00\x00\x00'
print('sign', send(sign)[0])
"#;
    let child = bsv_sandbox::spawn_host(&["python3", "-c", script, agent.to_str().unwrap()])
        .expect("python");
    let output = child.wait_with_output().expect("wait");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("add 5"),
        "stdout={stdout} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("sign 5"), "stdout={stdout}");
    let audit = Audit::open(&audit_path(&fx.home)).expect("audit");
    let rows = audit.rows().expect("rows");
    assert!(rows
        .iter()
        .any(|row| row.kind == "deny" && row.detail_json.contains("ssh-agent")));
    let _ = fx
        .client
        .call(
            "RunEnd",
            json!({ "session_id": start["session_id"], "exit_code": 0 }),
        )
        .await;
    fx.guard.kill();
}

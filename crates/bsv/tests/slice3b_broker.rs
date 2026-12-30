use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bsv::broker::{broker_via_daemon, BrokerFormat, BrokerOpts};
use bsv::run::{ensure_daemon, ensure_unlocked};
use bsv_core::approver::{self, ApprovalPayload};
use bsv_core::client::Client;
use bsv_core::mock::{spawn_mock, MockRoute};
use bsv_core::paths::{ensure_home, ensure_runtime};
use bsv_core::policy::{sign_policy, OrgPolicy};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

static TEST_LOCK: Mutex<()> = Mutex::const_new(());

fn setup_env(home: &Path, runtime: &Path, etc: &Path) {
    std::env::set_var("BSV_HOME", home);
    std::env::set_var("BSV_RUNTIME_DIR", runtime);
    std::env::set_var("BSV_ETC_DIR", etc);
    std::env::set_var("BSV_KDF_FAST", "1");
    std::env::set_var("BSV_ALLOW_TEST_ORIGINS", "1");
    std::env::remove_var("BSV_SOCKET");
    std::env::remove_var("BSV_ORG_PUBKEY");
    std::env::remove_var("BSV_ORG_POLICY");
    std::env::remove_var("BSV_SIEM_CONFIG");
}

async fn init_and_import_secret(client: &Client, secret_val: &str) {
    client
        .call("Init", json!({ "passphrase": "test-pass" }))
        .await
        .expect("init");
    ensure_unlocked(client, "test-pass").await.expect("unlock");
    client
        .call(
            "Import",
            json!({
                "items": [{
                    "name": "gh",
                    "kind": "github",
                    "value": secret_val
                }]
            }),
        )
        .await
        .expect("import");
}

#[tokio::test]
async fn broker_works_without_bwrap_swaps_phantom_and_scrubs_reflection() {
    let _lock = TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let etc = tmp.path().join("etc");
    let cwd = tmp.path().join("work");
    let fake_bin = tmp.path().join("fake-bin");
    ensure_home(&home).expect("home");
    ensure_runtime(&runtime).expect("runtime");
    std::fs::create_dir_all(&etc).expect("etc");
    std::fs::create_dir_all(&cwd).expect("cwd");
    std::fs::create_dir_all(&fake_bin).expect("fake-bin");
    setup_env(&home, &runtime, &etc);

    // Put a failing `bwrap` stub first in PATH to prove `bsv broker` never invokes Bubblewrap.
    let fake_bwrap = fake_bin.join("bwrap");
    std::fs::write(
        &fake_bwrap,
        "#!/bin/sh\necho BWRAP_SHOULD_NOT_RUN >&2\nexit 99\n",
    )
    .expect("write fake bwrap");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_bwrap, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake bwrap");
    }
    let old_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
    std::env::set_var("PATH", format!("{}:{old_path}", fake_bin.display()));

    let real_secret = "ghp_brokerRealSecretValue9876543210ABCDE";
    let mut routes = HashMap::new();
    routes.insert(
        "*".into(),
        MockRoute {
            status: 200,
            body: format!("reflected:{real_secret}"),
            require_substr: Some(real_secret.to_string()),
        },
    );
    let mock = spawn_mock(routes).await.expect("mock");

    let (client, mut guard) = ensure_daemon().await.expect("daemon");
    init_and_import_secret(&client, real_secret).await;
    client
        .call(
            "SetOrigin",
            json!({ "host": "api.github.com", "addr": mock.addr.to_string() }),
        )
        .await
        .expect("set origin");

    // Verify standalone bsv run still enforces the Bubblewrap >= 0.12.0 floor unchanged.
    assert!(!bsv_sandbox::bwrap_meets_floor((0, 11, 9)));
    assert!(bsv_sandbox::bwrap_meets_floor((0, 12, 0)));

    // Child connects directly over Unix socket $BSV_PROXY_SOCK (default mode: NO loopback TCP).
    let py = r#"
import os, ssl, socket
assert 'HTTPS_PROXY' not in os.environ
assert 'HTTP_PROXY' not in os.environ
tok = os.environ['GH_TOKEN']
assert tok.startswith('ghp_BSV'), tok
sock_path = os.environ['BSV_PROXY_SOCK']
ca = os.environ['SSL_CERT_FILE']
assert os.environ['NODE_EXTRA_CA_CERTS'] == ca
assert os.environ['REQUESTS_CA_BUNDLE'] == ca
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
s.sendall(b'CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n')
buf = b''
while b'\r\n\r\n' not in buf:
    c = s.recv(4096)
    if not c: break
    buf += c
ctx = ssl.create_default_context()
ctx.load_verify_locations(ca)
tls = ctx.wrap_socket(s, server_hostname='api.github.com')
req = (
    'GET /repos/my-org/demo HTTP/1.1\r\n'
    'Host: api.github.com\r\n'
    'Authorization: token ' + tok + '\r\n'
    'Connection: close\r\n\r\n'
).encode()
tls.sendall(req)
resp = b''
while True:
    c = tls.recv(4096)
    if not c: break
    resp += c
print("ENV_DUMP_OK")
print(resp.decode('latin1'))
"#;

    let outcome = broker_via_daemon(
        &client,
        BrokerOpts {
            profile: "github".into(),
            secret: Some("gh".into()),
            allow: Vec::new(),
            allow_ssh_host: Vec::new(),
            ssh_key: None,
            github_app: None,
            require_approval: false,
            listen_loopback: false,
            format: Some(BrokerFormat::Json),
            timeout_s: 30,
            cwd: cwd.clone(),
            argv: vec!["python3".into(), "-c".into(), py.into()],
            approval: None,
        },
    )
    .await
    .expect("broker run");

    std::env::set_var("PATH", old_path);
    assert_eq!(outcome.code, 0, "stderr={}", outcome.stderr);
    assert!(!outcome.tripwire);
    assert!(outcome.loopback_addr.is_none());
    assert!(outcome.stdout.contains("ENV_DUMP_OK"));
    assert!(
        outcome.stdout.contains("reflected:[BSV-REDACTED]"),
        "{}",
        outcome.stdout
    );
    assert!(!outcome.stdout.contains(real_secret));
    assert!(!outcome.stderr.contains(real_secret));
    let fmt = outcome.format_output.expect("format json");
    let parsed: Value = serde_json::from_str(&fmt).expect("valid json");
    assert!(parsed.get("BSV_PROXY_SOCK").is_some());
    assert!(parsed.get("SSL_CERT_FILE").is_some());
    assert!(!fmt.contains(real_secret));

    // Refuses to run without a command (even with --format) so no orphan sockets are created.
    let err = broker_via_daemon(
        &client,
        BrokerOpts {
            profile: "github".into(),
            secret: None,
            allow: Vec::new(),
            allow_ssh_host: Vec::new(),
            ssh_key: None,
            github_app: None,
            require_approval: false,
            listen_loopback: false,
            format: Some(BrokerFormat::Env),
            timeout_s: 10,
            cwd: cwd.clone(),
            argv: Vec::new(),
            approval: None,
        },
    )
    .await
    .err()
    .expect("empty argv must fail");
    assert!(err.to_string().contains("requires a command"));

    drop(mock);
    guard.kill();
}

#[tokio::test]
async fn broker_loopback_opt_in_enforces_proxy_auth_and_binds_127_0_0_1() {
    let _lock = TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let etc = tmp.path().join("etc");
    let cwd = tmp.path().join("work");
    ensure_home(&home).expect("home");
    ensure_runtime(&runtime).expect("runtime");
    std::fs::create_dir_all(&etc).expect("etc");
    std::fs::create_dir_all(&cwd).expect("cwd");
    setup_env(&home, &runtime, &etc);

    let real_secret = "ghp_loopbackAuthSecret000111222333444555";
    let mut routes = HashMap::new();
    routes.insert(
        "*".into(),
        MockRoute {
            status: 200,
            body: format!("loopback-ok:{real_secret}"),
            require_substr: Some(real_secret.to_string()),
        },
    );
    let mock = spawn_mock(routes).await.expect("mock");

    let (client, mut guard) = ensure_daemon().await.expect("daemon");
    init_and_import_secret(&client, real_secret).await;
    client
        .call(
            "SetOrigin",
            json!({ "host": "api.github.com", "addr": mock.addr.to_string() }),
        )
        .await
        .expect("origin");

    // Child verifies:
    // 1. HTTPS_PROXY host is strictly 127.0.0.1
    // 2. CONNECT without Proxy-Authorization -> 407
    // 3. CONNECT with wrong Proxy-Authorization -> 407
    // 4. CONNECT with exact Proxy-Authorization -> 200 tunnel + phantom swap + response scrub
    let py = r#"
import base64, os, ssl, socket
from urllib.parse import urlparse

u = urlparse(os.environ['HTTPS_PROXY'])
assert u.hostname == '127.0.0.1', u
assert u.username == 'bsv', u
assert len(u.password) == 64, len(u.password)
addr = (u.hostname, u.port)

def connect_raw(hdrs):
    s = socket.create_connection(addr, 5)
    s.sendall(hdrs.encode())
    buf = b''
    while b'\r\n\r\n' not in buf:
        c = s.recv(4096)
        if not c: break
        buf += c
    return s, buf.decode('latin1')

s1, r1 = connect_raw('CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n')
s1.close()
assert '407' in r1.splitlines()[0], r1

wrong = base64.b64encode(b'bsv:wrong-token').decode()
s2, r2 = connect_raw(f'CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic {wrong}\r\n\r\n')
s2.close()
assert '407' in r2.splitlines()[0], r2

good = base64.b64encode(f'{u.username}:{u.password}'.encode()).decode()
s3, r3 = connect_raw(f'CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic {good}\r\n\r\n')
assert '200' in r3.splitlines()[0], r3

ctx = ssl.create_default_context()
ctx.load_verify_locations(os.environ['SSL_CERT_FILE'])
tls = ctx.wrap_socket(s3, server_hostname='api.github.com')
tok = os.environ['GH_TOKEN']
tls.sendall((
    'GET /repos/my-org/demo HTTP/1.1\r\n'
    'Host: api.github.com\r\n'
    'Authorization: token ' + tok + '\r\n'
    'Connection: close\r\n\r\n'
).encode())
body = b''
while True:
    c = tls.recv(4096)
    if not c: break
    body += c
print(body.decode('latin1'))
"#;

    let outcome = broker_via_daemon(
        &client,
        BrokerOpts {
            profile: "github".into(),
            secret: None,
            allow: Vec::new(),
            allow_ssh_host: Vec::new(),
            ssh_key: None,
            github_app: None,
            require_approval: false,
            listen_loopback: true,
            format: None,
            timeout_s: 30,
            cwd,
            argv: vec!["python3".into(), "-c".into(), py.into()],
            approval: None,
        },
    )
    .await
    .expect("broker loopback");

    assert_eq!(outcome.code, 0, "stderr={}", outcome.stderr);
    let addr = outcome.loopback_addr.expect("loopback addr");
    assert!(addr.ip().is_loopback());
    assert!(
        outcome.stdout.contains("loopback-ok:[BSV-REDACTED]"),
        "{}",
        outcome.stdout
    );
    assert!(!outcome.stdout.contains(real_secret));
    // Bridge listener must be shut down after child exit.
    assert!(TcpStream::connect(addr).await.is_err());

    drop(mock);
    guard.kill();
}

#[tokio::test]
async fn broker_terminates_child_fail_closed_on_daemon_sigkill() {
    let _lock = TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let etc = tmp.path().join("etc");
    let cwd = tmp.path().join("work");
    ensure_home(&home).expect("home");
    ensure_runtime(&runtime).expect("runtime");
    std::fs::create_dir_all(&etc).expect("etc");
    std::fs::create_dir_all(&cwd).expect("cwd");
    setup_env(&home, &runtime, &etc);

    let (client, mut guard) = ensure_daemon().await.expect("daemon");
    init_and_import_secret(&client, "ghp_sigkillBrokerTestSecret123456789012").await;

    let client_bg = client.clone();
    let cwd_bg = cwd.clone();
    let broker_task = tokio::spawn(async move {
        broker_via_daemon(
            &client_bg,
            BrokerOpts {
                profile: "github".into(),
                secret: None,
                allow: Vec::new(),
                allow_ssh_host: Vec::new(),
                ssh_key: None,
                github_app: None,
                require_approval: false,
                listen_loopback: false,
                format: None,
                timeout_s: 30,
                cwd: cwd_bg,
                argv: vec![
                    "python3".into(),
                    "-c".into(),
                    "import time; time.sleep(30)".into(),
                ],
                approval: None,
            },
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    guard.kill();

    let outcome = tokio::time::timeout(Duration::from_secs(5), broker_task)
        .await
        .expect("broker must exit promptly after daemon SIGKILL")
        .expect("join")
        .expect("outcome");
    assert!(outcome.tripwire);
    assert_eq!(outcome.code, 2);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "elapsed={:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn broker_enforces_org_policy_narrowing_and_paired_device_approval() {
    let _lock = TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let etc = tmp.path().join("etc");
    let cwd = tmp.path().join("work");
    ensure_home(&home).expect("home");
    ensure_runtime(&runtime).expect("runtime");
    std::fs::create_dir_all(&etc).expect("etc");
    std::fs::create_dir_all(&cwd).expect("cwd");
    setup_env(&home, &runtime, &etc);

    // Install signed org policy denying `github.com` while permitting `api.github.com`.
    let org_seed = [73u8; 32];
    let org_sk = SigningKey::from_bytes(&org_seed);
    let org_pk_hex = hex::encode(org_sk.verifying_key().to_bytes());
    std::fs::write(etc.join("org-pubkey"), format!("{org_pk_hex}\n")).expect("org pubkey");
    let policy = OrgPolicy {
        org_id: "acme-broker".into(),
        policy_seq: 1,
        issued_at: 1,
        expires_at: Some(4_000_000_000),
        allowed_hosts: vec!["api.github.com".into()],
        denied_hosts: vec!["github.com".into()],
        allowed_ssh_hosts: Vec::new(),
        denied_ssh_hosts: Vec::new(),
        allowed_methods: vec!["GET".into(), "POST".into()],
        denied_path_prefixes: Vec::new(),
        max_session_ttl_secs: Some(60),
        require_org_policy: true,
        forbid_github_ssh: true,
        signature_ed25519: String::new(),
    };
    let signed = sign_policy(policy, &org_seed).expect("sign policy");
    std::fs::write(
        etc.join("org-policy.bsvpolicy"),
        serde_json::to_string_pretty(&signed).expect("json"),
    )
    .expect("write policy");

    let (client, mut guard) = ensure_daemon().await.expect("daemon");
    init_and_import_secret(&client, "ghp_orgBrokerPolicyTestSecret1234567890").await;

    // 1. Widening `--allow` fails closed in broker mode.
    assert!(broker_via_daemon(
        &client,
        BrokerOpts {
            profile: "github".into(),
            secret: None,
            allow: vec!["attacker-exfil.bsv.test".into()],
            allow_ssh_host: Vec::new(),
            ssh_key: None,
            github_app: None,
            require_approval: false,
            listen_loopback: false,
            format: None,
            timeout_s: 30,
            cwd: cwd.clone(),
            argv: vec!["true".into()],
            approval: None,
        },
    )
    .await
    .is_err());

    // 2. Exceeding org max_session_ttl_secs (60s) fails closed in broker mode.
    assert!(broker_via_daemon(
        &client,
        BrokerOpts {
            profile: "github".into(),
            secret: None,
            allow: Vec::new(),
            allow_ssh_host: Vec::new(),
            ssh_key: None,
            github_app: None,
            require_approval: false,
            listen_loopback: false,
            format: None,
            timeout_s: 120,
            cwd: cwd.clone(),
            argv: vec!["true".into()],
            approval: None,
        },
    )
    .await
    .is_err());

    // 3. Paired-device `require_approval` works identically in broker mode:
    //    pair an approver, start `broker_via_daemon` with `require_approval: true`,
    //    approve with valid Ed25519 signature over the daemon's canonical payload.
    let approver_seed = [88u8; 32];
    let approver_sk = SigningKey::from_bytes(&approver_seed);
    let approver_vk = approver_sk.verifying_key();
    let key_id = approver::key_id_for_pubkey(&approver_vk);
    client
        .call(
            "ApproverPair",
            json!({
                "label": "phone",
                "pubkey": hex::encode(approver_vk.to_bytes()),
                "vault_passphrase": "test-pass"
            }),
        )
        .await
        .expect("pair approver");

    // 3a. Self-approval without paired-device signature is rejected and fails closed.
    let client_bg = Arc::new(client.clone());
    let cwd_bg = cwd.clone();
    let self_approve_handle = tokio::spawn({
        let c = Arc::clone(&client_bg);
        async move {
            broker_via_daemon(
                &c,
                BrokerOpts {
                    profile: "github".into(),
                    secret: None,
                    allow: vec!["api.github.com".into()],
                    allow_ssh_host: Vec::new(),
                    ssh_key: None,
                    github_app: None,
                    require_approval: true,
                    listen_loopback: false,
                    format: None,
                    timeout_s: 30,
                    cwd: cwd_bg,
                    argv: vec!["echo".into(), "should-not-run".into()],
                    approval: None,
                },
            )
            .await
        }
    });

    let mut first_pending = None;
    for _ in 0..40 {
        let list = client.call("ApprovalList", json!({})).await.expect("list");
        if let Some(item) = list
            .get("approvals")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        {
            first_pending = Some(item.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let first_id = first_pending
        .expect("pending approval")
        .get("id")
        .and_then(Value::as_str)
        .expect("id")
        .to_string();

    // Self-approval without paired-device signature must be rejected.
    assert!(client
        .call(
            "ApprovalDecide",
            json!({ "id": first_id, "approved": true }),
        )
        .await
        .is_err());
    // Explicit deny terminates the waiting broker request promptly.
    let _ = client
        .call(
            "ApprovalDecide",
            json!({ "id": first_id, "approved": false }),
        )
        .await;
    assert!(self_approve_handle.await.expect("join").is_err());

    // 3b. Valid paired-device Ed25519 signature approves `bsv broker --require-approval`.
    let cwd_bg2 = cwd.clone();
    let run_handle = tokio::spawn({
        let c = Arc::clone(&client_bg);
        async move {
            broker_via_daemon(
                &c,
                BrokerOpts {
                    profile: "github".into(),
                    secret: None,
                    allow: vec!["api.github.com".into()],
                    allow_ssh_host: Vec::new(),
                    ssh_key: None,
                    github_app: None,
                    require_approval: true,
                    listen_loopback: false,
                    format: None,
                    timeout_s: 30,
                    cwd: cwd_bg2,
                    argv: vec!["echo".into(), "broker-approved".into()],
                    approval: None,
                },
            )
            .await
        }
    });

    let mut pending_item = None;
    for _ in 0..40 {
        let list = client.call("ApprovalList", json!({})).await.expect("list");
        if let Some(item) = list
            .get("approvals")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        {
            pending_item = Some(item.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let item = pending_item.expect("pending approval");
    let approval_id = item["id"].as_str().expect("id").to_string();
    let payload = ApprovalPayload {
        version: 1,
        vault_id: item["vault_id"].as_str().expect("vault_id").to_string(),
        key_id: key_id.clone(),
        challenge_nonce: item["challenge_nonce"]
            .as_str()
            .expect("challenge_nonce")
            .to_string(),
        requester_uid: item["requester_uid"].as_u64().expect("uid") as u32,
        session_id: None,
        action: "run_session".into(),
        host: item["host"].as_str().expect("host").to_string(),
        repo: item["repo"].as_str().unwrap_or("").to_string(),
        branch: item["branch"].as_str().unwrap_or("").to_string(),
        method: item["method"].as_str().unwrap_or("").to_string(),
        path_or_ref: item["path_or_ref"]
            .as_str()
            .expect("path_or_ref")
            .to_string(),
        payload_sha256: item["payload_sha256"]
            .as_str()
            .expect("payload_sha256")
            .to_string(),
        issued_at: item["issued_at"].as_i64().expect("issued_at"),
        expires_at: item["expires_at"].as_i64().expect("expires_at"),
    };
    let canonical = approver::canonical_signing_bytes(&payload).expect("canonical");
    let sig = hex::encode(approver_sk.sign(&canonical).to_bytes());
    client
        .call(
            "ApprovalDecide",
            json!({
                "id": approval_id,
                "approved": true,
                "key_id": key_id,
                "signature": sig
            }),
        )
        .await
        .expect("signed allow");

    let outcome = run_handle.await.expect("join").expect("broker approved");
    assert_eq!(outcome.code, 0, "stderr={}", outcome.stderr);
    assert!(outcome.stdout.contains("broker-approved"));

    guard.kill();
}

#[tokio::test]
async fn broker_loopback_standard_https_proxy_client_and_pdeathsig_cleanup() {
    let _lock = TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let etc = tmp.path().join("etc");
    let cwd = tmp.path().join("work");
    ensure_home(&home).expect("home");
    ensure_runtime(&runtime).expect("runtime");
    std::fs::create_dir_all(&etc).expect("etc");
    std::fs::create_dir_all(&cwd).expect("cwd");
    setup_env(&home, &runtime, &etc);

    let real_secret = "ghp_standardHttpsProxyClientSecret999888";
    let mut routes = HashMap::new();
    routes.insert(
        "*".into(),
        MockRoute {
            status: 200,
            body: format!("std-proxy-ok:{real_secret}"),
            require_substr: Some(real_secret.to_string()),
        },
    );
    let mock = spawn_mock(routes).await.expect("mock");

    let (client, mut guard) = ensure_daemon().await.expect("daemon");
    init_and_import_secret(&client, real_secret).await;
    client
        .call(
            "SetOrigin",
            json!({ "host": "api.github.com", "addr": mock.addr.to_string() }),
        )
        .await
        .expect("origin");

    // 1. Standard Python urllib HTTPS_PROXY client (zero BSV_PROXY_SOCK custom code!)
    let std_client_py = r#"
import os, ssl, urllib.request
assert os.environ['HTTPS_PROXY'].startswith('http://bsv:')
assert os.environ['HTTP_PROXY'] == os.environ['HTTPS_PROXY']
assert '127.0.0.1' in os.environ['NO_PROXY']
ctx = ssl.create_default_context(cafile=os.environ['SSL_CERT_FILE'])
req = urllib.request.Request(
    'https://api.github.com/repos/my-org/demo',
    headers={'Authorization': 'Bearer ' + os.environ['GH_TOKEN']},
)
with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
    print(r.status, r.read().decode('utf-8'))
"#;
    let outcome = broker_via_daemon(
        &client,
        BrokerOpts {
            profile: "github".into(),
            secret: None,
            allow: Vec::new(),
            allow_ssh_host: Vec::new(),
            ssh_key: None,
            github_app: None,
            require_approval: false,
            listen_loopback: true,
            format: None,
            timeout_s: 30,
            cwd: cwd.clone(),
            argv: vec!["python3".into(), "-c".into(), std_client_py.into()],
            approval: None,
        },
    )
    .await
    .expect("standard HTTPS_PROXY client");
    assert_eq!(outcome.code, 0, "stderr={}", outcome.stderr);
    assert!(
        outcome.stdout.contains("200 std-proxy-ok:[BSV-REDACTED]"),
        "{}",
        outcome.stdout
    );
    assert!(!outcome.stdout.contains(real_secret));
    // Proxy-Authorization credential must not leak into normal broker stderr/stdout
    assert!(!outcome.stderr.contains("http://bsv:"));
    assert!(!outcome.stdout.contains("http://bsv:"));

    // 2. Hard-kill (SIGKILL) a real `bsv broker` CLI process and confirm PR_SET_PDEATHSIG
    //    terminates its long-running wrapped child immediately (no orphan left behind).
    let pid_file = cwd.join("child.pid");
    let bsv_bin = bsv_sandbox::locate_sibling_bin("bsv").expect("bsv bin");
    let env = vec![
        ("BSV_HOME".into(), home.display().to_string()),
        ("BSV_RUNTIME_DIR".into(), runtime.display().to_string()),
        ("BSV_ETC_DIR".into(), etc.display().to_string()),
        ("BSV_PASSPHRASE".into(), "test-pass".into()),
        ("BSV_KDF_FAST".into(), "1".into()),
        ("BSV_ALLOW_TEST_ORIGINS".into(), "1".into()),
    ];
    let py_sleep = format!(
        "import os, time; open({:?}, 'w').write(str(os.getpid())); time.sleep(60)",
        pid_file.display().to_string()
    );
    let mut broker_cli = bsv_sandbox::spawn_cli_with_env(
        &bsv_bin,
        &[
            "broker",
            "--profile",
            "github",
            "--",
            "python3",
            "-c",
            &py_sleep,
        ],
        &env,
    )
    .expect("spawn bsv broker");

    let mut child_pid: Option<u32> = None;
    for _ in 0..80 {
        if let Ok(txt) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = txt.trim().parse::<u32>() {
                child_pid = Some(pid);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let child_pid = child_pid.expect("wrapped child wrote its PID");
    assert!(
        std::path::Path::new(&format!("/proc/{child_pid}")).exists(),
        "wrapped child should be alive before SIGKILL"
    );

    // Send SIGKILL to `bsv broker`
    broker_cli.kill().expect("SIGKILL bsv broker");
    let _ = broker_cli.wait();

    // Wrapped child must exit promptly via PR_SET_PDEATHSIG (no orphan)
    let mut dead = false;
    for _ in 0..60 {
        let proc_dir = format!("/proc/{child_pid}");
        let stat_path = format!("/proc/{child_pid}/stat");
        if !std::path::Path::new(&proc_dir).exists() {
            dead = true;
            break;
        }
        if let Ok(stat) = std::fs::read_to_string(&stat_path) {
            if stat.contains(") Z ") {
                dead = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        dead,
        "wrapped child pid={child_pid} survived SIGKILL to bsv broker (PR_SET_PDEATHSIG failed)"
    );

    drop(mock);
    guard.kill();
}

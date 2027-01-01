use std::collections::HashMap;
use std::path::PathBuf;

use bsv::run::{ensure_daemon, ensure_unlocked, run_via_daemon, DaemonGuard};
use bsv_core::ci_guard::{sign_lease_approval, JobLease, MethodPathRule};
use bsv_core::client::Client;
use bsv_core::license::{sign_license, LicensePayload, LicenseTier};
use bsv_core::mock::{spawn_mock, MockRoute};
use bsv_core::paths::{ensure_home, ensure_runtime};
use bsv_sandbox::VaultSessionConfig;
use ed25519_dalek::SigningKey;
use serde_json::json;

const REAL_GH: &str = "ghp_ciPolicyGithubTokenValue01";
const REAL_OAI: &str = "sk-ciPolicyOpenAIKeyValue0001";
const TEST_ISSUER_SEED: &str = "d01e1ea2c456c8fb2f5f13d4d0c9d1adbb962864be68d9218416a6fd0041a229";
const TEST_ISSUER_PUB: &str = "5c3f3218bf7f1b8bf1d6b5b590fe82af2af728e64cb77491e6f67c774aa46b31";
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Fixture {
    _tmp: tempfile::TempDir,
    cwd: PathBuf,
    client: Client,
    guard: DaemonGuard,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.guard.kill();
    }
}

async fn fixture() -> Fixture {
    std::env::set_var("BSV_KDF_FAST", "1");
    std::env::set_var("BSV_ALLOW_TEST_ORIGINS", "1");
    std::env::set_var("BSV_LICENSE_PUBKEY", TEST_ISSUER_PUB);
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
        .call("Init", json!({ "passphrase": "test-passphrase" }))
        .await
        .expect("init");
    ensure_unlocked(&client, "test-passphrase")
        .await
        .expect("unlock");
    client
        .call(
            "Import",
            json!({
                "items": [
                    { "name": "gh", "kind": "github", "value": REAL_GH },
                    { "name": "oai", "kind": "openai", "value": REAL_OAI }
                ]
            }),
        )
        .await
        .expect("import");
    Fixture {
        _tmp: tmp,
        cwd,
        client,
        guard,
    }
}

fn py_https(host: &str, path: &str, token_env: &str, scheme: &str) -> String {
    format!(
        r#"
import os, ssl, socket
host={host:?}
path={path:?}
token=os.environ.get({token_env:?},'')
s=socket.create_connection(('127.0.0.1', 17890), 5)
s.sendall(('CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n' % (host, host)).encode())
buf=b''
while b'\r\n\r\n' not in buf:
    chunk=s.recv(4096)
    if not chunk:
        break
    buf += chunk
ctx=ssl.create_default_context()
ctx.load_verify_locations(os.environ['SSL_CERT_FILE'])
tls=ctx.wrap_socket(s, server_hostname=host)
req=('%s %s HTTP/1.1\r\nHost: %s\r\nAuthorization: %s %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' % ('GET', path, host, {scheme:?}, token)).encode()
tls.sendall(req)
data=b''
while True:
    chunk=tls.recv(4096)
    if not chunk:
        break
    data += chunk
print(data.decode('latin1'))
"#
    )
}

#[tokio::test]
async fn github_profile_allow_cannot_widen_to_npm() {
    let _lock = TEST_LOCK.lock().await;
    let fx = fixture().await;
    let denied = run_via_daemon(
        &fx.client,
        "github",
        &["registry.npmjs.org".into()],
        &["true".into()],
        &fx.cwd,
        10,
    )
    .await;
    let denied = match denied {
        Ok(_) => panic!("github --allow must not widen to registry.npmjs.org"),
        Err(error) => error,
    };
    assert!(denied.to_string().contains("DENIED_POLICY"), "{denied}");
}

#[tokio::test]
async fn ci_lease_multi_host_starts_and_isolates_credentials() {
    let _lock = TEST_LOCK.lock().await;
    let fx = fixture().await;

    let seed = [21u8; 32];
    let signing = SigningKey::from_bytes(&seed);
    let pub_hex = hex::encode(signing.verifying_key().to_bytes());
    let key_id = bsv_core::approver::key_id_for_pubkey(&signing.verifying_key());
    fx.client
        .call(
            "ApproverPair",
            json!({
                "label": "ci-policy",
                "pubkey": pub_hex,
                "vault_passphrase": "test-passphrase"
            }),
        )
        .await
        .expect("pair");

    let issuer = bsv_core::license::parse_seed_hex(TEST_ISSUER_SEED).expect("issuer");
    let license = sign_license(
        &LicensePayload {
            license_id: "ci-policy".into(),
            tier: LicenseTier::Team,
            holder: "org".into(),
            max_seats: 1,
            issued_at: 1,
            expires_at: 4_000_000_000,
            features: vec!["ci.guard.org".into()],
        },
        &issuer,
    )
    .expect("license");

    let mut routes = HashMap::new();
    routes.insert(
        "*".into(),
        MockRoute {
            status: 200,
            body: "ok".into(),
            require_substr: None,
        },
    );
    let github = spawn_mock(routes.clone()).await.expect("github mock");
    let npm = spawn_mock(routes.clone()).await.expect("npm mock");
    let openai = spawn_mock(routes).await.expect("openai mock");
    fx.client
        .call(
            "SetOrigin",
            json!({ "host": "api.github.com", "addr": github.addr.to_string() }),
        )
        .await
        .expect("github origin");
    fx.client
        .call(
            "SetOrigin",
            json!({ "host": "registry.npmjs.org", "addr": npm.addr.to_string() }),
        )
        .await
        .expect("npm origin");
    fx.client
        .call(
            "SetOrigin",
            json!({ "host": "api.openai.com", "addr": openai.addr.to_string() }),
        )
        .await
        .expect("openai origin");

    let argv = vec!["python3".into(), "-c".into(), "print('ci-policy')".into()];
    let mut lease = JobLease {
        schema_version: 1,
        policy_version: "ci-policy-test".into(),
        lease_id: "lease-ci-policy".into(),
        repo: "example/repo".into(),
        branch: "refs/heads/main".into(),
        job_id: "job-ci-policy".into(),
        command_sha256: bsv_core::ci_guard::command_sha256(&argv).expect("hash"),
        agent_config_path: "agent.py".into(),
        agent_config_sha256: "22".repeat(32),
        allowed_hosts: vec![
            "api.github.com".into(),
            "registry.npmjs.org".into(),
            "api.openai.com".into(),
        ],
        allowed_methods_paths: vec![
            MethodPathRule {
                host: "api.github.com".into(),
                method: "GET".into(),
                path: "/repos/*".into(),
            },
            MethodPathRule {
                host: "registry.npmjs.org".into(),
                method: "GET".into(),
                path: "/*".into(),
            },
            MethodPathRule {
                host: "api.openai.com".into(),
                method: "GET".into(),
                path: "/v1/*".into(),
            },
        ],
        workflow_write_deny: true,
        cross_repo_deny: true,
        additional_immutable_paths: Vec::new(),
        max_duration_secs: 60,
        max_requests: 20,
        max_usd_cents: 1000,
        expires_at: bsv_core::ci_guard::now_ts() + 300,
        approval: bsv_core::ci_guard::LeaseApproval {
            key_id: key_id.clone(),
            signature_ed25519: "00".repeat(64),
        },
    };
    lease.approval.signature_ed25519 = sign_lease_approval(&lease, &seed).expect("sign");

    let start = fx
        .client
        .call(
            "CiRunStart",
            json!({
                "lease": serde_json::to_string(&lease).expect("lease json"),
                "entitlement": serde_json::to_string(&license).expect("license json"),
                "argv": argv,
                "agent_config_sha256": "22".repeat(32),
                "repo_state_before": { "commit": "11".repeat(20), "tree": "22".repeat(20) },
                "cwd": fx.cwd,
            }),
        )
        .await
        .expect("CI lease with github+npm+openai hosts must start");

    let session_id = start["session_id"].as_str().expect("session").to_string();
    let session_token = start["session_token"].as_str().expect("token").to_string();
    let session_dir = PathBuf::from(start["session_dir"].as_str().expect("dir"));
    let phantom_env = start["phantom_env"]
        .as_object()
        .expect("phantoms")
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
        .collect::<Vec<_>>();

    let probe = format!(
        "{}\n{}\n{}\n{}\n",
        py_https("api.github.com", "/repos/example/repo", "GH_TOKEN", "token"),
        py_https("api.openai.com", "/v1/models", "OPENAI_API_KEY", "Bearer"),
        py_https("registry.npmjs.org", "/left-pad", "GH_TOKEN", "token"),
        "print('isolation-done')"
    );
    let session = bsv_sandbox::VaultSession::spawn_with_io(
        VaultSessionConfig {
            argv: vec!["python3".into(), "-c".into(), probe],
            cwd: fx.cwd.clone(),
            session_dir,
            phantom_env,
            timeout_s: 30,
            extra_env: Vec::new(),
            session_env: Vec::new(),
        },
        bsv_sandbox::IoMode::Capture,
    )
    .await
    .expect("spawn");
    let output = session.wait().await.expect("wait");
    let combined = format!("{}{}", output.stdout, output.stderr);
    assert!(
        !combined.contains(REAL_GH) && !combined.contains(REAL_OAI),
        "child must not observe real credentials: {combined}"
    );

    let github_hits = github.log.hits.lock().await.clone();
    let openai_hits = openai.log.hits.lock().await.clone();
    let npm_hits = npm.log.hits.lock().await.clone();
    assert!(
        github_hits.iter().any(|hit| hit.contains(REAL_GH)),
        "github origin must receive the github credential: {github_hits:?}"
    );
    assert!(
        openai_hits.iter().any(|hit| hit.contains(REAL_OAI)),
        "openai origin must receive the openai credential: {openai_hits:?}"
    );
    assert!(
        !openai_hits.iter().any(|hit| hit.contains(REAL_GH)),
        "github credential must not reach api.openai.com: {openai_hits:?}"
    );
    assert!(
        !npm_hits
            .iter()
            .any(|hit| hit.contains(REAL_GH) || hit.contains(REAL_OAI)),
        "stored credentials must not reach registry.npmjs.org: {npm_hits:?}"
    );
    assert!(
        !github_hits.iter().any(|hit| hit.contains(REAL_OAI)),
        "openai credential must not reach api.github.com: {github_hits:?}"
    );

    let _ = fx
        .client
        .call(
            "RunEnd",
            json!({ "session_id": session_id, "session_token": session_token }),
        )
        .await;
}

#[tokio::test]
async fn ci_duration_limit_keeps_session_until_proof() {
    let _lock = TEST_LOCK.lock().await;
    let fx = fixture().await;

    let seed = [21u8; 32];
    let signing = SigningKey::from_bytes(&seed);
    let pub_hex = hex::encode(signing.verifying_key().to_bytes());
    let key_id = bsv_core::approver::key_id_for_pubkey(&signing.verifying_key());
    fx.client
        .call(
            "ApproverPair",
            json!({
                "label": "ci-policy",
                "pubkey": pub_hex,
                "vault_passphrase": "test-passphrase"
            }),
        )
        .await
        .expect("pair");

    let issuer = bsv_core::license::parse_seed_hex(TEST_ISSUER_SEED).expect("issuer");
    let license = sign_license(
        &LicensePayload {
            license_id: "ci-policy-duration".into(),
            tier: LicenseTier::Team,
            holder: "org".into(),
            max_seats: 1,
            issued_at: 1,
            expires_at: 4_000_000_000,
            features: vec!["ci.guard.org".into()],
        },
        &issuer,
    )
    .expect("license");

    let argv = vec!["python3".into(), "-c".into(), "print('ci-duration')".into()];
    let mut lease = JobLease {
        schema_version: 1,
        policy_version: "ci-policy-test".into(),
        lease_id: "lease-ci-duration".into(),
        repo: "example/repo".into(),
        branch: "refs/heads/main".into(),
        job_id: "job-ci-duration".into(),
        command_sha256: bsv_core::ci_guard::command_sha256(&argv).expect("hash"),
        agent_config_path: "agent.py".into(),
        agent_config_sha256: "22".repeat(32),
        allowed_hosts: vec!["api.github.com".into()],
        allowed_methods_paths: vec![MethodPathRule {
            host: "api.github.com".into(),
            method: "GET".into(),
            path: "/repos/*".into(),
        }],
        workflow_write_deny: true,
        cross_repo_deny: true,
        additional_immutable_paths: Vec::new(),
        max_duration_secs: 1,
        max_requests: 20,
        max_usd_cents: 1000,
        expires_at: bsv_core::ci_guard::now_ts() + 300,
        approval: bsv_core::ci_guard::LeaseApproval {
            key_id: key_id.clone(),
            signature_ed25519: "00".repeat(64),
        },
    };
    lease.approval.signature_ed25519 = sign_lease_approval(&lease, &seed).expect("sign");

    let start = fx
        .client
        .call(
            "CiRunStart",
            json!({
                "lease": serde_json::to_string(&lease).expect("lease json"),
                "entitlement": serde_json::to_string(&license).expect("license json"),
                "argv": argv,
                "agent_config_sha256": "22".repeat(32),
                "repo_state_before": { "commit": "11".repeat(20), "tree": "22".repeat(20) },
                "cwd": fx.cwd,
            }),
        )
        .await
        .expect("short CI lease must start");

    let session_id = start["session_id"].as_str().expect("session").to_string();
    let session_token = start["session_token"].as_str().expect("token").to_string();
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;

    let proof = fx
        .client
        .call(
            "CiEnd",
            json!({
                "session_id": session_id,
                "session_token": session_token,
                "exit_code": 1,
                "repo_state_after": { "commit": "11".repeat(20), "tree": "22".repeat(20) },
                "changed_files": [],
                "workflow_violation": false
            }),
        )
        .await
        .expect("CiEnd must still write a proof after the duration reaper tick");
    assert_eq!(proof["payload"]["tripwire"], json!(true));
    assert_eq!(
        proof["payload"]["revocation_reason"],
        json!("lease-expired")
    );
}

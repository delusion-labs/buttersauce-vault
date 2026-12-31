use std::path::{Path, PathBuf};
use std::time::Duration;

use bsv::run::{ensure_daemon, ensure_unlocked, DaemonGuard};
use bsv_core::approver::{self, PendingChallenge};
use bsv_core::client::Client;
use bsv_core::paths::{daemon_sock_path, ensure_home, ensure_runtime};
use bsv_core::BsvError;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const EXPORT_PASS: &str = "export-pass";

struct Fixture {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    runtime: PathBuf,
    etc: PathBuf,
    cwd: PathBuf,
    client: Client,
    guard: DaemonGuard,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.guard.kill();
    }
}

fn set_env(home: &Path, runtime: &Path, etc: &Path) {
    std::env::set_var("BSV_KDF_FAST", "1");
    std::env::set_var("BSV_ALLOW_TEST_ORIGINS", "1");
    std::env::set_var("BSV_ALLOW_TEST_SSH", "1");
    std::env::set_var("BSV_PASSPHRASE", "test-pass");
    std::env::set_var("BSV_EXPORT_PASSPHRASE", EXPORT_PASS);
    std::env::remove_var("BSV_PEER_DENY_SELF");
    std::env::remove_var("BSV_SOCKET");
    std::env::remove_var("BSV_APPROVERS_CONFIG");
    std::env::set_var("BSV_HOME", home);
    std::env::set_var("BSV_RUNTIME_DIR", runtime);
    std::env::set_var("BSV_ETC_DIR", etc);
}

async fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().expect("tmp");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let etc = tmp.path().join("etc");
    let cwd = tmp.path().join("work");
    ensure_home(&home).expect("home");
    ensure_runtime(&runtime).expect("runtime");
    std::fs::create_dir_all(&etc).expect("etc");
    std::fs::create_dir_all(&cwd).expect("cwd");
    set_env(&home, &runtime, &etc);
    let (client, guard) = ensure_daemon().await.expect("daemon");
    client
        .call("Init", json!({ "passphrase": "test-pass" }))
        .await
        .expect("init");
    ensure_unlocked(&client, "test-pass").await.expect("unlock");
    client
        .call(
            "Import",
            json!({ "items": [{ "name": "gh", "kind": "github", "value": "ghp_realSlice2TestToken000001" }] }),
        )
        .await
        .expect("import");
    Fixture {
        _tmp: tmp,
        home,
        runtime,
        etc,
        cwd,
        client,
        guard,
    }
}

fn gen_key(seed_byte: u8) -> ([u8; 32], String, String) {
    let seed = [seed_byte; 32];
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    (
        seed,
        approver::key_id_for_pubkey(&vk),
        hex::encode(vk.to_bytes()),
    )
}

fn approval_required(err: BsvError) -> Value {
    match err {
        BsvError::ApprovalRequired(body) => {
            assert!(
                body["encoded"]
                    .as_str()
                    .is_some_and(|encoded| encoded.starts_with("bsvc1.")),
                "daemon challenge must include encoded: {body}"
            );
            assert!(
                body["challenge_id"].as_str().is_some(),
                "daemon challenge must include challenge_id: {body}"
            );
            *body
        }
        other => panic!("expected APPROVAL_REQUIRED, got {other}"),
    }
}

async fn require_approval(client: &Client, op: &str, body: Value) -> Value {
    let err = client
        .call(op, body)
        .await
        .expect_err("paired approver must require a signature");
    approval_required(err)
}

fn sign_challenge(resp: &Value, key_id: &str, seed: &[u8; 32]) -> Value {
    let challenge: PendingChallenge =
        serde_json::from_value(resp.clone()).expect("daemon-issued PendingChallenge");
    let sig = approver::sign_approval(&challenge.payload_for_key(key_id), seed).expect("sign");
    json!({
        "challenge_id": challenge.challenge_nonce,
        "key_id": key_id,
        "signature": sig
    })
}

async fn call_signed(
    client: &Client,
    op: &str,
    mut body: Value,
    key_id: &str,
    seed: &[u8; 32],
) -> Value {
    let challenge = require_approval(client, op, body.clone()).await;
    body["approval"] = sign_challenge(&challenge, key_id, seed);
    client
        .call(op, body)
        .await
        .unwrap_or_else(|err| panic!("{op} with signed approval failed: {err}"))
}

fn generate_ssh_key(dir: &Path) -> String {
    let key = dir.join("id_ed25519");
    let child = bsv_sandbox::spawn_host(&[
        "ssh-keygen",
        "-t",
        "ed25519",
        "-f",
        key.to_str().unwrap(),
        "-N",
        "",
        "-q",
    ])
    .expect("ssh-keygen");
    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success());
    std::fs::read_to_string(&key).expect("read key")
}

#[tokio::test]
async fn enrollment_bootstrap_second_device_removal_and_readonly_config() {
    let _lock = TEST_LOCK.lock().await;
    let mut fx = fixture().await;
    let (seed1, key_id1, pub1) = gen_key(11);
    let (_seed2, key_id2, pub2) = gen_key(22);
    let (_seed_ro, key_id_ro, pub_ro) = gen_key(33);

    // 1. First device fails without vault_passphrase or with wrong vault_passphrase
    assert!(fx
        .client
        .call("ApproverPair", json!({ "label": "phone1", "pubkey": pub1 }))
        .await
        .is_err());
    assert!(fx
        .client
        .call(
            "ApproverPair",
            json!({
                "label": "phone1",
                "pubkey": pub1,
                "vault_passphrase": "wrong-pass"
            }),
        )
        .await
        .is_err());

    // 2. First device succeeds with current vault_passphrase
    let paired1 = fx
        .client
        .call(
            "ApproverPair",
            json!({
                "label": "phone1",
                "pubkey": pub1,
                "vault_passphrase": "test-pass"
            }),
        )
        .await
        .expect("pair first");
    assert_eq!(paired1["key_id"], key_id1);

    // 3. Second device fails with only vault_passphrase (requires existing approver signature)
    let pair2_required = require_approval(
        &fx.client,
        "ApproverPair",
        json!({
            "label": "phone2",
            "pubkey": pub2,
            "vault_passphrase": "test-pass"
        }),
    )
    .await;
    assert_eq!(pair2_required["scope"]["action"], "approver_pair");
    assert_eq!(
        pair2_required["scope"]["payload_sha256"],
        approver::sha256_hex(pub2.as_bytes())
    );

    // 4. Second device succeeds with the daemon-issued challenge signed by phone1
    let approval2 = sign_challenge(&pair2_required, &key_id1, &seed1);
    let paired2 = fx
        .client
        .call(
            "ApproverPair",
            json!({
                "label": "phone2",
                "pubkey": pub2,
                "approval": approval2
            }),
        )
        .await
        .expect("pair second");
    assert_eq!(paired2["key_id"], key_id2);

    // 5. Removal fails without signature, succeeds with signature
    let rm_required =
        require_approval(&fx.client, "ApproverRemove", json!({ "key_id": key_id2 })).await;
    assert_eq!(rm_required["scope"]["action"], "approver_remove");
    assert_eq!(rm_required["scope"]["path_or_ref"], key_id2);
    fx.client
        .call(
            "ApproverRemove",
            json!({
                "key_id": key_id2,
                "approval": sign_challenge(&rm_required, &key_id1, &seed1)
            }),
        )
        .await
        .expect("remove second");

    // 6. Read-only /etc/.../approvers.toml loads and cannot be removed via IPC
    let ro_path = fx.etc.join("approvers.toml");
    std::fs::write(
        &ro_path,
        format!("[[approver]]\nlabel = \"corp-ro\"\npubkey_hex = \"{pub_ro}\"\n"),
    )
    .expect("write approvers.toml");
    let listed = fx
        .client
        .call("ApproverList", json!({}))
        .await
        .expect("list");
    let arr = listed["approvers"].as_array().expect("arr");
    assert!(arr
        .iter()
        .any(|a| a["key_id"] == key_id_ro && a["readonly"] == true));
    let rm_ro =
        require_approval(&fx.client, "ApproverRemove", json!({ "key_id": key_id_ro })).await;
    assert!(fx
        .client
        .call(
            "ApproverRemove",
            json!({
                "key_id": key_id_ro,
                "approval": sign_challenge(&rm_ro, &key_id1, &seed1)
            }),
        )
        .await
        .is_err());

    fx.guard.kill();
}

#[tokio::test]
async fn paired_device_gates_vault_export_restore_import_rm_and_ssh_session() {
    let _lock = TEST_LOCK.lock().await;
    let mut fx = fixture().await;
    let (seed, key_id, pub_hex) = gen_key(44);
    let ssh_key_text = generate_ssh_key(&fx.cwd);

    // Pair device
    fx.client
        .call(
            "ApproverPair",
            json!({
                "label": "signer",
                "pubkey": pub_hex,
                "vault_passphrase": "test-pass"
            }),
        )
        .await
        .expect("pair");

    // Without paired approval, all high-impact ops must fail closed
    let export_denied = require_approval(
        &fx.client,
        "VaultExport",
        json!({ "vault_passphrase": "test-pass", "export_passphrase": EXPORT_PASS }),
    )
    .await;
    assert_eq!(export_denied["scope"]["action"], "vault_export");
    let import_denied = require_approval(
        &fx.client,
        "Import",
        json!({ "items": [{ "name": "openai", "kind": "openai", "value": "sk-test1234567890" }] }),
    )
    .await;
    assert_eq!(import_denied["scope"]["action"], "import");
    let rm_denied = require_approval(
        &fx.client,
        "Rm",
        json!({ "name": "gh", "vault_passphrase": "test-pass" }),
    )
    .await;
    assert_eq!(rm_denied["scope"]["action"], "rm");

    // Once an approver is paired, ordinary GitHub sessions also need approval.
    let github_run = json!({
        "profile": "github",
        "cwd": fx.cwd,
        "argv0": "true",
        "argv": ["true"],
        "timeout_s": 10
    });
    let github_denied = require_approval(&fx.client, "RunStart", github_run.clone()).await;
    assert_eq!(github_denied["scope"]["action"], "run_session");
    let github_started = {
        let mut body = github_run;
        body["approval"] = sign_challenge(&github_denied, &key_id, &seed);
        fx.client
            .call("RunStart", body)
            .await
            .expect("github run with approval")
    };
    fx.client
        .call(
            "RunEnd",
            json!({ "session_id": github_started["session_id"] }),
        )
        .await
        .expect("end github");

    // Drill stays exempt because it holds only a decoy.
    fx.client
        .call("DrillStart", json!({}))
        .await
        .expect("drill start");
    let drill_started = fx
        .client
        .call(
            "RunStart",
            json!({
                "profile": "drill",
                "cwd": fx.cwd,
                "argv0": "true",
                "timeout_s": 10
            }),
        )
        .await
        .expect("drill run needs no approval");
    fx.client
        .call(
            "RunEnd",
            json!({ "session_id": drill_started["session_id"] }),
        )
        .await
        .expect("end drill");

    // 1. VaultExport succeeds with current vault_passphrase + signed approval (via ApprovalSubmit grant!)
    let ch_exp = require_approval(
        &fx.client,
        "VaultExport",
        json!({
            "vault_passphrase": "test-pass",
            "export_passphrase": EXPORT_PASS
        }),
    )
    .await;
    let sub_exp = sign_challenge(&ch_exp, &key_id, &seed);
    let submitted = fx
        .client
        .call("ApprovalSubmit", sub_exp)
        .await
        .expect("submit");
    let grant_id = submitted["grant_id"].as_str().expect("grant_id");
    let backup = fx
        .client
        .call(
            "VaultExport",
            json!({
                "vault_passphrase": "test-pass",
                "export_passphrase": EXPORT_PASS,
                "approval_grant": grant_id
            }),
        )
        .await
        .expect("vault export");

    // 2. VaultRestore fails without approval, succeeds with signed approval
    let restore_body = json!({
        "vault_passphrase": "test-pass",
        "export_passphrase": EXPORT_PASS,
        "overwrite": true,
        "backup": backup.clone()
    });
    let ch_res = require_approval(&fx.client, "VaultRestore", restore_body.clone()).await;
    assert_eq!(ch_res["scope"]["action"], "vault_restore");
    let mut restore_ok = restore_body;
    restore_ok["approval"] = sign_challenge(&ch_res, &key_id, &seed);
    fx.client
        .call("VaultRestore", restore_ok)
        .await
        .expect("vault restore");

    // 3. Import succeeds with signed approval
    call_signed(
        &fx.client,
        "Import",
        json!({
            "items": [{ "name": "openai", "kind": "openai", "value": "sk-test1234567890" }]
        }),
        &key_id,
        &seed,
    )
    .await;

    // 4. ImportSsh with allowed_hosts + RunStart ssh session require paired approval
    call_signed(
        &fx.client,
        "ImportSsh",
        json!({
            "name": "laptop",
            "key": ssh_key_text,
            "allowed_hosts": ["github.com:22"],
            "vault_passphrase": "test-pass"
        }),
        &key_id,
        &seed,
    )
    .await;

    let ssh_run = json!({
        "profile": "ssh",
        "allow_ssh_host": ["github.com:22"],
        "ssh_key": "laptop",
        "cwd": fx.cwd,
        "argv0": "true",
        "argv": ["true"],
        "timeout_s": 10
    });
    let ssh_denied = require_approval(&fx.client, "RunStart", ssh_run.clone()).await;
    assert_eq!(ssh_denied["scope"]["action"], "run_session");
    let mut ssh_ok = ssh_run;
    ssh_ok["approval"] = sign_challenge(&ssh_denied, &key_id, &seed);
    let started = fx
        .client
        .call("RunStart", ssh_ok)
        .await
        .expect("ssh run start");
    fx.client
        .call("RunEnd", json!({ "session_id": started["session_id"] }))
        .await
        .expect("end");

    // 5. Rm succeeds with vault_passphrase + signed approval
    call_signed(
        &fx.client,
        "Rm",
        json!({
            "name": "openai",
            "vault_passphrase": "test-pass"
        }),
        &key_id,
        &seed,
    )
    .await;

    fx.guard.kill();
}

#[tokio::test]
async fn adversarial_replay_expiry_tamper_and_daemon_restart_invalidate_challenges() {
    let _lock = TEST_LOCK.lock().await;
    let mut fx = fixture().await;
    let (seed, key_id, pub_hex) = gen_key(55);
    let (wrong_seed, wrong_key_id, _) = gen_key(66);

    fx.client
        .call(
            "ApproverPair",
            json!({
                "label": "signer",
                "pubkey": pub_hex,
                "vault_passphrase": "test-pass"
            }),
        )
        .await
        .expect("pair");

    let export_body = json!({
        "vault_passphrase": "test-pass",
        "export_passphrase": EXPORT_PASS
    });

    // 1. Replay after PASS fails
    let ch1 = require_approval(&fx.client, "VaultExport", export_body.clone()).await;
    let sub1 = sign_challenge(&ch1, &key_id, &seed);
    let mut first = export_body.clone();
    first["approval"] = sub1.clone();
    fx.client
        .call("VaultExport", first)
        .await
        .expect("first use ok");
    let mut replay = export_body.clone();
    replay["approval"] = sub1;
    let replay_err = fx
        .client
        .call("VaultExport", replay)
        .await
        .expect_err("replay after pass must fail");
    assert!(
        replay_err.to_string().contains("DENIED_POLICY"),
        "{replay_err}"
    );

    // 2. Replay after FAIL (wrong key_id / bad sig) also burns the nonce
    let ch2 = require_approval(&fx.client, "VaultExport", export_body.clone()).await;
    let bad_sub2 = sign_challenge(&ch2, &wrong_key_id, &wrong_seed);
    let mut wrong = export_body.clone();
    wrong["approval"] = bad_sub2;
    let err_wrong_key = fx
        .client
        .call("VaultExport", wrong)
        .await
        .expect_err("wrong key must fail");
    assert!(err_wrong_key.to_string().contains("DENIED_POLICY"));
    let good_sub2 = sign_challenge(&ch2, &key_id, &seed);
    let mut burned = export_body.clone();
    burned["approval"] = good_sub2;
    let err_burned = fx
        .client
        .call("VaultExport", burned)
        .await
        .expect_err("nonce must be burned after failed attempt");
    assert!(err_burned.to_string().contains("DENIED_POLICY"));

    // 3. Modified field (vault_id / host / action / requester_uid) in signed payload fails
    let ch3 = require_approval(&fx.client, "VaultExport", export_body.clone()).await;
    let mut tampered_ch3 = ch3.clone();
    tampered_ch3["vault_id"] = json!("00000000000000000000000000000000");
    let tampered_sub = sign_challenge(&tampered_ch3, &key_id, &seed);
    let mut tampered = export_body.clone();
    tampered["approval"] = tampered_sub;
    assert!(fx.client.call("VaultExport", tampered).await.is_err());

    // 4. Expired challenge fails. Re-issue the daemon's exact scope with a 1s TTL.
    let ch_live = require_approval(&fx.client, "VaultExport", export_body.clone()).await;
    let scope = &ch_live["scope"];
    let ch_exp = fx
        .client
        .call(
            "ApprovalChallenge",
            json!({
                "action": scope["action"],
                "host": scope["host"],
                "repo": scope["repo"],
                "branch": scope["branch"],
                "method": scope["method"],
                "path_or_ref": scope["path_or_ref"],
                "payload_sha256": scope["payload_sha256"],
                "ttl_s": 1
            }),
        )
        .await
        .expect("ch_exp");
    let sub_exp = sign_challenge(&ch_exp, &key_id, &seed);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let mut expired = export_body.clone();
    expired["approval"] = sub_exp;
    let expired_err = fx
        .client
        .call("VaultExport", expired)
        .await
        .expect_err("expired challenge must fail");
    assert!(expired_err.to_string().contains("DENIED_POLICY"));

    // 5. Daemon restart invalidates previously issued unconsumed challenges
    let ch_restart = require_approval(&fx.client, "VaultExport", export_body.clone()).await;
    let sub_restart = sign_challenge(&ch_restart, &key_id, &seed);
    fx.guard.kill();

    set_env(&fx.home, &fx.runtime, &fx.etc);
    let _ = std::fs::remove_file(daemon_sock_path().expect("sock"));
    let (client2, mut guard2) = ensure_daemon().await.expect("restarted daemon");
    ensure_unlocked(&client2, "test-pass")
        .await
        .expect("re-unlock");
    let mut restart = export_body;
    restart["approval"] = sub_restart;
    let restart_err = client2
        .call("VaultExport", restart)
        .await
        .expect_err("challenge issued before daemon restart must be invalid");
    assert!(restart_err.to_string().contains("DENIED_POLICY"));
    guard2.kill();
}

#[tokio::test]
async fn passphrase_gates_on_rm_overwrites_and_ssh_key_allowed_hosts_enforced() {
    let _lock = TEST_LOCK.lock().await;
    let mut fx = fixture().await;
    let ssh_key_text = generate_ssh_key(&fx.cwd);

    // 1. Rm without vault_passphrase or with wrong passphrase must fail
    assert!(fx.client.call("Rm", json!({ "name": "gh" })).await.is_err());
    assert!(fx
        .client
        .call(
            "Rm",
            json!({ "name": "gh", "vault_passphrase": "wrong-pass" }),
        )
        .await
        .is_err());

    // 2. Overwriting existing secret via Import requires vault_passphrase
    assert!(fx
        .client
        .call(
            "Import",
            json!({ "items": [{ "name": "gh", "kind": "github", "value": "ghp_overwrittenToken000001" }] }),
        )
        .await
        .is_err());
    fx.client
        .call(
            "Import",
            json!({
                "items": [{ "name": "gh", "kind": "github", "value": "ghp_overwrittenToken000001" }],
                "vault_passphrase": "test-pass"
            }),
        )
        .await
        .expect("overwrite with vault_passphrase succeeds");

    // 3. ImportSsh with allowed_hosts requires vault_passphrase
    assert!(fx
        .client
        .call(
            "ImportSsh",
            json!({
                "name": "scoped",
                "key": ssh_key_text,
                "allowed_hosts": ["github.com:22"]
            }),
        )
        .await
        .is_err());
    fx.client
        .call(
            "ImportSsh",
            json!({
                "name": "scoped",
                "key": ssh_key_text,
                "allowed_hosts": ["github.com:22"],
                "vault_passphrase": "test-pass"
            }),
        )
        .await
        .expect("import ssh with vault_passphrase succeeds");

    // 4. Per-key allowed_hosts is enforced at RunStart (Finding #4)
    let err = fx
        .client
        .call(
            "RunStart",
            json!({
                "profile": "ssh",
                "allow_ssh_host": ["example.com:22"],
                "ssh_key": "scoped",
                "cwd": fx.cwd,
                "argv0": "true",
                "timeout_s": 10
            }),
        )
        .await
        .expect_err("disallowed host for scoped SSH key must fail closed");
    assert!(err.to_string().contains("DENIED_POLICY"), "{err}");

    // 5. Overwriting existing SSH key (even with empty allowed_hosts) requires vault_passphrase
    assert!(fx
        .client
        .call(
            "ImportSsh",
            json!({
                "name": "scoped",
                "key": ssh_key_text,
                "allowed_hosts": []
            }),
        )
        .await
        .is_err());

    fx.guard.kill();
}

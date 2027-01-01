use std::path::PathBuf;

use bsv_core::approver::ApproverRecord;
use bsv_core::ci_guard::{CiRuntime, JobLease};
use bsv_core::ci_guard::{ProofPayload, RepoState};
use ed25519_dalek::SigningKey;

fn bsv_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bsv"))
}

fn run_cli(args: &[&str]) -> std::process::Output {
    let child = bsv_sandbox::spawn_cli(&bsv_bin(), args).expect("spawn bsv");
    child.wait_with_output().expect("wait bsv")
}

#[test]
fn verify_proof_reports_distinct_failures_for_valid_and_tampered_receipts() {
    let temp = tempfile::tempdir().expect("temp");
    let signing = SigningKey::from_bytes(&[42u8; 32]);
    let pubkey = hex::encode(signing.verifying_key().to_bytes());
    let payload = ProofPayload {
        domain: "bsv-ci-proof-v1".into(),
        schema_version: 1,
        receipt_id: "receipt-test".into(),
        policy_version: "policy-1".into(),
        lease_id: "lease-test".into(),
        lease_sha256: "11".repeat(32),
        approval_key_fingerprint: "22".repeat(32),
        approval_sha256: "33".repeat(32),
        repo: "example/repo".into(),
        branch: "refs/heads/main".into(),
        job_id: "job-test".into(),
        command_sha256: "44".repeat(32),
        agent_config_sha256: "55".repeat(32),
        repo_state_before: RepoState {
            commit: "66".repeat(20),
            tree: "77".repeat(20),
        },
        repo_state_after: RepoState {
            commit: "88".repeat(20),
            tree: "99".repeat(20),
        },
        decisions: Vec::new(),
        credentials: Vec::new(),
        touched_hosts: vec!["api.example.test".into()],
        touched_methods_paths: vec!["POST /v1/chat".into()],
        changed_files: vec!["src/main.rs".into()],
        workflow_violation: false,
        requests_consumed: 1,
        usd_cents_consumed: 1,
        tripwire: false,
        revocation_reason: None,
        child_exit_code: 0,
        kill_latency_us: None,
        kill_latency_ms: None,
        started_at: 10,
        ended_at: 20,
        audit_seq: 1,
        audit_hash: "aa".repeat(32),
    };
    let envelope = bsv_core::ci_guard::sign_proof(payload, &signing).expect("sign");
    let proof_path = temp.path().join("run.bsvproof");
    let raw = serde_json::to_string_pretty(&envelope).expect("json");
    std::fs::write(&proof_path, &raw).expect("write");
    let proof = proof_path.to_str().expect("path");
    let valid = run_cli(&[
        "ci",
        "verify-proof",
        proof,
        "--pubkey",
        &pubkey,
        "--expect-repo",
        "example/repo",
        "--expect-policy",
        "policy-1",
        "--expect-command-sha256",
        &"44".repeat(32),
        "--expect-lease-sha256",
        &"11".repeat(32),
    ]);
    assert!(
        valid.status.success(),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    assert!(String::from_utf8_lossy(&valid.stdout).contains("proof=valid"));

    let tampered = raw.replacen("receipt-test", "receipt-evil", 1);
    std::fs::write(&proof_path, tampered).expect("tamper");
    let output = run_cli(&["ci", "verify-proof", proof, "--pubkey", &pubkey]);
    assert_eq!(output.status.code(), Some(24));

    let extra =
        serde_json::to_string(&envelope)
            .expect("json")
            .replacen('{', r#"{"unknown":true,"#, 1);
    std::fs::write(&proof_path, extra).expect("extra");
    let output = run_cli(&["ci", "verify-proof", proof, "--pubkey", &pubkey]);
    assert_eq!(output.status.code(), Some(21));

    std::fs::write(&proof_path, raw).expect("restore");
    let output = run_cli(&[
        "ci",
        "verify-proof",
        proof,
        "--pubkey",
        &pubkey,
        "--expect-repo",
        "other/repo",
    ]);
    assert_eq!(output.status.code(), Some(25));
}

#[test]
fn external_signer_binds_the_complete_lease() {
    let temp = tempfile::tempdir().expect("temp");
    let seed = [17u8; 32];
    let key_path = temp.path().join("approver.seed");
    std::fs::write(&key_path, seed).expect("key");
    let lease_path = temp.path().join("lease.json");
    let out_path = temp.path().join("signed-lease.json");
    let command = vec!["python3".into(), "-c".into(), "print('ok')".into()];
    let lease = JobLease {
        schema_version: 1,
        policy_version: "policy-1".into(),
        lease_id: "lease-1".into(),
        repo: "example/repo".into(),
        branch: "refs/heads/main".into(),
        job_id: "job-1".into(),
        command_sha256: bsv_core::ci_guard::command_sha256(&command).expect("command"),
        agent_config_path: "agent.json".into(),
        agent_config_sha256: "22".repeat(32),
        allowed_hosts: vec!["api.example.test".into()],
        allowed_methods_paths: vec![bsv_core::ci_guard::MethodPathRule {
            host: "api.example.test".into(),
            method: "POST".into(),
            path: "/v1/chat".into(),
        }],
        workflow_write_deny: true,
        cross_repo_deny: true,
        additional_immutable_paths: Vec::new(),
        max_duration_secs: 60,
        max_requests: 10,
        max_usd_cents: 100,
        expires_at: bsv_core::ci_guard::now_ts() + 300,
        approval: bsv_core::ci_guard::LeaseApproval {
            key_id: "00".repeat(32),
            signature_ed25519: "00".repeat(64),
        },
    };
    std::fs::write(
        &lease_path,
        serde_json::to_vec_pretty(&lease).expect("lease"),
    )
    .expect("write");
    let output = run_cli(&[
        "ci",
        "sign-lease",
        "--lease",
        lease_path.to_str().expect("lease path"),
        "--key-file",
        key_path.to_str().expect("key path"),
        "--out",
        out_path.to_str().expect("out path"),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let signed = JobLease::parse(&std::fs::read_to_string(&out_path).expect("signed lease"))
        .expect("parse signed");
    let pubkey = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    signed
        .verify_approval(&[ApproverRecord {
            key_id: pubkey.clone(),
            label: "test".into(),
            pubkey_hex: pubkey,
            created_at: 1,
            readonly: false,
        }])
        .expect("external approval");
    let runtime = CiRuntime::new(signed.clone()).expect("runtime");
    assert_eq!(runtime.lease.lease_id, signed.lease_id);
}

#[test]
fn init_policy_generates_strict_unsigned_preset() {
    let temp = tempfile::tempdir().expect("temp");
    let out = temp.path().join("lease.json");
    bsv::ci::init_policy(bsv::ci::CiPolicyOptions {
        preset: bsv::ci::CiPolicyPreset::AgentStrictHooks,
        out: out.to_str().expect("path").to_string(),
        repo: "example/repo".into(),
        branch: "refs/heads/main".into(),
        job_id: "job-1".into(),
        approval_key_id: "1234567890abcdef".into(),
        agent_config: "Cargo.toml".into(),
        max_duration_secs: 300,
        max_requests: 25,
        max_usd_cents: 50,
        argv: vec!["python3".into(), "agent.py".into()],
    })
    .expect("init");
    let lease = JobLease::parse(&std::fs::read_to_string(out).expect("lease")).expect("parse");
    assert_eq!(
        lease.allowed_hosts,
        vec![
            "api.github.com",
            "github.com",
            "api.openai.com",
            "api.anthropic.com"
        ]
    );
    assert!(lease
        .additional_immutable_paths
        .contains(&"CLAUDE.md".to_string()));
}

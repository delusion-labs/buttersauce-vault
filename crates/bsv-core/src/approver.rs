use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto;
use crate::error::{BsvError, Result};
use crate::license::parse_pubkey_hex;
use crate::paths::{approvers_config_path, approvers_db_path, restrict_file};

pub const APPROVAL_DOMAIN_PREFIX: &[u8] = b"bsv-approval-v1\n";
pub const MAX_PENDING_CHALLENGES: usize = 128;
pub const MAX_CHALLENGE_TTL_S: u64 = 60;
pub const DEFAULT_CHALLENGE_TTL_S: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApproverRecord {
    pub key_id: String,
    pub label: String,
    pub pubkey_hex: String,
    pub created_at: i64,
    pub readonly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ApprovalScope {
    pub action: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path_or_ref: String,
    #[serde(default)]
    pub payload_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// Canonical approval payload. Fields are declared in strict alphabetical order
/// so `serde_json::to_string` produces deterministic sorted-key UTF-8 JSON with
/// no insignificant whitespace.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalPayload {
    pub action: String,
    pub branch: String,
    pub challenge_nonce: String,
    pub expires_at: i64,
    pub host: String,
    pub issued_at: i64,
    pub key_id: String,
    pub method: String,
    pub path_or_ref: String,
    pub payload_sha256: String,
    pub repo: String,
    pub requester_uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub vault_id: String,
    pub version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingChallenge {
    pub vault_id: String,
    pub challenge_nonce: String,
    pub requester_uid: u32,
    pub scope: ApprovalScope,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl PendingChallenge {
    pub fn payload_for_key(&self, key_id: &str) -> ApprovalPayload {
        ApprovalPayload {
            action: self.scope.action.clone(),
            branch: self.scope.branch.clone(),
            challenge_nonce: self.challenge_nonce.clone(),
            expires_at: self.expires_at,
            host: self.scope.host.clone(),
            issued_at: self.issued_at,
            key_id: key_id.to_string(),
            method: self.scope.method.clone(),
            path_or_ref: self.scope.path_or_ref.clone(),
            payload_sha256: self.scope.payload_sha256.clone(),
            repo: self.scope.repo.clone(),
            requester_uid: self.requester_uid,
            session_id: self.scope.session_id.clone(),
            vault_id: self.vault_id.clone(),
            version: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalSubmission {
    pub challenge_id: String,
    pub key_id: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
struct VerifiedGrant {
    vault_id: String,
    requester_uid: u32,
    scope: ApprovalScope,
    expires_at: i64,
    approver: ApproverRecord,
}

#[derive(Default)]
pub struct ChallengeStore {
    pending: HashMap<String, PendingChallenge>,
    grants: HashMap<String, VerifiedGrant>,
}

impl ChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop every pending challenge and unused grant.
    pub fn clear(&mut self) {
        self.pending.clear();
        self.grants.clear();
    }

    pub fn sweep_expired(&mut self, now: i64) {
        self.pending.retain(|_, ch| ch.expires_at >= now);
        self.grants.retain(|_, g| g.expires_at >= now);
    }

    pub fn issue(
        &mut self,
        vault_id: String,
        requester_uid: u32,
        scope: ApprovalScope,
        ttl_s: u64,
    ) -> Result<PendingChallenge> {
        self.issue_at(vault_id, requester_uid, scope, ttl_s, now_ts())
    }

    pub fn issue_at(
        &mut self,
        vault_id: String,
        requester_uid: u32,
        scope: ApprovalScope,
        ttl_s: u64,
        issued_at: i64,
    ) -> Result<PendingChallenge> {
        if scope.action.trim().is_empty() {
            return Err(BsvError::msg("DENIED_POLICY: approval action is required"));
        }
        if ttl_s == 0 || ttl_s > MAX_CHALLENGE_TTL_S {
            return Err(BsvError::msg(format!(
                "DENIED_POLICY: challenge ttl must be between 1 and {MAX_CHALLENGE_TTL_S} seconds"
            )));
        }
        self.sweep_expired(issued_at);
        if serde_json::to_vec(&scope)?.len() > 16 * 1024 {
            return Err(BsvError::msg(
                "DENIED_POLICY: approval request is too large",
            ));
        }
        if self.pending.len() >= MAX_PENDING_CHALLENGES {
            return Err(BsvError::msg("DENIED_POLICY: too many pending challenges"));
        }
        let challenge_nonce = hex::encode(crypto::random_bytes::<16>());
        let challenge = PendingChallenge {
            vault_id,
            challenge_nonce: challenge_nonce.clone(),
            requester_uid,
            scope,
            issued_at,
            expires_at: issued_at + ttl_s as i64,
        };
        self.pending.insert(challenge_nonce, challenge.clone());
        Ok(challenge)
    }

    pub fn get(&self, challenge_id: &str) -> Option<&PendingChallenge> {
        self.pending.get(challenge_id)
    }

    pub fn remove(&mut self, challenge_id: &str) -> Option<PendingChallenge> {
        self.pending.remove(challenge_id)
    }

    /// Verify an Ed25519 approval submission strictly against the daemon's stored
    /// pending challenge. Always removes the challenge on the first attempt (pass or fail)
    /// so nonces are strictly single-use.
    pub fn verify_and_consume(
        &mut self,
        home: &Path,
        submission: &ApprovalSubmission,
        expected_vault_id: &str,
        expected_uid: u32,
        expected_scope: &ApprovalScope,
    ) -> Result<ApproverRecord> {
        self.verify_and_consume_at(
            home,
            submission,
            expected_vault_id,
            expected_uid,
            expected_scope,
            now_ts(),
        )
    }

    pub fn verify_and_consume_at(
        &mut self,
        home: &Path,
        submission: &ApprovalSubmission,
        expected_vault_id: &str,
        expected_uid: u32,
        expected_scope: &ApprovalScope,
        now: i64,
    ) -> Result<ApproverRecord> {
        self.sweep_expired(now);
        // Single-use: remove immediately before validating so failed attempts also burn the nonce.
        let challenge = self
            .pending
            .remove(&submission.challenge_id)
            .ok_or_else(|| {
                BsvError::msg("DENIED_POLICY: approval challenge is missing or expired")
            })?;
        if now > challenge.expires_at {
            return Err(BsvError::msg(
                "DENIED_POLICY: approval challenge has expired",
            ));
        }
        if challenge.vault_id != expected_vault_id {
            return Err(BsvError::msg("DENIED_POLICY: approval vault_id mismatch"));
        }
        if challenge.requester_uid != expected_uid {
            return Err(BsvError::msg(
                "DENIED_POLICY: approval requester_uid mismatch",
            ));
        }
        if &challenge.scope != expected_scope {
            return Err(BsvError::msg("DENIED_POLICY: approval scope mismatch"));
        }
        verify_challenge_signature(home, &challenge, &submission.key_id, &submission.signature)
    }

    /// Verify and consume a pending challenge via `ApprovalSubmit`, returning a
    /// single-use `grant_id` valid until the challenge's original expiry.
    pub fn submit_for_grant(
        &mut self,
        home: &Path,
        submission: &ApprovalSubmission,
        expected_vault_id: &str,
        expected_uid: u32,
    ) -> Result<(String, ApproverRecord, PendingChallenge)> {
        let now = now_ts();
        self.sweep_expired(now);
        let challenge = self
            .pending
            .remove(&submission.challenge_id)
            .ok_or_else(|| {
                BsvError::msg("DENIED_POLICY: approval challenge is missing or expired")
            })?;
        if now > challenge.expires_at {
            return Err(BsvError::msg(
                "DENIED_POLICY: approval challenge has expired",
            ));
        }
        if challenge.vault_id != expected_vault_id {
            return Err(BsvError::msg("DENIED_POLICY: approval vault_id mismatch"));
        }
        if challenge.requester_uid != expected_uid {
            return Err(BsvError::msg(
                "DENIED_POLICY: approval requester_uid mismatch",
            ));
        }
        let approver = verify_challenge_signature(
            home,
            &challenge,
            &submission.key_id,
            &submission.signature,
        )?;
        let grant_id = hex::encode(crypto::random_bytes::<16>());
        self.grants.insert(
            grant_id.clone(),
            VerifiedGrant {
                vault_id: challenge.vault_id.clone(),
                requester_uid: challenge.requester_uid,
                scope: challenge.scope.clone(),
                expires_at: challenge.expires_at,
                approver: approver.clone(),
            },
        );
        Ok((grant_id, approver, challenge))
    }

    pub fn consume_grant(
        &mut self,
        grant_id: &str,
        expected_vault_id: &str,
        expected_uid: u32,
        expected_scope: &ApprovalScope,
    ) -> Result<ApproverRecord> {
        let now = now_ts();
        self.sweep_expired(now);
        let grant = self
            .grants
            .remove(grant_id)
            .ok_or_else(|| BsvError::msg("DENIED_POLICY: approval grant is missing or expired"))?;
        if now > grant.expires_at {
            return Err(BsvError::msg("DENIED_POLICY: approval grant has expired"));
        }
        if grant.vault_id != expected_vault_id
            || grant.requester_uid != expected_uid
            || &grant.scope != expected_scope
        {
            return Err(BsvError::msg(
                "DENIED_POLICY: approval grant scope mismatch",
            ));
        }
        Ok(grant.approver)
    }
}

fn verify_challenge_signature(
    home: &Path,
    challenge: &PendingChallenge,
    key_id: &str,
    signature_hex: &str,
) -> Result<ApproverRecord> {
    let approvers = load_approvers(home)?;
    let approver = approvers
        .into_iter()
        .find(|item| item.key_id == key_id)
        .ok_or_else(|| BsvError::msg("DENIED_POLICY: unknown approver key_id"))?;
    let verifying = parse_pubkey_hex(&approver.pubkey_hex)
        .map_err(|_| BsvError::msg("DENIED_POLICY: invalid stored approver pubkey"))?;
    let sig_bytes = hex::decode(signature_hex.trim())
        .map_err(|_| BsvError::msg("DENIED_POLICY: approval signature is not valid hex"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| BsvError::msg("DENIED_POLICY: approval signature has the wrong length"))?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = challenge.payload_for_key(&approver.key_id);
    let msg = canonical_signing_bytes(&payload)?;
    verifying
        .verify(&msg, &sig)
        .map_err(|_| BsvError::msg("DENIED_POLICY: approval signature verification failed"))?;
    Ok(approver)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn key_id_for_pubkey(key: &VerifyingKey) -> String {
    let digest = Sha256::digest(key.to_bytes());
    hex::encode(&digest[..8])
}

pub fn canonical_json(payload: &ApprovalPayload) -> Result<String> {
    Ok(serde_json::to_string(payload)?)
}

pub fn canonical_signing_bytes(payload: &ApprovalPayload) -> Result<Vec<u8>> {
    let json = canonical_json(payload)?;
    let mut out = Vec::with_capacity(APPROVAL_DOMAIN_PREFIX.len() + json.len());
    out.extend_from_slice(APPROVAL_DOMAIN_PREFIX);
    out.extend_from_slice(json.as_bytes());
    Ok(out)
}

pub fn signing_hash_hex(payload: &ApprovalPayload) -> Result<String> {
    Ok(sha256_hex(&canonical_signing_bytes(payload)?))
}

pub fn sign_approval(payload: &ApprovalPayload, seed: &[u8; 32]) -> Result<String> {
    let signing = SigningKey::from_bytes(seed);
    let msg = canonical_signing_bytes(payload)?;
    let sig = signing.sign(&msg);
    Ok(hex::encode(sig.to_bytes()))
}

#[derive(Debug, Deserialize)]
struct ApproversFile {
    #[serde(default)]
    approver: Vec<ApproverFileEntry>,
}

#[derive(Debug, Deserialize)]
struct ApproverFileEntry {
    label: String,
    pubkey_hex: String,
}

fn open_approvers_db(home: &Path) -> Result<Connection> {
    let path = approvers_db_path(home);
    let conn = Connection::open(&path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS approvers (
            key_id TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            pubkey_hex TEXT NOT NULL UNIQUE,
            created_at INTEGER NOT NULL
         );",
    )?;
    restrict_file(&path)?;
    Ok(conn)
}

pub fn load_approvers(home: &Path) -> Result<Vec<ApproverRecord>> {
    let mut out = Vec::new();
    let db_path = approvers_db_path(home);
    if db_path.exists() {
        let conn = open_approvers_db(home)?;
        let mut stmt = conn.prepare(
            "SELECT key_id, label, pubkey_hex, created_at FROM approvers ORDER BY created_at ASC, key_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ApproverRecord {
                key_id: row.get(0)?,
                label: row.get(1)?,
                pubkey_hex: row.get(2)?,
                created_at: row.get(3)?,
                readonly: false,
            })
        })?;
        for row in rows {
            out.push(row?);
        }
    }
    let cfg_path = approvers_config_path();
    if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path)?;
        let parsed: ApproversFile =
            toml::from_str(&raw).map_err(|e| BsvError::msg(format!("approvers.toml: {e}")))?;
        for entry in parsed.approver {
            let key = parse_pubkey_hex(&entry.pubkey_hex)?;
            let key_id = key_id_for_pubkey(&key);
            let normalized_hex = hex::encode(key.to_bytes());
            if !out.iter().any(|existing| existing.key_id == key_id) {
                out.push(ApproverRecord {
                    key_id,
                    label: entry.label,
                    pubkey_hex: normalized_hex,
                    created_at: 0,
                    readonly: true,
                });
            }
        }
    }
    Ok(out)
}

pub fn add_approver(home: &Path, label: &str, pubkey_hex: &str) -> Result<ApproverRecord> {
    let label = label.trim();
    if label.is_empty() {
        return Err(BsvError::msg("approver label is required"));
    }
    let key = parse_pubkey_hex(pubkey_hex)?;
    let key_id = key_id_for_pubkey(&key);
    let normalized_hex = hex::encode(key.to_bytes());
    let created_at = now_ts();
    let conn = open_approvers_db(home)?;
    conn.execute(
        "INSERT INTO approvers (key_id, label, pubkey_hex, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![key_id, label, normalized_hex, created_at],
    )
    .map_err(|_| BsvError::msg("approver key already exists"))?;
    Ok(ApproverRecord {
        key_id,
        label: label.to_string(),
        pubkey_hex: normalized_hex,
        created_at,
        readonly: false,
    })
}

pub fn remove_approver(home: &Path, key_id: &str) -> Result<()> {
    let key_id = key_id.trim();
    if key_id.is_empty() {
        return Err(BsvError::msg("key_id is required"));
    }
    let all = load_approvers(home)?;
    if let Some(found) = all.iter().find(|a| a.key_id == key_id) {
        if found.readonly {
            return Err(BsvError::msg(
                "DENIED_POLICY: approver is configured read-only in approvers.toml",
            ));
        }
    }
    let db_path = approvers_db_path(home);
    if !db_path.exists() {
        return Err(BsvError::msg("approver not found"));
    }
    let conn = open_approvers_db(home)?;
    let n = conn.execute("DELETE FROM approvers WHERE key_id=?1", params![key_id])?;
    if n == 0 {
        return Err(BsvError::msg("approver not found"));
    }
    Ok(())
}

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair(seed_byte: u8) -> ([u8; 32], String, String) {
        let seed = [seed_byte; 32];
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        (seed, key_id_for_pubkey(&vk), hex::encode(vk.to_bytes()))
    }

    #[test]
    fn canonical_json_has_sorted_keys_and_domain_prefix() {
        let payload = ApprovalPayload {
            action: "vault_export".into(),
            branch: "".into(),
            challenge_nonce: "00112233445566778899aabbccddeeff".into(),
            expires_at: 200,
            host: "".into(),
            issued_at: 140,
            key_id: "0123456789abcdef".into(),
            method: "".into(),
            path_or_ref: "".into(),
            payload_sha256: "aa".repeat(32),
            repo: "".into(),
            requester_uid: 1000,
            session_id: None,
            vault_id: "ffeeddccbbaa99887766554433221100".into(),
            version: 1,
        };
        let bytes = canonical_signing_bytes(&payload).expect("bytes");
        assert!(bytes.starts_with(APPROVAL_DOMAIN_PREFIX));
        let json_str = std::str::from_utf8(&bytes[APPROVAL_DOMAIN_PREFIX.len()..]).unwrap();
        assert!(!json_str.contains("session_id"));
        assert!(!json_str.contains('\n'));
        let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
        let keys: Vec<&String> = parsed.as_object().unwrap().keys().collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn challenge_store_enforces_single_use_expiry_and_scope_binding() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, key_id, pub_hex) = test_keypair(7);
        let rec = add_approver(tmp.path(), "phone", &pub_hex).expect("add");
        assert_eq!(rec.key_id, key_id);

        let scope = ApprovalScope {
            action: "vault_export".into(),
            payload_sha256: sha256_hex(b"export"),
            ..ApprovalScope::default()
        };
        let mut store = ChallengeStore::new();

        // 1. Valid verification succeeds once, then replay fails
        let ch = store
            .issue_at("vault-1".into(), 1000, scope.clone(), 60, 1000)
            .expect("issue");
        let sig = sign_approval(&ch.payload_for_key(&key_id), &seed).expect("sign");
        let sub = ApprovalSubmission {
            challenge_id: ch.challenge_nonce.clone(),
            key_id: key_id.clone(),
            signature: sig.clone(),
        };
        store
            .verify_and_consume_at(tmp.path(), &sub, "vault-1", 1000, &scope, 1010)
            .expect("valid approval");
        assert!(store
            .verify_and_consume_at(tmp.path(), &sub, "vault-1", 1000, &scope, 1011)
            .is_err());

        // 2. Failed attempt (bad sig) also burns the nonce
        let ch2 = store
            .issue_at("vault-1".into(), 1000, scope.clone(), 60, 1000)
            .expect("issue 2");
        let bad_sub = ApprovalSubmission {
            challenge_id: ch2.challenge_nonce.clone(),
            key_id: key_id.clone(),
            signature: "00".repeat(64),
        };
        assert!(store
            .verify_and_consume_at(tmp.path(), &bad_sub, "vault-1", 1000, &scope, 1010)
            .is_err());
        let good_sig2 = sign_approval(&ch2.payload_for_key(&key_id), &seed).expect("sign 2");
        let good_sub2 = ApprovalSubmission {
            challenge_id: ch2.challenge_nonce.clone(),
            key_id: key_id.clone(),
            signature: good_sig2,
        };
        assert!(
            store
                .verify_and_consume_at(tmp.path(), &good_sub2, "vault-1", 1000, &scope, 1011)
                .is_err(),
            "failed attempt must burn challenge nonce"
        );

        // 3. Expired challenge fails
        let ch3 = store
            .issue_at("vault-1".into(), 1000, scope.clone(), 10, 1000)
            .expect("issue 3");
        let sig3 = sign_approval(&ch3.payload_for_key(&key_id), &seed).expect("sign 3");
        let sub3 = ApprovalSubmission {
            challenge_id: ch3.challenge_nonce.clone(),
            key_id: key_id.clone(),
            signature: sig3,
        };
        assert!(store
            .verify_and_consume_at(tmp.path(), &sub3, "vault-1", 1000, &scope, 1011)
            .is_err());

        // 4. Cross-UID or modified scope fails
        let ch4 = store
            .issue_at("vault-1".into(), 1000, scope.clone(), 60, 1000)
            .expect("issue 4");
        let sig4 = sign_approval(&ch4.payload_for_key(&key_id), &seed).expect("sign 4");
        let sub4 = ApprovalSubmission {
            challenge_id: ch4.challenge_nonce.clone(),
            key_id: key_id.clone(),
            signature: sig4,
        };
        assert!(store
            .verify_and_consume_at(tmp.path(), &sub4, "vault-1", 1001, &scope, 1010)
            .is_err());
    }
}

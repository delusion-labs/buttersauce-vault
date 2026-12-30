use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::error::{BsvError, Result};
use crate::paths::restrict_file;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const REDACTED: &str = "[BSV-REDACTED]";

fn known_kind(kind: &str) -> bool {
    matches!(
        kind,
        "init"
            | "import"
            | "license"
            | "inject"
            | "deny"
            | "tripwire"
            | "peer_denied"
            | "policy_violation"
            | "org_policy_applied"
            | "org_policy_rejected"
            | "ssh_connect"
            | "ssh_identities"
            | "ssh_sign"
            | "ssh_bind"
            | "approver_pair"
            | "approver_remove"
            | "approval_allow"
            | "approval_deny"
    )
}

pub(crate) fn safe_detail(detail: &serde_json::Value) -> Result<serde_json::Value> {
    use serde_json::{json, Map, Value};

    let input = detail
        .as_object()
        .ok_or_else(|| BsvError::msg("invalid audit metadata"))?;
    let mut output = Map::new();
    output.insert("audit_schema".into(), json!(1));
    for (key, value) in input {
        let allowed = match key.as_str() {
            "ok" | "drill" | "session_bind" | "forwarding" if value.is_boolean() => {
                Some(value.clone())
            }
            "uid" | "gid" | "pid" | "owner_uid" | "port" | "op" | "count" | "hostkey_len"
            | "policy_seq" | "ts"
                if value.as_u64().is_some() =>
            {
                Some(value.clone())
            }
            "reason" | "socket" | "decision" | "tier" | "kind" | "method" | "profile" => {
                let accepted = match key.as_str() {
                    "reason" => &[
                        "DENIED_PEER",
                        "DENIED_POLICY",
                        "non-443",
                        "unapproved-host",
                        "org-policy",
                        "method-or-path",
                        "host-mismatch",
                        "smuggling",
                        "compressed-response",
                        "repo-scope",
                    ][..],
                    "socket" => &["proxy", "ssh-agent", "ssh-tunnel", "vaultd"][..],
                    "decision" => &["allow", "deny"][..],
                    "tier" => &["Free", "Pro", "Team"][..],
                    "kind" => &["ssh"][..],
                    "method" => &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"][..],
                    "profile" => &["github", "llm", "pkg", "ssh", "drill"][..],
                    _ => &[][..],
                };
                Some(json!(value
                    .as_str()
                    .filter(|text| accepted.contains(text))
                    .unwrap_or(REDACTED)))
            }
            "binary" | "host" | "path" | "name" | "label" | "labels" | "fingerprint" | "org_id"
            | "license_id" | "hosts" | "ssh_hosts" | "detail" => {
                Some(Value::String(REDACTED.into()))
            }
            _ => None,
        };
        if let Some(allowed) = allowed {
            output.insert(key.clone(), allowed);
        }
    }
    Ok(Value::Object(output))
}

impl AuditRow {
    pub(crate) fn safe_to_disclose(&self) -> bool {
        if !known_kind(&self.kind) {
            return false;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&self.detail_json) else {
            return false;
        };
        value.get("audit_schema") == Some(&serde_json::json!(1))
            && safe_detail(&value).is_ok_and(|clean| clean == value)
    }
}

pub struct Audit {
    conn: Connection,
}

#[derive(Debug, Clone)]
pub struct AuditRow {
    pub seq: i64,
    pub ts: i64,
    pub kind: String,
    pub detail_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl Audit {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS audit (
                seq INTEGER PRIMARY KEY,
                ts INTEGER NOT NULL,
                kind TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
             );",
        )?;
        restrict_file(path)?;
        restrict_file(&path.with_extension("sqlite-wal"))?;
        restrict_file(&path.with_extension("sqlite-shm"))?;
        Ok(Self { conn })
    }

    pub fn append(&self, kind: &str, detail: &serde_json::Value) -> Result<AuditRow> {
        if !known_kind(kind) {
            return Err(BsvError::msg("invalid audit event"));
        }
        let detail_json = serde_json::to_string(&safe_detail(detail)?)?;
        let ts = now_ts();
        let (prev_seq, prev_hash) = self.tip()?;
        let seq = prev_seq + 1;
        let entry_hash = hash_entry(&prev_hash, seq, ts, kind, &detail_json);
        self.conn.execute(
            "INSERT INTO audit (seq, ts, kind, detail_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![seq, ts, kind, detail_json, prev_hash, entry_hash],
        )?;
        Ok(AuditRow {
            seq,
            ts,
            kind: kind.to_string(),
            detail_json,
            prev_hash,
            entry_hash,
        })
    }

    pub fn rows(&self) -> Result<Vec<AuditRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, ts, kind, detail_json, prev_hash, entry_hash FROM audit ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuditRow {
                seq: row.get(0)?,
                ts: row.get(1)?,
                kind: row.get(2)?,
                detail_json: row.get(3)?,
                prev_hash: row.get(4)?,
                entry_hash: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn verify(&self) -> Result<()> {
        let rows = self.rows()?;
        let mut prev = GENESIS.to_string();
        for (expect_seq, row) in (1..).zip(rows) {
            if row.seq != expect_seq {
                return Err(BsvError::msg(format!("audit sequence gap at {}", row.seq)));
            }
            if row.prev_hash != prev {
                return Err(BsvError::msg(format!(
                    "audit prev_hash mismatch at seq {}",
                    row.seq
                )));
            }
            let expect = hash_entry(&row.prev_hash, row.seq, row.ts, &row.kind, &row.detail_json);
            if expect != row.entry_hash {
                return Err(BsvError::msg(format!(
                    "audit hash mismatch at seq {}",
                    row.seq
                )));
            }
            prev = row.entry_hash;
        }
        Ok(())
    }

    pub fn export_signed_bundle(&self, home: &Path) -> Result<serde_json::Value> {
        self.verify()?;
        let rows = self.rows()?;
        if rows.iter().any(|row| !row.safe_to_disclose()) {
            return Err(BsvError::msg(
                "AUDIT_SENSITIVE: legacy audit rows require review; archive the existing ledger securely and rotate to a new ledger before signed export",
            ));
        }
        let tip = rows
            .last()
            .map(|row| row.entry_hash.clone())
            .unwrap_or_else(|| GENESIS.to_string());
        let body = serde_json::json!({
            "v": 1,
            "tip": tip,
            "rows": rows.iter().map(|row| {
                serde_json::json!({
                    "seq": row.seq,
                    "ts": row.ts,
                    "kind": row.kind,
                    "detail_json": row.detail_json,
                    "prev_hash": row.prev_hash,
                    "entry_hash": row.entry_hash
                })
            }).collect::<Vec<_>>()
        });
        let signer = crate::license::load_or_create_audit_signer(home)?;
        let bytes = serde_json::to_vec(&body)?;
        let signature = ed25519_dalek::Signer::sign(&signer, &bytes);
        Ok(serde_json::json!({
            "bundle": body,
            "pubkey": hex::encode(signer.verifying_key().as_bytes()),
            "signature_ed25519": hex::encode(signature.to_bytes())
        }))
    }

    pub fn tamper_last_detail_for_test(&self) -> Result<()> {
        self.conn.execute(
            "UPDATE audit SET detail_json = '{\"tampered\":true}' WHERE seq = (SELECT MAX(seq) FROM audit)",
            [],
        )?;
        Ok(())
    }

    fn tip(&self) -> Result<(i64, String)> {
        let mut stmt = self
            .conn
            .prepare("SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1")?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            Ok((row.get(0)?, row.get(1)?))
        } else {
            Ok((0, GENESIS.to_string()))
        }
    }
}

pub fn verify_exported_bundle(bundle: &serde_json::Value, pubkey: &VerifyingKey) -> Result<()> {
    let body = bundle
        .get("bundle")
        .ok_or_else(|| BsvError::msg("bundle missing"))?;
    let signature_hex = bundle
        .get("signature_ed25519")
        .and_then(|v| v.as_str())
        .ok_or_else(|| BsvError::msg("bundle signature missing"))?;
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|_| BsvError::msg("bundle signature is not valid hex"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| BsvError::msg("bundle signature has the wrong length"))?;
    let signature = Signature::from_bytes(&sig_arr);
    let bytes = serde_json::to_vec(body)?;
    pubkey
        .verify(&bytes, &signature)
        .map_err(|_| BsvError::msg("bundle signature is invalid"))?;
    let rows = body
        .get("rows")
        .and_then(|v| v.as_array())
        .ok_or_else(|| BsvError::msg("bundle rows missing"))?;
    let mut prev = GENESIS.to_string();
    for (expect_seq, row) in (1..).zip(rows) {
        let seq = row
            .get("seq")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| BsvError::msg("bundle row seq missing"))?;
        let ts = row
            .get("ts")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| BsvError::msg("bundle row ts missing"))?;
        let kind = row
            .get("kind")
            .and_then(|v| v.as_str())
            .ok_or_else(|| BsvError::msg("bundle row kind missing"))?;
        let detail_json = row
            .get("detail_json")
            .and_then(|v| v.as_str())
            .ok_or_else(|| BsvError::msg("bundle row detail missing"))?;
        let prev_hash = row
            .get("prev_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| BsvError::msg("bundle row prev_hash missing"))?;
        let entry_hash = row
            .get("entry_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| BsvError::msg("bundle row entry_hash missing"))?;
        if seq != expect_seq {
            return Err(BsvError::msg(format!("audit sequence gap at {seq}")));
        }
        if prev_hash != prev {
            return Err(BsvError::msg(format!(
                "audit prev_hash mismatch at seq {seq}"
            )));
        }
        let expect = hash_entry(prev_hash, seq, ts, kind, detail_json);
        if expect != entry_hash {
            return Err(BsvError::msg(format!("audit hash mismatch at seq {seq}")));
        }
        if detail_json.contains("ghp_") || detail_json.contains("BEGIN OPENSSH PRIVATE KEY") {
            return Err(BsvError::msg("bundle contains secret-looking material"));
        }
        prev = entry_hash.to_string();
    }
    let tip = body.get("tip").and_then(|v| v.as_str()).unwrap_or("");
    if !rows.is_empty() && tip != prev {
        return Err(BsvError::msg("bundle tip does not match hash chain"));
    }
    Ok(())
}

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct AuditCheckpoint {
    pub vault_id: String,
    pub seq: i64,
    pub tip_hash: String,
    pub ts: i64,
    pub schema_version: u32,
}

impl Audit {
    pub fn checkpoint(&self, vault_id: &str) -> Result<AuditCheckpoint> {
        let (seq, tip_hash) = self.tip()?;
        Ok(AuditCheckpoint {
            vault_id: vault_id.to_string(),
            seq,
            tip_hash,
            ts: now_ts(),
            schema_version: 1,
        })
    }
}

fn hash_entry(prev: &str, seq: i64, ts: i64, kind: &str, detail_json: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev.as_bytes());
    hasher.update(seq.to_string().as_bytes());
    hasher.update(ts.to_string().as_bytes());
    hasher.update(kind.as_bytes());
    hasher.update(detail_json.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn audit_schema_discards_untrusted_values_and_unknown_fields() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let audit = Audit::open(&tmp.path().join("audit.sqlite")).expect("audit");
        let row = audit
            .append(
                "tripwire",
                &json!({
                    "host": "deleted-secret",
                    "path": "old-phantom",
                    "detail": "siem-hmac-canary",
                    "headers": {"authorization": "deleted-secret"},
                    "method": "POST",
                    "ts": 123
                }),
            )
            .expect("append");
        assert!(row.safe_to_disclose());
        for canary in [
            "deleted-secret",
            "old-phantom",
            "siem-hmac-canary",
            "headers",
        ] {
            assert!(!row.detail_json.contains(canary));
        }
        assert!(row.detail_json.contains("\"method\":\"POST\""));
        assert!(audit.append("arbitrary-event", &json!({})).is_err());
        audit.verify().expect("chain");
    }
}

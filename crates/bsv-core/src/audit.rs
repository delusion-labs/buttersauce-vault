use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::error::{BsvError, Result};
use crate::paths::restrict_file;

pub(crate) const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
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
            | "unlock"
            | "lock"
            | "remove"
            | "backup"
            | "restore"
            | "session_start"
            | "session_end"
            | "ci_receipt"
            | "ci_revoke"
    )
}

const REASONS: &[&str] = &[
    "DENIED_PEER",
    "DENIED_POLICY",
    "restricted-address",
    "non-443",
    "unapproved-host",
    "org-policy",
    "method-or-path",
    "host-mismatch",
    "smuggling",
    "compressed-response",
    "repo-scope",
    "credential-host",
    "credential-method",
    "credential-path",
    "credential-slot",
    "reflected-secret",
    "unscannable-response",
    "bad-upstream-framing",
    "upgrade-unsupported",
    "upstream-error",
    "body-too-large",
    "redirect-denied",
    "redirect-loop",
    "redirect-limit",
    "bad-passphrase",
    "rate-limited",
    "ended",
    "killed",
    "locked",
    "expired",
    "owner-exited",
    "tripwire",
    "vault-changed",
];

const ACTIONS: &[&str] = &[
    "run_session",
    "import",
    "import_ssh",
    "import_github_app",
    "rm",
    "vault_export",
    "vault_restore",
    "approver_pair",
    "approver_remove",
];

// Free-form fields are disclosed only through fixed vocabularies. Anything a
// caller or an upstream chose freely stays redacted, so a credential that was
// later deleted can never surface in the ledger.
const BINARIES: &[&str] = &[
    "aider", "bash", "cargo", "claude", "codex", "curl", "gemini", "gh", "git", "go", "node",
    "npm", "npx", "opencode", "pip", "pip3", "pnpm", "python", "python3", "rsync", "scp", "sh",
    "ssh", "uv", "wget", "yarn",
];

const NAMES: &[&str] = &[
    "gh",
    "github",
    "github_app",
    "openai",
    "anthropic",
    "gemini",
    "openrouter",
    "drill",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
];

const SEGMENTS: &[&str] = &[
    "actions",
    "api",
    "artifacts",
    "audio",
    "batches",
    "branches",
    "chat",
    "check-runs",
    "commits",
    "comments",
    "compare",
    "completions",
    "config.json",
    "contents",
    "count_tokens",
    "crates",
    "download",
    "embeddings",
    "files",
    "generateContent",
    "git",
    "git-receive-pack",
    "git-upload-pack",
    "graphql",
    "hooks",
    "info",
    "installation",
    "issues",
    "jobs",
    "keys",
    "labels",
    "logs",
    "merge",
    "messages",
    "meta",
    "models",
    "oauth",
    "orgs",
    "packages",
    "pulls",
    "pypi",
    "rate_limit",
    "refs",
    "releases",
    "repos",
    "repositories",
    "responses",
    "reviews",
    "runs",
    "search",
    "simple",
    "streamGenerateContent",
    "tags",
    "trees",
    "user",
    "users",
    "v1",
    "v1beta",
    "workflows",
];

fn known_host(host: &str) -> bool {
    use crate::profiles::{Policy, Profile};
    [Profile::Github, Profile::Llm, Profile::Pkg, Profile::Drill]
        .iter()
        .any(|p| Policy::for_profile(*p, &[]).host_allowed(host))
}

fn safe_path(path: &str) -> String {
    let path = path.split('?').next().unwrap_or("");
    if !path.starts_with('/') {
        return REDACTED.into();
    }
    let mut known = false;
    let mut out = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()).take(8) {
        out.push('/');
        if SEGMENTS.contains(&seg) {
            known = true;
            out.push_str(seg);
        } else {
            out.push('*');
        }
    }
    if known {
        out
    } else {
        REDACTED.into()
    }
}

fn vocab(value: &serde_json::Value, words: &[&str]) -> serde_json::Value {
    serde_json::json!(value
        .as_str()
        .filter(|text| words.contains(text))
        .unwrap_or(REDACTED))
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
            "ok" | "drill" | "session_bind" | "forwarding" | "injected" if value.is_boolean() => {
                Some(value.clone())
            }
            "uid" | "gid" | "pid" | "owner_uid" | "port" | "op" | "count" | "hostkey_len"
            | "policy_seq" | "ts"
                if value.as_u64().is_some() =>
            {
                Some(value.clone())
            }
            "reason" => Some(vocab(value, REASONS)),
            "socket" => Some(vocab(
                value,
                &["proxy", "ssh-agent", "ssh-tunnel", "vaultd"],
            )),
            "decision" => Some(vocab(value, &["allow", "deny"])),
            "tier" => Some(vocab(value, &["Free", "Pro", "Team"])),
            "kind" => Some(vocab(
                value,
                &[
                    "ssh",
                    "github",
                    "github_app",
                    "openai",
                    "anthropic",
                    "gemini",
                    "openrouter",
                ],
            )),
            "method" => Some(vocab(
                value,
                &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
            )),
            "action" => Some(vocab(value, ACTIONS)),
            "profile" => {
                let set = value
                    .as_str()
                    .and_then(|t| crate::profiles::Profile::parse_set(t).ok())
                    .map(|set| crate::profiles::Profile::set_name(&set));
                Some(json!(set.as_deref().unwrap_or(REDACTED)))
            }
            "host" => Some(json!(value
                .as_str()
                .filter(|h| known_host(h))
                .unwrap_or(REDACTED))),
            "path" => Some(json!(safe_path(value.as_str().unwrap_or("")))),
            "binary" => {
                let base = value
                    .as_str()
                    .and_then(|b| b.rsplit('/').next())
                    .unwrap_or("");
                Some(vocab(&json!(base), BINARIES))
            }
            "name" => Some(vocab(value, NAMES)),
            "label" | "labels" | "fingerprint" | "org_id" | "license_id" | "hosts"
            | "ssh_hosts" | "detail" => Some(Value::String(REDACTED.into())),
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

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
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
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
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
        // Each session holds its own connection; take the write lock before
        // reading the tip so concurrent appends cannot fork the chain.
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let (prev_seq, prev_hash) = self.tip()?;
        let seq = prev_seq + 1;
        let entry_hash = hash_entry(&prev_hash, seq, ts, kind, &detail_json);
        tx.execute(
            "INSERT INTO audit (seq, ts, kind, detail_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![seq, ts, kind, detail_json, prev_hash, entry_hash],
        )?;
        tx.commit()?;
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
        self.range(i64::MIN, i64::MAX, i64::MAX)
    }

    /// Up to `limit` rows with `after < seq <= upto`, oldest first.
    pub fn range(&self, after: i64, upto: i64, limit: i64) -> Result<Vec<AuditRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT seq, ts, kind, detail_json, prev_hash, entry_hash FROM audit
             WHERE seq > ?1 AND seq <= ?2 ORDER BY seq ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![after, upto, limit], row_from)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest `limit` rows, oldest first.
    pub fn tail(&self, limit: i64) -> Result<Vec<AuditRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT seq, ts, kind, detail_json, prev_hash, entry_hash FROM audit
             ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], row_from)?;
        let mut out: Vec<AuditRow> = rows.collect::<rusqlite::Result<_>>()?;
        out.reverse();
        Ok(out)
    }

    pub fn count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))?)
    }

    /// `(first, last)` sequence numbers of rows inside a time window.
    pub(crate) fn window(&self, since: i64, until: i64) -> Result<Option<(i64, i64)>> {
        let (lo, hi): (Option<i64>, Option<i64>) = self.conn.query_row(
            "SELECT MIN(seq), MAX(seq) FROM audit WHERE ts >= ?1 AND ts <= ?2",
            params![since, until],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(lo.zip(hi))
    }

    /// Walk the chain up to `upto` in bounded pages.
    pub(crate) fn walk(
        &self,
        upto: i64,
        mut visit: impl FnMut(&AuditRow) -> Result<()>,
    ) -> Result<Chain> {
        if let Some(row) = self.range(i64::MIN, 0, 1)?.first() {
            return Err(BsvError::msg(format!("audit sequence gap at {}", row.seq)));
        }
        let mut chain = Chain::starting_after(0, GENESIS);
        loop {
            let page = self.range(chain.seq, upto, 512)?;
            if page.is_empty() {
                return Ok(chain);
            }
            for row in &page {
                chain.advance(row)?;
                visit(row)?;
            }
        }
    }

    pub fn verify(&self) -> Result<()> {
        let (seq, _) = self.tip()?;
        self.walk(seq, |_| Ok(())).map(|_| ())
    }

    pub fn export_signed_bundle(&self, home: &Path) -> Result<serde_json::Value> {
        let (seq, _) = self.tip()?;
        self.walk(seq, ensure_disclosable)?;
        if seq > LEGACY_BUNDLE_MAX_ROWS {
            return Err(BsvError::msg(
                "EXPORT_TOO_LARGE: the ledger is too large for a single-file bundle; use `bsv audit export --out DIR`",
            ));
        }
        let rows = self.range(0, seq, seq)?;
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

    pub(crate) fn tip(&self) -> Result<(i64, String)> {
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

const LEGACY_BUNDLE_MAX_ROWS: i64 = 1500;

fn row_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRow> {
    Ok(AuditRow {
        seq: row.get(0)?,
        ts: row.get(1)?,
        kind: row.get(2)?,
        detail_json: row.get(3)?,
        prev_hash: row.get(4)?,
        entry_hash: row.get(5)?,
    })
}

pub(crate) fn ensure_disclosable(row: &AuditRow) -> Result<()> {
    if row.safe_to_disclose() {
        return Ok(());
    }
    Err(BsvError::msg(
        "AUDIT_SENSITIVE: legacy audit rows require review; archive the existing ledger securely and rotate to a new ledger before signed export",
    ))
}

/// Incremental hash-chain verifier.
pub(crate) struct Chain {
    pub seq: i64,
    pub tip: String,
}

impl Chain {
    pub fn starting_after(seq: i64, tip: &str) -> Self {
        Self {
            seq,
            tip: tip.to_string(),
        }
    }

    pub fn advance(&mut self, row: &AuditRow) -> Result<()> {
        if row.seq != self.seq + 1 {
            return Err(BsvError::msg(format!("audit sequence gap at {}", row.seq)));
        }
        if row.prev_hash != self.tip {
            return Err(BsvError::msg(format!(
                "audit prev_hash mismatch at seq {}",
                row.seq
            )));
        }
        if hash_entry(&row.prev_hash, row.seq, row.ts, &row.kind, &row.detail_json)
            != row.entry_hash
        {
            return Err(BsvError::msg(format!(
                "audit hash mismatch at seq {}",
                row.seq
            )));
        }
        self.seq = row.seq;
        self.tip.clone_from(&row.entry_hash);
        Ok(())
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

pub(crate) fn now_ts() -> i64 {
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
    fn vocabulary_fields_survive_and_stay_idempotent() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let audit = Audit::open(&tmp.path().join("audit.sqlite")).expect("audit");
        let row = audit
            .append(
                "inject",
                &json!({"host": "api.github.com", "path": "/repos/acme/secret/pulls?x=1",
                        "binary": "/usr/bin/gh", "name": "gh", "profile": "llm,github",
                        "injected": true}),
            )
            .expect("append");
        assert!(row.safe_to_disclose());
        for want in ["api.github.com", "/repos/*/*/pulls", "\"gh\"", "github,llm"] {
            assert!(row.detail_json.contains(want), "{}", row.detail_json);
        }
        assert!(!row.detail_json.contains("acme"));
    }

    #[test]
    fn concurrent_connections_keep_one_chain() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("audit.sqlite");
        let audit = Audit::open(&path).expect("audit");
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let audit = Audit::open(&path).expect("audit");
                    for _ in 0..100 {
                        audit.append("inject", &json!({})).expect("append");
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().expect("join");
        }
        assert_eq!(audit.count().expect("count"), 400);
        audit.verify().expect("chain");
        assert_eq!(audit.tail(2).expect("tail")[1].seq, 400);
    }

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

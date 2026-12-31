use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{BsvError, Result};
use crate::paths::{org_policy_path, org_pubkey_path, policy_state_path, restrict_file};
use crate::profiles::{normalize_host, Policy};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgPolicy {
    pub org_id: String,
    pub policy_seq: u64,
    pub issued_at: i64,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub denied_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_ssh_hosts: Vec<String>,
    #[serde(default)]
    pub denied_ssh_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub denied_path_prefixes: Vec<String>,
    #[serde(default)]
    pub max_session_ttl_secs: Option<u64>,
    #[serde(default)]
    pub require_org_policy: bool,
    #[serde(default)]
    pub forbid_github_ssh: bool,
    #[serde(default)]
    pub signature_ed25519: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Serialize)]
struct PolicyPayload<'a> {
    org_id: &'a str,
    policy_seq: u64,
    issued_at: i64,
    expires_at: Option<i64>,
    allowed_hosts: &'a [String],
    denied_hosts: &'a [String],
    allowed_ssh_hosts: &'a [String],
    denied_ssh_hosts: &'a [String],
    allowed_methods: &'a [String],
    denied_path_prefixes: &'a [String],
    max_session_ttl_secs: Option<u64>,
    require_org_policy: bool,
    #[serde(skip_serializing_if = "is_false")]
    forbid_github_ssh: bool,
}

impl OrgPolicy {
    pub fn is_expired(&self) -> bool {
        self.expires_at
            .is_some_and(|expires| expires > 0 && now_ts() > expires)
    }

    fn payload(&self) -> PolicyPayload<'_> {
        PolicyPayload {
            org_id: &self.org_id,
            policy_seq: self.policy_seq,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            allowed_hosts: &self.allowed_hosts,
            denied_hosts: &self.denied_hosts,
            allowed_ssh_hosts: &self.allowed_ssh_hosts,
            denied_ssh_hosts: &self.denied_ssh_hosts,
            allowed_methods: &self.allowed_methods,
            denied_path_prefixes: &self.denied_path_prefixes,
            max_session_ttl_secs: self.max_session_ttl_secs,
            require_org_policy: self.require_org_policy,
            forbid_github_ssh: self.forbid_github_ssh,
        }
    }
}

pub fn parse_policy_input(raw: &str) -> Result<OrgPolicy> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        serde_json::from_str(trimmed)
            .map_err(|error| BsvError::msg(format!("policy json: {error}")))
    } else {
        toml::from_str(trimmed).map_err(|error| BsvError::msg(format!("policy toml: {error}")))
    }
}

/// Parse an unsigned policy for signing. `issued_at` defaults to now, and
/// unknown fields are refused so a misspelled restriction is not dropped.
pub fn parse_policy_for_signing(raw: &str) -> Result<OrgPolicy> {
    let trimmed = raw.trim();
    let mut doc: serde_json::Value = if trimmed.starts_with('{') {
        serde_json::from_str(trimmed)
            .map_err(|error| BsvError::msg(format!("policy json: {error}")))?
    } else {
        toml::from_str(trimmed).map_err(|error| BsvError::msg(format!("policy toml: {error}")))?
    };
    let fields = doc
        .as_object_mut()
        .ok_or_else(|| BsvError::msg("policy must be a table of fields"))?;
    fields
        .entry("issued_at")
        .or_insert_with(|| serde_json::json!(now_ts()));
    let names: Vec<String> = fields.keys().cloned().collect();
    let policy: OrgPolicy =
        serde_json::from_value(doc).map_err(|error| BsvError::msg(format!("policy: {error}")))?;
    let known = serde_json::to_value(&policy)?;
    if let Some(unknown) = names.iter().find(|name| known.get(name.as_str()).is_none()) {
        return Err(BsvError::msg(format!("unknown policy field `{unknown}`")));
    }
    Ok(policy)
}

pub fn signing_bytes(policy: &OrgPolicy) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&policy.payload())?)
}

pub fn generate_org_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), seed.as_mut());
    let signing = SigningKey::from_bytes(&seed);
    (seed, signing.verifying_key().to_bytes())
}

pub fn sign_policy(mut policy: OrgPolicy, seed: &[u8; 32]) -> Result<OrgPolicy> {
    policy.signature_ed25519.clear();
    let signing = SigningKey::from_bytes(seed);
    let signature = signing.sign(&signing_bytes(&policy)?);
    policy.signature_ed25519 = hex::encode(signature.to_bytes());
    Ok(policy)
}

pub fn parse_pubkey_bytes(raw: &str) -> Result<VerifyingKey> {
    crate::license::parse_pubkey_hex(raw)
}

pub fn load_pubkey_file(path: &Path) -> Result<VerifyingKey> {
    let raw = fs::read_to_string(path)?;
    parse_pubkey_bytes(&raw)
}

pub fn verify_policy(policy: &OrgPolicy, pubkey: &VerifyingKey) -> Result<()> {
    let sig_bytes = hex::decode(policy.signature_ed25519.trim())
        .map_err(|_| BsvError::msg("policy signature is not valid hex"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| BsvError::msg("policy signature has the wrong length"))?;
    let signature = Signature::from_bytes(&sig_arr);
    pubkey
        .verify(&signing_bytes(policy)?, &signature)
        .map_err(|_| BsvError::msg("policy signature is invalid"))?;
    if policy.is_expired() {
        return Err(BsvError::msg("policy is expired"));
    }
    if policy.org_id.is_empty() {
        return Err(BsvError::msg("policy org_id is required"));
    }
    Ok(())
}

pub fn load_active_policy() -> Result<Option<(OrgPolicy, VerifyingKey)>> {
    let pubkey_path = org_pubkey_path();
    let policy_path = org_policy_path();
    if !pubkey_path.exists() && !policy_path.exists() {
        return Ok(None);
    }
    if !pubkey_path.exists() || !policy_path.exists() {
        return Err(BsvError::msg(
            "org policy files are incomplete; both pubkey and bundle are required",
        ));
    }
    let pubkey = load_pubkey_file(&pubkey_path)?;
    let raw = fs::read_to_string(&policy_path)?;
    let policy = parse_policy_input(&raw)?;
    verify_policy(&policy, &pubkey)?;
    Ok(Some((policy, pubkey)))
}

pub fn accept_policy_seq(home: &Path, policy: &OrgPolicy) -> Result<()> {
    let path = policy_state_path(home);
    let conn = Connection::open(&path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS policy_seq (
            org_id TEXT PRIMARY KEY,
            seq INTEGER NOT NULL
         );",
    )?;
    restrict_file(&path)?;
    let current: Option<i64> = conn
        .query_row(
            "SELECT seq FROM policy_seq WHERE org_id=?1",
            params![policy.org_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(seq) = current {
        if (policy.policy_seq as i64) < seq {
            return Err(BsvError::msg(format!(
                "DENIED_POLICY: policy_seq {} is below accepted seq {seq}",
                policy.policy_seq
            )));
        }
    }
    conn.execute(
        "INSERT INTO policy_seq (org_id, seq) VALUES (?1, ?2)
         ON CONFLICT(org_id) DO UPDATE SET seq=excluded.seq",
        params![policy.org_id, policy.policy_seq as i64],
    )?;
    Ok(())
}

pub fn peek_policy_seq(home: &Path, org_id: &str) -> Result<u64> {
    let path = policy_state_path(home);
    if !path.exists() {
        return Ok(0);
    }
    let conn = Connection::open(&path)?;
    let current: Option<i64> = conn
        .query_row(
            "SELECT seq FROM policy_seq WHERE org_id=?1",
            params![org_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(current.unwrap_or(0) as u64)
}

pub fn host_denied(policy: &OrgPolicy, host: &str) -> bool {
    let host = normalize_host(host);
    policy
        .denied_hosts
        .iter()
        .any(|item| normalize_host(item) == host)
}

pub fn is_github_ssh_host(host: &str) -> bool {
    let host = normalize_host(host);
    host == "github.com" || host == "ssh.github.com" || host.ends_with(".github.com")
}

pub fn ssh_host_denied(policy: &OrgPolicy, host: &str) -> bool {
    let host = normalize_host(host);
    if policy.forbid_github_ssh && is_github_ssh_host(&host) {
        return true;
    }
    policy.denied_ssh_hosts.iter().any(|item| {
        crate::ssh::parse_host_port(item).ok().map(|h| h.host) == Some(host.clone())
            || normalize_host(item) == host
    })
}

pub fn narrow_http_policy(mut local: Policy, org: &OrgPolicy) -> Policy {
    local.hosts.retain(|rule| {
        let host = normalize_host(&rule.host);
        if host_denied(org, &host) {
            return false;
        }
        if org.allowed_hosts.is_empty() {
            return true;
        }
        org.allowed_hosts
            .iter()
            .any(|allowed| normalize_host(allowed) == host)
    });
    local
}

pub fn check_cli_hosts(org: &OrgPolicy, hosts: &[String]) -> Result<()> {
    for host in hosts {
        let normalized = normalize_host(host);
        if host_denied(org, &normalized) {
            return Err(BsvError::msg(format!(
                "policy_violation: host `{normalized}` is denied by org policy"
            )));
        }
        if !org.allowed_hosts.is_empty()
            && !org
                .allowed_hosts
                .iter()
                .any(|allowed| normalize_host(allowed) == normalized)
        {
            return Err(BsvError::msg(format!(
                "policy_violation: host `{normalized}` is outside org allowlist"
            )));
        }
    }
    Ok(())
}

pub fn check_cli_ssh_hosts(org: &OrgPolicy, hosts: &[String]) -> Result<()> {
    for spec in hosts {
        let parsed = crate::ssh::parse_host_port(spec)?;
        if ssh_host_denied(org, &parsed.host) {
            return Err(BsvError::msg(format!(
                "policy_violation: SSH host `{}` is denied by org policy",
                parsed.host
            )));
        }
        if !org.allowed_ssh_hosts.is_empty()
            && !org.allowed_ssh_hosts.iter().any(|allowed| {
                crate::ssh::parse_host_port(allowed)
                    .ok()
                    .map(|rule| rule.host == parsed.host && rule.port == parsed.port)
                    .unwrap_or(false)
                    || normalize_host(allowed) == parsed.host
            })
        {
            return Err(BsvError::msg(format!(
                "policy_violation: SSH host `{}` is outside org allowlist",
                parsed.host
            )));
        }
    }
    Ok(())
}

pub fn method_allowed_by_org(org: &OrgPolicy, method: &str) -> bool {
    if org.allowed_methods.is_empty() {
        return true;
    }
    org.allowed_methods
        .iter()
        .any(|item| item.eq_ignore_ascii_case(method))
}

pub fn path_denied_by_org(org: &OrgPolicy, path: &str) -> bool {
    org.denied_path_prefixes
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod signing_input_tests {
    use super::*;

    #[test]
    fn documented_example_signs_and_typos_are_refused() {
        let guide = include_str!("../../../docs/ENTERPRISE_DEPLOY.md");
        let example = guide
            .split("cat > org-policy.toml <<'EOF'\n")
            .nth(1)
            .and_then(|rest| rest.split("EOF").next())
            .expect("example policy in guide");
        let policy = parse_policy_for_signing(example).expect("example parses");
        assert!(policy.issued_at > 0);
        assert!(policy.forbid_github_ssh);
        let (seed, public) = generate_org_keypair();
        let signed = sign_policy(policy, &seed).expect("sign");
        let key = VerifyingKey::from_bytes(&public).expect("key");
        verify_policy(&signed, &key).expect("verify");
        let err = parse_policy_for_signing("org_id = \"a\"\npolicy_seq = 1\ndeny_hosts = []")
            .expect_err("typo");
        assert!(err.to_string().contains("deny_hosts"));
    }
}

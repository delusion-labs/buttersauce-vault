//! Approver-side key storage and the portable challenge/signature encoding
//! shared by `bsv` and `bsv-approver`.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::approver::{key_id_for_pubkey, sign_approval, ApprovalSubmission, PendingChallenge};
use crate::crypto::{self, SALT_LEN};
use crate::error::{BsvError, Result};
use crate::phantom::{decode_base64_std, encode_base64_std};

const CHALLENGE_PREFIX: &str = "bsvc1.";
const SIGNATURE_PREFIX: &str = "bsvs1.";
const MAX_ENCODED: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    v: u32,
    pubkey: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

pub struct ApproverKey {
    seed: Zeroizing<[u8; 32]>,
}

pub fn default_key_path() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => {
            PathBuf::from(std::env::var_os("HOME").ok_or_else(|| BsvError::msg("HOME is not set"))?)
                .join(".config")
        }
    };
    Ok(base.join("bsv-approver").join("approver.key"))
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    hex::decode(text).map_err(|_| BsvError::msg("approver key file is corrupt"))
}

fn read_key_file(path: &Path) -> Result<KeyFile> {
    let meta = std::fs::metadata(path)
        .map_err(|e| BsvError::msg(format!("cannot read approver key {}: {e}", path.display())))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(BsvError::msg(format!(
            "approver key {} is accessible to other users; run chmod 600 on it",
            path.display()
        )));
    }
    let file: KeyFile = serde_json::from_slice(&std::fs::read(path)?)
        .map_err(|_| BsvError::msg("not a bsv-approver key file"))?;
    if file.v != 1 {
        return Err(BsvError::msg("unsupported approver key version"));
    }
    Ok(file)
}

/// `(key_id, pubkey_hex)` without decrypting the key.
pub fn public_info(path: &Path) -> Result<(String, String)> {
    let file = read_key_file(path)?;
    let key = crate::license::parse_pubkey_hex(&file.pubkey)?;
    Ok((key_id_for_pubkey(&key), file.pubkey))
}

impl ApproverKey {
    /// Generate a key and store it encrypted. Never overwrites a file.
    pub fn generate(path: &Path, passphrase: &str) -> Result<Self> {
        crypto::check_new_passphrase(passphrase)?;
        let key = Self {
            seed: Zeroizing::new(crypto::random_bytes::<32>()),
        };
        let salt = crypto::random_bytes::<SALT_LEN>();
        let kek = crypto::derive_kek(passphrase, &salt)?;
        let (nonce, ciphertext) = crypto::seal(&kek, key.seed.as_slice())?;
        let body = serde_json::to_vec_pretty(&KeyFile {
            v: 1,
            pubkey: key.pubkey_hex(),
            salt: hex::encode(salt),
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(ciphertext),
        })?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| BsvError::msg(format!("cannot create {}: {e}", path.display())))?;
        file.write_all(&body)?;
        file.sync_all()?;
        Ok(key)
    }

    pub fn load(path: &Path, passphrase: &str) -> Result<Self> {
        let file = read_key_file(path)?;
        let kek = crypto::derive_kek(passphrase, &unhex(&file.salt)?)?;
        let plain = crypto::open(&kek, &unhex(&file.nonce)?, &unhex(&file.ciphertext)?)
            .map_err(|_| BsvError::msg("wrong approver passphrase or corrupt key file"))?;
        let seed: [u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| BsvError::msg("approver key file is corrupt"))?;
        let key = Self {
            seed: Zeroizing::new(seed),
        };
        if key.pubkey_hex() != file.pubkey {
            return Err(BsvError::msg("approver key file is inconsistent"));
        }
        Ok(key)
    }

    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(
            SigningKey::from_bytes(&self.seed)
                .verifying_key()
                .as_bytes(),
        )
    }

    pub fn key_id(&self) -> String {
        key_id_for_pubkey(&SigningKey::from_bytes(&self.seed).verifying_key())
    }

    pub fn sign(&self, challenge: &PendingChallenge) -> Result<ApprovalSubmission> {
        if challenge.expires_at < crate::audit::now_ts() {
            return Err(BsvError::msg("this approval request has expired"));
        }
        let key_id = self.key_id();
        Ok(ApprovalSubmission {
            challenge_id: challenge.challenge_nonce.clone(),
            signature: sign_approval(&challenge.payload_for_key(&key_id), &self.seed)?,
            key_id,
        })
    }
}

pub fn encode_challenge(challenge: &PendingChallenge) -> Result<String> {
    Ok(format!(
        "{CHALLENGE_PREFIX}{}",
        encode_base64_std(&serde_json::to_vec(challenge)?)
    ))
}

pub fn decode_challenge(text: &str) -> Result<PendingChallenge> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let invalid = || BsvError::msg("not a valid approval challenge (expected bsvc1.…)");
    if compact.len() > MAX_ENCODED {
        return Err(invalid());
    }
    let body = compact.strip_prefix(CHALLENGE_PREFIX).ok_or_else(invalid)?;
    let bytes = decode_base64_std(body).ok_or_else(invalid)?;
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

pub fn encode_signature(sub: &ApprovalSubmission) -> String {
    format!(
        "{SIGNATURE_PREFIX}{}.{}.{}",
        sub.challenge_id, sub.key_id, sub.signature
    )
}

pub fn decode_signature(text: &str) -> Result<ApprovalSubmission> {
    let invalid = || BsvError::msg("not a valid approval signature (expected bsvs1.…)");
    let body = text
        .trim()
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or_else(invalid)?;
    let parts: Vec<&str> = body.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || p.len() > 128 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(invalid());
    }
    Ok(ApprovalSubmission {
        challenge_id: parts[0].into(),
        key_id: parts[1].into(),
        signature: parts[2].into(),
    })
}

/// Escape anything that could rewrite or disguise terminal output.
fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Human-readable review of every field the signature will cover.
pub fn describe(challenge: &PendingChallenge) -> String {
    let s = &challenge.scope;
    let meaning = match s.action.as_str() {
        "run_session" => "start a session that can use the listed credentials",
        "import" => "add or replace the listed credentials",
        "import_ssh" => "add or replace an SSH key",
        "import_github_app" => "add or replace a GitHub App",
        "rm" => "permanently delete a credential",
        "vault_export" => "export an encrypted backup of every credential",
        "vault_restore" => "restore credentials from a backup",
        "approver_pair" => "trust another approver key",
        "approver_remove" => "remove an approver key",
        _ => "UNRECOGNIZED action",
    };
    let mut out = format!("Approval requested: {} ({meaning})\n", printable(&s.action));
    for (label, value) in [
        ("hosts", s.host.as_str()),
        ("repository", s.repo.as_str()),
        ("branch", s.branch.as_str()),
        ("method", s.method.as_str()),
        ("details", s.path_or_ref.as_str()),
        ("payload sha256", s.payload_sha256.as_str()),
        ("session", s.session_id.as_deref().unwrap_or("")),
    ] {
        if !value.is_empty() {
            out.push_str(&format!("  {label:<15} {}\n", printable(value)));
        }
    }
    out.push_str(&format!(
        "  {:<15} uid {}\n  {:<15} {}\n  {:<15} {}s\n",
        "requested by",
        challenge.requester_uid,
        "vault",
        printable(&challenge.vault_id),
        "expires in",
        (challenge.expires_at - crate::audit::now_ts()).max(0),
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approver::{add_approver, ApprovalScope, ChallengeStore};

    #[test]
    fn key_round_trip_and_signature_flow() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("k/approver.key");
        let key = ApproverKey::generate(&path, "correct horse battery").unwrap();
        assert!(ApproverKey::generate(&path, "correct horse battery").is_err());
        assert!(ApproverKey::load(&path, "wrong passphrase!!").is_err());
        let loaded = ApproverKey::load(&path, "correct horse battery").unwrap();
        assert_eq!(public_info(&path).unwrap().0, key.key_id());

        add_approver(tmp.path(), "me", &key.pubkey_hex()).unwrap();
        let mut store = ChallengeStore::new();
        let scope = ApprovalScope {
            action: "rm".into(),
            path_or_ref: "gh\u{1b}[2K".into(),
            ..Default::default()
        };
        let ch = store.issue("v".into(), 1000, scope.clone(), 60).unwrap();
        let ch = decode_challenge(&encode_challenge(&ch).unwrap()).unwrap();
        assert!(!describe(&ch).contains('\u{1b}'));
        let sub = decode_signature(&encode_signature(&loaded.sign(&ch).unwrap())).unwrap();
        store
            .verify_and_consume(tmp.path(), &sub, "v", 1000, &scope)
            .unwrap();
        assert!(decode_signature("bsvs1.zz.1.2").is_err());
        assert!(decode_challenge("nope").is_err());
    }
}

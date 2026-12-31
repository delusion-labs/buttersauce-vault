use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{BsvError, Result};
use crate::paths::{audit_sign_key_path, license_path, restrict_file};

/// Compile-time issuer public key (32-byte hex). Unset means paid licenses
/// cannot verify in production builds.
const PROD_ISSUER_PUBKEY_HEX: Option<&str> = option_env!("BSV_LICENSE_ISSUER_PUBKEY");

/// Test issuer seed. Compiled only into unit tests.
#[cfg(test)]
pub const TEST_ISSUER_SEED_HEX: &str =
    "d01e1ea2c456c8fb2f5f13d4d0c9d1adbb962864be68d9218416a6fd0041a229";
#[cfg(test)]
pub const TEST_ISSUER_PUBKEY_HEX: &str =
    "5c3f3218bf7f1b8bf1d6b5b590fe82af2af728e64cb77491e6f67c774aa46b31";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseTier {
    Free,
    Pro,
    Team,
}

impl LicenseTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "Free",
            Self::Pro => "Pro",
            Self::Team => "Team",
        }
    }

    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "Free" | "free" => Ok(Self::Free),
            "Pro" | "pro" => Ok(Self::Pro),
            "Team" | "team" => Ok(Self::Team),
            other => Err(BsvError::msg(format!("unknown license tier `{other}`"))),
        }
    }

    pub fn allows_signed_export(self) -> bool {
        matches!(self, Self::Pro | Self::Team)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicensePayload {
    pub license_id: String,
    pub tier: LicenseTier,
    pub holder: String,
    pub max_seats: u32,
    pub issued_at: i64,
    pub expires_at: i64,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseFile {
    pub license_id: String,
    pub tier: LicenseTier,
    pub holder: String,
    pub max_seats: u32,
    pub issued_at: i64,
    pub expires_at: i64,
    pub features: Vec<String>,
    pub signature_ed25519: String,
}

impl LicenseFile {
    pub fn payload(&self) -> LicensePayload {
        LicensePayload {
            license_id: self.license_id.clone(),
            tier: self.tier,
            holder: self.holder.clone(),
            max_seats: self.max_seats,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            features: self.features.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LicenseStatus {
    pub tier: LicenseTier,
    pub license_id: Option<String>,
    pub holder: Option<String>,
    pub expires_at: Option<i64>,
    pub features: Vec<String>,
    pub expired: bool,
}

impl LicenseStatus {
    pub fn free() -> Self {
        Self {
            tier: LicenseTier::Free,
            license_id: None,
            holder: None,
            expires_at: None,
            features: Vec::new(),
            expired: false,
        }
    }
}

pub fn signing_bytes(payload: &LicensePayload) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(payload)?)
}

pub fn sign_license(payload: &LicensePayload, seed: &[u8; 32]) -> Result<LicenseFile> {
    let signing = SigningKey::from_bytes(seed);
    let signature = signing.sign(&signing_bytes(payload)?);
    Ok(LicenseFile {
        license_id: payload.license_id.clone(),
        tier: payload.tier,
        holder: payload.holder.clone(),
        max_seats: payload.max_seats,
        issued_at: payload.issued_at,
        expires_at: payload.expires_at,
        features: payload.features.clone(),
        signature_ed25519: hex::encode(signature.to_bytes()),
    })
}

pub fn verify_license_signature(
    file: &LicenseFile,
    issuer: &VerifyingKey,
) -> Result<LicensePayload> {
    let payload = file.payload();
    let sig_bytes = hex::decode(&file.signature_ed25519)
        .map_err(|_| BsvError::msg("license signature is not valid hex"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| BsvError::msg("license signature has the wrong length"))?;
    let signature = Signature::from_bytes(&sig_arr);
    issuer
        .verify(&signing_bytes(&payload)?, &signature)
        .map_err(|_| BsvError::msg("license signature is invalid"))?;
    if payload.tier == LicenseTier::Free {
        return Err(BsvError::msg(
            "Free tier does not use a signed license file",
        ));
    }
    Ok(payload)
}

pub fn license_expired(payload: &LicensePayload) -> bool {
    payload.expires_at > 0 && now_ts() > payload.expires_at
}

pub fn verify_license(file: &LicenseFile, issuer: &VerifyingKey) -> Result<LicensePayload> {
    let payload = verify_license_signature(file, issuer)?;
    if license_expired(&payload) {
        return Err(BsvError::msg("license is expired"));
    }
    Ok(payload)
}

pub fn trusted_issuer_key() -> Result<VerifyingKey> {
    #[cfg(test)]
    {
        let _ = PROD_ISSUER_PUBKEY_HEX;
        parse_pubkey_hex(TEST_ISSUER_PUBKEY_HEX)
    }
    #[cfg(not(test))]
    {
        #[cfg(all(debug_assertions, feature = "dev-issuer"))]
        if let Ok(hex_key) = std::env::var("BSV_LICENSE_PUBKEY") {
            if !hex_key.is_empty() {
                return parse_pubkey_hex(&hex_key);
            }
        }
        configured_issuer_key(PROD_ISSUER_PUBKEY_HEX)
    }
}

fn configured_issuer_key(key: Option<&str>) -> Result<VerifyingKey> {
    match key {
        Some(hex_key) if !hex_key.is_empty() && hex_key != "00" => parse_pubkey_hex(hex_key),
        _ => Err(BsvError::msg(
            "no production license issuer public key is configured",
        )),
    }
}

pub fn load_installed(home: &Path) -> Result<LicenseStatus> {
    let path = license_path(home);
    if !path.exists() {
        return Ok(LicenseStatus::free());
    }
    let raw = fs::read_to_string(&path)?;
    let file: LicenseFile = serde_json::from_str(&raw)?;
    match trusted_issuer_key().and_then(|key| verify_license_signature(&file, &key)) {
        Ok(payload) => {
            let expired = license_expired(&payload);
            Ok(LicenseStatus {
                tier: payload.tier,
                license_id: Some(payload.license_id),
                holder: Some(payload.holder),
                expires_at: Some(payload.expires_at),
                features: payload.features,
                expired,
            })
        }
        Err(_) => Ok(LicenseStatus::free()),
    }
}

pub fn install_license(home: &Path, file: &LicenseFile) -> Result<LicenseStatus> {
    let issuer = trusted_issuer_key()?;
    let payload = verify_license(file, &issuer)?;
    fs::create_dir_all(home)?;
    let path = license_path(home);
    fs::write(&path, serde_json::to_vec_pretty(file)?)?;
    restrict_file(&path)?;
    Ok(LicenseStatus {
        tier: payload.tier,
        license_id: Some(payload.license_id),
        holder: Some(payload.holder),
        expires_at: Some(payload.expires_at),
        features: payload.features,
        expired: false,
    })
}

pub fn require_signed_export(home: &Path) -> Result<LicenseStatus> {
    require_paid_feature(home, "signed audit export")
}

pub fn require_paid_feature(home: &Path, feature: &str) -> Result<LicenseStatus> {
    let status = load_installed(home)?;
    if status.expired {
        return Err(BsvError::msg(format!(
            "DENIED_POLICY: {feature} requires a valid Pro or Team license; installed license is expired"
        )));
    }
    if !status.tier.allows_signed_export() {
        return Err(BsvError::msg(format!(
            "DENIED_POLICY: {feature} requires a Pro or Team license"
        )));
    }
    Ok(status)
}

pub fn load_or_create_audit_signer(home: &Path) -> Result<SigningKey> {
    let path = audit_sign_key_path(home);
    if path.exists() {
        let bytes = fs::read(&path)?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| BsvError::msg("audit signing key is corrupt"))?;
        return Ok(SigningKey::from_bytes(&seed));
    }
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let seed = zeroize::Zeroizing::new(crate::crypto::random_bytes::<32>());
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(seed.as_slice())?;
    file.sync_all()?;
    restrict_file(&path)?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn parse_pubkey_hex(hex_key: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(hex_key.trim())
        .map_err(|_| BsvError::msg("license issuer public key is not valid hex"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| BsvError::msg("license issuer public key has the wrong length"))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|_| BsvError::msg("license issuer public key is invalid"))
}

pub fn parse_seed_hex(hex_key: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_key.trim())
        .map_err(|_| BsvError::msg("license issuer seed is not valid hex"))?;
    bytes
        .try_into()
        .map_err(|_| BsvError::msg("license issuer seed has the wrong length"))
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

    fn sample(tier: LicenseTier, expires_at: i64) -> LicensePayload {
        LicensePayload {
            license_id: "lic_test_1".into(),
            tier,
            holder: "founder".into(),
            max_seats: 1,
            issued_at: 1,
            expires_at,
            features: vec!["audit.export_signed".into()],
        }
    }

    #[test]
    fn valid_pro_and_team_verify() {
        let seed = parse_seed_hex(TEST_ISSUER_SEED_HEX).expect("seed");
        let issuer = parse_pubkey_hex(TEST_ISSUER_PUBKEY_HEX).expect("pub");
        for tier in [LicenseTier::Pro, LicenseTier::Team] {
            let file = sign_license(&sample(tier, 4_000_000_000), &seed).expect("sign");
            let payload = verify_license(&file, &issuer).expect("verify");
            assert_eq!(payload.tier, tier);
        }
    }

    #[test]
    fn expired_tampered_and_wrong_key_are_rejected() {
        let seed = parse_seed_hex(TEST_ISSUER_SEED_HEX).expect("seed");
        let issuer = parse_pubkey_hex(TEST_ISSUER_PUBKEY_HEX).expect("pub");
        let expired = sign_license(&sample(LicenseTier::Pro, 1), &seed).expect("sign");
        assert!(verify_license(&expired, &issuer).is_err());

        let mut tampered =
            sign_license(&sample(LicenseTier::Pro, 4_000_000_000), &seed).expect("sign");
        tampered.holder = "attacker".into();
        assert!(verify_license(&tampered, &issuer).is_err());

        let other = SigningKey::from_bytes(&[7u8; 32]);
        let file = sign_license(&sample(LicenseTier::Team, 4_000_000_000), &seed).expect("sign");
        assert!(verify_license(&file, &other.verifying_key()).is_err());
    }

    #[test]
    fn production_issuer_requires_a_configured_key() {
        assert!(configured_issuer_key(None).is_err());
        assert!(configured_issuer_key(Some("")).is_err());
        assert!(configured_issuer_key(Some("00")).is_err());
        assert!(configured_issuer_key(Some("invalid")).is_err());
        assert!(configured_issuer_key(Some(TEST_ISSUER_PUBKEY_HEX)).is_ok());
    }

    #[test]
    fn audit_signer_key_is_private_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = audit_sign_key_path(tmp.path());
        let first = load_or_create_audit_signer(tmp.path()).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read(&path).unwrap().len(), 32);
        let again = load_or_create_audit_signer(tmp.path()).unwrap();
        assert_eq!(first.to_bytes(), again.to_bytes());

        // A dangling symlink looks absent, and creation must refuse to follow it.
        let other = tempfile::tempdir().expect("tempdir");
        let target = other.path().join("elsewhere");
        std::os::unix::fs::symlink(&target, audit_sign_key_path(other.path())).unwrap();
        assert!(load_or_create_audit_signer(other.path()).is_err());
        assert!(!target.exists());
    }
}

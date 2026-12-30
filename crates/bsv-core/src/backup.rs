use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{self, SALT_LEN};
use crate::error::{BsvError, Result};
use crate::vault::UnlockedSecret;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultBackup {
    pub v: u32,
    pub kdf: String,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupSecret {
    name: String,
    kind: String,
    value: String,
}

pub fn export_backup(secrets: &[UnlockedSecret], passphrase: &str) -> Result<VaultBackup> {
    if passphrase.is_empty() {
        return Err(BsvError::msg("export passphrase must not be empty"));
    }
    let payload: Vec<BackupSecret> = secrets
        .iter()
        .map(|secret| BackupSecret {
            name: secret.name.clone(),
            kind: secret.kind.clone(),
            value: secret.value.to_string(),
        })
        .collect();
    let plain = Zeroizing::new(serde_json::to_vec(&payload)?);
    let salt = crypto::random_bytes::<SALT_LEN>();
    let kek = crypto::derive_kek(passphrase, &salt)?;
    let (nonce, ciphertext) = crypto::seal(&kek, plain.as_slice())?;
    let digest = hex::encode(Sha256::digest(&ciphertext));
    Ok(VaultBackup {
        v: 1,
        kdf: "argon2id".into(),
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
        sha256: digest,
    })
}

pub fn decrypt_backup(
    backup: &VaultBackup,
    passphrase: &str,
) -> Result<Vec<(String, String, Zeroizing<String>)>> {
    if passphrase.is_empty() {
        return Err(BsvError::msg("export passphrase must not be empty"));
    }
    if backup.v != 1 {
        return Err(BsvError::msg("unsupported vault backup version"));
    }
    let ciphertext = hex::decode(&backup.ciphertext)
        .map_err(|_| BsvError::msg("backup ciphertext is not valid hex"))?;
    let digest = hex::encode(Sha256::digest(&ciphertext));
    if digest != backup.sha256 {
        return Err(BsvError::msg("backup digest mismatch"));
    }
    let salt =
        hex::decode(&backup.salt).map_err(|_| BsvError::msg("backup salt is not valid hex"))?;
    if salt.len() != SALT_LEN {
        return Err(BsvError::msg("backup salt has the wrong length"));
    }
    let nonce =
        hex::decode(&backup.nonce).map_err(|_| BsvError::msg("backup nonce is not valid hex"))?;
    let kek = crypto::derive_kek(passphrase, &salt)?;
    let plain = crypto::open(&kek, &nonce, &ciphertext)?;
    let items: Vec<BackupSecret> =
        serde_json::from_slice(&plain).map_err(|_| BsvError::msg("backup payload is corrupt"))?;
    Ok(items
        .into_iter()
        .map(|item| (item.name, item.kind, Zeroizing::new(item.value)))
        .collect())
}

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{BsvError, Result};

pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;

#[derive(Clone)]
pub struct SecretKey(Zeroizing<[u8; KEY_LEN]>);

impl SecretKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn random() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self::from_bytes(bytes)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.0.as_ref().into())
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

/// Reduced KDF cost exists only in test builds.
pub fn kdf_fast() -> bool {
    cfg!(any(test, feature = "test-hooks"))
        && matches!(std::env::var("BSV_KDF_FAST").as_deref(), Ok("1"))
}

pub const MIN_PASSPHRASE_LEN: usize = 12;

/// Policy for newly chosen passphrases. Existing vaults still unlock.
pub fn check_new_passphrase(passphrase: &str) -> Result<()> {
    let min = if kdf_fast() { 8 } else { MIN_PASSPHRASE_LEN };
    if passphrase.chars().count() < min {
        return Err(BsvError::msg(format!(
            "WEAK_PASSPHRASE: passphrase must be at least {min} characters"
        )));
    }
    Ok(())
}

pub fn derive_kek(passphrase: &str, salt: &[u8]) -> Result<SecretKey> {
    let (m_cost, t_cost, p_cost) = if kdf_fast() {
        (8, 1, 1)
    } else {
        (19_456, 2, 1)
    };
    let params = Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|error| BsvError::msg(format!("argon2 params: {error}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|error| BsvError::msg(format!("argon2: {error}")))?;
    Ok(SecretKey::from_bytes(out))
}

pub fn seal(key: &SecretKey, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = key
        .cipher()
        .encrypt(nonce, plaintext)
        .map_err(|_| BsvError::msg("encrypt failed"))?;
    Ok((nonce_bytes.to_vec(), ciphertext))
}

pub fn open(key: &SecretKey, nonce: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if nonce.len() != NONCE_LEN {
        return Err(BsvError::msg("invalid nonce length"));
    }
    let nonce = XNonce::from_slice(nonce);
    let plain = key
        .cipher()
        .decrypt(nonce, ciphertext)
        .map_err(|_| BsvError::msg("decrypt failed (wrong passphrase or corrupt vault)"))?;
    Ok(Zeroizing::new(plain))
}

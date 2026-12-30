use crate::error::{BsvError, Result};

pub fn passphrase_from_env_or_prompt(confirm: bool) -> Result<zeroize::Zeroizing<String>> {
    if let Ok(value) = std::env::var("BSV_PASSPHRASE") {
        if value.is_empty() {
            return Err(BsvError::msg("BSV_PASSPHRASE is empty"));
        }
        return Ok(zeroize::Zeroizing::new(value));
    }
    let first = rpassword::prompt_password("Vault passphrase: ")
        .map_err(|error| BsvError::msg(format!("passphrase prompt failed: {error}")))?;
    if first.is_empty() {
        return Err(BsvError::msg("passphrase must not be empty"));
    }
    if confirm {
        let second = rpassword::prompt_password("Confirm passphrase: ")
            .map_err(|error| BsvError::msg(format!("passphrase prompt failed: {error}")))?;
        if first != second {
            return Err(BsvError::msg("passphrases do not match"));
        }
    }
    Ok(zeroize::Zeroizing::new(first))
}

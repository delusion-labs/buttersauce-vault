use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroizing;

use crate::crypto::{self, SecretKey, KEY_LEN, SALT_LEN};
use crate::error::{BsvError, Result};
use crate::paths::restrict_file;
use crate::phantom::phantom_for;

pub struct Vault {
    conn: Connection,
    dek: SecretKey,
}

#[derive(Debug, Clone)]
pub struct SecretMeta {
    pub name: String,
    pub kind: String,
    pub phantom: String,
}

#[derive(Clone)]
pub struct UnlockedSecret {
    pub name: String,
    pub kind: String,
    pub phantom: String,
    pub value: Zeroizing<String>,
}

impl Vault {
    pub fn init(path: &Path, passphrase: &str) -> Result<Self> {
        if path.exists() {
            return Err(BsvError::msg("vault already exists"));
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE meta (
                k TEXT PRIMARY KEY,
                v BLOB NOT NULL
             );
             CREATE TABLE secrets (
                name TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                phantom TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL
             );",
        )?;
        let salt = crypto::random_bytes::<SALT_LEN>();
        let kek = crypto::derive_kek(passphrase, &salt)?;
        let dek = SecretKey::random();
        let (nonce, wrapped) = crypto::seal(&kek, dek.as_bytes())?;
        conn.execute(
            "INSERT INTO meta (k, v) VALUES ('salt', ?1)",
            params![salt.as_slice()],
        )?;
        conn.execute(
            "INSERT INTO meta (k, v) VALUES ('dek_nonce', ?1)",
            params![nonce],
        )?;
        conn.execute(
            "INSERT INTO meta (k, v) VALUES ('dek_wrapped', ?1)",
            params![wrapped],
        )?;
        let vault_id = hex::encode(crypto::random_bytes::<16>());
        conn.execute(
            "INSERT INTO meta (k, v) VALUES ('vault_id', ?1)",
            params![vault_id.as_bytes()],
        )?;
        restrict_file(path)?;
        Ok(Self { conn, dek })
    }

    pub fn vault_id(path: &Path) -> Result<String> {
        if !path.exists() {
            return Err(BsvError::msg("vault not initialized; run `bsv init`"));
        }
        let conn = Connection::open(path)?;
        let existing: Option<Vec<u8>> = conn
            .query_row("SELECT v FROM meta WHERE k='vault_id'", [], |row| {
                row.get(0)
            })
            .optional()?;
        if let Some(bytes) = existing {
            if let Ok(id) = String::from_utf8(bytes) {
                if !id.is_empty() {
                    return Ok(id);
                }
            }
        }
        let vault_id = hex::encode(crypto::random_bytes::<16>());
        conn.execute(
            "INSERT OR IGNORE INTO meta (k, v) VALUES ('vault_id', ?1)",
            params![vault_id.as_bytes()],
        )?;
        restrict_file(path)?;
        let stored: Vec<u8> =
            conn.query_row("SELECT v FROM meta WHERE k='vault_id'", [], |row| {
                row.get(0)
            })?;
        String::from_utf8(stored).map_err(|_| BsvError::msg("corrupt vault_id"))
    }

    pub fn unlock(path: &Path, passphrase: &str) -> Result<Self> {
        if !path.exists() {
            return Err(BsvError::msg("vault not initialized; run `bsv init`"));
        }
        let conn = Connection::open(path)?;
        let salt: Vec<u8> =
            conn.query_row("SELECT v FROM meta WHERE k='salt'", [], |row| row.get(0))?;
        let nonce: Vec<u8> =
            conn.query_row("SELECT v FROM meta WHERE k='dek_nonce'", [], |row| {
                row.get(0)
            })?;
        let wrapped: Vec<u8> =
            conn.query_row("SELECT v FROM meta WHERE k='dek_wrapped'", [], |row| {
                row.get(0)
            })?;
        let kek = crypto::derive_kek(passphrase, &salt)?;
        let dek_plain = crypto::open(&kek, &nonce, &wrapped)?;
        if dek_plain.len() != KEY_LEN {
            return Err(BsvError::msg("corrupt wrapped DEK"));
        }
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&dek_plain);
        restrict_file(path)?;
        Ok(Self {
            conn,
            dek: SecretKey::from_bytes(bytes),
        })
    }

    pub fn verify_passphrase(path: &Path, passphrase: &str) -> Result<()> {
        if passphrase.is_empty() {
            return Err(BsvError::msg("vault passphrase must not be empty"));
        }
        let _ = Self::unlock(path, passphrase)?;
        Ok(())
    }

    pub fn put(&self, name: &str, kind: &str, value: &str) -> Result<String> {
        if name.is_empty() || value.is_empty() {
            return Err(BsvError::msg("secret name and value are required"));
        }
        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT phantom FROM secrets WHERE name=?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        let phantom = existing.unwrap_or_else(|| phantom_for(value));
        let (nonce, ciphertext) = crypto::seal(&self.dek, value.as_bytes())?;
        self.conn.execute(
            "INSERT INTO secrets (name, kind, phantom, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(name) DO UPDATE SET
                kind=excluded.kind,
                nonce=excluded.nonce,
                ciphertext=excluded.ciphertext",
            params![name, kind, phantom, nonce, ciphertext],
        )?;
        Ok(phantom)
    }

    pub fn list(&self) -> Result<Vec<SecretMeta>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, kind, phantom FROM secrets ORDER BY name")?;
        let rows = stmt.query_map([], |row| {
            Ok(SecretMeta {
                name: row.get(0)?,
                kind: row.get(1)?,
                phantom: row.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get(&self, name: &str) -> Result<UnlockedSecret> {
        let (kind, phantom, nonce, ciphertext): (String, String, Vec<u8>, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT kind, phantom, nonce, ciphertext FROM secrets WHERE name=?1",
                params![name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?
            .ok_or_else(|| BsvError::msg(format!("secret `{name}` not found")))?;
        let plain = crypto::open(&self.dek, &nonce, &ciphertext)?;
        let value = String::from_utf8(plain.to_vec())
            .map_err(|_| BsvError::msg("secret is not valid UTF-8"))?;
        Ok(UnlockedSecret {
            name: name.to_string(),
            kind,
            phantom,
            value: Zeroizing::new(value),
        })
    }

    pub fn unlock_all(&self) -> Result<Vec<UnlockedSecret>> {
        let metas = self.list()?;
        let mut out = Vec::new();
        for meta in metas {
            out.push(self.get(&meta.name)?);
        }
        Ok(out)
    }

    pub fn contains(&self, name: &str) -> Result<bool> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM secrets WHERE name=?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Write several secrets atomically.
    pub fn put_all(&self, items: &[(String, String, Zeroizing<String>)]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for (name, kind, value) in items {
            self.put(name, kind, value)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        let n = self
            .conn
            .execute("DELETE FROM secrets WHERE name=?1", params![name])?;
        if n == 0 {
            return Err(BsvError::msg(format!("secret `{name}` not found")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(name: &str, value: &str) -> (String, String, Zeroizing<String>) {
        (name.into(), "openai".into(), Zeroizing::new(value.into()))
    }

    #[test]
    fn put_all_rolls_back_every_write_when_one_fails() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("vault.sqlite");
        let vault = Vault::init(&path, "correct horse battery").unwrap();
        vault.put("kept", "openai", "original-value-0001").unwrap();

        let failed = vault.put_all(&[
            item("kept", "replacement-value-0002"),
            item("fresh", "fresh-value-00000003"),
            item("broken", ""),
        ]);
        assert!(failed.is_err());
        assert_eq!(*vault.get("kept").unwrap().value, "original-value-0001");
        assert!(!vault.contains("fresh").unwrap());
        assert_eq!(vault.list().unwrap().len(), 1);

        vault
            .put_all(&[
                item("kept", "replacement-value-0002"),
                item("fresh", "fresh-value-00000003"),
            ])
            .unwrap();
        drop(vault);
        let vault = Vault::unlock(&path, "correct horse battery").unwrap();
        assert_eq!(*vault.get("kept").unwrap().value, "replacement-value-0002");
        assert_eq!(*vault.get("fresh").unwrap().value, "fresh-value-00000003");
    }
}

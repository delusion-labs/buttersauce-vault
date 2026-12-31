use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::error::{BsvError, Result};
use crate::vault::Vault;

pub struct ImportPlan {
    pub name: String,
    pub kind: String,
    pub source: String,
    pub value: zeroize::Zeroizing<String>,
}

pub fn plan_gh() -> Result<Vec<ImportPlan>> {
    let home = std::env::var("HOME").map_err(|_| BsvError::msg("HOME is not set"))?;
    let path = PathBuf::from(home).join(".config/gh/hosts.yml");
    if !path.exists() {
        return Err(BsvError::msg(
            "gh hosts.yml not found at ~/.config/gh/hosts.yml",
        ));
    }
    let text = fs::read_to_string(&path)?;
    let mut token = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("oauth_token:") {
            let value = rest.trim().trim_matches('"').trim_matches('\'').to_string();
            if !value.is_empty() {
                token = Some(value);
                break;
            }
        }
    }
    let token = token.ok_or_else(|| BsvError::msg("no oauth_token in gh hosts.yml"))?;
    Ok(vec![ImportPlan {
        name: "gh".into(),
        kind: "github".into(),
        source: path.display().to_string(),
        value: zeroize::Zeroizing::new(token),
    }])
}

const RECOGNIZED: &[(&str, &str)] = &[
    ("OPENAI_API_KEY", "openai"),
    ("ANTHROPIC_API_KEY", "anthropic"),
    ("GEMINI_API_KEY", "gemini"),
    ("OPENROUTER_API_KEY", "openrouter"),
    ("GH_TOKEN", "github"),
    ("GITHUB_TOKEN", "github"),
];

pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(BsvError::msg(
            "INVALID: secret names must be 1-64 characters of letters, digits, '.', '_' or '-'",
        ))
    }
}

/// Check an API credential before it is stored. Messages never echo input.
pub fn validate_credential(name: &str, kind: &str, value: &str) -> Result<()> {
    validate_name(name)?;
    if !crate::binding::CREDENTIAL_KINDS.contains(&kind) {
        return Err(BsvError::msg(
            "INVALID: unsupported credential kind (use github, openai, anthropic, gemini or openrouter)",
        ));
    }
    if value.len() < crate::phantom::MIN_SECRET_LEN {
        return Err(BsvError::msg(
            "INVALID: credential is too short (minimum 12 characters)",
        ));
    }
    if value.len() > crate::proto::MAX_SECRET {
        return Err(BsvError::msg("INVALID: credential is too large"));
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(BsvError::msg(
            "INVALID: credential must be printable ASCII without spaces",
        ));
    }
    Ok(())
}

pub fn plan_env(cwd: &Path) -> Result<Vec<ImportPlan>> {
    let mut plans = Vec::new();
    for (name, kind) in RECOGNIZED.iter().copied() {
        if let Ok(value) = std::env::var(name) {
            if validate_credential(name, kind, &value).is_ok() {
                plans.push(ImportPlan {
                    name: name.to_string(),
                    kind: kind.into(),
                    source: format!("env:{name}"),
                    value: zeroize::Zeroizing::new(value),
                });
            }
        }
    }
    let dotenv = cwd.join(".env");
    if dotenv.is_file() {
        let text = fs::read_to_string(&dotenv)?;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let key = key.strip_prefix("export ").unwrap_or(key).trim();
            let value = value
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string();
            if key.is_empty() || value.is_empty() {
                continue;
            }
            if plans.iter().any(|plan| plan.name == key) {
                continue;
            }
            // Only recognized provider credentials are usable in a session.
            let Some(kind) = RECOGNIZED
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, kind)| kind.to_string())
            else {
                continue;
            };
            if validate_credential(key, &kind, &value).is_err() {
                eprintln!("skipping {key}: value is too short or malformed to be a credential");
                continue;
            }
            plans.push(ImportPlan {
                name: key.to_string(),
                kind,
                source: dotenv.display().to_string(),
                value: zeroize::Zeroizing::new(value),
            });
        }
    }
    if plans.is_empty() {
        return Err(BsvError::msg("no importable credentials found (looked for OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, OPENROUTER_API_KEY, GH_TOKEN, GITHUB_TOKEN); use `bsv import key --name NAME --kind KIND` for others"));
    }
    Ok(plans)
}

pub fn plan_named_key(name: &str, value: String) -> Result<ImportPlan> {
    plan_named_key_as(name, None, value)
}

pub fn plan_named_key_as(name: &str, kind: Option<&str>, value: String) -> Result<ImportPlan> {
    let value = zeroize::Zeroizing::new(value);
    if name.is_empty() || value.is_empty() {
        return Err(BsvError::msg("key name and value are required"));
    }
    let kind = match kind {
        Some(kind) => kind.to_string(),
        None => match kind_for_name(name).as_str() {
            "generic" => kind_for_value(&value).to_string(),
            known => known.to_string(),
        },
    };
    if kind == "generic" {
        return Err(BsvError::msg(
            "cannot tell which provider this key belongs to; pass --kind github|openai|anthropic|gemini|openrouter",
        ));
    }
    validate_credential(name, &kind, &value)?;
    Ok(ImportPlan {
        name: name.to_string(),
        kind,
        source: "prompt".into(),
        value,
    })
}

fn kind_for_value(value: &str) -> &'static str {
    for (prefix, kind) in [
        ("ghp_", "github"),
        ("gho_", "github"),
        ("ghu_", "github"),
        ("ghs_", "github"),
        ("github_pat_", "github"),
        ("sk-ant-", "anthropic"),
        ("sk-or-", "openrouter"),
        ("sk-", "openai"),
        ("AIza", "gemini"),
    ] {
        if value.starts_with(prefix) {
            return kind;
        }
    }
    "generic"
}

fn kind_for_name(name: &str) -> String {
    let upper = name.to_ascii_uppercase();
    if upper.contains("GITHUB") || upper == "GH_TOKEN" || upper == "GH" {
        "github".into()
    } else if upper.contains("OPENAI") {
        "openai".into()
    } else if upper.contains("ANTHROPIC") {
        "anthropic".into()
    } else if upper.contains("GEMINI") {
        "gemini".into()
    } else if upper.contains("OPENROUTER") {
        "openrouter".into()
    } else {
        "generic".into()
    }
}

pub fn confirm_plans(plans: &[ImportPlan], yes: bool) -> Result<bool> {
    println!("Secrets to import (values hidden):");
    for plan in plans {
        println!(
            "  {}  kind={}  source={}",
            plan.name, plan.kind, plan.source
        );
    }
    if yes {
        return Ok(true);
    }
    print!("Import these secrets into the vault? [y/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES"))
}

pub fn apply_plans(vault: &Vault, plans: &[ImportPlan]) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for plan in plans {
        vault.put(&plan.name, &plan.kind, &plan.value)?;
        names.push(plan.name.clone());
    }
    Ok(names)
}

pub fn confirm_shred(yes_shred: bool) -> Result<bool> {
    if yes_shred {
        return Ok(true);
    }
    print!("Shred/overwrite plaintext sources after import? Default is keep originals. [y/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES"))
}

pub fn shred_sources(plans: &[ImportPlan]) -> Result<()> {
    for plan in plans {
        if plan.source.starts_with("env:") || plan.source == "prompt" {
            continue;
        }
        let path = Path::new(&plan.source);
        if path.ends_with("hosts.yml") {
            continue;
        }
        if path.is_file() {
            let len = fs::metadata(path)?.len() as usize;
            fs::write(path, vec![0u8; len.max(1)])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_import_takes_only_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join(".env"),
            "DEBUG=1\nexport OPENROUTER_API_KEY=\"sk-or-v1-abcdefghijklmnop\"\nGEMINI_API_KEY=short\n",
        )
        .unwrap();
        let plans = plan_env(tmp.path()).unwrap();
        assert!(plans
            .iter()
            .any(|p| p.name == "OPENROUTER_API_KEY" && p.kind == "openrouter"));
        assert!(!plans
            .iter()
            .any(|p| p.name == "DEBUG" || p.value.as_str() == "short"));
    }

    #[test]
    fn named_keys_need_a_provider_and_length() {
        assert_eq!(
            plan_named_key("work", "ghp_abcdefghijklmnop".into())
                .unwrap()
                .kind,
            "github"
        );
        assert!(plan_named_key("work", "abcdefghijklmnop".into()).is_err());
        assert!(plan_named_key_as("work", Some("openai"), "abcdefghijklmnop".into()).is_ok());
        assert!(plan_named_key("gh", "short".into()).is_err());
        assert!(validate_credential("../x", "github", "abcdefghijklmnop").is_err());
        assert!(validate_credential("x", "ssh", "abcdefghijklmnop").is_err());
    }
}

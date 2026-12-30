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

pub fn plan_env(cwd: &Path) -> Result<Vec<ImportPlan>> {
    let mut plans = Vec::new();
    for (name, kind) in [
        ("OPENAI_API_KEY", "openai"),
        ("ANTHROPIC_API_KEY", "anthropic"),
        ("GEMINI_API_KEY", "gemini"),
        ("OPENROUTER_API_KEY", "openrouter"),
        ("GH_TOKEN", "github"),
        ("GITHUB_TOKEN", "github"),
    ] {
        if let Ok(value) = std::env::var(name) {
            if !value.is_empty() {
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
            let kind = kind_for_name(key);
            plans.push(ImportPlan {
                name: key.to_string(),
                kind,
                source: dotenv.display().to_string(),
                value: zeroize::Zeroizing::new(value),
            });
        }
    }
    if plans.is_empty() {
        return Err(BsvError::msg("no importable environment secrets found"));
    }
    Ok(plans)
}

pub fn plan_named_key(name: &str, value: String) -> Result<ImportPlan> {
    if name.is_empty() || value.is_empty() {
        return Err(BsvError::msg("key name and value are required"));
    }
    Ok(ImportPlan {
        name: name.to_string(),
        kind: kind_for_name(name),
        source: "prompt".into(),
        value: zeroize::Zeroizing::new(value),
    })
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

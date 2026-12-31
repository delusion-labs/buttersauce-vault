//! Client side of paired approval for every gated command.

use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bsv_core::approver::{ApprovalSubmission, PendingChallenge};
use bsv_core::client::Client;
use bsv_core::signer::{self, ApproverKey};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::{BsvError, Result};

#[derive(Debug, Clone, Default)]
pub struct ApprovalOpts {
    pub key: Option<PathBuf>,
    pub dir: Option<PathBuf>,
    pub grant: Option<String>,
}

static OPTS: OnceLock<ApprovalOpts> = OnceLock::new();

pub fn configure(opts: ApprovalOpts) {
    let _ = OPTS.set(opts);
}

fn opts() -> ApprovalOpts {
    OPTS.get().cloned().unwrap_or_default()
}

/// True when the user named a way to obtain a signature up front.
pub fn configured() -> bool {
    let o = opts();
    o.key.is_some() || o.dir.is_some() || o.grant.is_some()
}

/// Refuse to expose an approver key or hand-off directory to the sandbox.
pub fn check_outside(cwd: &Path) -> Result<()> {
    let o = opts();
    let Ok(cwd) = std::fs::canonicalize(cwd) else {
        return Ok(());
    };
    for path in [o.key, o.dir].into_iter().flatten() {
        if std::fs::canonicalize(&path).is_ok_and(|p| p.starts_with(&cwd)) {
            return Err(BsvError::msg(format!(
                "{} is inside the working directory and would be visible to the sandboxed command; move it elsewhere",
                path.display()
            )));
        }
    }
    Ok(())
}

pub fn approver_passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    if let Ok(value) = std::env::var("BSV_APPROVER_PASSPHRASE") {
        return Ok(Zeroizing::new(value));
    }
    let ask = |prompt: &str| {
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(|e| BsvError::msg(format!("approver passphrase prompt failed: {e}")))
    };
    let first = ask("Approver key passphrase: ")?;
    if confirm && *ask("Confirm approver key passphrase: ")? != *first {
        return Err(BsvError::msg("passphrases do not match"));
    }
    Ok(first)
}

fn read_tty_line(prompt: &str) -> Result<String> {
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| BsvError::msg(format!("cannot open terminal: {e}")))?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let mut line = String::new();
    BufReader::new(tty).read_line(&mut line)?;
    Ok(line.trim().to_string())
}

/// Show the request and, once confirmed, sign it with a local key.
pub fn review_and_sign(
    key: &Path,
    challenge: &PendingChallenge,
    yes: bool,
) -> Result<ApprovalSubmission> {
    eprint!("{}", signer::describe(challenge));
    if !yes {
        let answer = read_tty_line("Approve and sign? [y/N] ")?;
        if !matches!(answer.as_str(), "y" | "Y" | "yes") {
            return Err(BsvError::msg("approval declined"));
        }
    }
    let key = ApproverKey::load(key, &approver_passphrase(false)?)?;
    Ok(key.sign(challenge)?)
}

fn remaining(challenge: &PendingChallenge) -> Duration {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Duration::from_secs((challenge.expires_at - now).max(0) as u64)
}

async fn via_dir(dir: &Path, challenge: &PendingChallenge) -> Result<ApprovalSubmission> {
    let id = &challenge.challenge_nonce;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BsvError::msg("daemon sent a malformed challenge"));
    }
    let out = dir.join(format!("{id}.challenge"));
    let reply = dir.join(format!("{id}.sig"));
    let encoded = signer::encode_challenge(challenge)? + "\n";
    bsv_core::audit_export::write_private(&out, encoded.as_bytes())?;
    eprintln!(
        "bsv: waiting for approval. Sign {} with `bsv-approver sign --file ...` and save the result as {}",
        out.display(),
        reply.display()
    );
    let deadline = Instant::now() + remaining(challenge);
    let result = loop {
        if let Ok(text) = std::fs::read_to_string(&reply) {
            if !text.trim().is_empty() {
                break signer::decode_signature(&text).map_err(BsvError::from);
            }
        }
        if Instant::now() >= deadline {
            break Err(BsvError::msg("timed out waiting for approval"));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&reply);
    result
}

fn via_terminal(challenge: &PendingChallenge) -> Result<ApprovalSubmission> {
    let encoded = signer::encode_challenge(challenge)?;
    eprint!("{}", signer::describe(challenge));
    eprintln!("\nRun this on your approver device:\n\n  bsv-approver sign {encoded}\n");
    let line = read_tty_line("Paste the signature (empty to cancel): ")?;
    if line.is_empty() {
        return Err(BsvError::msg("approval cancelled"));
    }
    Ok(signer::decode_signature(&line)?)
}

/// Call a daemon operation, obtaining a signed approval if one is required.
pub async fn call_gated(client: &Client, op: &str, mut body: Value) -> Result<Value> {
    let o = opts();
    if let Some(grant) = &o.grant {
        if body.get("approval_grant").is_none() {
            body["approval_grant"] = Value::String(grant.clone());
        }
    }
    let required = match client.call(op, body.clone()).await {
        Err(bsv_core::BsvError::ApprovalRequired(required)) => required,
        other => return Ok(other?),
    };
    let challenge: PendingChallenge = serde_json::from_value(*required)
        .map_err(|e| BsvError::msg(format!("daemon sent a malformed challenge: {e}")))?;
    let sub = if let Some(key) = &o.key {
        let yes = std::env::var("BSV_APPROVER_YES").as_deref() == Ok("1");
        review_and_sign(key, &challenge, yes)?
    } else if let Some(dir) = &o.dir {
        via_dir(dir, &challenge).await?
    } else if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
        via_terminal(&challenge)?
    } else {
        return Err(BsvError::msg(format!(
            "APPROVAL_REQUIRED: `{}` needs a signed approval. Run it in a terminal, or pass --approver-key FILE or --approval-dir DIR (see APPROVALS.md)",
            challenge.scope.action
        )));
    };
    if sub.challenge_id != challenge.challenge_nonce {
        return Err(BsvError::msg("that signature is for a different request"));
    }
    body["approval"] = serde_json::to_value(sub).map_err(|e| BsvError::msg(e.to_string()))?;
    Ok(client.call(op, body).await?)
}

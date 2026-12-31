//! Gated daemon operations. When the daemon answers `APPROVAL_REQUIRED`, the
//! request and its secrets stay here until a signature arrives, the user
//! cancels, or the challenge expires. The WebView only sees the challenge.

use crate::wire::{self, ApprovalProof, CallError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const IMPORT_KINDS: &[&str] = &["github", "openai", "anthropic", "gemini", "openrouter"];
const CHALLENGE_PREFIX: &str = "bsvc1.";
const MAX_ENCODED: usize = 64 * 1024;
/// Upper bound on how long secrets are held, matching the daemon's TTL cap.
const MAX_HOLD: Duration = Duration::from_secs(60);
const MALFORMED: &str = "Daemon sent a malformed approval challenge";
const EXPIRED: &str = "This approval request has expired. Start the action again.";
const BUSY: &str = "Finish or cancel the pending approval first";

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Scope {
    action: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    branch: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    path_or_ref: String,
    #[serde(default)]
    payload_sha256: String,
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct PendingChallenge {
    vault_id: String,
    challenge_nonce: String,
    requester_uid: u32,
    scope: Scope,
    issued_at: i64,
    expires_at: i64,
}

/// Every field an approval signature covers, plus the command that signs it.
#[derive(Debug, Clone, Serialize)]
pub struct Challenge {
    pub challenge_id: String,
    pub vault_id: String,
    pub action: String,
    pub host: String,
    pub repo: String,
    pub branch: String,
    pub method: String,
    pub path_or_ref: String,
    pub payload_sha256: String,
    pub session_id: Option<String>,
    pub requester_uid: u32,
    pub issued_at: i64,
    pub expires_at: i64,
    pub sign_command: String,
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let body = text.trim_end_matches('=');
    if body.is_empty() || text.len() - body.len() > 2 || body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for byte in body.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

impl Challenge {
    /// Build the review from the encoded challenge, which is what
    /// `bsv-approver` will sign. Only base64 reaches the shell command.
    pub fn decode(encoded: &str) -> Result<Self, String> {
        if encoded.len() > MAX_ENCODED {
            return Err(MALFORMED.into());
        }
        let bytes = encoded
            .strip_prefix(CHALLENGE_PREFIX)
            .and_then(decode_base64)
            .ok_or(MALFORMED)?;
        let pending: PendingChallenge = serde_json::from_slice(&bytes).map_err(|_| MALFORMED)?;
        if pending.challenge_nonce.is_empty() || pending.scope.action.is_empty() {
            return Err(MALFORMED.into());
        }
        let scope = pending.scope;
        Ok(Self {
            challenge_id: pending.challenge_nonce,
            vault_id: pending.vault_id,
            action: scope.action,
            host: scope.host,
            repo: scope.repo,
            branch: scope.branch,
            method: scope.method,
            path_or_ref: scope.path_or_ref,
            payload_sha256: scope.payload_sha256,
            session_id: scope.session_id,
            requester_uid: pending.requester_uid,
            issued_at: pending.issued_at,
            expires_at: pending.expires_at,
            sign_command: format!("bsv-approver sign {encoded}"),
        })
    }

    fn from_required(body: &Value) -> Result<Self, String> {
        let encoded = body
            .get("encoded")
            .and_then(Value::as_str)
            .ok_or(MALFORMED)?;
        let challenge = Self::decode(encoded)?;
        if body.get("challenge_id").and_then(Value::as_str) != Some(&challenge.challenge_id) {
            return Err(MALFORMED.into());
        }
        Ok(challenge)
    }

    fn mentions(&self, needle: &str) -> bool {
        [
            &self.host,
            &self.repo,
            &self.branch,
            &self.method,
            &self.path_or_ref,
        ]
        .iter()
        .any(|field| field.contains(needle))
    }
}

/// A daemon operation that may need approval, holding its secrets.
pub enum Operation {
    Import {
        name: String,
        kind: String,
        value: Zeroizing<String>,
        vault_passphrase: Option<Zeroizing<String>>,
    },
    Remove {
        name: String,
        vault_passphrase: Zeroizing<String>,
    },
    Backup {
        vault_passphrase: Zeroizing<String>,
        export_passphrase: Zeroizing<String>,
    },
    Restore {
        vault_passphrase: Zeroizing<String>,
        export_passphrase: Zeroizing<String>,
        backup: Value,
        overwrite: bool,
    },
}

impl Operation {
    pub fn import(
        name: String,
        kind: String,
        value: Zeroizing<String>,
        vault_passphrase: Option<Zeroizing<String>>,
    ) -> Result<Self, String> {
        if !IMPORT_KINDS.contains(&kind.as_str()) {
            return Err(
                "INVALID: unsupported credential kind (use github, openai, anthropic, gemini or openrouter)"
                    .into(),
            );
        }
        Ok(Self::Import {
            name,
            kind,
            value,
            vault_passphrase: vault_passphrase.filter(|pass| !pass.is_empty()),
        })
    }

    /// The `action` the daemon must put in the challenge for this operation.
    fn action(&self) -> &'static str {
        match self {
            Self::Import { .. } => "import",
            Self::Remove { .. } => "rm",
            Self::Backup { .. } => "vault_export",
            Self::Restore { .. } => "vault_restore",
        }
    }

    pub fn send(
        &self,
        socket: &Path,
        approval: Option<&ApprovalProof>,
    ) -> Result<Value, CallError> {
        match self {
            Self::Import {
                name,
                kind,
                value,
                vault_passphrase,
            } => wire::import(
                socket,
                name,
                kind,
                value,
                vault_passphrase.as_ref().map(|pass| pass.as_str()),
                approval,
            ),
            Self::Remove {
                name,
                vault_passphrase,
            } => wire::remove_secret(socket, name, vault_passphrase, approval),
            Self::Backup {
                vault_passphrase,
                export_passphrase,
            } => wire::export_backup(socket, vault_passphrase, export_passphrase, approval),
            Self::Restore {
                vault_passphrase,
                export_passphrase,
                backup,
                overwrite,
            } => wire::restore_backup(
                socket,
                vault_passphrase,
                export_passphrase,
                backup,
                *overwrite,
                approval,
            ),
        }
    }
}

/// What the WebView learns about a gated operation.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Done {
        action: &'static str,
        path: Option<String>,
    },
    ApprovalRequired {
        challenge: Box<Challenge>,
        remaining_ms: u64,
    },
    /// The signed retry failed and the request was discarded.
    Failed { message: String },
}

struct Held {
    operation: Operation,
    challenge: Challenge,
    deadline: Instant,
}

#[derive(Default)]
struct Slot {
    held: Option<Held>,
    busy: bool,
    /// Bumped by every cancel so an in-flight start cannot store secrets.
    generation: u64,
}

#[derive(Clone)]
pub struct Gate {
    socket: PathBuf,
    slot: Arc<Mutex<Slot>>,
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

fn hold_time(expires_at: i64) -> Duration {
    let expiry = Duration::from_secs(u64::try_from(expires_at).unwrap_or(0));
    expiry.saturating_sub(now()).min(MAX_HOLD)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Stores a finished backup and returns where it went.
pub type SaveBackup<'a> = &'a dyn Fn(&Value) -> Result<String, String>;

fn finish(action: &'static str, body: &Value, save: SaveBackup) -> Result<Outcome, String> {
    let path = if action == "vault_export" {
        Some(save(body)?)
    } else {
        None
    };
    Ok(Outcome::Done { action, path })
}

impl Gate {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            slot: Arc::default(),
        }
    }

    fn slot(&self) -> MutexGuard<'_, Slot> {
        let mut slot = self
            .slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot
            .held
            .as_ref()
            .is_some_and(|held| Instant::now() >= held.deadline)
        {
            slot.held = None;
        }
        slot
    }

    /// Drop any held request, wiping its secrets.
    pub fn cancel(&self) {
        let mut slot = self.slot();
        slot.held = None;
        slot.generation += 1;
    }

    pub fn is_idle(&self) -> Result<(), String> {
        let slot = self.slot();
        if slot.busy || slot.held.is_some() {
            return Err(BUSY.into());
        }
        Ok(())
    }

    /// The challenge still waiting for a signature, if any.
    pub fn pending(&self) -> Option<Outcome> {
        self.slot()
            .held
            .as_ref()
            .map(|held| Outcome::ApprovalRequired {
                challenge: Box::new(held.challenge.clone()),
                remaining_ms: millis(held.deadline.saturating_duration_since(Instant::now())),
            })
    }

    pub fn start(&self, operation: Operation, save: SaveBackup) -> Result<Outcome, String> {
        let generation = {
            let mut slot = self.slot();
            if slot.busy || slot.held.is_some() {
                return Err(BUSY.into());
            }
            slot.busy = true;
            slot.generation
        };
        let result = operation.send(&self.socket, None);
        let action = operation.action();
        let body = match result {
            Err(CallError::ApprovalRequired(body)) => body,
            other => {
                drop(operation);
                self.slot().busy = false;
                return finish(action, &other?, save);
            }
        };
        let mut slot = self.slot();
        slot.busy = false;
        if slot.generation != generation {
            return Err("Approval was cancelled".into());
        }
        let challenge = Challenge::from_required(&body)?;
        if challenge.action != action {
            return Err(MALFORMED.into());
        }
        if let Operation::Import { value, .. } = &operation {
            if !value.is_empty() && challenge.mentions(value) {
                return Err(
                    "INVALID: the secret name contains the secret value; choose another name"
                        .into(),
                );
            }
        }
        let hold = hold_time(challenge.expires_at);
        if hold.is_zero() {
            return Err(EXPIRED.into());
        }
        let outcome = Outcome::ApprovalRequired {
            challenge: Box::new(challenge.clone()),
            remaining_ms: millis(hold),
        };
        slot.held = Some(Held {
            operation,
            challenge,
            deadline: Instant::now() + hold,
        });
        drop(slot);
        let reaper = self.clone();
        std::thread::spawn(move || {
            std::thread::sleep(hold);
            // Taking the lock discards an expired request.
            drop(reaper.slot());
        });
        Ok(outcome)
    }

    /// Retry the held request with a signature. Input that cannot be used is
    /// an `Err` and keeps the request; once sent, the request is discarded.
    pub fn complete(
        &self,
        challenge_id: &str,
        signed: &str,
        save: SaveBackup,
    ) -> Result<Outcome, String> {
        let (held, proof) = {
            let mut slot = self.slot();
            let Some(held) = slot.held.as_ref() else {
                return Ok(Outcome::Failed {
                    message:
                        "This approval request expired or was cancelled. Start the action again."
                            .into(),
                });
            };
            if held.challenge.challenge_id != challenge_id {
                return Err("That approval request is no longer current".into());
            }
            let proof = wire::decode_signature(signed)?;
            if proof.challenge_id != held.challenge.challenge_id {
                return Err("That signature is for a different approval request".into());
            }
            if proof.signature.len() != 128 {
                return Err("The signature is incomplete. Paste the full bsvs1 line.".into());
            }
            let held = slot.held.take().ok_or(EXPIRED)?;
            slot.busy = true;
            (held, proof)
        };
        let action = held.operation.action();
        let result = held.operation.send(&self.socket, Some(&proof));
        // The daemon burns the challenge on the first attempt either way.
        drop(held);
        self.slot().busy = false;
        Ok(result
            .map_err(String::from)
            .and_then(|body| finish(action, &body, save))
            .unwrap_or_else(|message| Outcome::Failed { message }))
    }

    #[cfg(test)]
    pub fn holds_secrets(&self) -> bool {
        self.slot.lock().expect("slot").held.is_some()
    }
}

#[cfg(test)]
pub fn no_backup(_: &Value) -> Result<String, String> {
    Err("unexpected backup".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::mock::{MockDaemon, Reply};
    use serde_json::json;

    const ID: &str = "00112233445566778899aabbccddeeff";

    fn encode_base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn now_s() -> i64 {
        now().as_secs() as i64
    }

    fn required(action: &str, path: &str, ttl: i64) -> Value {
        let mut body = json!({
            "vault_id": "vault",
            "challenge_nonce": ID,
            "requester_uid": 1000,
            "scope": {"action": action, "host": "api.github.com", "repo": "org/repo",
                "branch": "main", "method": "POST", "path_or_ref": path,
                "payload_sha256": "ff".repeat(32)},
            "issued_at": now_s(),
            "expires_at": now_s() + ttl
        });
        body["encoded"] = json!(format!(
            "bsvc1.{}",
            encode_base64(body.to_string().as_bytes())
        ));
        body["challenge_id"] = json!(ID);
        body
    }

    fn secret(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.into())
    }

    fn removal() -> Operation {
        Operation::Remove {
            name: "example".into(),
            vault_passphrase: secret("vault-pass-canary"),
        }
    }

    fn signature(id: &str) -> String {
        format!("bsvs1.{id}.abcd.{}", "ef".repeat(64))
    }

    fn gated(action: &'static str) -> MockDaemon {
        MockDaemon::start(move |req| {
            if req["body"].get("approval").is_some() {
                Reply::Ok(json!({"ciphertext": "sealed"}))
            } else {
                Reply::Approval(required(action, "example", 60))
            }
        })
    }

    #[test]
    fn every_gated_operation_retries_the_same_request_with_approval() {
        let cases = [
            (
                "import",
                "Import",
                Operation::import(
                    "example".into(),
                    "github".into(),
                    secret("import-secret-canary"),
                    Some(secret("vault-pass-canary")),
                )
                .expect("import"),
            ),
            ("rm", "Rm", removal()),
            (
                "vault_export",
                "VaultExport",
                Operation::Backup {
                    vault_passphrase: secret("vault-pass-canary"),
                    export_passphrase: secret("backup-pass-canary"),
                },
            ),
            (
                "vault_restore",
                "VaultRestore",
                Operation::Restore {
                    vault_passphrase: secret("vault-pass-canary"),
                    export_passphrase: secret("backup-pass-canary"),
                    backup: json!({"ciphertext": "backup-canary"}),
                    overwrite: true,
                },
            ),
        ];
        for (action, op, operation) in cases {
            let daemon = gated(action);
            let gate = Gate::new(daemon.socket.clone());
            let save = |body: &Value| {
                assert_eq!(body["ciphertext"], "sealed");
                Ok("/saved.json".to_owned())
            };
            let shown =
                serde_json::to_value(gate.start(operation, &save).expect("start")).expect("json");
            assert_eq!(shown["status"], "approval_required");
            assert!(!shown.to_string().contains("canary"), "{shown}");
            let pending = serde_json::to_string(&gate.pending()).expect("json");
            assert!(!pending.contains("canary"), "{pending}");
            let challenge = &shown["challenge"];
            for (key, value) in [
                ("action", action),
                ("host", "api.github.com"),
                ("repo", "org/repo"),
                ("branch", "main"),
                ("method", "POST"),
                ("path_or_ref", "example"),
                ("challenge_id", ID),
            ] {
                assert_eq!(challenge[key], value);
            }
            assert_eq!(challenge["payload_sha256"], "ff".repeat(32));
            assert_eq!(challenge["requester_uid"], 1000);
            assert!(challenge["expires_at"].as_i64().expect("expiry") > now_s());
            assert!(challenge["sign_command"]
                .as_str()
                .expect("command")
                .starts_with("bsv-approver sign bsvc1."));

            let done = gate.complete(ID, &signature(ID), &save).expect("complete");
            match done {
                Outcome::Done { action: got, path } => {
                    assert_eq!(got, action);
                    assert_eq!(path.is_some(), action == "vault_export");
                }
                other => panic!("expected completion, got {other:?}"),
            }
            assert!(!gate.holds_secrets());

            let requests = daemon.requests();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0]["op"], op);
            assert_eq!(requests[1]["op"], op);
            let mut retried = requests[1]["body"].clone();
            let approval = retried
                .as_object_mut()
                .expect("body")
                .remove("approval")
                .expect("approval");
            assert_eq!(
                approval,
                json!({"challenge_id": ID, "key_id": "abcd", "signature": "ef".repeat(64)})
            );
            assert_eq!(retried, requests[0]["body"]);
        }
    }

    #[test]
    fn unusable_input_keeps_the_request_and_cancel_drops_it() {
        let daemon = gated("rm");
        let gate = Gate::new(daemon.socket.clone());
        gate.start(removal(), &no_backup).expect("start");
        assert!(gate.start(removal(), &no_backup).is_err());
        for bad in [
            "garbage".to_owned(),
            signature("ffff"),
            format!("bsvs1.{ID}.abcd.ef"),
        ] {
            assert!(gate.complete(ID, &bad, &no_backup).is_err());
            assert!(gate.holds_secrets());
        }
        assert_eq!(daemon.requests().len(), 1);
        gate.cancel();
        assert!(!gate.holds_secrets());
        assert!(gate.pending().is_none());
        assert!(matches!(
            gate.complete(ID, &signature(ID), &no_backup),
            Ok(Outcome::Failed { .. })
        ));
        assert_eq!(daemon.requests().len(), 1);
    }

    #[test]
    fn expiry_drops_secrets_without_any_further_call() {
        let daemon = MockDaemon::start(|_| Reply::Approval(required("rm", "example", 2)));
        let gate = Gate::new(daemon.socket.clone());
        gate.start(removal(), &no_backup).expect("start");
        assert!(gate.holds_secrets());
        let limit = Instant::now() + Duration::from_secs(5);
        while gate.holds_secrets() {
            assert!(Instant::now() < limit, "expired secrets were kept");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn rejected_signature_discards_the_request() {
        let daemon = MockDaemon::start(|req| {
            if req["body"].get("approval").is_some() {
                Reply::Err("DENIED_POLICY", "approval signature verification failed")
            } else {
                Reply::Approval(required("rm", "example", 60))
            }
        });
        let gate = Gate::new(daemon.socket.clone());
        gate.start(removal(), &no_backup).expect("start");
        match gate.complete(ID, &signature(ID), &no_backup) {
            Ok(Outcome::Failed { message }) => {
                assert_eq!(
                    message,
                    "DENIED_POLICY: approval signature verification failed"
                );
            }
            other => panic!("expected failure, got {other:?}"),
        }
        assert!(!gate.holds_secrets());
    }

    #[test]
    fn unsafe_challenges_are_refused() {
        let mut shell = required("rm", "example", 60);
        shell["encoded"] = json!("bsvc1.e30=; rm -rf ~");
        let mut swapped = required("rm", "example", 60);
        swapped["challenge_id"] = json!("ffff");
        for body in [
            shell,
            swapped,
            required("vault_export", "example", 60),
            required("rm", "example", -5),
        ] {
            let daemon = MockDaemon::start(move |_| Reply::Approval(body.clone()));
            let gate = Gate::new(daemon.socket.clone());
            assert!(gate.start(removal(), &no_backup).is_err());
            assert!(!gate.holds_secrets());
            gate.is_idle().expect("gate is usable again");
        }

        let daemon = MockDaemon::start(|_| {
            Reply::Approval(required("import", "import-secret-canary (github)", 60))
        });
        let gate = Gate::new(daemon.socket.clone());
        let operation = Operation::import(
            "import-secret-canary".into(),
            "github".into(),
            secret("import-secret-canary"),
            None,
        )
        .expect("import");
        let error = gate.start(operation, &no_backup).expect_err("echo");
        assert!(!error.contains("canary"));
        assert!(!gate.holds_secrets());
    }

    #[test]
    fn import_accepts_only_supported_kinds() {
        for kind in ["github", "openai", "anthropic", "gemini", "openrouter"] {
            Operation::import("n".into(), kind.into(), secret("v"), None).expect(kind);
        }
        for kind in ["generic", "ssh", ""] {
            assert!(Operation::import("n".into(), kind.into(), secret("v"), None).is_err());
        }
    }
}

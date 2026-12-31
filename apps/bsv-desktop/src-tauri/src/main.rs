#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod audit_export;
mod gate;
mod wire;

use gate::{Challenge, Gate, Operation, Outcome};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{Emitter, Manager};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

#[derive(Serialize)]
struct Status {
    initialized: bool,
    unlocked: bool,
    approvers_enrolled: usize,
    tier: String,
    expired: bool,
    license_expires_at: Option<i64>,
    org_id: Option<String>,
    policy_seq: Option<u64>,
    policy_expires_at: Option<i64>,
    siem_enabled: bool,
    siem_drop_count: u64,
    siem_config_error: Option<String>,
    siem_last_error: Option<String>,
    bwrap_version: Option<String>,
    bwrap_supported: bool,
}

#[derive(Serialize)]
struct SecretMetadata {
    name: String,
    name_redacted: bool,
    kind: String,
    fingerprint: Option<String>,
    scopes: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct ProfileHost {
    host: String,
    #[serde(default)]
    inject: bool,
    #[serde(default)]
    org_blocked: bool,
}

#[derive(Deserialize, Serialize)]
struct ProfileSummary {
    name: String,
    #[serde(default)]
    hosts: Vec<ProfileHost>,
    #[serde(default)]
    methods: Vec<String>,
    #[serde(default)]
    org_blocked_methods: Vec<String>,
    #[serde(default)]
    restricted_paths: Vec<String>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct OrgConstraints {
    denied_path_prefixes: Vec<String>,
    allowed_ssh_hosts: Vec<String>,
    denied_ssh_hosts: Vec<String>,
    allowed_hosts: Vec<String>,
    denied_hosts: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Profiles {
    profiles: Vec<ProfileSummary>,
    org_constraints: Option<OrgConstraints>,
}

/// A queued session approval as listed by the daemon.
#[derive(Deserialize, Serialize)]
struct Approval {
    id: String,
    #[serde(default, skip_serializing)]
    encoded: String,
    #[serde(default, skip_serializing)]
    challenge_id: String,
    profile: String,
    #[serde(default)]
    argv0: String,
    #[serde(default)]
    github_app: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    ssh_key: Option<String>,
    requester_pid: i32,
    remaining_ms: u64,
    /// Absent when the daemon sent no usable challenge; such a request can
    /// only be denied.
    #[serde(skip_deserializing)]
    challenge: Option<Challenge>,
}

#[derive(Serialize)]
struct LedgerRow {
    seq: i64,
    ts: i64,
    kind: String,
    profile: Option<String>,
    host: Option<String>,
    method: Option<String>,
    path: Option<String>,
    reason: Option<String>,
}

#[derive(Serialize)]
struct DrillReceipt {
    passed: bool,
    tripwire: bool,
    seq: u64,
    hash: String,
}

fn socket() -> PathBuf {
    std::env::var_os("BSV_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/buttersauce-vault/vaultd.sock"))
}

fn gate() -> &'static Gate {
    static GATE: OnceLock<Gate> = OnceLock::new();
    GATE.get_or_init(|| Gate::new(socket()))
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|_| "Desktop task failed".to_owned())?
}

#[tauri::command]
fn status() -> Result<Status, String> {
    let response = wire::call(&socket(), "DesktopStatus", &serde_json::json!({}))?;
    if !required_bool(&response, "unlocked")? {
        // Locking, from anywhere, voids the daemon's challenges.
        gate().cancel();
    }
    let license = response.get("license").ok_or("Invalid daemon response")?;
    let siem = response.get("siem").ok_or("Invalid daemon response")?;
    let org = response.get("org_policy").filter(|item| item.is_object());
    static BWRAP: OnceLock<Option<(u32, u32, u32)>> = OnceLock::new();
    let bwrap = *BWRAP.get_or_init(bsv_sandbox::current_bwrap_version);
    Ok(Status {
        initialized: required_bool(&response, "initialized")?,
        unlocked: required_bool(&response, "unlocked")?,
        approvers_enrolled: response
            .get("approvers_enrolled")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize,
        tier: required_string(license, "tier")?.to_owned(),
        expired: required_bool(license, "expired")?,
        license_expires_at: license.get("expires_at").and_then(Value::as_i64),
        org_id: org
            .and_then(|v| v.get("org_id"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        policy_seq: org
            .and_then(|v| v.get("policy_seq"))
            .and_then(Value::as_u64),
        policy_expires_at: org
            .and_then(|v| v.get("expires_at"))
            .and_then(Value::as_i64),
        siem_enabled: required_bool(siem, "enabled")?,
        siem_drop_count: siem
            .get("drop_count")
            .and_then(Value::as_u64)
            .ok_or("Invalid daemon response")?,
        siem_config_error: siem
            .get("config_error")
            .and_then(Value::as_str)
            .map(str::to_owned),
        siem_last_error: siem
            .get("last_error")
            .and_then(Value::as_str)
            .map(str::to_owned),
        bwrap_version: bwrap.map(|(major, minor, patch)| format!("{major}.{minor}.{patch}")),
        bwrap_supported: bwrap.is_some_and(bsv_sandbox::bwrap_meets_floor),
    })
}

#[tauri::command]
fn list_metadata() -> Result<Vec<SecretMetadata>, String> {
    let response = wire::call(&socket(), "ListMetadata", &serde_json::json!({}))?;
    metadata_from_response(&response)
}

/// Bound hosts for API credentials, allowed hosts for SSH keys, and the
/// repository and permissions for GitHub Apps.
fn scopes_of(secret: &Value) -> Vec<String> {
    let mut scopes: Vec<String> = Vec::new();
    let hosts = secret
        .get("hosts")
        .or_else(|| secret.get("allowed_hosts"))
        .and_then(Value::as_array);
    for host in hosts.into_iter().flatten().filter_map(Value::as_str) {
        if !scopes.iter().any(|known| known == host) {
            scopes.push(host.to_owned());
        }
    }
    if let Some(repo) = secret.get("repo").and_then(Value::as_str) {
        scopes.push(repo.to_owned());
    }
    if let Some(permissions) = secret.get("permissions").and_then(Value::as_object) {
        scopes.extend(
            permissions
                .iter()
                .filter_map(|(name, level)| Some(format!("{name}={}", level.as_str()?))),
        );
    }
    scopes
}

fn metadata_from_response(response: &Value) -> Result<Vec<SecretMetadata>, String> {
    let secrets = response
        .get("secrets")
        .and_then(Value::as_array)
        .ok_or("Invalid daemon response")?;
    secrets
        .iter()
        .map(|secret| {
            Ok(SecretMetadata {
                name: required_string(secret, "name")?.to_owned(),
                name_redacted: required_bool(secret, "name_redacted")?,
                kind: required_string(secret, "kind")?.to_owned(),
                fingerprint: secret
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                scopes: scopes_of(secret),
            })
        })
        .collect()
}

#[tauri::command]
async fn unlock(passphrase: String) -> Result<(), String> {
    blocking(move || wire::unlock(&socket(), passphrase).map(|_| ())).await
}

#[tauri::command]
fn lock() -> Result<(), String> {
    gate().cancel();
    wire::call(&socket(), "Lock", &serde_json::json!({})).map(|_| ())
}

fn no_backup(_: &Value) -> Result<String, String> {
    Err("Unexpected backup response".into())
}

fn save_backup(app: &tauri::AppHandle, body: &Value) -> Result<String, String> {
    save_export(app, "buttersauce-vault-backup.json", body)
}

#[tauri::command]
async fn import_secret(
    name: String,
    kind: String,
    value: String,
    vault_passphrase: Option<String>,
) -> Result<Outcome, String> {
    let operation = Operation::import(
        name,
        kind,
        Zeroizing::new(value),
        vault_passphrase.map(Zeroizing::new),
    )?;
    blocking(move || gate().start(operation, &no_backup)).await
}

#[tauri::command]
async fn remove_secret(name: String, vault_passphrase: String) -> Result<Outcome, String> {
    let operation = Operation::Remove {
        name,
        vault_passphrase: Zeroizing::new(vault_passphrase),
    };
    blocking(move || gate().start(operation, &no_backup)).await
}

#[tauri::command]
fn profiles() -> Result<Profiles, String> {
    let body = wire::call(&socket(), "ProfileList", &serde_json::json!({}))?;
    serde_json::from_value(body).map_err(|_| "Invalid daemon response".into())
}

fn approvals_from_response(body: &Value) -> Result<Vec<Approval>, String> {
    let mut approvals: Vec<Approval> = serde_json::from_value(
        body.get("approvals")
            .cloned()
            .ok_or("Invalid daemon response")?,
    )
    .map_err(|_| "Invalid daemon response")?;
    for approval in &mut approvals {
        approval.challenge = Challenge::decode(&approval.encoded)
            .ok()
            .filter(|challenge| challenge.challenge_id == approval.challenge_id);
    }
    Ok(approvals)
}

#[tauri::command]
fn approvals() -> Result<Vec<Approval>, String> {
    let body = wire::call(&socket(), "ApprovalList", &serde_json::json!({}))?;
    approvals_from_response(&body)
}

#[tauri::command]
fn decide_approval(
    id: String,
    approved: bool,
    signed: Option<String>,
    key_id: Option<String>,
    signature: Option<String>,
) -> Result<(), String> {
    wire::decide_approval(
        &socket(),
        &id,
        approved,
        signed.as_deref(),
        key_id.as_deref(),
        signature.as_deref(),
    )
    .map(|_| ())
}

fn ledger_from_response(body: &Value) -> Result<Vec<LedgerRow>, String> {
    let rows = body
        .get("rows")
        .and_then(Value::as_array)
        .ok_or("Invalid daemon response")?;
    rows.iter()
        .map(|row| {
            let detail: Value = serde_json::from_str(required_string(row, "detail_json")?)
                .map_err(|_| "Invalid audit detail")?;
            let text = |key| detail.get(key).and_then(Value::as_str).map(str::to_owned);
            Ok(LedgerRow {
                seq: row
                    .get("seq")
                    .and_then(Value::as_i64)
                    .ok_or("Invalid daemon response")?,
                ts: row
                    .get("ts")
                    .and_then(Value::as_i64)
                    .ok_or("Invalid daemon response")?,
                kind: required_string(row, "kind")?.to_owned(),
                profile: text("profile"),
                host: text("host"),
                method: text("method"),
                path: text("path").map(|path| path.split('?').next().unwrap_or("").to_owned()),
                reason: text("reason"),
            })
        })
        .collect()
}

#[tauri::command]
fn ledger() -> Result<Vec<LedgerRow>, String> {
    let body = wire::call(
        &socket(),
        "DesktopAuditList",
        &serde_json::json!({ "limit": 200 }),
    )?;
    ledger_from_response(&body)
}

#[tauri::command]
async fn verify_chain() -> Result<(), String> {
    blocking(verify_chain_blocking).await
}

fn verify_chain_blocking() -> Result<(), String> {
    let result = wire::call_slow(&socket(), "AuditVerify", &serde_json::json!({}))?;
    if result.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err("Audit chain verification failed".into());
    }
    Ok(())
}

#[tauri::command]
fn audit_pubkey() -> Result<String, String> {
    audit_export::pubkey(&socket())
}

fn save_export(app: &tauri::AppHandle, filename: &str, body: &Value) -> Result<String, String> {
    let path = app
        .dialog()
        .file()
        .set_file_name(filename)
        .blocking_save_file()
        .ok_or("Export cancelled")?
        .into_path()
        .map_err(|_| "Invalid export path")?;
    let bytes = serde_json::to_vec_pretty(body).map_err(|_| "Cannot encode export")?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|error| format!("Cannot create export: {error}"))?;
    file.write_all(&bytes)
        .map_err(|error| format!("Cannot write export: {error}"))?;
    Ok(path.display().to_string())
}

fn require_export_license() -> Result<(), String> {
    let state = status()?;
    if state.expired {
        return Err(
            "The installed license is expired; exports require an active Pro or Team license"
                .into(),
        );
    }
    if !matches!(state.tier.as_str(), "Pro" | "Team") {
        return Err("Exports require a Pro or Team license".into());
    }
    Ok(())
}

#[tauri::command]
async fn export_audit(app: tauri::AppHandle) -> Result<audit_export::Exported, String> {
    blocking(move || {
        require_export_license()?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        let out = app
            .dialog()
            .file()
            .set_title("Choose a name for the new audit export folder")
            .set_file_name(format!("buttersauce-audit-{stamp}"))
            .blocking_save_file()
            .ok_or("Export cancelled")?
            .into_path()
            .map_err(|_| "Invalid export path")?;
        audit_export::download(&socket(), &out, None, None)
    })
    .await
}

#[tauri::command]
async fn export_backup(
    app: tauri::AppHandle,
    vault_passphrase: String,
    passphrase: String,
) -> Result<Outcome, String> {
    let operation = Operation::Backup {
        vault_passphrase: Zeroizing::new(vault_passphrase),
        export_passphrase: Zeroizing::new(passphrase),
    };
    blocking(move || gate().start(operation, &|body| save_backup(&app, body))).await
}

/// Read an encrypted backup. Only the fields the daemon expects are kept.
fn read_backup(path: &Path) -> Result<Value, String> {
    #[derive(Deserialize, Serialize)]
    struct Backup {
        v: u32,
        kdf: String,
        salt: String,
        nonce: String,
        ciphertext: String,
        sha256: String,
    }
    let unreadable = |error: std::io::Error| format!("Cannot read backup: {error}");
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err("Backup path is not a regular file".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(wire::MAX_FRAME as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(unreadable)?;
    if bytes.len() > wire::MAX_FRAME {
        return Err("Backup file is too large to restore".into());
    }
    let backup: Backup =
        serde_json::from_slice(&bytes).map_err(|_| "This file is not a vault backup")?;
    serde_json::to_value(backup).map_err(|_| "Cannot encode backup".into())
}

#[tauri::command]
async fn restore_backup(
    app: tauri::AppHandle,
    vault_passphrase: String,
    passphrase: String,
    overwrite: bool,
) -> Result<Outcome, String> {
    let vault_passphrase = Zeroizing::new(vault_passphrase);
    let export_passphrase = Zeroizing::new(passphrase);
    blocking(move || {
        gate().is_idle()?;
        let path = app
            .dialog()
            .file()
            .set_title("Choose a vault backup to restore")
            .add_filter("Vault backup", &["json"])
            .blocking_pick_file()
            .ok_or("Restore cancelled")?
            .into_path()
            .map_err(|_| "Invalid backup path")?;
        let operation = Operation::Restore {
            vault_passphrase,
            export_passphrase,
            backup: read_backup(&path)?,
            overwrite,
        };
        gate().start(operation, &no_backup)
    })
    .await
}

#[tauri::command]
async fn complete_pending_approval(
    app: tauri::AppHandle,
    challenge_id: String,
    signed: String,
) -> Result<Outcome, String> {
    blocking(move || gate().complete(&challenge_id, &signed, &|body| save_backup(&app, body))).await
}

#[tauri::command]
fn cancel_pending_approval() {
    gate().cancel();
}

#[tauri::command]
fn pending_approval() -> Option<Outcome> {
    gate().pending()
}

fn drill_blocking() -> Result<DrillReceipt, String> {
    let path = if cfg!(debug_assertions) {
        std::env::var_os("BSV_DESKTOP_BSV")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/bsv"))
    } else {
        PathBuf::from("/usr/bin/bsv")
    };
    drill_with(&socket(), &path)
}

fn drill_with(socket_path: &Path, bsv_path: &Path) -> Result<DrillReceipt, String> {
    let response = wire::call(socket_path, "Status", &serde_json::json!({}))?;
    if !required_bool(&response, "unlocked")? {
        return Err("Unlock the vault before running the drill".into());
    }
    let socket_value = socket_path
        .to_str()
        .ok_or("Invalid daemon socket path")?
        .to_owned();
    let child = bsv_sandbox::spawn_cli_with_env(
        bsv_path,
        &["drill", "--no-unlock"],
        &[("BSV_SOCKET".into(), socket_value)],
    )
    .map_err(|error| format!("Cannot start drill: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("Cannot wait for drill: {error}"))?;
    let stdout = Zeroizing::new(output.stdout);
    let _stderr = Zeroizing::new(output.stderr);
    if !output.status.success() {
        return Err("Drill failed; run bsv drill in a terminal for details".into());
    }
    let text = std::str::from_utf8(&stdout).map_err(|_| "Invalid drill output")?;
    if !text.lines().any(|line| line == "bsv drill: PASS")
        || !text
            .lines()
            .any(|line| line == "bsv drill: tripwire killed the PID tree")
    {
        return Err("Drill did not report a tripwire pass".into());
    }
    let receipt = text
        .lines()
        .find_map(|line| line.strip_prefix("bsv drill receipt seq="))
        .ok_or("Drill did not report a receipt")?;
    let (seq, hash) = receipt
        .split_once(" hash=")
        .ok_or("Invalid drill receipt")?;
    let seq = seq.parse::<u64>().map_err(|_| "Invalid drill receipt")?;
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Invalid drill receipt".into());
    }
    Ok(DrillReceipt {
        passed: true,
        tripwire: true,
        seq,
        hash: hash.to_owned(),
    })
}

#[tauri::command]
async fn run_drill() -> Result<DrillReceipt, String> {
    tauri::async_runtime::spawn_blocking(drill_blocking)
        .await
        .map_err(|_| "Drill task failed".to_owned())?
}

#[tauri::command]
fn tray_state(app: tauri::AppHandle, state: &str) -> Result<(), String> {
    let bytes: &[u8] = match state {
        "locked" => include_bytes!("../icons/icon.png"),
        "unlocked" => include_bytes!("../icons/unlocked.png"),
        "alert" => include_bytes!("../icons/alert.png"),
        _ => return Err("Invalid tray state".into()),
    };
    let icon = tauri::image::Image::from_bytes(bytes).map_err(|_| "Invalid tray icon")?;
    let tray = app.tray_by_id("vault").ok_or("Tray unavailable")?;
    tray.set_icon(Some(icon))
        .map_err(|_| "Cannot update tray icon")?;
    tray.set_tooltip(Some(format!("Buttersauce Vault — {state}")))
        .map_err(|_| "Cannot update tray status")?;
    Ok(())
}

#[tauri::command]
fn notify_tripwire() -> Result<(), String> {
    notify_rust::Notification::new()
        .summary("Buttersauce Vault")
        .body("Tripwire fired. The session was terminated.")
        .auto_icon()
        .show()
        .map(|_| ())
        .map_err(|_| "Cannot show tripwire notification".into())
}

fn required_bool(value: &Value, key: &str) -> Result<bool, String> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| "Invalid daemon response".to_owned())
}

fn required_string<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid daemon response".to_owned())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            use tauri::menu::{Menu, MenuItem};
            use tauri::tray::TrayIconBuilder;
            let open = MenuItem::with_id(app, "open", "Open", true, None::<&str>)?;
            let lock = MenuItem::with_id(app, "lock", "Lock Vault", true, None::<&str>)?;
            let drill = MenuItem::with_id(app, "drill", "Run Drill", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &lock, &drill, &quit])?;
            let icon = app.default_window_icon().ok_or("Missing tray icon")?.clone();
            TrayIconBuilder::with_id("vault").icon(icon).menu(&menu)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => {
                        if let Some(window) = app.get_webview_window("main") {
                            if let Err(error) = window.show().and_then(|_| window.set_focus()) {
                                eprintln!("Cannot open desktop window: {error}");
                            }
                        }
                    }
                    "lock" => {
                        std::thread::spawn(move || {
                            gate().cancel();
                            if wire::call(&socket(), "Lock", &serde_json::json!({})).is_err() {
                                if let Err(error) = notify_rust::Notification::new().summary("Buttersauce Vault")
                                    .body("Could not lock the vault. Open the application for details.").auto_icon().show() {
                                    eprintln!("Cannot report lock failure: {error}");
                                }
                            }
                        });
                    }
                    "drill" => {
                        if let Err(error) = app.emit("run-drill", ()) {
                            eprintln!("Cannot request drill: {error}");
                        }
                    }
                    "quit" => {
                        gate().cancel();
                        app.exit(0);
                    }
                    _ => {}
                }).build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                if let Err(error) = window.hide() {
                    eprintln!("Cannot hide desktop window: {error}");
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            status,
            list_metadata,
            unlock,
            lock,
            remove_secret,
            import_secret,
            profiles,
            approvals,
            decide_approval,
            complete_pending_approval,
            cancel_pending_approval,
            pending_approval,
            ledger,
            verify_chain,
            audit_pubkey,
            export_audit,
            export_backup,
            restore_backup,
            run_drill,
            tray_state,
            notify_tripwire
        ])
        .run(tauri::generate_context!())?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{ApprovalProof, CallError};
    use serde_json::json;
    use std::cell::RefCell;
    use std::process::Child;
    use std::thread;
    use std::time::{Duration, Instant};

    struct Daemon(Child);

    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start_daemon(dir: &tempfile::TempDir, siem: &Path) -> (Daemon, PathBuf) {
        let socket = dir.path().join("run/vaultd.sock");
        let daemon = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/debug/buttersauce-vaultd");
        let env = [
            ("BSV_HOME", dir.path().join("home")),
            ("BSV_RUNTIME_DIR", dir.path().join("run")),
            ("BSV_ETC_DIR", dir.path().join("etc")),
            ("BSV_SOCKET", socket.clone()),
            ("BSV_ORG_PUBKEY", dir.path().join("no-org-key")),
            ("BSV_ORG_POLICY", dir.path().join("no-org-policy")),
            ("BSV_SIEM_CONFIG", siem.to_path_buf()),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_string_lossy().into_owned()));
        let mut env = env.to_vec();
        env.push(("BSV_KDF_FAST".into(), "1".into()));
        let child = bsv_sandbox::spawn_daemon(&daemon, &env)
            .expect("build workspace binaries before desktop tests");
        let daemon = Daemon(child);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "daemon socket did not appear");
            thread::sleep(Duration::from_millis(20));
        }
        (daemon, socket)
    }

    const PASS: &str = "test-passphrase";
    const BACKUP_PASS: &str = "backup-passphrase";

    fn binary(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/debug")
            .join(name)
    }

    fn secret(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.into())
    }

    fn import(socket: &Path, name: &str, kind: &str, value: &str) -> Result<Value, CallError> {
        wire::import(socket, name, kind, value, None, None)
    }

    fn import_op(name: &str, kind: &str, value: &str) -> Operation {
        Operation::import(name.into(), kind.into(), secret(value), None).expect("import op")
    }

    fn remove_op(name: &str) -> Operation {
        Operation::Remove {
            name: name.into(),
            vault_passphrase: secret(PASS),
        }
    }

    fn backup_op() -> Operation {
        Operation::Backup {
            vault_passphrase: secret(PASS),
            export_passphrase: secret(BACKUP_PASS),
        }
    }

    fn challenge_of(result: Result<Value, CallError>) -> Value {
        match result {
            Err(CallError::ApprovalRequired(body)) => *body,
            other => panic!("expected an approval challenge, got {other:?}"),
        }
    }

    fn pending_of(outcome: Outcome) -> Challenge {
        match outcome {
            Outcome::ApprovalRequired {
                challenge,
                remaining_ms,
            } => {
                assert!(remaining_ms > 0 && remaining_ms <= 60_000);
                *challenge
            }
            other => panic!("expected a pending approval, got {other:?}"),
        }
    }

    fn queued_approvals(socket: &Path) -> Vec<Approval> {
        let body = wire::call(socket, "ApprovalList", &json!({})).expect("approval list");
        approvals_from_response(&body).expect("approvals")
    }

    fn queue_run(
        socket: &Path,
        body: Value,
    ) -> (thread::JoinHandle<Result<Value, String>>, Approval) {
        let request_socket = socket.to_path_buf();
        let request = thread::spawn(move || wire::call_slow(&request_socket, "RunStart", &body));
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(first) = queued_approvals(socket).into_iter().next() {
                return (request, first);
            }
            assert!(Instant::now() < deadline, "approval did not appear");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn end_session(socket: &Path, session: &Value) {
        wire::call(
            socket,
            "RunEnd",
            &json!({
                "session_id": session["session_id"].as_str().expect("session_id"),
                "session_token": session["session_token"].as_str().expect("session_token"),
                "exit_code": 0
            }),
        )
        .expect("end session");
    }

    /// The real `bsv-approver` binary with a throwaway key.
    struct Approver {
        key: String,
        key_id: String,
        pubkey: String,
    }

    impl Approver {
        fn run(args: &[&str]) -> String {
            let env = [
                (
                    "BSV_APPROVER_PASSPHRASE".to_owned(),
                    "approver-passphrase".to_owned(),
                ),
                ("BSV_KDF_FAST".to_owned(), "1".to_owned()),
            ];
            let output = bsv_sandbox::spawn_cli_with_env(&binary("bsv-approver"), args, &env)
                .expect("build workspace binaries before desktop tests")
                .wait_with_output()
                .expect("approver output");
            assert!(
                output.status.success(),
                "bsv-approver: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).expect("utf-8")
        }

        fn generate(dir: &Path) -> Self {
            let key = dir.join("approver.key").to_string_lossy().into_owned();
            let out = Self::run(&["keygen", "--key", &key]);
            let field = |prefix: &str| {
                out.lines()
                    .find_map(|line| line.strip_prefix(prefix))
                    .expect("keygen output")
                    .to_owned()
            };
            Self {
                key_id: field("key_id="),
                pubkey: field("pubkey="),
                key,
            }
        }

        /// Run the command exactly as the desktop offers it for copying.
        fn sign(&self, command: &str) -> String {
            let encoded = command
                .strip_prefix("bsv-approver sign ")
                .expect("sign command");
            Self::run(&["sign", "--yes", "--key", &self.key, encoded])
                .trim()
                .to_owned()
        }

        fn sign_body(&self, body: &Value) -> ApprovalProof {
            let encoded = body["encoded"].as_str().expect("encoded");
            let challenge = Challenge::decode(encoded).expect("challenge");
            wire::decode_signature(&self.sign(&challenge.sign_command)).expect("proof")
        }
    }

    #[test]
    fn metadata_does_not_expose_extra_daemon_fields() {
        let response = json!({
            "secrets": [{
                "name": "example",
                "name_redacted": false,
                "kind": "github",
                "hosts": ["api.github.com", "api.github.com"],
                "phantom": "phantom-canary",
                "value": "secret-canary",
                "webhook_hmac_secret": "sink-canary"
            }, {
                "name": "deploy", "name_redacted": false, "kind": "ssh",
                "allowed_hosts": ["git.example.org"], "fingerprint": "SHA256:abc"
            }, {
                "name": "app", "name_redacted": false, "kind": "github_app",
                "repo": "org/repo", "permissions": {"contents": "read"}
            }]
        });
        let metadata = metadata_from_response(&response).expect("metadata");
        assert_eq!(metadata[0].scopes, ["api.github.com"]);
        assert_eq!(metadata[1].scopes, ["git.example.org"]);
        assert_eq!(metadata[2].scopes, ["org/repo", "contents=read"]);
        let output = serde_json::to_string(&metadata).expect("serialize");
        assert!(output.contains("example"));
        assert!(!output.contains("phantom-canary"));
        assert!(!output.contains("secret-canary"));
        assert!(!output.contains("sink-canary"));
    }

    #[test]
    fn unknown_profiles_and_unusable_approvals_do_not_break_listing() {
        let profiles: Profiles = serde_json::from_value(json!({
            "profiles": [{"name": "future", "new_field": true,
                "hosts": [{"host": "example.org", "extra": 1}]}],
            "org_constraints": {"allowed_hosts": ["example.org"]}
        }))
        .expect("profiles");
        assert_eq!(profiles.profiles[0].name, "future");
        assert!(profiles.profiles[0].methods.is_empty());

        let approvals = approvals_from_response(&json!({"approvals": [{
            "id": "a", "encoded": "", "challenge_id": "ab", "profile": "github",
            "requester_pid": 1, "remaining_ms": 10
        }]}))
        .expect("approvals");
        assert!(approvals[0].challenge.is_none());
    }

    #[test]
    fn backup_reader_accepts_only_backup_files() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("backup.json");
        assert!(read_backup(dir.path()).is_err());
        std::fs::write(&path, r#"{"other": 1}"#).expect("write");
        assert_eq!(
            read_backup(&path).expect_err("wrong shape"),
            "This file is not a vault backup"
        );
        std::fs::write(&path, vec![b' '; wire::MAX_FRAME + 1]).expect("write");
        assert!(read_backup(&path)
            .expect_err("too large")
            .contains("too large"));
        let backup = json!({"v": 1, "kdf": "k", "salt": "s", "nonce": "n",
            "ciphertext": "c", "sha256": "h"});
        let mut padded = backup.clone();
        padded["extra"] = json!("dropped");
        std::fs::write(&path, padded.to_string()).expect("write");
        assert_eq!(read_backup(&path).expect("backup"), backup);
    }

    #[test]
    fn real_daemon_unlock_and_metadata_stay_one_way() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let siem = dir.path().join("siem.toml");
        std::fs::write(&siem, "webhook_hmac_secret = \"sink-canary\"\n").expect("SIEM config");
        let (_daemon, socket) = start_daemon(&dir, &siem);
        let weak = wire::call(&socket, "Init", &json!({"passphrase": "short"}))
            .expect_err("weak passphrase");
        assert!(
            weak.starts_with("WEAK_PASSPHRASE: passphrase must be at least"),
            "{weak}"
        );
        wire::call_slow(&socket, "Init", &json!({"passphrase": PASS})).expect("init");
        wire::unlock(&socket, PASS.to_owned()).expect("unlock");
        import(&socket, "example", "github", "test-secret-canary").expect("import");
        let unsupported = String::from(
            import(&socket, "legacy", "generic", "test-secret-canary")
                .expect_err("generic kind must be rejected"),
        );
        assert_eq!(
            Err::<(), _>(unsupported),
            Operation::import("legacy".into(), "generic".into(), secret("x"), None).map(|_| ()),
            "desktop and daemon must agree on supported kinds"
        );
        let short = String::from(import(&socket, "short", "openai", "tiny").expect_err("short"));
        assert_eq!(
            short,
            "INVALID: credential is too short (minimum 12 characters)"
        );
        import(
            &socket,
            "test-secret-canary",
            "openai",
            "test-secret-canary",
        )
        .expect("import with sensitive metadata");

        let raw_list = wire::call(&socket, "List", &json!({})).expect("list");
        assert!(raw_list["secrets"][0].get("phantom").is_none());
        assert!(raw_list["secrets"][0]["hosts"].is_array());
        // Phantoms now exist only inside a session.
        let session = wire::call(
            &socket,
            "RunStart",
            &json!({"profile": "github", "argv0": "gh"}),
        )
        .expect("session");
        let phantom = session["phantom_env"]["GH_TOKEN"]
            .as_str()
            .expect("phantom")
            .to_owned();
        assert!(!phantom.is_empty());
        for operation in [
            "DesktopStatus",
            "ListMetadata",
            "ProfileList",
            "DesktopAuditList",
            "ApprovalList",
            "AuditPubkey",
        ] {
            let response = wire::call(&socket, operation, &json!({})).expect("UI response");
            let json = response.to_string();
            for canary in ["test-secret-canary", "sink-canary", phantom.as_str()] {
                assert!(!json.contains(canary), "{operation} exposed a canary");
            }
        }
        let response = wire::call(&socket, "ListMetadata", &json!({})).expect("list");
        assert!(!response.to_string().contains("phantom"));
        assert!(response["secrets"]
            .as_array()
            .expect("secrets")
            .iter()
            .any(|secret| secret["name_redacted"] == true));
        let metadata = metadata_from_response(&response).expect("metadata");
        assert!(metadata
            .iter()
            .any(|item| item.name == "example" && !item.scopes.is_empty()));
        let output = serde_json::to_string(&metadata).expect("serialize");
        assert!(output.contains("example"));
        assert!(!output.contains("test-secret-canary"));
        assert!(!output.contains("phantom"));
        end_session(&socket, &session);

        let profiles: Profiles = serde_json::from_value(
            wire::call(&socket, "ProfileList", &json!({})).expect("profiles"),
        )
        .expect("profile shape");
        assert!(profiles
            .profiles
            .iter()
            .any(|p| p.name == "github" && !p.hosts.is_empty() && !p.methods.is_empty()));
        let rows = ledger_from_response(
            &wire::call(&socket, "DesktopAuditList", &json!({"limit": 200})).expect("ledger"),
        )
        .expect("ledger shape");
        assert!(rows
            .iter()
            .any(|row| row.kind == "session_start" && row.profile.as_deref() == Some("github")));
        assert_eq!(audit_export::pubkey(&socket).expect("pubkey").len(), 64);
        let refused = audit_export::download(&socket, &dir.path().join("audit"), None, None)
            .expect_err("export needs a license");
        assert!(refused.starts_with("DENIED_POLICY: "), "{refused}");

        // The fail-closed queue cases run in the paired test, because an
        // approver is now required before anything is queued.
        let denied = wire::call(
            &socket,
            "RunStart",
            &json!({
                "profile": "github", "argv0": "test", "require_approval": true,
                "approval_timeout_s": 1
            }),
        )
        .expect_err("require_approval without a paired approver must fail closed");
        assert!(denied.contains("needs a paired approver"), "{denied}");
        assert!(queued_approvals(&socket).is_empty());

        let receipt = drill_with(&socket, &binary("bsv")).expect("desktop drill");
        assert!(receipt.passed && receipt.tripwire);
        let receipt = serde_json::to_string(&receipt).expect("receipt JSON");
        for canary in ["test-secret-canary", "sink-canary", phantom.as_str()] {
            assert!(!receipt.contains(canary));
        }
        wire::remove_secret(&socket, "example", PASS, None).expect("remove");
        wire::remove_secret(&socket, "test-secret-canary", PASS, None).expect("remove");
        let response = wire::call(&socket, "ListMetadata", &json!({})).expect("list");
        assert!(metadata_from_response(&response)
            .expect("metadata")
            .is_empty());
    }

    #[test]
    fn ledger_excludes_unrelated_secret_fields_and_query() {
        let body = json!({"rows": [{
            "seq": 1, "ts": 1, "kind": "deny",
            "detail_json": json!({
                "host": "example.org",
                "method": "GET",
                "profile": "github,llm",
                "reason": "credential-path",
                "path": "/resource?token=phantom-canary",
                "secret": "secret-canary",
                "webhook_hmac_secret": "sink-canary"
            }).to_string()
        }, {
            "seq": 2, "ts": 2, "kind": "legacy",
            "detail_json": json!({"host": null, "method": null, "profile": null,
                "reason": null, "path": null}).to_string()
        }]});
        let rows = ledger_from_response(&body).expect("ledger");
        assert_eq!(rows[0].method.as_deref(), Some("GET"));
        assert_eq!(rows[0].profile.as_deref(), Some("github,llm"));
        assert_eq!(rows[0].reason.as_deref(), Some("credential-path"));
        assert_eq!(rows[0].path.as_deref(), Some("/resource"));
        assert_eq!(rows[1].kind, "legacy");
        assert!(rows[1].host.is_none() && rows[1].reason.is_none());
        let output = serde_json::to_string(&rows).expect("serialize");
        assert!(output.contains("example.org"));
        assert!(!output.contains("phantom-canary"));
        assert!(!output.contains("secret-canary"));
        assert!(!output.contains("sink-canary"));
    }

    #[test]
    fn paired_device_signed_approval_and_backup_work_end_to_end() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let bad_siem = dir.path().join("bad-siem.toml");
        std::fs::write(
            &bad_siem,
            "webhook_hmac_secret = \"siem-leak-canary\"\nwebhook_url = [broken\n",
        )
        .expect("write bad siem");
        let (_daemon, socket) = start_daemon(&dir, &bad_siem);
        let gate = Gate::new(socket.clone());

        let st = wire::call(&socket, "DesktopStatus", &json!({})).expect("status");
        assert!(
            st["siem"]["config_error"].is_string(),
            "malformed siem.toml must surface config_error in DesktopStatus: {st}"
        );
        assert!(!st.to_string().contains("siem-leak-canary"));

        wire::call_slow(&socket, "Init", &json!({"passphrase": PASS})).expect("init");
        wire::unlock(&socket, PASS.to_owned()).expect("unlock");
        import(&socket, "example", "github", "test-secret-canary").expect("import");

        let wrong = String::from(
            wire::export_backup(&socket, "wrong-passphrase", BACKUP_PASS, None)
                .expect_err("export_backup must reject wrong vault_passphrase with 0 approvers"),
        );
        assert!(wrong.starts_with("BAD_PASSPHRASE: "), "{wrong}");
        let exp0 = wire::export_backup(&socket, PASS, BACKUP_PASS, None)
            .expect("export_backup must succeed with 0 approvers and valid passphrase");
        assert!(exp0.get("ciphertext").and_then(Value::as_str).is_some());
        assert!(!exp0.to_string().contains("test-secret-canary"));

        let restore = |overwrite| Operation::Restore {
            vault_passphrase: secret(PASS),
            export_passphrase: secret(BACKUP_PASS),
            backup: exp0.clone(),
            overwrite,
        };
        let exists = gate
            .start(restore(false), &no_backup)
            .expect_err("restore over existing secrets needs overwrite");
        assert!(exists.starts_with("EXISTS: "), "{exists}");

        assert!(
            wire::remove_secret(&socket, "example", "wrong-passphrase", None).is_err(),
            "remove_secret must reject wrong vault_passphrase with 0 approvers"
        );
        assert!(
            matches!(
                gate.start(remove_op("example"), &no_backup),
                Ok(Outcome::Done { action: "rm", .. })
            ),
            "remove_secret must succeed with 0 approvers and valid passphrase"
        );
        assert!(matches!(
            gate.start(restore(false), &no_backup),
            Ok(Outcome::Done {
                action: "vault_restore",
                ..
            })
        ));

        let overwrite = |pass: Option<&str>| {
            Operation::import(
                "example".into(),
                "github".into(),
                secret("test-secret-canary"),
                pass.map(secret),
            )
            .expect("import op")
        };
        assert!(
            gate.start(overwrite(None), &no_backup).is_err(),
            "replacing a secret needs the vault passphrase"
        );
        assert!(matches!(
            gate.start(overwrite(Some(PASS)), &no_backup),
            Ok(Outcome::Done {
                action: "import",
                ..
            })
        ));
        import(&socket, "second", "openai", "second-secret-canary").expect("import second");

        let approver = Approver::generate(dir.path());
        let paired = wire::call_slow(
            &socket,
            "ApproverPair",
            &json!({
                "label": "desktop-test-approver",
                "pubkey": approver.pubkey,
                "vault_passphrase": PASS
            }),
        )
        .expect("pair approver");
        assert_eq!(paired["key_id"].as_str(), Some(approver.key_id.as_str()));
        let st2 = wire::call(&socket, "DesktopStatus", &json!({})).expect("status2");
        assert_eq!(st2["approvers_enrolled"], 1);

        // 1. Without a signature, or with a forged one, gated operations fail closed.
        let forged = ApprovalProof {
            challenge_id: "0".repeat(32),
            key_id: approver.key_id.clone(),
            signature: "00".repeat(64),
        };
        for operation in [
            backup_op(),
            remove_op("example"),
            import_op("third", "anthropic", "third-secret-canary"),
            restore(true),
        ] {
            challenge_of(operation.send(&socket, None));
            assert!(
                matches!(
                    operation.send(&socket, Some(&forged)),
                    Err(CallError::Failed(_))
                ),
                "a forged approval must be rejected"
            );
        }

        // 2. A bad signature for a real challenge burns it and drops the secrets.
        let challenge = pending_of(gate.start(backup_op(), &no_backup).expect("start"));
        let bad = format!(
            "bsvs1.{}.{}.{}",
            challenge.challenge_id,
            approver.key_id,
            "00".repeat(64)
        );
        match gate.complete(&challenge.challenge_id, &bad, &no_backup) {
            Ok(Outcome::Failed { message }) => {
                assert!(message.starts_with("DENIED_POLICY: "), "{message}");
            }
            other => panic!("bad signature must fail, got {other:?}"),
        }
        assert!(!gate.holds_secrets());

        // 3. Every gated operation completes through the gate with bsv-approver.
        let saved = RefCell::new(Value::Null);
        let save = |body: &Value| {
            *saved.borrow_mut() = body.clone();
            Ok("saved".to_owned())
        };
        let approve = |operation: Operation, action: &str| -> ApprovalProof {
            let outcome = gate.start(operation, &save).expect("start");
            let shown = serde_json::to_string(&outcome).expect("json");
            assert!(
                !shown.contains("canary") && !shown.contains(PASS),
                "{shown}"
            );
            let challenge = pending_of(outcome);
            assert_eq!(challenge.action, action);
            let signed = approver.sign(&challenge.sign_command);
            match gate.complete(&challenge.challenge_id, &signed, &save) {
                Ok(Outcome::Done { action: done, .. }) => assert_eq!(done, action),
                other => panic!("signed {action} must succeed, got {other:?}"),
            }
            assert!(!gate.holds_secrets());
            wire::decode_signature(&signed).expect("proof")
        };
        let backup_proof = approve(backup_op(), "vault_export");
        let exported = saved.borrow().clone();
        assert!(exported.get("ciphertext").and_then(Value::as_str).is_some());
        assert!(
            !exported.to_string().contains("test-secret-canary"),
            "backup payload must be encrypted"
        );
        assert!(
            backup_op().send(&socket, Some(&backup_proof)).is_err(),
            "VaultExport approval must be strictly single-use"
        );

        // 4. Queued sessions: unsigned allow, deny and timeout fail closed.
        for decision in [Some(true), Some(false), None] {
            let (request, queued) = queue_run(
                &socket,
                json!({
                    "profile": "github", "argv0": "test", "require_approval": true,
                    "approval_timeout_s": if decision.is_some() { 5 } else { 1 }
                }),
            );
            match decision {
                Some(true) => {
                    // Bare same-UID self-approval without a signature is denied.
                    let decide = wire::call(
                        &socket,
                        "ApprovalDecide",
                        &json!({"id": queued.id, "approved": true}),
                    );
                    assert!(decide.is_err(), "unsigned same-UID allow must fail closed");
                }
                Some(false) => {
                    wire::decide_approval(&socket, &queued.id, false, None, None, None)
                        .expect("deny must succeed");
                }
                None => {}
            }
            let result = request.join().expect("request thread");
            assert!(
                result.is_err(),
                "unsigned approval, deny, and timeout must all fail closed"
            );
        }

        // 5. The card shows what is signed, and both signature forms work.
        for raw in [false, true] {
            let (request, queued) = queue_run(
                &socket,
                json!({
                    "profile": "github",
                    "argv0": "gh",
                    "allow": ["api.github.com"],
                    "require_approval": true,
                    "approval_timeout_s": 30
                }),
            );
            assert_eq!(queued.argv0, "gh");
            let challenge = queued.challenge.as_ref().expect("decoded challenge");
            let listed = wire::call(&socket, "ApprovalList", &json!({})).expect("list");
            let listed = &listed["approvals"][0];
            let shown = serde_json::to_value(challenge).expect("json");
            for key in [
                "challenge_id",
                "vault_id",
                "action",
                "host",
                "repo",
                "branch",
                "method",
                "path_or_ref",
                "payload_sha256",
                "requester_uid",
                "issued_at",
                "expires_at",
            ] {
                assert_eq!(shown[key], listed[key], "{key} differs from ApprovalList");
            }
            assert!(
                challenge.path_or_ref.contains("cmd=gh"),
                "run_session must bind command in path_or_ref: {shown}"
            );
            assert_eq!(
                challenge.payload_sha256.len(),
                64,
                "run_session must bind full intent hash in payload_sha256: {shown}"
            );
            // Unsigned allow is rejected client-side without burning the request.
            assert!(wire::decide_approval(&socket, &queued.id, true, None, None, None).is_err());
            let signed = approver.sign(&challenge.sign_command);
            if raw {
                let proof = wire::decode_signature(&signed).expect("proof");
                wire::decide_approval(
                    &socket,
                    &queued.id,
                    true,
                    None,
                    Some(&proof.key_id),
                    Some(&proof.signature),
                )
            } else {
                wire::decide_approval(&socket, &queued.id, true, Some(&signed), None, None)
            }
            .expect("signed allow must succeed");
            let session = request.join().expect("join").expect("RunStart approved");
            end_session(&socket, &session);
        }

        // 6. Removal approvals are single-use and bound to the secret name.
        let other = approver.sign_body(&challenge_of(remove_op("example").send(&socket, None)));
        assert!(
            remove_op("second").send(&socket, Some(&other)).is_err(),
            "Rm approval must be bound to secret name"
        );
        let rm_proof = approve(remove_op("example"), "rm");
        assert!(
            remove_op("second").send(&socket, Some(&rm_proof)).is_err(),
            "Rm approval must be strictly single-use"
        );
        approve(
            import_op("third", "anthropic", "third-secret-canary"),
            "import",
        );
        approve(restore(true), "vault_restore");
        let names: Vec<String> =
            metadata_from_response(&wire::call(&socket, "ListMetadata", &json!({})).expect("list"))
                .expect("metadata")
                .into_iter()
                .map(|item| item.name)
                .collect();
        for name in ["example", "second", "third"] {
            assert!(
                names.iter().any(|n| n == name),
                "{name} missing from {names:?}"
            );
        }
    }
}

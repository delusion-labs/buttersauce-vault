#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod wire;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::OnceLock;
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
    inject: bool,
    org_blocked: bool,
}

#[derive(Deserialize, Serialize)]
struct ProfileSummary {
    name: String,
    hosts: Vec<ProfileHost>,
    methods: Vec<String>,
    org_blocked_methods: Vec<String>,
    restricted_paths: Vec<String>,
}

#[derive(Deserialize, Serialize)]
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

#[derive(Deserialize, Serialize)]
struct Approval {
    id: String,
    #[serde(default)]
    challenge_id: String,
    #[serde(default)]
    challenge_nonce: String,
    #[serde(default)]
    vault_id: String,
    #[serde(default)]
    action: String,
    profile: String,
    #[serde(default)]
    argv0: String,
    #[serde(default)]
    github_app: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    ssh_key: Option<String>,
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
    requester_uid: u32,
    requester_pid: i32,
    #[serde(default)]
    issued_at: i64,
    #[serde(default)]
    expires_at: i64,
    remaining_ms: u64,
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

#[tauri::command]
fn status() -> Result<Status, String> {
    let response = wire::call(&socket(), "DesktopStatus", &serde_json::json!({}))?;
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
                scopes: secret
                    .get("allowed_hosts")
                    .and_then(Value::as_array)
                    .map(|hosts| {
                        hosts
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
        .collect()
}

#[tauri::command]
fn unlock(passphrase: String) -> Result<(), String> {
    wire::unlock(&socket(), passphrase).map(|_| ())
}

#[tauri::command]
fn lock() -> Result<(), String> {
    wire::call(&socket(), "Lock", &serde_json::json!({})).map(|_| ())
}

#[tauri::command]
fn remove_secret(
    name: String,
    vault_passphrase: String,
    approval_grant: Option<String>,
) -> Result<(), String> {
    let vault_passphrase = Zeroizing::new(vault_passphrase);
    wire::remove_secret(&socket(), name, vault_passphrase, approval_grant).map(|_| ())
}

#[tauri::command]
fn remove_challenge(name: String, key_id: Option<String>) -> Result<Value, String> {
    wire::remove_challenge(&socket(), &name, key_id.as_deref())
}

#[tauri::command]
fn import_secret(name: String, kind: String, value: String) -> Result<(), String> {
    wire::import(&socket(), name, kind, value).map(|_| ())
}

#[tauri::command]
fn profiles() -> Result<Profiles, String> {
    let body = wire::call(&socket(), "ProfileList", &serde_json::json!({}))?;
    serde_json::from_value(body).map_err(|_| "Invalid daemon response".into())
}

#[tauri::command]
fn approvals() -> Result<Vec<Approval>, String> {
    let body = wire::call(&socket(), "ApprovalList", &serde_json::json!({}))?;
    serde_json::from_value(
        body.get("approvals")
            .cloned()
            .ok_or("Invalid daemon response")?,
    )
    .map_err(|_| "Invalid daemon response".into())
}

#[tauri::command]
fn decide_approval(
    id: String,
    approved: bool,
    key_id: Option<String>,
    signature: Option<String>,
) -> Result<(), String> {
    wire::decide_approval(
        &socket(),
        &id,
        approved,
        key_id.as_deref(),
        signature.as_deref(),
    )
    .map(|_| ())
}

#[tauri::command]
fn backup_challenge(key_id: Option<String>) -> Result<Value, String> {
    wire::backup_challenge(&socket(), key_id.as_deref())
}

#[tauri::command]
fn submit_approval(
    challenge_id: String,
    key_id: String,
    signature: String,
) -> Result<Value, String> {
    wire::submit_approval(&socket(), &challenge_id, &key_id, &signature)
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
fn verify_chain() -> Result<(), String> {
    let result = wire::call(&socket(), "AuditVerify", &serde_json::json!({}))?;
    if result.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err("Audit chain verification failed".into());
    }
    Ok(())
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
async fn export_audit(app: tauri::AppHandle) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        require_export_license()?;
        let body = wire::call(
            &socket(),
            "DesktopAuditExportSigned",
            &serde_json::json!({}),
        )?;
        save_export(&app, "buttersauce-audit.json", &body)
    })
    .await
    .map_err(|_| "Export task failed".to_owned())?
}

#[tauri::command]
async fn export_backup(
    app: tauri::AppHandle,
    vault_passphrase: String,
    passphrase: String,
    approval_grant: Option<String>,
) -> Result<String, String> {
    let vault_passphrase = Zeroizing::new(vault_passphrase);
    let passphrase = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        let body = wire::export_backup(&socket(), vault_passphrase, passphrase, approval_grant)?;
        save_export(&app, "buttersauce-vault-backup.json", &body)
    })
    .await
    .map_err(|_| "Export task failed".to_owned())?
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
        &["drill"],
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
                    "quit" => app.exit(0),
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
            remove_challenge,
            import_secret,
            profiles,
            approvals,
            decide_approval,
            backup_challenge,
            submit_approval,
            ledger,
            verify_chain,
            export_audit,
            export_backup,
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

    #[test]
    fn metadata_does_not_expose_extra_daemon_fields() {
        let response = serde_json::json!({
            "secrets": [{
                "name": "example",
                "name_redacted": false,
                "kind": "github",
                "phantom": "phantom-canary",
                "value": "secret-canary",
                "webhook_hmac_secret": "sink-canary"
            }]
        });
        let metadata = metadata_from_response(&response).expect("metadata");
        let output = serde_json::to_string(&metadata).expect("serialize");
        assert!(output.contains("example"));
        assert!(!output.contains("phantom-canary"));
        assert!(!output.contains("secret-canary"));
        assert!(!output.contains("sink-canary"));
    }

    #[test]
    fn real_daemon_unlock_and_metadata_stay_one_way() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let socket = dir.path().join("run/vaultd.sock");
        let daemon = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/debug/buttersauce-vaultd");
        let siem = dir.path().join("siem.toml");
        std::fs::write(&siem, "webhook_hmac_secret = \"sink-canary\"\n").expect("SIEM config");
        let env = [
            ("BSV_HOME", dir.path().join("home")),
            ("BSV_RUNTIME_DIR", dir.path().join("run")),
            ("BSV_ETC_DIR", dir.path().join("etc")),
            ("BSV_SOCKET", socket.clone()),
            ("BSV_ORG_PUBKEY", dir.path().join("no-org-key")),
            ("BSV_ORG_POLICY", dir.path().join("no-org-policy")),
            ("BSV_SIEM_CONFIG", siem),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_string_lossy().into_owned()));
        let mut env = env.to_vec();
        env.push(("BSV_KDF_FAST".into(), "1".into()));
        let child = bsv_sandbox::spawn_daemon(&daemon, &env)
            .expect("build workspace binaries before desktop tests");
        let _daemon = Daemon(child);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "daemon socket did not appear");
            thread::sleep(Duration::from_millis(20));
        }
        wire::call(
            &socket,
            "Init",
            &serde_json::json!({"passphrase": "test-passphrase"}),
        )
        .expect("init");
        wire::unlock(&socket, "test-passphrase".to_owned()).expect("unlock");
        wire::import(
            &socket,
            "example".into(),
            "github".into(),
            "test-secret-canary".into(),
        )
        .expect("import");
        wire::import(
            &socket,
            "test-secret-canary".into(),
            "generic".into(),
            "test-secret-canary".into(),
        )
        .expect("import with sensitive metadata");
        let raw_list = wire::call(&socket, "List", &serde_json::json!({})).expect("list");
        let phantom = raw_list["secrets"][0]["phantom"].as_str().expect("phantom");
        for operation in [
            "DesktopStatus",
            "ListMetadata",
            "ProfileList",
            "DesktopAuditList",
            "ApprovalList",
        ] {
            let response =
                wire::call(&socket, operation, &serde_json::json!({})).expect("UI response");
            let json = response.to_string();
            for canary in ["test-secret-canary", "sink-canary", phantom] {
                assert!(!json.contains(canary), "{operation} exposed a canary");
            }
        }
        let response = wire::call(&socket, "ListMetadata", &serde_json::json!({})).expect("list");
        assert!(!response.to_string().contains("phantom"));
        assert!(response["secrets"]
            .as_array()
            .expect("secrets")
            .iter()
            .any(|secret| secret["name_redacted"] == true));
        let output = serde_json::to_string(&metadata_from_response(&response).expect("metadata"))
            .expect("serialize");
        assert!(output.contains("example"));
        assert!(!output.contains("test-secret-canary"));
        assert!(!output.contains("phantom"));
        for decision in [Some(true), Some(false), None] {
            let request_socket = socket.clone();
            let request = thread::spawn(move || {
                wire::call(
                    &request_socket,
                    "RunStart",
                    &serde_json::json!({
                        "profile": "github", "argv0": "test", "require_approval": true,
                        "approval_timeout_s": 1
                    }),
                )
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            let id = loop {
                let pending =
                    wire::call(&socket, "ApprovalList", &serde_json::json!({})).expect("pending");
                if let Some(id) = pending["approvals"][0]["id"].as_str() {
                    break id.to_owned();
                }
                assert!(Instant::now() < deadline, "approval did not appear");
                thread::sleep(Duration::from_millis(10));
            };
            if let Some(approved) = decision {
                let decide = wire::call(
                    &socket,
                    "ApprovalDecide",
                    &serde_json::json!({"id": id, "approved": approved}),
                );
                if approved {
                    // Bare same-UID self-approval without a paired-device signature is denied.
                    assert!(decide.is_err(), "unsigned same-UID allow must fail closed");
                } else {
                    decide.expect("deny decision");
                }
            }
            let result = request.join().expect("request thread");
            assert!(
                result.is_err(),
                "unsigned approval, deny, and timeout must all fail closed"
            );
        }
        let bsv = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../target/debug/bsv");
        let receipt = drill_with(&socket, &bsv).expect("desktop drill");
        assert!(receipt.passed && receipt.tripwire);
        let receipt = serde_json::to_string(&receipt).expect("receipt JSON");
        for canary in ["test-secret-canary", "sink-canary", phantom] {
            assert!(!receipt.contains(canary));
        }
        wire::call(
            &socket,
            "Rm",
            &serde_json::json!({"name": "example", "vault_passphrase": "test-passphrase"}),
        )
        .expect("remove");
        wire::call(
            &socket,
            "Rm",
            &serde_json::json!({"name": "test-secret-canary", "vault_passphrase": "test-passphrase"}),
        )
        .expect("remove");
        let response = wire::call(&socket, "ListMetadata", &serde_json::json!({})).expect("list");
        assert!(metadata_from_response(&response)
            .expect("metadata")
            .is_empty());
    }

    #[test]
    fn ledger_excludes_unrelated_secret_fields_and_query() {
        let body = serde_json::json!({"rows": [{
            "seq": 1, "ts": 1, "kind": "deny",
            "detail_json": serde_json::json!({
                "host": "example.org",
                "path": "/resource?token=phantom-canary",
                "secret": "secret-canary",
                "webhook_hmac_secret": "sink-canary"
            }).to_string()
        }]});
        let rows = ledger_from_response(&body).expect("ledger");
        let output = serde_json::to_string(&rows).expect("serialize");
        assert!(output.contains("example.org"));
        assert!(!output.contains("phantom-canary"));
        assert!(!output.contains("secret-canary"));
        assert!(!output.contains("sink-canary"));
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn paired_device_signed_approval_and_backup_work_end_to_end() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let socket = dir.path().join("run/vaultd.sock");
        let daemon = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/debug/buttersauce-vaultd");
        let bad_siem = dir.path().join("bad-siem.toml");
        std::fs::write(
            &bad_siem,
            "webhook_hmac_secret = \"siem-leak-canary\"\nwebhook_url = [broken\n",
        )
        .expect("write bad siem");
        let env = [
            ("BSV_HOME", dir.path().join("home")),
            ("BSV_RUNTIME_DIR", dir.path().join("run")),
            ("BSV_ETC_DIR", dir.path().join("etc")),
            ("BSV_SOCKET", socket.clone()),
            ("BSV_ORG_PUBKEY", dir.path().join("no-org-key")),
            ("BSV_ORG_POLICY", dir.path().join("no-org-policy")),
            ("BSV_SIEM_CONFIG", bad_siem),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_string_lossy().into_owned()));
        let mut env = env.to_vec();
        env.push(("BSV_KDF_FAST".into(), "1".into()));
        let child = bsv_sandbox::spawn_daemon(&daemon, &env)
            .expect("build workspace binaries before desktop tests");
        let _daemon = Daemon(child);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "daemon socket did not appear");
            thread::sleep(Duration::from_millis(20));
        }

        // Verify loud SIEM config_error surfaces in DesktopStatus without leaking secret
        let st = wire::call(&socket, "DesktopStatus", &serde_json::json!({})).expect("status");
        assert!(
            st["siem"]["config_error"].is_string(),
            "malformed siem.toml must surface config_error in DesktopStatus: {st}"
        );
        assert!(!st.to_string().contains("siem-leak-canary"));

        wire::call(
            &socket,
            "Init",
            &serde_json::json!({"passphrase": "test-passphrase"}),
        )
        .expect("init");
        wire::unlock(&socket, "test-passphrase".to_owned()).expect("unlock");
        wire::import(
            &socket,
            "example".into(),
            "github".into(),
            "test-secret-canary".into(),
        )
        .expect("import");

        // Phase A (0 approvers enrolled): backup & delete require valid vault_passphrase, no grant
        assert!(
            wire::export_backup(
                &socket,
                Zeroizing::new("wrong-pass".into()),
                Zeroizing::new("backup-pass".into()),
                None,
            )
            .is_err(),
            "export_backup must reject wrong vault_passphrase with 0 approvers"
        );
        let exp0 = wire::export_backup(
            &socket,
            Zeroizing::new("test-passphrase".into()),
            Zeroizing::new("backup-pass".into()),
            None,
        )
        .expect("export_backup must succeed with 0 approvers and valid passphrase");
        assert!(exp0.get("ciphertext").and_then(Value::as_str).is_some());
        assert!(!exp0.to_string().contains("test-secret-canary"));

        assert!(
            wire::remove_secret(
                &socket,
                "example".into(),
                Zeroizing::new("wrong-pass".into()),
                None,
            )
            .is_err(),
            "remove_secret must reject wrong vault_passphrase with 0 approvers"
        );
        wire::remove_secret(
            &socket,
            "example".into(),
            Zeroizing::new("test-passphrase".into()),
            None,
        )
        .expect("remove_secret must succeed with 0 approvers and valid passphrase");

        // Re-import two secrets for Phase B (>= 1 approver enrolled)
        wire::import(
            &socket,
            "example".into(),
            "github".into(),
            "test-secret-canary".into(),
        )
        .expect("re-import example");
        wire::import(
            &socket,
            "second".into(),
            "generic".into(),
            "second-secret-canary".into(),
        )
        .expect("import second");

        // Generate an ephemeral Ed25519 keypair via openssl (zero extra crates)
        let key_pem = dir.path().join("approver_ed25519.pem");
        let gen = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "ED25519",
                "-out",
                key_pem.to_str().unwrap(),
            ])
            .status()
            .expect("openssl genpkey");
        assert!(gen.success());
        let pub_der = std::process::Command::new("openssl")
            .args([
                "pkey",
                "-in",
                key_pem.to_str().unwrap(),
                "-pubout",
                "-outform",
                "DER",
            ])
            .output()
            .expect("openssl pkey pubout");
        assert!(pub_der.status.success());
        let pub_raw = &pub_der.stdout[pub_der.stdout.len() - 32..];
        let pub_hex: String = pub_raw.iter().map(|b| format!("{b:02x}")).collect();

        let sign_canonical = |canonical_json: &str| -> String {
            let msg_path = dir.path().join("msg.bin");
            let mut bytes = b"bsv-approval-v1\n".to_vec();
            bytes.extend_from_slice(canonical_json.as_bytes());
            std::fs::write(&msg_path, &bytes).expect("write msg");
            let out = std::process::Command::new("openssl")
                .args([
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    key_pem.to_str().unwrap(),
                    "-in",
                    msg_path.to_str().unwrap(),
                ])
                .output()
                .expect("openssl sign");
            assert!(out.status.success());
            assert_eq!(out.stdout.len(), 64);
            out.stdout.iter().map(|b| format!("{b:02x}")).collect()
        };

        // Enroll 1 paired approver
        let paired = wire::call(
            &socket,
            "ApproverPair",
            &serde_json::json!({
                "label": "desktop-test-phone",
                "pubkey": pub_hex,
                "vault_passphrase": "test-passphrase"
            }),
        )
        .expect("pair approver");
        let key_id = paired["key_id"].as_str().expect("key_id").to_owned();

        let st2 = wire::call(&socket, "DesktopStatus", &serde_json::json!({})).expect("status2");
        assert_eq!(st2["approvers_enrolled"], 1);

        // 1. Export backup WITHOUT grant or with forged grant fails closed when approver is enrolled
        assert!(
            wire::export_backup(
                &socket,
                Zeroizing::new("test-passphrase".into()),
                Zeroizing::new("backup-pass".into()),
                None,
            )
            .is_err(),
            "VaultExport must require paired-device grant when approver is enrolled"
        );
        assert!(
            wire::export_backup(
                &socket,
                Zeroizing::new("test-passphrase".into()),
                Zeroizing::new("backup-pass".into()),
                Some("00000000000000000000000000000000".into()),
            )
            .is_err(),
            "VaultExport must reject forged grant"
        );

        // 2. Request backup challenge, sign with paired device, submit, export, and verify single-use
        let bch = wire::backup_challenge(&socket, Some(&key_id)).expect("backup challenge");
        let b_sig = sign_canonical(bch["canonical_json"].as_str().expect("canonical_json"));
        let b_sub = wire::submit_approval(
            &socket,
            bch["challenge_id"].as_str().expect("challenge_id"),
            &key_id,
            &b_sig,
        )
        .expect("submit backup approval");
        let grant_id = b_sub["grant_id"].as_str().expect("grant_id").to_owned();
        let exported = wire::export_backup(
            &socket,
            Zeroizing::new("test-passphrase".into()),
            Zeroizing::new("backup-pass".into()),
            Some(grant_id.clone()),
        )
        .expect("signed export_backup must succeed");
        assert!(exported.get("ciphertext").and_then(Value::as_str).is_some());
        assert!(
            !exported.to_string().contains("test-secret-canary"),
            "backup payload must be encrypted"
        );
        assert!(
            wire::export_backup(
                &socket,
                Zeroizing::new("test-passphrase".into()),
                Zeroizing::new("backup-pass".into()),
                Some(grant_id),
            )
            .is_err(),
            "VaultExport grant must be strictly single-use"
        );

        // 3a. Pending RunStart approval -> explicit deny rejects cleanly
        let deny_socket = socket.clone();
        let deny_thread = thread::spawn(move || {
            wire::call(
                &deny_socket,
                "RunStart",
                &serde_json::json!({
                    "profile": "github",
                    "argv0": "gh",
                    "require_approval": true,
                    "approval_timeout_s": 5
                }),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let deny_id = loop {
            let pending =
                wire::call(&socket, "ApprovalList", &serde_json::json!({})).expect("list");
            if let Some(first) = pending["approvals"].as_array().and_then(|a| a.first()) {
                break first["id"].as_str().expect("id").to_owned();
            }
            assert!(Instant::now() < deadline, "deny approval did not appear");
            thread::sleep(Duration::from_millis(10));
        };
        wire::decide_approval(&socket, &deny_id, false, None, None).expect("deny must succeed");
        assert!(
            deny_thread.join().expect("join").is_err(),
            "denied RunStart must fail closed"
        );

        // 3b. Pending RunStart approval -> binds full intent (profile, argv0, payload_sha256)
        // and signed paired-device allow SUCCEEDS!
        let req_socket = socket.clone();
        let req_thread = thread::spawn(move || {
            wire::call(
                &req_socket,
                "RunStart",
                &serde_json::json!({
                    "profile": "github",
                    "argv0": "gh",
                    "allow": ["api.github.com"],
                    "require_approval": true,
                    "approval_timeout_s": 5
                }),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let pending_item = loop {
            let pending =
                wire::call(&socket, "ApprovalList", &serde_json::json!({})).expect("list");
            if let Some(first) = pending["approvals"].as_array().and_then(|a| a.first()) {
                break first.clone();
            }
            assert!(Instant::now() < deadline, "approval did not appear");
            thread::sleep(Duration::from_millis(10));
        };
        let approval_id = pending_item["id"].as_str().expect("id");
        assert_eq!(pending_item["argv0"].as_str(), Some("gh"));
        assert!(
            pending_item["path_or_ref"]
                .as_str()
                .unwrap_or("")
                .contains("cmd=gh"),
            "run_session must bind command in path_or_ref: {pending_item}"
        );
        assert_eq!(
            pending_item["payload_sha256"]
                .as_str()
                .map(str::len)
                .unwrap_or(0),
            64,
            "run_session must bind full intent hash in payload_sha256: {pending_item}"
        );
        // Unsigned allow is rejected client-side without burning the pending request!
        assert!(wire::decide_approval(&socket, approval_id, true, None, None).is_err());

        // Build exact canonical JSON from the daemon's ApprovalList fields
        let canonical = serde_json::json!({
            "action": pending_item["action"],
            "branch": pending_item["branch"],
            "challenge_nonce": pending_item["challenge_nonce"],
            "expires_at": pending_item["expires_at"],
            "host": pending_item["host"],
            "issued_at": pending_item["issued_at"],
            "key_id": key_id,
            "method": pending_item["method"],
            "path_or_ref": pending_item["path_or_ref"],
            "payload_sha256": pending_item["payload_sha256"],
            "repo": pending_item["repo"],
            "requester_uid": pending_item["requester_uid"],
            "vault_id": pending_item["vault_id"],
            "version": 1
        })
        .to_string();
        let sig = sign_canonical(&canonical);
        wire::decide_approval(&socket, approval_id, true, Some(&key_id), Some(&sig))
            .expect("signed allow must succeed");
        let run_res = req_thread.join().expect("join").expect("RunStart approved");
        let sid = run_res["session_id"].as_str().expect("session_id");
        wire::call(
            &socket,
            "RunEnd",
            &serde_json::json!({"session_id": sid, "exit_code": 0}),
        )
        .expect("end session");

        // 4. Desktop remove_secret with enrolled approver: missing/forged grant fails, signed grant succeeds, reused grant fails
        assert!(
            wire::remove_secret(
                &socket,
                "example".into(),
                Zeroizing::new("test-passphrase".into()),
                None,
            )
            .is_err(),
            "Rm must fail without paired-device approval grant when approver is enrolled"
        );
        assert!(
            wire::remove_secret(
                &socket,
                "example".into(),
                Zeroizing::new("test-passphrase".into()),
                Some("00000000000000000000000000000000".into()),
            )
            .is_err(),
            "Rm must reject forged grant"
        );
        let rch = wire::remove_challenge(&socket, "example", Some(&key_id)).expect("rm challenge");
        let r_sig = sign_canonical(rch["canonical_json"].as_str().expect("canonical_json"));
        let r_sub = wire::submit_approval(
            &socket,
            rch["challenge_id"].as_str().expect("challenge_id"),
            &key_id,
            &r_sig,
        )
        .expect("submit rm approval");
        let rm_grant = r_sub["grant_id"].as_str().expect("grant_id").to_owned();
        wire::remove_secret(
            &socket,
            "example".into(),
            Zeroizing::new("test-passphrase".into()),
            Some(rm_grant.clone()),
        )
        .expect("signed remove_secret must succeed");
        assert!(
            wire::remove_secret(
                &socket,
                "second".into(),
                Zeroizing::new("test-passphrase".into()),
                Some(rm_grant),
            )
            .is_err(),
            "Rm grant must be strictly single-use and bound to secret name"
        );
    }
}

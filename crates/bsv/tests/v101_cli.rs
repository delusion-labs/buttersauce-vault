//! End-to-end CLI coverage for v1.0.1 paired approvals.
//!
//! `bsv_sandbox::spawn_cli_with_env` sets stdin to null, so a `bsv run` stdin
//! forwarding check cannot be driven from these helpers and is omitted.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use bsv::run::{ensure_daemon, DaemonGuard};
use bsv_core::paths::{ensure_home, ensure_runtime};

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const VAULT_PASS: &str = "test-pass";
const EXPORT_PASS: &str = "export-pass";
const APPROVER_PASS: &str = "approver-passphrase";
const GH_TOKEN: &str = "ghp_v101CliGithubToken0001";
const EXTRA_TOKEN: &str = "ghp_v101CliGithubToken0002";

struct Fixture {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    runtime: PathBuf,
    etc: PathBuf,
    key_path: PathBuf,
    guard: DaemonGuard,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.guard.kill();
    }
}

fn bsv_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bsv"))
}

fn approver_bin() -> PathBuf {
    bsv_sandbox::locate_sibling_bin("bsv-approver").expect("bsv-approver")
}

fn base_env(fx: &Fixture) -> Vec<(String, String)> {
    vec![
        ("BSV_HOME".into(), fx.home.display().to_string()),
        ("BSV_RUNTIME_DIR".into(), fx.runtime.display().to_string()),
        ("BSV_ETC_DIR".into(), fx.etc.display().to_string()),
        ("BSV_KDF_FAST".into(), "1".into()),
        ("BSV_PASSPHRASE".into(), VAULT_PASS.into()),
        ("BSV_EXPORT_PASSPHRASE".into(), EXPORT_PASS.into()),
        ("BSV_APPROVER_PASSPHRASE".into(), APPROVER_PASS.into()),
        ("BSV_ALLOW_TEST_ORIGINS".into(), "1".into()),
        (
            "PATH".into(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        ),
        (
            "HOME".into(),
            std::env::var("HOME").unwrap_or_else(|_| fx.home.display().to_string()),
        ),
    ]
}

fn run_cli(bin: &Path, args: &[&str], env: &[(String, String)]) -> Output {
    bsv_sandbox::spawn_cli_with_env(bin, args, env)
        .expect("spawn")
        .wait_with_output()
        .expect("wait")
}

fn assert_ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_approval_required(output: &Output, what: &str) {
    assert!(
        !output.status.success(),
        "{what} must fail without a signed approval: {}",
        combined(output)
    );
    let text = combined(output);
    assert!(
        text.contains("APPROVAL_REQUIRED"),
        "{what} must report APPROVAL_REQUIRED: {text}"
    );
}

async fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().expect("tmp");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let etc = tmp.path().join("etc");
    let key_path = tmp.path().join("approver.key");
    ensure_home(&home).expect("home");
    ensure_runtime(&runtime).expect("runtime");
    std::fs::create_dir_all(&etc).expect("etc");
    std::env::set_var("BSV_HOME", &home);
    std::env::set_var("BSV_RUNTIME_DIR", &runtime);
    std::env::set_var("BSV_ETC_DIR", &etc);
    std::env::set_var("BSV_KDF_FAST", "1");
    std::env::set_var("BSV_PASSPHRASE", VAULT_PASS);
    std::env::set_var("BSV_EXPORT_PASSPHRASE", EXPORT_PASS);
    std::env::set_var("BSV_APPROVER_PASSPHRASE", APPROVER_PASS);
    std::env::set_var("BSV_ALLOW_TEST_ORIGINS", "1");
    std::env::remove_var("BSV_SOCKET");
    std::env::remove_var("BSV_APPROVER_KEY");
    std::env::remove_var("BSV_APPROVAL_DIR");
    std::env::remove_var("BSV_APPROVER_YES");
    std::env::remove_var("BSV_PEER_DENY_SELF");
    let (_client, guard) = ensure_daemon().await.expect("daemon");
    Fixture {
        _tmp: tmp,
        home,
        runtime,
        etc,
        key_path,
        guard,
    }
}

fn parse_pubkey(output: &Output) -> String {
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find_map(|line| line.strip_prefix("pubkey="))
        .unwrap_or_else(|| panic!("missing pubkey: {text}"))
        .trim()
        .to_string()
}

#[tokio::test]
async fn cli_version_keygen_pair_and_approval_gates() {
    let _lock = TEST_LOCK.lock().await;
    let fx = fixture().await;
    let env = base_env(&fx);
    let bsv = bsv_bin();
    let approver = approver_bin();

    let version = run_cli(&bsv, &["--version"], &env);
    assert_ok(&version, "bsv --version");
    let version_text = combined(&version);
    assert!(
        version_text.contains("1.1.0"),
        "bsv --version must report 1.1.0: {version_text}"
    );

    let keygen = run_cli(
        &approver,
        &["keygen", "--key", fx.key_path.to_str().unwrap()],
        &env,
    );
    assert_ok(&keygen, "bsv-approver keygen");
    let pubkey = parse_pubkey(&keygen);
    assert_eq!(pubkey.len(), 64, "{pubkey}");

    assert_ok(&run_cli(&bsv, &["init"], &env), "init");
    assert_ok(&run_cli(&bsv, &["unlock"], &env), "unlock");

    let mut import_env = env.clone();
    import_env.push(("BSV_IMPORT_VALUE".into(), GH_TOKEN.into()));
    assert_ok(
        &run_cli(
            &bsv,
            &["import", "key", "--name", "gh", "--kind", "github", "--yes"],
            &import_env,
        ),
        "import before pairing",
    );

    let list = run_cli(&bsv, &["list"], &env);
    assert_ok(&list, "list");
    let list_text = combined(&list);
    assert!(list_text.contains("hosts="), "{list_text}");
    assert!(!list_text.contains(GH_TOKEN), "{list_text}");

    assert_ok(
        &run_cli(
            &bsv,
            &["approver", "pair", "--label", "laptop", "--pubkey", &pubkey],
            &env,
        ),
        "pair first approver",
    );

    let backup = fx._tmp.path().join("vault.bsvbak");
    assert_approval_required(
        &run_cli(
            &bsv,
            &[
                "import", "key", "--name", "gh2", "--kind", "github", "--yes",
            ],
            &{
                let mut env = env.clone();
                env.push(("BSV_IMPORT_VALUE".into(), EXTRA_TOKEN.into()));
                env
            },
        ),
        "unapproved import",
    );
    assert_approval_required(&run_cli(&bsv, &["rm", "gh"], &env), "unapproved rm");
    assert_approval_required(
        &run_cli(
            &bsv,
            &["run", "--profile", "github", "--", "/bin/true"],
            &env,
        ),
        "unapproved run",
    );
    assert_approval_required(
        &run_cli(
            &bsv,
            &["vault", "export", "--out", backup.to_str().unwrap()],
            &env,
        ),
        "unapproved vault export",
    );

    let mut signed = env.clone();
    signed.push(("BSV_APPROVER_KEY".into(), fx.key_path.display().to_string()));
    signed.push(("BSV_APPROVER_YES".into(), "1".into()));

    let mut signed_import = signed.clone();
    signed_import.push(("BSV_IMPORT_VALUE".into(), EXTRA_TOKEN.into()));
    assert_ok(
        &run_cli(
            &bsv,
            &[
                "import", "key", "--name", "gh2", "--kind", "github", "--yes",
            ],
            &signed_import,
        ),
        "approved import",
    );
    assert_ok(
        &run_cli(
            &bsv,
            &["run", "--profile", "github", "--", "/bin/true"],
            &signed,
        ),
        "approved run",
    );
    assert_ok(
        &run_cli(
            &bsv,
            &["vault", "export", "--out", backup.to_str().unwrap()],
            &signed,
        ),
        "approved vault export",
    );
    assert!(backup.is_file());
    let backup_text = std::fs::read_to_string(&backup).unwrap_or_default();
    assert!(!backup_text.contains(GH_TOKEN));
    assert!(!backup_text.contains(EXTRA_TOKEN));
    assert_ok(&run_cli(&bsv, &["rm", "gh2"], &signed), "approved rm");
}

#[tokio::test]
async fn cli_out_of_band_approval_dir_flow() {
    let _lock = TEST_LOCK.lock().await;
    let fx = fixture().await;
    let env = base_env(&fx);
    let bsv = bsv_bin();
    let approver = approver_bin();

    let keygen = run_cli(
        &approver,
        &["keygen", "--key", fx.key_path.to_str().unwrap()],
        &env,
    );
    assert_ok(&keygen, "keygen");
    let pubkey = parse_pubkey(&keygen);

    assert_ok(&run_cli(&bsv, &["init"], &env), "init");
    assert_ok(&run_cli(&bsv, &["unlock"], &env), "unlock");
    let mut import_env = env.clone();
    import_env.push(("BSV_IMPORT_VALUE".into(), GH_TOKEN.into()));
    assert_ok(
        &run_cli(
            &bsv,
            &["import", "key", "--name", "gh", "--kind", "github", "--yes"],
            &import_env,
        ),
        "import",
    );
    assert_ok(
        &run_cli(
            &bsv,
            &["approver", "pair", "--label", "laptop", "--pubkey", &pubkey],
            &env,
        ),
        "pair",
    );

    let approval_dir = fx._tmp.path().join("approvals");
    std::fs::create_dir_all(&approval_dir).expect("approval dir");
    let mut pending_env = env.clone();
    pending_env.push(("BSV_IMPORT_VALUE".into(), EXTRA_TOKEN.into()));
    let mut child = bsv_sandbox::spawn_cli_with_env(
        &bsv,
        &[
            "--approval-dir",
            approval_dir.to_str().unwrap(),
            "import",
            "key",
            "--name",
            "gh2",
            "--kind",
            "github",
            "--yes",
        ],
        &pending_env,
    )
    .expect("spawn gated import");

    let deadline = Instant::now() + Duration::from_secs(10);
    let challenge_path = loop {
        if let Some(path) = std::fs::read_dir(&approval_dir)
            .expect("read approval dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("challenge"))
        {
            break path;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("timed out waiting for approval-dir challenge");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let challenge_id = challenge_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .expect("challenge id")
        .to_string();
    let signed = run_cli(
        &approver,
        &[
            "sign",
            "--file",
            challenge_path.to_str().unwrap(),
            "--key",
            fx.key_path.to_str().unwrap(),
            "--yes",
        ],
        &env,
    );
    assert_ok(&signed, "bsv-approver sign");
    let sig_path = approval_dir.join(format!("{challenge_id}.sig"));
    std::fs::write(&sig_path, &signed.stdout).expect("write sig");
    let output = child.wait_with_output().expect("wait gated import");
    assert_ok(&output, "approval-dir import");
}

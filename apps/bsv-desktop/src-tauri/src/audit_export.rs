//! Streaming signed audit export. Writes the same directory layout as
//! `bsv_core::audit_export::download`, so `bsv audit --verify` reads it.
//! Field order in the structs below is part of the format.

use crate::wire;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const FORMAT: &str = "bsv-audit-export";
const VERSION: u32 = 2;
const DOMAIN: &[u8] = b"bsv-audit-export-v2\n";
const MANIFEST: &str = "manifest.json";
const INDEX: &str = "segments.index";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_INDEX_LINE: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    version: u32,
    vault_id: String,
    created_at: i64,
    rows: i64,
    first_seq: i64,
    last_seq: i64,
    chain_head: String,
    chain_tail: String,
    segment_rows: i64,
    segments: i64,
    index_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    since: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedManifest {
    manifest: Manifest,
    pubkey: String,
    signature_ed25519: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Segment {
    file: String,
    first_seq: i64,
    rows: i64,
    bytes: u64,
    sha256: String,
    last_hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    seq: i64,
    ts: i64,
    kind: String,
    detail_json: String,
    prev_hash: String,
    entry_hash: String,
}

#[derive(Debug, Serialize)]
pub struct Exported {
    pub path: String,
    pub rows: i64,
    pub segments: i64,
    pub pubkey: String,
}

fn bad(message: impl std::fmt::Display) -> String {
    format!("Audit export verification failed: {message}")
}

fn io(error: std::io::Error) -> String {
    format!("Cannot write audit export: {error}")
}

fn encode<T>(result: serde_json::Result<T>) -> Result<T, String> {
    result.map_err(|_| "Cannot encode audit export".to_owned())
}

fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn segment_name(index: i64) -> String {
    format!("segment-{:06}.jsonl", index + 1)
}

fn signing_bytes(manifest: &Manifest) -> Result<Vec<u8>, String> {
    let mut out = DOMAIN.to_vec();
    out.extend(encode(serde_json::to_vec(manifest))?);
    Ok(out)
}

fn hash_entry(prev: &str, seq: i64, ts: i64, kind: &str, detail_json: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev.as_bytes());
    hasher.update(seq.to_string().as_bytes());
    hasher.update(ts.to_string().as_bytes());
    hasher.update(kind.as_bytes());
    hasher.update(detail_json.as_bytes());
    hex::encode(hasher.finalize())
}

fn parse_key(text: &str) -> Result<VerifyingKey, String> {
    let bytes: [u8; 32] = hex::decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("Daemon returned an invalid audit public key")?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| "Daemon returned an invalid audit public key".into())
}

/// The vault's Ed25519 audit verification key, as lowercase hex.
pub fn pubkey(socket: &Path) -> Result<String, String> {
    let body = wire::call(socket, "AuditPubkey", &json!({}))?;
    let text = body
        .get("pubkey")
        .and_then(Value::as_str)
        .ok_or("Invalid daemon response")?;
    Ok(hex::encode(parse_key(text)?.as_bytes()))
}

fn check_signature(signed: &SignedManifest, key: &VerifyingKey) -> Result<(), String> {
    if signed.manifest.format != FORMAT || signed.manifest.version != VERSION {
        return Err(bad(format!(
            "unsupported export format version {}",
            signed.manifest.version
        )));
    }
    if signed.pubkey != hex::encode(key.as_bytes()) {
        return Err(bad("the export was signed by a different key"));
    }
    let signature: [u8; 64] = hex::decode(&signed.signature_ed25519)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| bad("malformed signature"))?;
    key.verify_strict(
        &signing_bytes(&signed.manifest)?,
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| bad("signature is invalid"))
}

fn check_range(m: &Manifest) -> Result<(), String> {
    let span = m
        .last_seq
        .checked_sub(m.first_seq)
        .and_then(|span| span.checked_add(1));
    if m.rows < 0 || m.segments < 0 || m.first_seq < 1 || span != Some(m.rows) {
        return Err(bad("manifest row range is inconsistent"));
    }
    if m.first_seq == 1 && m.chain_head != GENESIS {
        return Err(bad("manifest chain head is invalid"));
    }
    Ok(())
}

fn create_private(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io)
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut file = create_private(path)?;
    file.write_all(data).map_err(io)?;
    file.sync_all().map_err(io)
}

fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| bad(format!("{}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(bad(format!("{} is not a regular file", path.display())));
    }
    let mut data = Vec::new();
    File::open(path)
        .and_then(|file| file.take(max + 1).read_to_end(&mut data))
        .map_err(bad)?;
    if data.len() as u64 > max {
        return Err(bad(format!("{} is too large", path.display())));
    }
    Ok(data)
}

fn staging_path(out: &Path) -> Result<PathBuf, String> {
    let mut random = [0u8; 6];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(io)?;
    let mut staging = out.as_os_str().to_owned();
    staging.push(format!(".{}.partial", hex::encode(random)));
    Ok(PathBuf::from(staging))
}

fn exists_error(out: &Path) -> String {
    format!(
        "{} already exists; choose a new name for the export",
        out.display()
    )
}

/// Pull a signed export page by page into a new directory.
pub fn download(
    socket: &Path,
    out: &Path,
    since: Option<i64>,
    until: Option<i64>,
) -> Result<Exported, String> {
    if fs::symlink_metadata(out).is_ok() {
        return Err(exists_error(out));
    }
    let body = wire::call_slow(
        socket,
        "AuditExportBegin",
        &json!({ "since": since, "until": until }),
    )?;
    let version = body
        .pointer("/manifest/version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if version != u64::from(VERSION) {
        return Err(bad(format!("unsupported export format version {version}")));
    }
    let signed: SignedManifest =
        serde_json::from_value(body).map_err(|e| bad(format!("manifest: {e}")))?;
    let key = parse_key(&pubkey(socket)?)?;
    check_signature(&signed, &key)?;
    check_range(&signed.manifest)?;

    let staging = staging_path(out)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|error| format!("Cannot create export directory: {error}"))?;
    let result = (|| {
        write_bundle(socket, &staging, &signed)?;
        verify_dir(&staging, &key)?;
        if fs::symlink_metadata(out).is_ok() {
            return Err(exists_error(out));
        }
        fs::rename(&staging, out).map_err(io)
    })();
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    Ok(Exported {
        path: out.display().to_string(),
        rows: signed.manifest.rows,
        segments: signed.manifest.segments,
        pubkey: signed.pubkey,
    })
}

fn write_bundle(socket: &Path, dir: &Path, signed: &SignedManifest) -> Result<(), String> {
    let m = &signed.manifest;
    let mut index = create_private(&dir.join(INDEX))?;
    let mut after = m.first_seq - 1;
    for i in 0..m.segments {
        let page = wire::call_slow(
            socket,
            "AuditExportPage",
            &json!({ "after": after, "upto": m.last_seq }),
        )?;
        let data = page
            .get("jsonl")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("daemon returned no audit page"))?;
        if data.len() as u64 > MAX_SEGMENT_BYTES {
            return Err(bad("audit page is too large"));
        }
        let last = data
            .lines()
            .last()
            .ok_or_else(|| bad("daemon returned an empty audit page"))?;
        let last: Row = serde_json::from_str(last).map_err(|e| bad(format!("audit page: {e}")))?;
        if last.seq <= after || last.seq > m.last_seq {
            return Err(bad("audit page is outside the signed range"));
        }
        let segment = Segment {
            file: segment_name(i),
            first_seq: after + 1,
            rows: data.lines().count() as i64,
            bytes: data.len() as u64,
            sha256: sha256(data.as_bytes()),
            last_hash: last.entry_hash,
        };
        write_private(&dir.join(&segment.file), data.as_bytes())?;
        let mut line = encode(serde_json::to_vec(&segment))?;
        line.push(b'\n');
        index.write_all(&line).map_err(io)?;
        after = last.seq;
    }
    index.sync_all().map_err(io)?;
    write_private(
        &dir.join(MANIFEST),
        &encode(serde_json::to_vec_pretty(signed))?,
    )
}

/// Re-read the written bundle and check it as `bsv audit --verify` does.
fn verify_dir(dir: &Path, key: &VerifyingKey) -> Result<(), String> {
    let raw = read_limited(&dir.join(MANIFEST), MAX_MANIFEST_BYTES)?;
    let signed: SignedManifest =
        serde_json::from_slice(&raw).map_err(|e| bad(format!("manifest: {e}")))?;
    check_signature(&signed, key)?;
    let m = &signed.manifest;
    check_range(m)?;

    let mut files = 0i64;
    for entry in fs::read_dir(dir).map_err(bad)? {
        let name = entry.map_err(bad)?.file_name();
        let name = name.to_string_lossy();
        if name != MANIFEST && name != INDEX {
            if !(name.starts_with("segment-") && name.ends_with(".jsonl")) {
                return Err(bad(format!("unexpected file {name}")));
            }
            files += 1;
        }
    }

    let mut index = BufReader::new(File::open(dir.join(INDEX)).map_err(bad)?);
    let mut digest = Sha256::new();
    let mut seq = m.first_seq - 1;
    let mut tip = m.chain_head.clone();
    for i in 0..m.segments {
        let mut line = Vec::new();
        (&mut index)
            .take(MAX_INDEX_LINE)
            .read_until(b'\n', &mut line)
            .map_err(bad)?;
        if line.is_empty() {
            return Err(bad("segment index is truncated"));
        }
        digest.update(&line);
        let segment: Segment =
            serde_json::from_slice(&line).map_err(|e| bad(format!("segment index: {e}")))?;
        let name = segment_name(i);
        if segment.file != name || seq.checked_add(1) != Some(segment.first_seq) {
            return Err(bad(format!("segment {} is out of order", i + 1)));
        }
        let data = read_limited(&dir.join(&name), MAX_SEGMENT_BYTES)?;
        if data.len() as u64 != segment.bytes || sha256(&data) != segment.sha256 {
            return Err(bad(format!("{name} was modified or truncated")));
        }
        let mut rows = 0;
        for row in data.split_inclusive(|b| *b == b'\n') {
            let row: Row = serde_json::from_slice(row).map_err(|e| bad(format!("{name}: {e}")))?;
            if seq.checked_add(1) != Some(row.seq) {
                return Err(bad(format!("audit sequence gap at {}", row.seq)));
            }
            if row.prev_hash != tip {
                return Err(bad(format!("audit prev_hash mismatch at seq {}", row.seq)));
            }
            if hash_entry(&row.prev_hash, row.seq, row.ts, &row.kind, &row.detail_json)
                != row.entry_hash
            {
                return Err(bad(format!("audit hash mismatch at seq {}", row.seq)));
            }
            seq = row.seq;
            tip = row.entry_hash;
            rows += 1;
        }
        if rows != segment.rows || tip != segment.last_hash {
            return Err(bad(format!("{name} does not match its index entry")));
        }
    }
    if !index.fill_buf().map_err(bad)?.is_empty()
        || hex::encode(digest.finalize()) != m.index_sha256
    {
        return Err(bad("segment hashes do not match the signed manifest"));
    }
    if files != m.segments {
        return Err(bad("bundle contains unexpected segment files"));
    }
    if seq != m.last_seq || tip != m.chain_tail {
        return Err(bad("hash chain does not end at the signed tail"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::mock::{MockDaemon, Reply};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    const PAGE: usize = 500;

    #[derive(Clone)]
    struct Fixture {
        signed: SignedManifest,
        pages: BTreeMap<i64, String>,
        pubkey: String,
    }

    fn sign(manifest: Manifest, signer: &SigningKey) -> SignedManifest {
        let signature = signer.sign(&signing_bytes(&manifest).expect("signing bytes"));
        SignedManifest {
            manifest,
            pubkey: hex::encode(signer.verifying_key().as_bytes()),
            signature_ed25519: hex::encode(signature.to_bytes()),
        }
    }

    /// Build what the daemon would serve for rows `first..first + count`.
    fn fixture(first: i64, count: i64, window: Option<(i64, i64)>) -> Fixture {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let head = if first == 1 {
            GENESIS.to_owned()
        } else {
            sha256(b"earlier rows")
        };
        let mut tip = head.clone();
        let mut rows = Vec::new();
        for seq in first..first + count {
            let ts = 1_800_000_000 + seq;
            let detail = r#"{"audit_schema":1,"method":"GET"}"#.to_owned();
            let entry_hash = hash_entry(&tip, seq, ts, "inject", &detail);
            rows.push(Row {
                seq,
                ts,
                kind: "inject".into(),
                detail_json: detail,
                prev_hash: std::mem::replace(&mut tip, entry_hash.clone()),
                entry_hash,
            });
        }
        let mut pages = BTreeMap::new();
        let mut index = Vec::new();
        for (i, chunk) in rows.chunks(PAGE).enumerate() {
            let data: String = chunk
                .iter()
                .map(|row| serde_json::to_string(row).expect("row") + "\n")
                .collect();
            let last = chunk.last().expect("last row");
            let segment = Segment {
                file: segment_name(i as i64),
                first_seq: chunk[0].seq,
                rows: chunk.len() as i64,
                bytes: data.len() as u64,
                sha256: sha256(data.as_bytes()),
                last_hash: last.entry_hash.clone(),
            };
            index.extend(serde_json::to_vec(&segment).expect("segment"));
            index.push(b'\n');
            pages.insert(chunk[0].seq - 1, data);
        }
        let signed = sign(
            Manifest {
                format: FORMAT.into(),
                version: VERSION,
                vault_id: "vault-1".into(),
                created_at: 1_800_100_000,
                rows: count,
                first_seq: first,
                last_seq: first + count - 1,
                chain_head: head,
                chain_tail: tip,
                segment_rows: PAGE as i64,
                segments: pages.len() as i64,
                index_sha256: sha256(&index),
                since: window.map(|w| w.0),
                until: window.map(|w| w.1),
            },
            &signer,
        );
        Fixture {
            pubkey: signed.pubkey.clone(),
            signed,
            pages,
        }
    }

    /// The daemon's serde_json sorts object keys on the wire.
    fn sorted(value: Value) -> Value {
        match value {
            Value::Object(map) => {
                let map: BTreeMap<String, Value> =
                    map.into_iter().map(|(k, v)| (k, sorted(v))).collect();
                Value::Object(map.into_iter().collect())
            }
            other => other,
        }
    }

    fn serve(fixture: Fixture) -> MockDaemon {
        MockDaemon::start(move |req| match req["op"].as_str().unwrap_or("") {
            "Ping" => Reply::Ok(json!({"pong": true})),
            "LicenseStatus" => Reply::Ok(json!({"tier": "Pro", "expired": false})),
            "AuditPubkey" => Reply::Ok(json!({"pubkey": fixture.pubkey})),
            "AuditExportBegin" => {
                let m = &fixture.signed.manifest;
                assert_eq!(req["body"], json!({"since": m.since, "until": m.until}));
                Reply::Ok(sorted(serde_json::to_value(&fixture.signed).expect("json")))
            }
            "AuditExportPage" => {
                assert_eq!(req["body"]["upto"], fixture.signed.manifest.last_seq);
                let after = req["body"]["after"].as_i64().expect("after");
                Reply::Ok(json!({"jsonl": fixture.pages.get(&after).cloned().unwrap_or_default()}))
            }
            _ => Reply::Err("INVALID", "unexpected operation"),
        })
    }

    fn bsv(socket: &Path, home: &Path, args: &[&str]) -> String {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../target/debug/bsv");
        let env = [
            ("BSV_SOCKET", socket.to_path_buf()),
            ("BSV_HOME", home.join("home")),
            ("BSV_RUNTIME_DIR", home.join("run")),
            ("HOME", home.to_path_buf()),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_string_lossy().into_owned()));
        let output = bsv_sandbox::spawn_cli_with_env(&bin, args, &env)
            .expect("build workspace binaries before desktop tests")
            .wait_with_output()
            .expect("bsv output");
        assert!(
            output.status.success(),
            "bsv {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf-8")
    }

    fn contents(dir: &Path) -> BTreeMap<String, (Vec<u8>, u32)> {
        fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| {
                let entry = entry.expect("entry");
                let mode = entry.metadata().expect("meta").permissions().mode() & 0o777;
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    (fs::read(entry.path()).expect("file"), mode),
                )
            })
            .collect()
    }

    #[test]
    fn export_is_identical_to_the_cli_and_verifies() {
        let window = (1_800_000_000, 1_800_050_000);
        for (first, count, range) in [
            (1, 1100, None),
            (40, 600, Some(window)),
            (9, 0, Some(window)),
        ] {
            let fixture = fixture(first, count, range);
            let key = fixture.pubkey.clone();
            let daemon = serve(fixture);
            let dir = tempfile::tempdir().expect("dir");
            let ours = dir.path().join("desktop");
            let theirs = dir.path().join("cli");
            let done = download(
                &daemon.socket,
                &ours,
                range.map(|r| r.0),
                range.map(|r| r.1),
            )
            .expect("download");
            assert_eq!(done.rows, count);
            assert_eq!(done.segments, (count + 499) / 500);
            assert_eq!(done.pubkey, key);

            let (since, until) = (window.0.to_string(), window.1.to_string());
            let mut args = vec!["audit", "export", "--out", theirs.to_str().expect("path")];
            if range.is_some() {
                args.extend(["--since", since.as_str(), "--until", until.as_str()]);
            }
            bsv(&daemon.socket, dir.path(), &args);

            let written = contents(&ours);
            assert_eq!(written, contents(&theirs));
            assert_eq!(written.len() as i64, done.segments + 2);
            assert!(written.values().all(|(_, mode)| *mode == 0o600));
            let mode = fs::metadata(&ours).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o700);

            let report = bsv(
                &daemon.socket,
                dir.path(),
                &[
                    "audit",
                    "--verify",
                    ours.to_str().expect("path"),
                    "--pubkey",
                    &key,
                ],
            );
            assert!(
                report.contains(&format!("audit bundle ok rows={count} ")),
                "{report}"
            );
            assert!(download(&daemon.socket, &ours, None, None)
                .expect_err("existing destination")
                .contains("already exists"));
        }
    }

    fn expect_rejected(fixture: Fixture, needle: &str) {
        let daemon = serve(fixture);
        let dir = tempfile::tempdir().expect("dir");
        let error = download(&daemon.socket, &dir.path().join("out"), None, None)
            .expect_err("tampered export must fail");
        assert!(error.contains(needle), "{error}");
        assert_eq!(
            fs::read_dir(dir.path()).expect("dir").count(),
            0,
            "a failed export must leave nothing behind"
        );
    }

    #[test]
    fn tampered_exports_are_rejected_and_cleaned_up() {
        let good = fixture(1, 600, None);

        // Same rows, different bytes: only the segment hash catches this.
        let mut spaced = good.clone();
        let page = spaced.pages.get_mut(&500).expect("page");
        *page = page.replacen('{', "{ ", 1);
        expect_rejected(spaced, "segment hashes do not match");

        let mut edited = good.clone();
        let page = edited.pages.get_mut(&0).expect("page");
        *page = page.replacen("inject", "unlock", 1);
        expect_rejected(edited, "audit hash mismatch");

        let mut missing = good.clone();
        missing.pages.remove(&500);
        expect_rejected(missing, "empty audit page");

        let mut forged = good.clone();
        forged.signed.manifest.vault_id = "other".into();
        expect_rejected(forged, "signature is invalid");

        let mut foreign = good.clone();
        foreign.pubkey = hex::encode(SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes());
        expect_rejected(foreign, "different key");

        let mut future = good;
        future.signed.manifest.version = 3;
        expect_rejected(future, "unsupported export format version 3");
    }

    #[test]
    fn written_segments_are_rechecked_against_the_index() {
        let fixture = fixture(1, 20, None);
        let key = parse_key(&fixture.pubkey).expect("key");
        let daemon = serve(fixture);
        let dir = tempfile::tempdir().expect("dir");
        let out = dir.path().join("out");
        download(&daemon.socket, &out, None, None).expect("download");
        verify_dir(&out, &key).expect("intact");
        let segment = out.join(segment_name(0));
        let data = fs::read_to_string(&segment).expect("segment");
        fs::write(&segment, data.replacen("inject", "unlock", 1)).expect("tamper");
        assert!(verify_dir(&out, &key)
            .expect_err("tampered")
            .contains("modified or truncated"));
    }

    #[test]
    fn daemon_refusals_reach_the_caller() {
        let daemon = MockDaemon::start(|_| {
            Reply::Err(
                "DENIED_POLICY",
                "signed audit export requires a Pro or Team license",
            )
        });
        let dir = tempfile::tempdir().expect("dir");
        assert_eq!(
            download(&daemon.socket, &dir.path().join("out"), None, None).expect_err("refused"),
            "DENIED_POLICY: signed audit export requires a Pro or Team license"
        );
        let daemon = MockDaemon::start(|_| Reply::Ok(json!({"pubkey": "not-a-key"})));
        assert!(pubkey(&daemon.socket).is_err());
    }
}

//! Streaming signed audit export.
//!
//! A bundle is a directory holding `manifest.json`, `segments.index` and one
//! `segment-NNNNNN.jsonl` file per page of rows. The Ed25519 signature covers
//! the manifest, which in turn covers the SHA-256 of the index, the row count
//! and both ends of the hash chain. The index lists every segment's hash.
//! Exporter and verifier hold at most one segment in memory.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::audit::{ensure_disclosable, now_ts, Audit, AuditRow, Chain, GENESIS};
use crate::client::Client;
use crate::error::{BsvError, Result};

pub const FORMAT: &str = "bsv-audit-export";
pub const VERSION: u32 = 2;
pub const SEGMENT_ROWS: i64 = 500;
const DOMAIN: &[u8] = b"bsv-audit-export-v2\n";
const MANIFEST: &str = "manifest.json";
const INDEX: &str = "segments.index";
const MAX_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_INDEX_LINE: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub version: u32,
    pub vault_id: String,
    pub created_at: i64,
    pub rows: i64,
    pub first_seq: i64,
    pub last_seq: i64,
    /// Hash preceding the first exported row (all zeros for a full export).
    pub chain_head: String,
    /// Hash of the last exported row.
    pub chain_tail: String,
    pub segment_rows: i64,
    pub segments: i64,
    pub index_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    pub manifest: Manifest,
    pub pubkey: String,
    pub signature_ed25519: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    pub file: String,
    pub first_seq: i64,
    pub rows: i64,
    pub bytes: u64,
    pub sha256: String,
    pub last_hash: String,
}

#[derive(Debug, Clone)]
pub struct Verified {
    pub version: u32,
    pub rows: i64,
    pub segments: i64,
    pub first_seq: i64,
    pub last_seq: i64,
    pub chain_tail: String,
    pub pubkey: String,
}

fn bad(msg: impl std::fmt::Display) -> BsvError {
    BsvError::msg(format!("audit bundle verification failed: {msg}"))
}

fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn segment_name(index: i64) -> String {
    format!("segment-{:06}.jsonl", index + 1)
}

fn signing_bytes(manifest: &Manifest) -> Result<Vec<u8>> {
    let mut out = DOMAIN.to_vec();
    out.extend(serde_json::to_vec(manifest)?);
    Ok(out)
}

fn encode_row(out: &mut Vec<u8>, row: &AuditRow) -> Result<()> {
    serde_json::to_writer(&mut *out, row)?;
    out.push(b'\n');
    Ok(())
}

fn describe(index: i64, first_seq: i64, rows: i64, data: &[u8], last_hash: &str) -> Segment {
    Segment {
        file: segment_name(index),
        first_seq,
        rows,
        bytes: data.len() as u64,
        sha256: sha256(data),
        last_hash: last_hash.to_string(),
    }
}

fn index_line(segment: &Segment) -> Result<Vec<u8>> {
    let mut line = serde_json::to_vec(segment)?;
    line.push(b'\n');
    Ok(line)
}

/// Daemon side: verify the whole ledger and sign a manifest for the window.
pub fn begin(
    audit: &Audit,
    signer: &SigningKey,
    vault_id: &str,
    since: Option<i64>,
    until: Option<i64>,
) -> Result<SignedManifest> {
    let (tip, _) = audit.tip()?;
    let window = audit.window(since.unwrap_or(i64::MIN), until.unwrap_or(i64::MAX))?;
    let (first, last) = match window {
        Some((lo, hi)) => (lo, hi.min(tip)),
        None => (tip + 1, tip),
    };
    let mut head = GENESIS.to_string();
    let mut tail = GENESIS.to_string();
    let mut index = Sha256::new();
    let mut buf = Vec::new();
    let (mut count, mut seg_rows, mut segments) = (0i64, 0i64, 0i64);
    let mut flush = |buf: &mut Vec<u8>, seg_rows: &mut i64, end: i64, hash: &str| -> Result<()> {
        let seg = describe(segments, end - *seg_rows + 1, *seg_rows, buf, hash);
        index.update(index_line(&seg)?);
        segments += 1;
        *seg_rows = 0;
        buf.clear();
        Ok(())
    };
    audit.walk(tip, |row| {
        if row.seq < first {
            head.clone_from(&row.entry_hash);
            tail.clone_from(&row.entry_hash);
            return Ok(());
        }
        if row.seq > last {
            return Ok(());
        }
        ensure_disclosable(row)?;
        encode_row(&mut buf, row)?;
        count += 1;
        seg_rows += 1;
        tail.clone_from(&row.entry_hash);
        if seg_rows == SEGMENT_ROWS || row.seq == last {
            flush(&mut buf, &mut seg_rows, row.seq, &row.entry_hash)?;
        }
        Ok(())
    })?;
    let manifest = Manifest {
        format: FORMAT.into(),
        version: VERSION,
        vault_id: vault_id.into(),
        created_at: now_ts(),
        rows: count,
        first_seq: first,
        last_seq: last,
        chain_head: head,
        chain_tail: tail,
        segment_rows: SEGMENT_ROWS,
        segments,
        index_sha256: hex::encode(index.finalize()),
        since,
        until,
    };
    let signature = signer.sign(&signing_bytes(&manifest)?);
    Ok(SignedManifest {
        manifest,
        pubkey: hex::encode(signer.verifying_key().as_bytes()),
        signature_ed25519: hex::encode(signature.to_bytes()),
    })
}

/// Daemon side: one segment of rows after `after`, ending no later than `upto`.
pub fn page(audit: &Audit, after: i64, upto: i64) -> Result<String> {
    let mut buf = Vec::new();
    for row in audit.range(after, upto, SEGMENT_ROWS)? {
        ensure_disclosable(&row)?;
        encode_row(&mut buf, &row)?;
    }
    String::from_utf8(buf).map_err(|_| BsvError::msg("invalid audit encoding"))
}

fn create_private(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}

/// Create a new file readable only by its owner, replacing any older one.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", crate::phantom::random_token_hex(6)));
    let tmp = PathBuf::from(tmp);
    let result = (|| {
        let mut file = create_private(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Client side: pull a signed export page by page into a new directory.
pub async fn download(
    client: &Client,
    out: &Path,
    since: Option<i64>,
    until: Option<i64>,
) -> Result<Verified> {
    if out.exists() {
        return Err(BsvError::msg(format!(
            "{} already exists; choose a new directory for the export",
            out.display()
        )));
    }
    let signed: SignedManifest = serde_json::from_value(
        client
            .call(
                "AuditExportBegin",
                json!({ "since": since, "until": until }),
            )
            .await?,
    )?;
    let key = crate::license::parse_pubkey_hex(&signed.pubkey)?;
    check_signature(&signed, &key)?;
    let mut staging = out.as_os_str().to_owned();
    staging.push(format!(".{}.partial", crate::phantom::random_token_hex(6)));
    let staging = PathBuf::from(staging);
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let result = async {
        let m = &signed.manifest;
        let mut index = create_private(&staging.join(INDEX))?;
        let mut after = m.first_seq - 1;
        for i in 0..m.segments {
            let resp = client
                .call(
                    "AuditExportPage",
                    json!({ "after": after, "upto": m.last_seq }),
                )
                .await?;
            let data = resp
                .get("jsonl")
                .and_then(Value::as_str)
                .ok_or_else(|| BsvError::msg("daemon returned no audit page"))?;
            let last = data
                .lines()
                .last()
                .ok_or_else(|| BsvError::msg("daemon returned an empty audit page"))?;
            let last: AuditRow = serde_json::from_str(last)?;
            let rows = data.lines().count() as i64;
            let seg = describe(i, after + 1, rows, data.as_bytes(), &last.entry_hash);
            let mut file = create_private(&staging.join(&seg.file))?;
            file.write_all(data.as_bytes())?;
            file.sync_all()?;
            index.write_all(&index_line(&seg)?)?;
            after = last.seq;
        }
        index.sync_all()?;
        let mut file = create_private(&staging.join(MANIFEST))?;
        file.write_all(&serde_json::to_vec_pretty(&signed)?)?;
        file.sync_all()?;
        let verified = verify_dir(&staging, &key)?;
        fs::rename(&staging, out)?;
        Ok(verified)
    }
    .await;
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

fn check_signature(signed: &SignedManifest, key: &VerifyingKey) -> Result<()> {
    if signed.manifest.format != FORMAT || signed.manifest.version != VERSION {
        return Err(bad(format!(
            "unsupported export format version {} (this build reads versions 1 and {VERSION})",
            signed.manifest.version
        )));
    }
    if signed.pubkey != hex::encode(key.as_bytes()) {
        return Err(bad("bundle was signed by a different key"));
    }
    let sig: [u8; 64] = hex::decode(&signed.signature_ed25519)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| bad("malformed signature"))?;
    key.verify_strict(
        &signing_bytes(&signed.manifest)?,
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| bad("signature is invalid"))
}

fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|e| bad(format!("{}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(bad(format!("{} is not a regular file", path.display())));
    }
    let mut data = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(bad(format!("{} is too large", path.display())));
    }
    Ok(data)
}

/// Verify either a v2 directory bundle or a v1 single-file bundle.
pub fn verify_path(path: &Path, key: &VerifyingKey) -> Result<Verified> {
    if path.is_dir() {
        return verify_dir(path, key);
    }
    let bundle: Value = serde_json::from_slice(&read_limited(path, 16 * 1024 * 1024)?)
        .map_err(|e| bad(format!("not an audit bundle: {e}")))?;
    let version = bundle["bundle"]["v"].as_u64().unwrap_or(0);
    if version != 1 {
        return Err(bad(format!(
            "unsupported export format version {version} (this build reads versions 1 and {VERSION})"
        )));
    }
    crate::audit::verify_exported_bundle(&bundle, key)?;
    let rows = bundle["bundle"]["rows"].as_array().map_or(0, Vec::len) as i64;
    Ok(Verified {
        version: 1,
        rows,
        segments: 1,
        first_seq: 1,
        last_seq: rows,
        chain_tail: bundle["bundle"]["tip"].as_str().unwrap_or("").into(),
        pubkey: hex::encode(key.as_bytes()),
    })
}

pub fn verify_dir(dir: &Path, key: &VerifyingKey) -> Result<Verified> {
    let raw = read_limited(&dir.join(MANIFEST), MAX_MANIFEST_BYTES)?;
    let probe: Value = serde_json::from_slice(&raw).map_err(|e| bad(format!("manifest: {e}")))?;
    let version = probe["manifest"]["version"].as_u64().unwrap_or(0);
    if version != u64::from(VERSION) {
        return Err(bad(format!(
            "unsupported export format version {version} (this build reads versions 1 and {VERSION})"
        )));
    }
    let signed: SignedManifest =
        serde_json::from_value(probe).map_err(|e| bad(format!("manifest: {e}")))?;
    check_signature(&signed, key)?;
    let m = &signed.manifest;
    if m.rows < 0 || m.segments < 0 || m.first_seq < 1 || m.last_seq - m.first_seq + 1 != m.rows {
        return Err(bad("manifest row range is inconsistent"));
    }
    if m.first_seq == 1 && m.chain_head != GENESIS {
        return Err(bad("manifest chain head is invalid"));
    }
    let index_path = dir.join(INDEX);
    let meta = fs::symlink_metadata(&index_path).map_err(|e| bad(format!("{INDEX}: {e}")))?;
    if !meta.is_file() {
        return Err(bad("segment index is not a regular file"));
    }
    let mut index = BufReader::new(File::open(&index_path)?);
    let mut digest = Sha256::new();
    let mut chain = Chain::starting_after(m.first_seq - 1, &m.chain_head);
    let mut files = 0i64;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if name != MANIFEST && name != INDEX {
            if !(name.starts_with("segment-") && name.ends_with(".jsonl")) {
                return Err(bad(format!("unexpected file {name}")));
            }
            files += 1;
        }
    }
    for i in 0..m.segments {
        let mut line = Vec::new();
        (&mut index)
            .take(MAX_INDEX_LINE)
            .read_until(b'\n', &mut line)?;
        if line.is_empty() {
            return Err(bad("segment index is truncated"));
        }
        digest.update(&line);
        let seg: Segment =
            serde_json::from_slice(&line).map_err(|e| bad(format!("segment index: {e}")))?;
        let name = segment_name(i);
        if seg.file != name || seg.first_seq != chain.seq + 1 {
            return Err(bad(format!("segment {} is out of order", i + 1)));
        }
        let data = read_limited(&dir.join(&name), MAX_SEGMENT_BYTES)?;
        if data.len() as u64 != seg.bytes || sha256(&data) != seg.sha256 {
            return Err(bad(format!("{name} was modified or truncated")));
        }
        let mut rows = 0;
        for row in data.split_inclusive(|b| *b == b'\n') {
            let row: AuditRow =
                serde_json::from_slice(row).map_err(|e| bad(format!("{name}: {e}")))?;
            chain.advance(&row)?;
            rows += 1;
        }
        if rows != seg.rows || chain.tip != seg.last_hash {
            return Err(bad(format!("{name} does not match its index entry")));
        }
    }
    if !index.fill_buf()?.is_empty() || hex::encode(digest.finalize()) != m.index_sha256 {
        return Err(bad("segment index does not match the signed manifest"));
    }
    if files != m.segments {
        return Err(bad("bundle contains unexpected segment files"));
    }
    if chain.seq != m.last_seq || chain.tip != m.chain_tail {
        return Err(bad("hash chain does not end at the signed tail"));
    }
    Ok(Verified {
        version: VERSION,
        rows: m.rows,
        segments: m.segments,
        first_seq: m.first_seq,
        last_seq: m.last_seq,
        chain_tail: m.chain_tail.clone(),
        pubkey: signed.pubkey,
    })
}

/// Parse `YYYY-MM-DD` (UTC midnight) or a Unix timestamp.
pub fn parse_time(text: &str, end_of_day: bool) -> Result<i64> {
    if let Ok(ts) = text.parse::<i64>() {
        return Ok(ts);
    }
    let invalid = || BsvError::msg("expected a date as YYYY-MM-DD or a Unix timestamp");
    let parts: Vec<i64> = text
        .split('-')
        .map(|p| p.parse::<i64>().map_err(|_| invalid()))
        .collect::<Result<_>>()?;
    let [y, m, d] = parts[..] else {
        return Err(invalid());
    };
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(invalid());
    }
    // Days from civil date (proleptic Gregorian).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + if end_of_day { 86_399 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_bundle(audit: &Audit, signed: &SignedManifest, dir: &Path) {
        fs::create_dir(dir).unwrap();
        let m = &signed.manifest;
        let mut index = Vec::new();
        let mut after = m.first_seq - 1;
        for i in 0..m.segments {
            let data = page(audit, after, m.last_seq).unwrap();
            let last: AuditRow = serde_json::from_str(data.lines().last().unwrap()).unwrap();
            let seg = describe(
                i,
                after + 1,
                data.lines().count() as i64,
                data.as_bytes(),
                &last.entry_hash,
            );
            fs::write(dir.join(&seg.file), data).unwrap();
            index.extend(index_line(&seg).unwrap());
            after = last.seq;
        }
        fs::write(dir.join(INDEX), index).unwrap();
        fs::write(dir.join(MANIFEST), serde_json::to_vec(signed).unwrap()).unwrap();
    }

    #[test]
    fn multi_segment_export_round_trips_and_rejects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::open(&tmp.path().join("audit.sqlite")).unwrap();
        for _ in 0..1200 {
            audit.append("inject", &json!({"method": "GET"})).unwrap();
        }
        let signer = SigningKey::from_bytes(&[7; 32]);
        let key = signer.verifying_key();
        let signed = begin(&audit, &signer, "v", None, None).unwrap();
        assert_eq!(signed.manifest.segments, 3);
        // Rows appended after the manifest do not disturb the export.
        audit.append("inject", &json!({})).unwrap();
        let dir = tmp.path().join("b");
        write_bundle(&audit, &signed, &dir);
        assert_eq!(verify_path(&dir, &key).unwrap().rows, 1200);
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key();
        assert!(verify_dir(&dir, &other).is_err());

        let (a, b) = (dir.join(segment_name(0)), dir.join(segment_name(1)));
        let (da, db) = (fs::read(&a).unwrap(), fs::read(&b).unwrap());
        fs::write(&a, &db).unwrap();
        fs::write(&b, &da).unwrap();
        assert!(verify_dir(&dir, &key).is_err());
        fs::write(&a, &da[..da.len() - 10]).unwrap();
        fs::write(&b, &db).unwrap();
        assert!(verify_dir(&dir, &key).is_err());
        fs::remove_file(&a).unwrap();
        assert!(verify_dir(&dir, &key).is_err());
        fs::write(&a, &da).unwrap();
        fs::write(dir.join(segment_name(9)), b"x").unwrap();
        assert!(verify_dir(&dir, &key).is_err());
        fs::remove_file(dir.join(segment_name(9))).unwrap();
        let mut forged = signed.clone();
        forged.manifest.rows = 1;
        fs::write(dir.join(MANIFEST), serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(verify_dir(&dir, &key).is_err());

        let window = begin(&audit, &signer, "v", Some(now_ts() + 1000), None).unwrap();
        let empty = tmp.path().join("e");
        write_bundle(&audit, &window, &empty);
        assert_eq!(verify_dir(&empty, &key).unwrap().rows, 0);
    }

    #[test]
    fn dates_parse() {
        assert_eq!(parse_time("1970-01-02", false).unwrap(), 86_400);
        assert_eq!(parse_time("2026-12-31", false).unwrap(), 1_798_675_200);
        assert!(parse_time("soon", false).is_err());
    }
}

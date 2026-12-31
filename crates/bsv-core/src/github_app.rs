use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::ca;
use crate::error::{BsvError, Result};
use crate::proxy::OriginMap;

const MAX_RESPONSE: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredGithubApp {
    pub app_id: String,
    pub installation_id: String,
    /// Canonical `owner/repo` pair.
    pub repo: String,
    pub permissions: BTreeMap<String, String>,
    /// PKCS#8 DER bytes encoded as lowercase hex (encrypted at rest by vault DEK).
    pub pkcs8_der_hex: String,
}

impl Drop for StoredGithubApp {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.pkcs8_der_hex);
    }
}

#[derive(Debug, Clone)]
pub struct MintedToken {
    pub token: Zeroizing<String>,
    pub expires_at: i64,
}

pub fn validate_owner_repo(repo: &str) -> Result<(String, String)> {
    let trimmed = repo.trim().trim_end_matches(".git");
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(BsvError::msg(
            "github app repo must be in `owner/repo` format",
        ));
    };
    if owner.is_empty()
        || name.is_empty()
        || name.contains('/')
        || owner == "."
        || owner == ".."
        || name == "."
        || name == ".."
    {
        return Err(BsvError::msg(
            "github app repo must be a valid `owner/repo` pair",
        ));
    }
    let valid_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if !owner.chars().all(valid_char) || !name.chars().all(valid_char) {
        return Err(BsvError::msg(
            "github app repo contains disallowed characters",
        ));
    }
    Ok((owner.to_string(), name.to_string()))
}

pub fn parse_permissions(specs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    if specs.is_empty() {
        map.insert("contents".into(), "read".into());
        return Ok(map);
    }
    for entry in specs {
        for part in entry.split(',').filter(|s| !s.trim().is_empty()) {
            let Some((scope, level)) = part.trim().split_once(':') else {
                return Err(BsvError::msg(format!(
                    "invalid permission `{part}`; expected `scope:read|write|admin`"
                )));
            };
            let scope = scope.trim().to_ascii_lowercase();
            let level = level.trim().to_ascii_lowercase();
            if scope.is_empty()
                || !scope
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(BsvError::msg(format!("invalid permission scope `{scope}`")));
            }
            if !matches!(level.as_str(), "read" | "write" | "admin") {
                return Err(BsvError::msg(format!(
                    "invalid permission level `{level}`; expected read, write, or admin"
                )));
            }
            map.insert(scope, level);
        }
    }
    Ok(map)
}

pub fn canonical_permissions_string(perms: &BTreeMap<String, String>) -> String {
    perms
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn has_write_permissions(perms: &BTreeMap<String, String>) -> bool {
    perms
        .values()
        .any(|level| matches!(level.as_str(), "write" | "admin"))
}

pub fn store_github_app(
    app_id: &str,
    installation_id: &str,
    repo: &str,
    permissions: BTreeMap<String, String>,
    pem: &str,
) -> Result<Zeroizing<String>> {
    let app_id = app_id.trim();
    let installation_id = installation_id.trim();
    if app_id.is_empty() || !app_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BsvError::msg("app_id must be a non-empty numeric string"));
    }
    if installation_id.is_empty() || !installation_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BsvError::msg(
            "installation_id must be a non-empty numeric string",
        ));
    }
    let (owner, name) = validate_owner_repo(repo)?;
    if permissions.is_empty() {
        return Err(BsvError::msg(
            "at least one GitHub App permission is required",
        ));
    }
    let pkcs8_der = parse_rsa_pem_to_pkcs8(pem)?;
    let stored = StoredGithubApp {
        app_id: app_id.to_string(),
        installation_id: installation_id.to_string(),
        repo: format!("{owner}/{name}"),
        permissions,
        pkcs8_der_hex: hex::encode(pkcs8_der.as_slice()),
    };
    Ok(Zeroizing::new(serde_json::to_string(&stored)?))
}

pub fn load_stored_github_app(raw: &str) -> Result<StoredGithubApp> {
    let app: StoredGithubApp =
        serde_json::from_str(raw).map_err(|e| BsvError::msg(format!("github_app secret: {e}")))?;
    let _ = validate_owner_repo(&app.repo)?;
    Ok(app)
}

/// Safe public metadata for `List` / `ListMetadata`. Never includes private key bytes.
pub fn metadata_from_stored(label: &str, raw: &str) -> Result<Value> {
    let app = load_stored_github_app(raw)?;
    Ok(json!({
        "name": label,
        "kind": "github_app",
        "app_id": app.app_id,
        "installation_id": app.installation_id,
        "repo": app.repo,
        "permissions": app.permissions,
    }))
}

/// Parse either PKCS#8 (`BEGIN PRIVATE KEY`) or PKCS#1 (`BEGIN RSA PRIVATE KEY`)
/// PEM into validated PKCS#8 DER bytes acceptable by `ring::signature::RsaKeyPair::from_pkcs8`.
pub fn parse_rsa_pem_to_pkcs8(pem: &str) -> Result<Zeroizing<Vec<u8>>> {
    let der = if let Some(pkcs8) = extract_pem_block(pem, "PRIVATE KEY") {
        Zeroizing::new(pkcs8?)
    } else if let Some(pkcs1) = extract_pem_block(pem, "RSA PRIVATE KEY") {
        Zeroizing::new(wrap_pkcs1_in_pkcs8(&pkcs1?))
    } else {
        return Err(BsvError::msg(
            "expected PEM with `BEGIN PRIVATE KEY` (PKCS#8) or `BEGIN RSA PRIVATE KEY` (PKCS#1)",
        ));
    };
    let _ = RsaKeyPair::from_pkcs8(&der)
        .map_err(|_| BsvError::msg("invalid RSA private key for GitHub App"))?;
    Ok(der)
}

/// Wrap PKCS#1 RSAPrivateKey DER bytes inside RFC 5208 `PrivateKeyInfo` ASN.1 SEQUENCE:
/// `SEQUENCE { version INTEGER(0), rsaEncryption AlgorithmIdentifier, privateKey OCTET STRING }`.
pub fn wrap_pkcs1_in_pkcs8(pkcs1_der: &[u8]) -> Vec<u8> {
    // INTEGER 0
    const VERSION_ZERO: &[u8] = &[0x02, 0x01, 0x00];
    // SEQUENCE { OBJECT IDENTIFIER 1.2.840.113549.1.1.1 (rsaEncryption), NULL }
    const RSA_ALGO_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];

    let mut octets = Vec::with_capacity(1 + 5 + pkcs1_der.len());
    octets.push(0x04); // OCTET STRING
    push_der_len(&mut octets, pkcs1_der.len());
    octets.extend_from_slice(pkcs1_der);

    let inner_len = VERSION_ZERO.len() + RSA_ALGO_ID.len() + octets.len();
    let mut out = Vec::with_capacity(1 + 5 + inner_len);
    out.push(0x30); // SEQUENCE
    push_der_len(&mut out, inner_len);
    out.extend_from_slice(VERSION_ZERO);
    out.extend_from_slice(RSA_ALGO_ID);
    out.extend_from_slice(&octets);
    out
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else if len <= 0xff_ffff {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x84);
        out.push((len >> 24) as u8);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

#[cfg(feature = "test-hooks")]
pub(crate) fn decode_pem_block(pem: &str, label: &str) -> Result<Vec<u8>> {
    extract_pem_block(pem, label)
        .ok_or_else(|| BsvError::msg(format!("missing PEM `{label}` block")))?
}

fn extract_pem_block(pem: &str, label: &str) -> Option<Result<Vec<u8>>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem.find(&begin)? + begin.len();
    let rest = &pem[start..];
    let Some(stop) = rest.find(&end) else {
        return Some(Err(BsvError::msg(format!("unterminated PEM `{label}`"))));
    };
    let b64: String = rest[..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    Some(base64_decode_std(&b64))
}

fn base64_decode_std(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(BsvError::msg("invalid base64 length in PEM"));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err(BsvError::msg("invalid base64 character in PEM")),
                };
            }
        }
        if pad > 2 {
            return Err(BsvError::msg("invalid base64 padding in PEM"));
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad == 0 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

/// Sign a short-lived RS256 GitHub App JWT (`iat = now - 60`, `exp = now + 300`, `iss = app_id`).
pub fn sign_app_jwt(app_id: &str, pkcs8_der: &[u8], now: i64) -> Result<Zeroizing<String>> {
    let key_pair = RsaKeyPair::from_pkcs8(pkcs8_der)
        .map_err(|_| BsvError::msg("invalid PKCS#8 RSA key for JWT signing"))?;
    let header = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims_json = serde_json::to_vec(&json!({
        "exp": now + 300,
        "iat": now - 60,
        "iss": app_id,
    }))?;
    let claims = base64url_encode(&claims_json);
    let signing_input = format!("{header}.{claims}");
    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|_| BsvError::msg("RS256 JWT signing failed"))?;
    let sig_b64 = base64url_encode(&sig);
    Ok(Zeroizing::new(format!("{signing_input}.{sig_b64}")))
}

/// Mint a short-lived, single-repo installation access token via
/// `POST https://api.github.com/app/installations/{installation_id}/access_tokens`.
pub async fn mint_installation_token(
    app: &StoredGithubApp,
    origins: &OriginMap,
) -> Result<MintedToken> {
    let (_owner, repo_name) = validate_owner_repo(&app.repo)?;
    let pkcs8_der = Zeroizing::new(
        hex::decode(&app.pkcs8_der_hex)
            .map_err(|_| BsvError::msg("corrupt stored github_app key"))?,
    );
    let now = now_ts();
    let jwt = sign_app_jwt(&app.app_id, &pkcs8_der, now)?;
    let body = serde_json::to_vec(&json!({
        "repositories": [repo_name],
        "permissions": app.permissions,
    }))?;
    let path = format!("/app/installations/{}/access_tokens", app.installation_id);
    let req = Zeroizing::new(format!(
        "POST {path} HTTP/1.1\r\n\
         Host: api.github.com\r\n\
         Authorization: Bearer {}\r\n\
         Accept: application/vnd.github+json\r\n\
         User-Agent: buttersauce-vault/1.0\r\n\
         X-GitHub-Api-Version: 2022-11-28\r\n\
         Content-Type: application/json\r\n\
         Accept-Encoding: identity\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        jwt.as_str(),
        body.len()
    ));

    let raw_resp = send_github_api_request(origins, req.as_bytes(), &body).await?;
    parse_mint_response(&raw_resp, now)
}

async fn send_github_api_request(
    origins: &OriginMap,
    headers: &[u8],
    body: &[u8],
) -> Result<Vec<u8>> {
    ca::install_crypto_provider();
    #[cfg(feature = "test-hooks")]
    if let Some(addr) = origins.lookup_addr("api.github.com").await {
        let tcp = TcpStream::connect(addr).await?;
        if let Ok(ca_path) = std::env::var("BSV_GITHUB_API_CA") {
            if !ca_path.is_empty() {
                let pem_bytes = std::fs::read(&ca_path)?;
                let tls_cfg = ca::client_config_with_extra_ca(&pem_bytes)?;
                let connector = TlsConnector::from(tls_cfg);
                let server_name =
                    rustls::pki_types::ServerName::try_from("api.github.com".to_string())
                        .map_err(|_| BsvError::msg("invalid server name"))?;
                let mut tls = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| BsvError::msg(format!("github api tls: {e}")))?;
                return exchange_http(&mut tls, headers, body).await;
            }
        }
        let mut tcp = tcp;
        return exchange_http(&mut tcp, headers, body).await;
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = origins;

    let tcp = TcpStream::connect(("api.github.com", 443)).await?;
    let connector = TlsConnector::from(ca::client_config()?);
    let server_name = rustls::pki_types::ServerName::try_from("api.github.com".to_string())
        .map_err(|_| BsvError::msg("invalid server name"))?;
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| BsvError::msg(format!("github api tls: {e}")))?;
    exchange_http(&mut tls, headers, body).await
}

async fn exchange_http<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    headers: &[u8],
    body: &[u8],
) -> Result<Vec<u8>> {
    stream.write_all(headers).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&tmp[..n]);
                if out.len() > MAX_RESPONSE {
                    return Err(BsvError::msg("GitHub App token response too large"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}

fn parse_mint_response(raw: &[u8], now: i64) -> Result<MintedToken> {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(BsvError::msg("malformed GitHub App HTTP response"));
    };
    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut hdrs);
    let _ = resp
        .parse(&raw[..split + 4])
        .map_err(|e| BsvError::msg(format!("github response parse: {e}")))?;
    let code = resp.code.unwrap_or(500);
    if code != 200 && code != 201 {
        return Err(BsvError::msg(format!(
            "GitHub App token mint rejected with HTTP {code}"
        )));
    }
    let chunked = resp.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("transfer-encoding")
            && std::str::from_utf8(h.value)
                .map(|v| v.to_ascii_lowercase().contains("chunked"))
                .unwrap_or(false)
    });
    let raw_body = &raw[split + 4..];
    let decoded_chunked;
    let body = if chunked {
        decoded_chunked = decode_chunked_body(raw_body)?;
        decoded_chunked.as_slice()
    } else {
        raw_body
    };
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| BsvError::msg(format!("github token JSON: {e}")))?;
    let token = val
        .get("token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| BsvError::msg("GitHub App response missing `token`"))?;
    let expires_at = val
        .get("expires_at")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_utc)
        .unwrap_or(now + 3600);
    Ok(MintedToken {
        token: Zeroizing::new(token.to_string()),
        expires_at,
    })
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(BsvError::msg("truncated chunked GitHub response"));
        };
        let size_line =
            std::str::from_utf8(&input[..pos]).map_err(|_| BsvError::msg("invalid chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| BsvError::msg("invalid chunk size hex"))?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 || &input[size..size + 2] != b"\r\n" {
            return Err(BsvError::msg("truncated chunk payload"));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

fn parse_rfc3339_utc(s: &str) -> Option<i64> {
    // Minimal parser for GitHub's `YYYY-MM-DDTHH:MM:SSZ` format.
    let s = s.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: i64 = dp.next()?.parse().ok()?;
    let day: i64 = dp.next()?.parse().ok()?;
    let mut tp = time.split(':');
    let hour: i64 = tp.next()?.parse().ok()?;
    let min: i64 = tp.next()?.parse().ok()?;
    let sec: i64 = tp.next()?.split('.').next()?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

// Howard Hinnant's civil-from-days inverse (UTC days since 1970-01-01).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_repo_permissions_asn1_wrapper_and_rfc3339() {
        assert_eq!(
            validate_owner_repo("my-org/allowed-repo.git").unwrap(),
            ("my-org".into(), "allowed-repo".into())
        );
        assert!(validate_owner_repo("../bad").is_err());
        assert!(validate_owner_repo("a/b/c").is_err());

        let perms = parse_permissions(&["contents:write,pull_requests:read".into()]).unwrap();
        assert_eq!(perms.get("contents").map(String::as_str), Some("write"));
        assert!(has_write_permissions(&perms));
        assert_eq!(
            canonical_permissions_string(&perms),
            "contents:write,pull_requests:read"
        );
        assert!(parse_permissions(&["contents:superadmin".into()]).is_err());

        // RFC 5208 PKCS#1 -> PKCS#8 wrapper starts with SEQUENCE(0x30), INTEGER 0, rsaEncryption OID
        let wrapped = wrap_pkcs1_in_pkcs8(&[0x30, 0x03, 0x02, 0x01, 0x00]);
        assert_eq!(wrapped[0], 0x30);
        assert_eq!(&wrapped[2..5], &[0x02, 0x01, 0x00]);
        assert_eq!(
            &wrapped[5..20],
            &[
                0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
                0x00
            ]
        );
        assert_eq!(wrapped[20], 0x04);

        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc("2026-12-28T23:00:00Z"),
            Some(1798500000 - 1200)
        );
    }
}

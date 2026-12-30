use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};

use crate::error::{BsvError, Result};
use crate::paths::restrict_file;

pub struct SessionCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_der: CertificateDer<'static>,
    leaves: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl SessionCa {
    pub fn generate() -> Result<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.use_authority_key_identifier_extension = true;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Buttersauce Vault session CA");
        params.distinguished_name = dn;
        let ca_key =
            KeyPair::generate().map_err(|error| BsvError::msg(format!("CA key: {error}")))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|error| BsvError::msg(format!("CA cert: {error}")))?;
        let ca_cert_der = CertificateDer::from(ca_cert.der().to_vec());
        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_der,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    pub fn write_pem(&self, path: &Path) -> Result<()> {
        let pem = pem_encode("CERTIFICATE", self.ca_cert_der.as_ref());
        fs::write(path, pem)?;
        restrict_file(path)?;
        Ok(())
    }

    pub fn server_config(&self, hostname: &str) -> Result<Arc<ServerConfig>> {
        let mut cache = self
            .leaves
            .lock()
            .map_err(|_| BsvError::msg("CA cache lock poisoned"))?;
        if let Some(cfg) = cache.get(hostname) {
            return Ok(Arc::clone(cfg));
        }
        let mut params = CertificateParams::new(vec![hostname.to_string()])
            .map_err(|error| BsvError::msg(format!("leaf params: {error}")))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, hostname);
        params.distinguished_name = dn;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let key =
            KeyPair::generate().map_err(|error| BsvError::msg(format!("leaf key: {error}")))?;
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(|error| BsvError::msg(format!("leaf cert: {error}")))?;
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut config = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| BsvError::msg(format!("tls versions: {error}")))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der, self.ca_cert_der.clone()], key_der)
            .map_err(|error| BsvError::msg(format!("server cert: {error}")))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        cache.insert(hostname.to_string(), Arc::clone(&config));
        Ok(config)
    }
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
        out.push(T[(b0 >> 2) as usize] as char);
        out.push(T[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < data.len() {
            out.push(T[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(T[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn install_crypto_provider() {
    let _ = (*crypto_provider()).clone().install_default();
}

const MAX_EXTRA_CA_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ExtraCaStatus {
    pub path: String,
    pub loaded: bool,
    pub cert_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Inspect the fixed root-owned extra CA bundle (`/etc/buttersauce-vault/extra-ca.pem`)
/// for reporting in `bsv status` / `bsv status --json`.
pub fn extra_ca_status() -> ExtraCaStatus {
    extra_ca_status_for_path(
        &crate::paths::extra_ca_path(),
        true,
        crate::paths::packaged(),
    )
}

pub(crate) fn extra_ca_status_for_path(
    path: &Path,
    require_root_owner: bool,
    check_parent: bool,
) -> ExtraCaStatus {
    let path_str = path.display().to_string();
    let mut roots = rustls::RootCertStore::empty();
    match load_extra_ca_with_fingerprint(path, require_root_owner, check_parent, &mut roots) {
        Ok((0, _)) => ExtraCaStatus {
            path: path_str,
            loaded: false,
            cert_count: 0,
            fingerprint_sha256: None,
            warning: None,
        },
        Ok((count, fp)) => ExtraCaStatus {
            path: path_str,
            loaded: true,
            cert_count: count,
            fingerprint_sha256: fp,
            warning: None,
        },
        Err(error) => ExtraCaStatus {
            path: path_str,
            loaded: false,
            cert_count: 0,
            fingerprint_sha256: None,
            warning: Some(error.to_string()),
        },
    }
}

pub fn client_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let extra_path = crate::paths::extra_ca_path();
    if let Err(error) =
        load_extra_ca_from_path(&extra_path, true, crate::paths::packaged(), &mut roots)
    {
        tracing::warn!(
            path = %extra_path.display(),
            error = %error,
            "ignoring untrusted or invalid extra CA bundle"
        );
    }
    let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| BsvError::msg(format!("tls versions: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Load PEM certificates from `path` into `roots` only when ownership and
/// permissions satisfy strict root-custody checks (never non-root writable,
/// never symlinks). Returns the number of certificates appended.
pub(crate) fn load_extra_ca_from_path(
    path: &Path,
    require_root_owner: bool,
    check_parent: bool,
    roots: &mut rustls::RootCertStore,
) -> Result<usize> {
    let (added, _) = load_extra_ca_with_fingerprint(path, require_root_owner, check_parent, roots)?;
    Ok(added)
}

fn load_extra_ca_with_fingerprint(
    path: &Path,
    require_root_owner: bool,
    check_parent: bool,
    roots: &mut rustls::RootCertStore,
) -> Result<(usize, Option<String>)> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, None)),
        Err(err) => return Err(err.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(BsvError::msg(
            "extra CA bundle must be a regular file (symlinks refused)",
        ));
    }
    if meta.len() > MAX_EXTRA_CA_BYTES {
        return Err(BsvError::msg("extra CA bundle exceeds 1 MiB limit"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if require_root_owner && meta.uid() != 0 {
            return Err(BsvError::msg("extra CA bundle must be owned by root"));
        }
        if (meta.mode() & 0o022) != 0 {
            return Err(BsvError::msg(
                "extra CA bundle must not be group- or world-writable",
            ));
        }
        if check_parent {
            let parent = path
                .parent()
                .ok_or_else(|| BsvError::msg("extra CA bundle has no parent directory"))?;
            let pmeta = fs::metadata(parent)?;
            if require_root_owner && pmeta.uid() != 0 {
                return Err(BsvError::msg(
                    "extra CA parent directory must be owned by root",
                ));
            }
            if (pmeta.mode() & 0o022) != 0 {
                return Err(BsvError::msg(
                    "extra CA parent directory must not be group- or world-writable",
                ));
            }
        }
    }
    let text = fs::read_to_string(path)?;
    let certs = parse_pem_certificates(&text)?;
    if certs.is_empty() {
        return Err(BsvError::msg(
            "extra CA bundle contains no CERTIFICATE blocks",
        ));
    }
    let mut hasher = Sha256::new();
    let mut added = 0usize;
    for cert in certs {
        hasher.update(cert.as_ref());
        roots
            .add(cert)
            .map_err(|error| BsvError::msg(format!("add extra CA cert: {error}")))?;
        added += 1;
    }
    Ok((added, Some(hex::encode(hasher.finalize()))))
}

fn parse_pem_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            return Err(BsvError::msg("unterminated CERTIFICATE PEM block"));
        };
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = base64_decode(&b64)?;
        certs.push(CertificateDer::from(der));
        rest = &after_begin[end + END.len()..];
    }
    Ok(certs)
}

fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(BsvError::msg("invalid base64 length in CA PEM"));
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
                    _ => return Err(BsvError::msg("invalid base64 character in CA PEM")),
                };
            }
        }
        if pad > 2 {
            return Err(BsvError::msg("invalid base64 padding in CA PEM"));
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

#[cfg(feature = "test-hooks")]
pub fn client_config_with_extra_ca(ca_pem: &[u8]) -> Result<Arc<rustls::ClientConfig>> {
    let text = std::str::from_utf8(ca_pem).map_err(|_| BsvError::msg("invalid CA PEM UTF-8"))?;
    let der = crate::github_app::decode_pem_block(text, "CERTIFICATE")?;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
        .add(CertificateDer::from(der))
        .map_err(|error| BsvError::msg(format!("add test CA: {error}")))?;
    let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| BsvError::msg(format!("tls versions: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn extra_ca_appends_valid_pem_and_rejects_writable_or_non_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca_path = dir.path().join("extra-ca.pem");
        let ca = SessionCa::generate().expect("gen ca");
        ca.write_pem(&ca_path).expect("write pem");
        fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let before = roots.len();
        let added = load_extra_ca_from_path(&ca_path, false, false, &mut roots).expect("load 0644");
        assert_eq!(added, 1);
        assert_eq!(roots.len(), before + 1);

        let st = extra_ca_status_for_path(&ca_path, false, false);
        assert!(st.loaded);
        assert_eq!(st.cert_count, 1);
        assert_eq!(st.fingerprint_sha256.as_deref().map(str::len), Some(64));
        assert!(st.warning.is_none());

        // Group-writable must be rejected
        fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o664)).expect("chmod 0664");
        let st_bad = extra_ca_status_for_path(&ca_path, false, false);
        assert!(!st_bad.loaded);
        assert!(st_bad.warning.as_deref().unwrap_or("").contains("writable"));
        let mut roots2 = rustls::RootCertStore::empty();
        let err = load_extra_ca_from_path(&ca_path, false, false, &mut roots2)
            .expect_err("group-writable must fail");
        assert!(err.to_string().contains("writable"), "{err}");
        assert_eq!(roots2.len(), 0);

        // World-writable must be rejected
        fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o646)).expect("chmod 0646");
        let err = load_extra_ca_from_path(&ca_path, false, false, &mut roots2)
            .expect_err("world-writable must fail");
        assert!(err.to_string().contains("writable"), "{err}");
        assert_eq!(roots2.len(), 0);

        // Non-root owner rejected when require_root_owner = true (under normal non-root test UID)
        fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        if unsafe { libc::geteuid() } != 0 {
            let err = load_extra_ca_from_path(&ca_path, true, false, &mut roots2)
                .expect_err("non-root owner must fail");
            assert!(err.to_string().contains("owned by root"), "{err}");
            assert_eq!(roots2.len(), 0);
        }
    }
}

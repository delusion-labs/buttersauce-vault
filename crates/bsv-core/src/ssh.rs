use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PrivateKey};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{BsvError, Result};

pub const GITHUB_ED25519_HOST_KEY: &str =
    "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshStored {
    pub openssh: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_hosts: Vec<String>,
}

#[derive(Clone)]
pub struct LoadedSshKey {
    pub label: String,
    pub comment: String,
    pub fingerprint: String,
    pub public_openssh: String,
    pub public_blob: Vec<u8>,
    pub allowed_hosts: Vec<String>,
    pub known_hosts: Vec<String>,
    seed: Zeroizing<[u8; 32]>,
}

impl Drop for LoadedSshKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl LoadedSshKey {
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let signing = SigningKey::from_bytes(&self.seed);
        signing.sign(data).to_bytes().to_vec()
    }
}

pub fn looks_encrypted(openssh: &str) -> bool {
    PrivateKey::from_openssh(openssh)
        .map(|key| key.is_encrypted())
        .unwrap_or(false)
}

pub fn parse_ed25519(openssh: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
    let key = PrivateKey::from_openssh(openssh)
        .map_err(|error| BsvError::msg(format!("invalid OpenSSH private key: {error}")))?;
    let key = if key.is_encrypted() {
        let Some(passphrase) = passphrase.filter(|value| !value.is_empty()) else {
            return Err(BsvError::msg("encrypted SSH key requires a passphrase"));
        };
        key.decrypt(passphrase)
            .map_err(|_| BsvError::msg("SSH key decrypt failed: bad passphrase"))?
    } else {
        key
    };
    if key.algorithm() != ssh_key::Algorithm::Ed25519 {
        return Err(BsvError::msg(format!(
            "unsupported SSH key type `{}`; only Ed25519 is supported",
            key.algorithm()
        )));
    }
    Ok(key)
}

pub fn store_ssh_secret(
    openssh: &str,
    passphrase: Option<&str>,
    allowed_hosts: Vec<String>,
) -> Result<Zeroizing<String>> {
    let key = parse_ed25519(openssh, passphrase)?;
    let plain = key
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|error| BsvError::msg(format!("encode SSH key: {error}")))?;
    let stored = SshStored {
        openssh: plain.to_string(),
        allowed_hosts,
        known_hosts: Vec::new(),
    };
    let encoded = serde_json::to_string(&stored)?;
    Ok(Zeroizing::new(encoded))
}

pub fn load_ssh_secret(label: &str, stored: &str) -> Result<LoadedSshKey> {
    let parsed: SshStored =
        serde_json::from_str(stored).map_err(|_| BsvError::msg("stored SSH secret is corrupt"))?;
    let mut loaded = loaded_from_openssh(label, &parsed.openssh, parsed.allowed_hosts)?;
    loaded.known_hosts = parsed.known_hosts;
    Ok(loaded)
}

/// Attach pinned host keys to an encoded SSH secret.
pub fn with_known_hosts(stored: &str, raw: &str) -> Result<Zeroizing<String>> {
    let mut parsed: SshStored =
        serde_json::from_str(stored).map_err(|_| BsvError::msg("stored SSH secret is corrupt"))?;
    parsed.known_hosts = parse_known_hosts(raw)?;
    Ok(Zeroizing::new(serde_json::to_string(&parsed)?))
}

fn known_host_entry(line: &str) -> Result<(HostPort, String)> {
    let invalid = || {
        BsvError::msg(
            "INVALID: known_hosts lines must be `host keytype base64key` or `[host]:port keytype base64key` without wildcards or markers",
        )
    };
    let mut fields = line.split_whitespace();
    let (Some(host), Some(kind), Some(blob)) = (fields.next(), fields.next(), fields.next()) else {
        return Err(invalid());
    };
    let target = match host.strip_prefix('[') {
        Some(rest) => {
            let (h, p) = rest.split_once("]:").ok_or_else(invalid)?;
            HostPort {
                host: h.to_ascii_lowercase(),
                port: p.parse().map_err(|_| invalid())?,
            }
        }
        None => HostPort {
            host: host.to_ascii_lowercase(),
            port: 22,
        },
    };
    if target.host.is_empty()
        || !target
            .host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(invalid());
    }
    let key = ssh_key::PublicKey::from_openssh(&format!("{kind} {blob}")).map_err(|_| invalid())?;
    let canonical = key.to_openssh().map_err(|_| invalid())?;
    let name = if target.port == 22 {
        target.host.clone()
    } else {
        format!("[{}]:{}", target.host, target.port)
    };
    Ok((target, format!("{name} {}", canonical.trim())))
}

/// Validate and canonicalize pinned host keys.
pub fn parse_known_hosts(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for line in raw.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.push(known_host_entry(line)?.1);
    }
    if out.len() > 64 {
        return Err(BsvError::msg("INVALID: at most 64 pinned host keys"));
    }
    Ok(out)
}

/// Pinned host-key lines that apply to the hosts of one session.
pub fn known_hosts_for(keys: &[LoadedSshKey], allow: &[HostPort]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in keys.iter().flat_map(|k| &k.known_hosts) {
        if let Ok((target, line)) = known_host_entry(line) {
            if host_allowed(allow, &target.host, target.port) && !out.contains(&line) {
                out.push(line);
            }
        }
    }
    out
}

pub fn loaded_from_openssh(
    label: &str,
    openssh: &str,
    allowed_hosts: Vec<String>,
) -> Result<LoadedSshKey> {
    let key = parse_ed25519(openssh, None)?;
    let keypair = key
        .key_data()
        .ed25519()
        .ok_or_else(|| BsvError::msg("unsupported SSH key type; only Ed25519 is supported"))?;
    let public_blob = key
        .public_key()
        .to_bytes()
        .map_err(|error| BsvError::msg(format!("encode SSH public key: {error}")))?;
    let public_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|error| BsvError::msg(format!("encode SSH public key: {error}")))?;
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    Ok(LoadedSshKey {
        label: label.to_string(),
        comment: key.comment().as_str_lossy().to_string(),
        fingerprint,
        public_openssh,
        public_blob,
        allowed_hosts,
        known_hosts: Vec::new(),
        seed: Zeroizing::new(keypair.private.to_bytes()),
    })
}

pub fn metadata_from_stored(label: &str, stored: &str) -> Result<serde_json::Value> {
    let loaded = load_ssh_secret(label, stored)?;
    Ok(serde_json::json!({
        "name": loaded.label,
        "kind": "ssh",
        "label": loaded.label,
        "fingerprint": loaded.fingerprint,
        "public_key": loaded.public_openssh,
        "allowed_hosts": loaded.allowed_hosts,
        "known_hosts": loaded.known_hosts,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPort {
    pub host: String,
    pub port: u16,
}

pub fn parse_host_port(spec: &str) -> Result<HostPort> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err(BsvError::msg("SSH host is empty"));
    }
    if let Some((host, port)) = spec.rsplit_once(':') {
        if !host.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) && !host.contains(':') {
            let port: u16 = port
                .parse()
                .map_err(|_| BsvError::msg(format!("invalid SSH port in `{spec}`")))?;
            return Ok(HostPort {
                host: host.trim_end_matches('.').to_ascii_lowercase(),
                port,
            });
        }
    }
    Ok(HostPort {
        host: spec.trim_end_matches('.').to_ascii_lowercase(),
        port: 22,
    })
}

pub fn host_allowed(allow: &[HostPort], host: &str, port: u16) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    allow.iter().any(|rule| {
        rule.port == port
            && (rule.host == host
                || (rule.host.starts_with("*.") && host.ends_with(&rule.host[1..])))
    })
}

pub fn key_allows_host(key: &LoadedSshKey, host: &str, port: u16) -> bool {
    if key.allowed_hosts.is_empty() {
        return true;
    }
    let parsed: Vec<HostPort> = key
        .allowed_hosts
        .iter()
        .filter_map(|spec| parse_host_port(spec).ok())
        .collect();
    host_allowed(&parsed, host, port)
}

pub fn test_ssh_allowed() -> bool {
    #[cfg(feature = "test-hooks")]
    {
        matches!(std::env::var("BSV_ALLOW_TEST_SSH").as_deref(), Ok("1"))
    }
    #[cfg(not(feature = "test-hooks"))]
    {
        false
    }
}

pub fn ip_is_restricted(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_restricted(v4),
        IpAddr::V6(v6) => ipv6_restricted(v6),
    }
}

fn ipv4_restricted(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.octets()[0] == 0
        // Shared address space (100.64.0.0/10) and reserved space (240.0.0.0/4).
        || (ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64)
        || ip.octets()[0] >= 240
}

fn ipv6_restricted(ip: Ipv6Addr) -> bool {
    // Addresses that embed an IPv4 address reach that IPv4 host.
    if let Some(v4) = ip.to_ipv4() {
        return ipv4_restricted(v4);
    }
    let s = ip.segments();
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return ipv4_restricted(embedded(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return ipv4_restricted(embedded(s[1], s[2]));
    }
    ip.is_loopback()
        || s[0] & 0xffc0 == 0xfec0
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
}

pub fn encode_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

pub fn signature_blob(sig: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    encode_ssh_string(&mut blob, b"ssh-ed25519");
    encode_ssh_string(&mut blob, sig);
    blob
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACC8tBeuUsUt09uf0o/TsV2cCVSaIJWH3+5a547Zsr8j4gAAAJhRA2syUQNr\nMgAAAAtzc2gtZWQyNTUxOQAAACC8tBeuUsUt09uf0o/TsV2cCVSaIJWH3+5a547Zsr8j4g\nAAAEBmo5DIkUwyNB9ZCm1PgOMje40SSGsySx4/k8SsediOq7y0F65SxS3T25/Sj9OxXZwJ\nVJoglYff7lrnjtmyvyPiAAAADmJzdi10ZXN0LXBsYWluAQIDBAUGBw==\n-----END OPENSSH PRIVATE KEY-----\n";

    const ENC: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABD2I4/O7B\njLXRZUnJmaebwgAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIBJpGpCBQcnhRKMf\nCyKVJVh2LZePI9UVgQX/LlK63bjxAAAAkAMvatIMKgIfsCbYwvxcsn/1WzXlSNhIcbFNjY\nZP2+o2Bbw0AIuH4B0JCK+x9Y8S6kF+1Sck2jcz/sCSG752cm6yqwheWG3yGVBpVODVeukK\n/FjqTmtBfI4Gh0TgLXuMbHpLS6FLP9PyMyjNJT4Zqgq5ZBUoQmlKcl2JFBAmvC0VAn48ov\nUU8j3vEDyT+YWphw==\n-----END OPENSSH PRIVATE KEY-----\n";

    #[test]
    fn parses_plain_ed25519_and_hides_private_bytes_in_metadata() {
        let stored = store_ssh_secret(PLAIN, None, vec!["github.com".into()]).expect("store");
        let meta = metadata_from_stored("laptop", &stored).expect("meta");
        assert_eq!(meta["kind"], "ssh");
        assert_eq!(
            meta["fingerprint"],
            "SHA256:/WsEC/8jGPl/IBgA+0KKQW/XzbkVPxcLM2RU9ejECco"
        );
        assert!(!meta.to_string().contains("BEGIN OPENSSH PRIVATE KEY"));
        let loaded = load_ssh_secret("laptop", &stored).expect("load");
        let sig = loaded.sign(b"hello");
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn encrypted_key_requires_passphrase() {
        let err = store_ssh_secret(ENC, None, Vec::new()).expect_err("needs pass");
        assert!(err.to_string().contains("passphrase"), "{err}");
        store_ssh_secret(ENC, Some("test-key-pass"), Vec::new()).expect("decrypt");
        let bad = store_ssh_secret(ENC, Some("wrong"), Vec::new()).expect_err("bad pass");
        assert!(bad.to_string().contains("decrypt failed"), "{bad}");
    }

    #[test]
    fn embedded_and_special_addresses_are_restricted() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "240.0.0.1",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "::10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "fd00::1",
            "fe80::1",
            "fec0::1",
        ] {
            assert!(ip_is_restricted(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["140.82.121.4", "::ffff:140.82.121.4", "2a0a:a440::1"] {
            assert!(!ip_is_restricted(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn host_port_parser_defaults_to_22() {
        assert_eq!(
            parse_host_port("GitHub.com").unwrap(),
            HostPort {
                host: "github.com".into(),
                port: 22
            }
        );
        assert_eq!(
            parse_host_port("127.0.0.1:2222").unwrap(),
            HostPort {
                host: "127.0.0.1".into(),
                port: 2222
            }
        );
        assert!(host_allowed(
            &[parse_host_port("github.com").unwrap()],
            "github.com",
            22
        ));
        assert!(!host_allowed(
            &[parse_host_port("github.com").unwrap()],
            "evil.example",
            22
        ));
    }
}

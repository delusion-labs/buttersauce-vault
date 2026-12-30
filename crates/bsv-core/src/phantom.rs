use rand::RngCore;

const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn random_fill(len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut rng = rand::thread_rng();
    for _ in 0..len {
        let idx = (rng.next_u32() as usize) % ALPH.len();
        out.push(ALPH[idx] as char);
    }
    out
}

fn with_marker(prefix: &str, total_len: usize) -> String {
    let marker = "BSV";
    let keep = prefix.len();
    if total_len <= keep + marker.len() {
        let mut s = prefix.to_string();
        s.push_str(marker);
        s.truncate(total_len.max(keep));
        while s.len() < total_len {
            s.push('X');
        }
        return s;
    }
    let rest = total_len - keep - marker.len();
    format!("{prefix}{marker}{}", random_fill(rest))
}

/// Format-preserving phantom token. Never equals the original.
pub fn phantom_for(secret: &str) -> String {
    let len = secret.len().max(8);
    if secret.starts_with("ghp_") {
        return with_marker("ghp_", len);
    }
    if secret.starts_with("gho_") {
        return with_marker("gho_", len);
    }
    if secret.starts_with("ghu_") {
        return with_marker("ghu_", len);
    }
    if secret.starts_with("ghs_") {
        return with_marker("ghs_", len);
    }
    if secret.starts_with("github_pat_") {
        return with_marker("github_pat_", len);
    }
    if secret.starts_with("sk-ant-") {
        return with_marker("sk-ant-", len);
    }
    if secret.starts_with("sk-proj-") {
        return with_marker("sk-proj-", len);
    }
    if secret.starts_with("sk-") {
        return with_marker("sk-", len);
    }
    let prefix_len = secret
        .char_indices()
        .nth(4)
        .map(|(idx, _)| idx)
        .unwrap_or(secret.len().min(4));
    let prefix = &secret[..prefix_len.min(secret.len())];
    with_marker(prefix, len)
}

pub fn contains_token(haystack: &[u8], token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    haystack
        .windows(token.len())
        .any(|window| window == token.as_bytes())
}

pub fn replace_token(haystack: &[u8], from: &str, to: &str) -> Vec<u8> {
    if from.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    let from_b = from.as_bytes();
    while i < haystack.len() {
        if i + from_b.len() <= haystack.len() && &haystack[i..i + from_b.len()] == from_b {
            out.extend_from_slice(to.as_bytes());
            i += from_b.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

pub fn redact_token(haystack: &[u8], secret: &str) -> Vec<u8> {
    replace_token(haystack, secret, "[BSV-REDACTED]")
}

/// Cryptographically random lowercase hex string of `byte_len` bytes.
pub fn random_token_hex(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Standard padded Base64 encoding (used for HTTP `Proxy-Authorization: Basic` and `Authorization: Basic`).
pub fn encode_base64_std(input: &[u8]) -> String {
    encode_base64(input, B64_STD, true)
}

/// Standard RFC 4648 Base64 decoder (tolerates optional missing `=` padding).
pub fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut vals = Vec::with_capacity(trimmed.len());
    let mut saw_pad = false;
    for b in trimmed.bytes() {
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return None;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        let a = chunk[0] as u32;
        let b = chunk[1] as u32;
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk.len() >= 3 {
            let c = chunk[2] as u32;
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            if chunk.len() == 4 {
                let d = chunk[3] as u32;
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
    }
    Some(out)
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_base64(input: &[u8], table: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((triple >> 18) & 0x3f) as usize] as char);
        out.push(table[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(table[((triple >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[(triple & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn percent_encode_non_unreserved(input: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(byte as char);
        } else if uppercase {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push_str(&format!("%{byte:02x}"));
        }
    }
    out
}

/// Build deterministic literal scrub needles for a secret (raw bytes plus exact
/// and 3-alignment shifted Base64 variants + URL-encoded variants for tokens >= 12 bytes).
///
/// Covers:
/// - Exact raw secret bytes
/// - Standard (RFC 4648) and URL-safe unpadded Base64 at byte alignment offsets `pad = 0, 1, 2`
///   by isolating the prefix/suffix-invariant interior characters (`start = 0` for `pad = 0`,
///   `start = 4` for `pad in {1, 2}`, `end = ((pad + len) / 3) * 4`). This catches secrets
///   embedded after arbitrary prefixes (e.g., `"oauth2:"`, `"user:"`, `"x-access-token:"`)
///   and before arbitrary suffixes while leaving at most 1–2 mixed boundary bytes at the edges.
/// - Uppercase and lowercase percent-encoded forms.
///
/// Outside literal matching: hex encodings, JSON `\uXXXX` escapes, custom/compressed encodings,
/// or deliberate multi-part substring exfiltration.
pub fn scrub_needles_for(secret: &str) -> Vec<Vec<u8>> {
    if secret.is_empty() {
        return Vec::new();
    }
    let mut needles = vec![secret.as_bytes().to_vec()];
    let raw = secret.as_bytes();
    if raw.len() >= 12 {
        // Full exact padded/unpadded Base64 (captures trailing chars cleanly when unshifted)
        for variant in [
            encode_base64(raw, B64_STD, true),
            encode_base64(raw, B64_URL, false),
            percent_encode_non_unreserved(secret, true),
            percent_encode_non_unreserved(secret, false),
        ] {
            let bytes = variant.into_bytes();
            if bytes.len() >= 12 && !needles.contains(&bytes) {
                needles.push(bytes);
            }
        }
        // 3-alignment invariant interior Base64 slices for pad in {0, 1, 2}
        for pad in 0..=2usize {
            let mut buf = Vec::with_capacity(pad + raw.len());
            buf.resize(pad, 0u8);
            buf.extend_from_slice(raw);
            let start_char = if pad == 0 { 0 } else { 4 };
            let end_char = ((pad + raw.len()) / 3) * 4;
            if end_char >= start_char + 12 {
                for table in [B64_STD, B64_URL] {
                    let encoded = encode_base64(&buf, table, false);
                    if end_char <= encoded.len() {
                        let slice = encoded.as_bytes()[start_char..end_char].to_vec();
                        if slice.len() >= 12 && !needles.contains(&slice) {
                            needles.push(slice);
                        }
                    }
                }
            }
        }
    }
    needles
}

/// Streaming secret scrubber that holds back only a trailing partial prefix match,
/// so normal chunks (e.g. SSE `data:` frames) flush immediately without delay.
pub struct StreamScrubber {
    needles: Vec<Vec<u8>>,
    pending: Vec<u8>,
}

impl StreamScrubber {
    pub fn new(secrets: &[&str]) -> Self {
        let mut needles = Vec::new();
        for secret in secrets {
            for needle in scrub_needles_for(secret) {
                if !needles.contains(&needle) {
                    needles.push(needle);
                }
            }
        }
        // Sort longest-first so overlapping variants redact cleanly.
        needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
        Self {
            needles,
            pending: Vec::new(),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.needles.is_empty() {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);
        self.redact_pending();
        let hold = self.trailing_prefix_hold_len();
        let emit_len = self.pending.len() - hold;
        let out = self.pending[..emit_len].to_vec();
        self.pending.drain(..emit_len);
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        self.redact_pending();
        std::mem::take(&mut self.pending)
    }

    fn redact_pending(&mut self) {
        for needle in &self.needles {
            self.pending = replace_bytes(&self.pending, needle, b"[BSV-REDACTED]");
        }
    }

    fn trailing_prefix_hold_len(&self) -> usize {
        let mut max_hold = 0usize;
        let len = self.pending.len();
        for needle in &self.needles {
            let limit = (needle.len().saturating_sub(1)).min(len);
            for k in (1..=limit).rev() {
                if k <= max_hold {
                    break;
                }
                if self.pending[len - k..] == needle[..k] {
                    max_hold = k;
                    break;
                }
            }
        }
        max_hold
    }
}

fn replace_bytes(haystack: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() || haystack.len() < from.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + from.len() <= haystack.len() && &haystack[i..i + from.len()] == from {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_scrubber_redacts_split_chunks_and_flushes_normal_sse_immediately() {
        let secret = "ghp_realStreamScrubCanaryToken99";
        let mut scrubber = StreamScrubber::new(&[secret]);
        // Normal SSE event has zero prefix match -> zero holdback -> immediate flush
        let normal = b"data: {\"delta\":\"hello world\"}\n\n";
        let out = scrubber.push(normal);
        assert_eq!(out, normal);

        // Secret split across two chunks
        let (h1, h2) = secret.split_at(14);
        let c1 = format!("data: {{\"leak\":\"{h1}");
        let c2 = format!("{h2}\"}}\n\n");
        let mut assembled = scrubber.push(c1.as_bytes());
        assert!(
            !String::from_utf8_lossy(&assembled).contains(h1),
            "partial secret prefix must be held back"
        );
        assembled.extend_from_slice(&scrubber.push(c2.as_bytes()));
        assembled.extend_from_slice(&scrubber.finish());
        let text = String::from_utf8_lossy(&assembled);
        assert!(text.contains("[BSV-REDACTED]"), "{text}");
        assert!(!text.contains(secret), "{text}");
    }

    #[test]
    fn stream_scrubber_redacts_base64_and_url_encoded_secret_variants() {
        let secret = "sk-ant-real+Token/Value=123456";
        let std_b64 = encode_base64(secret.as_bytes(), B64_STD, true);
        let url_b64 = encode_base64(secret.as_bytes(), B64_URL, false);
        let url_enc = percent_encode_non_unreserved(secret, true);
        let mut scrubber = StreamScrubber::new(&[secret]);
        let payload = format!("b64={std_b64}&ub64={url_b64}&url={url_enc}");
        let mut out = scrubber.push(payload.as_bytes());
        out.extend_from_slice(&scrubber.finish());
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains(&std_b64), "{text}");
        assert!(!text.contains(&url_b64), "{text}");
        assert!(!text.contains(&url_enc), "{text}");
        assert!(!text.contains(secret), "{text}");
        assert!(text.contains("[BSV-REDACTED]"), "{text}");
    }

    #[test]
    fn stream_scrubber_redacts_shifted_base64_and_preserves_unrelated_base64() {
        let secret = "ghp_0123456789abcdef0123456789abcdef0123";
        let mut scrubber = StreamScrubber::new(&[secret]);

        // pad=1 alignment: 7-byte prefix "oauth2:"
        let shifted_pad1 = encode_base64(format!("oauth2:{secret}").as_bytes(), B64_STD, true);
        // pad=2 alignment: 5-byte prefix "user:"
        let shifted_pad2 = encode_base64(format!("user:{secret}!").as_bytes(), B64_STD, true);
        // URL-safe shifted alignment: 7-byte prefix "oauth2:"
        let shifted_url = encode_base64(format!("oauth2:{secret}").as_bytes(), B64_URL, false);
        // Unrelated ordinary Base64 text must pass through untouched
        let unrelated = encode_base64(
            b"hello ordinary unrelated base64 payload 123456",
            B64_STD,
            true,
        );

        // Stream across arbitrary chunk boundaries
        let full = format!("a={shifted_pad1}\nb={shifted_pad2}\nc={shifted_url}\nok={unrelated}\n");
        let mut out = Vec::new();
        for chunk in full.as_bytes().chunks(13) {
            out.extend_from_slice(&scrubber.push(chunk));
        }
        out.extend_from_slice(&scrubber.finish());
        let text = String::from_utf8_lossy(&out);

        assert!(
            !text.contains(&shifted_pad1),
            "pad=1 shifted b64 leaked: {text}"
        );
        assert!(
            !text.contains(&shifted_pad2),
            "pad=2 shifted b64 leaked: {text}"
        );
        assert!(
            !text.contains(&shifted_url),
            "url shifted b64 leaked: {text}"
        );
        let pad1_interior = &shifted_pad1[12..shifted_pad1.len() - 4];
        let pad2_interior = &shifted_pad2[12..shifted_pad2.len() - 4];
        assert!(
            !text.contains(pad1_interior),
            "pad=1 interior leaked: {text}"
        );
        assert!(
            !text.contains(pad2_interior),
            "pad=2 interior leaked: {text}"
        );
        assert!(
            text.contains(&unrelated),
            "unrelated base64 must stay intact: {text}"
        );
    }
}

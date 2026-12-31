use rand::RngCore;

const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn random_fill(len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut rng = rand::rngs::OsRng;
    for _ in 0..len {
        let idx = (rng.next_u32() as usize) % ALPH.len();
        out.push(ALPH[idx] as char);
    }
    out
}

/// Shortest credential the vault accepts. Shorter values cannot be told apart
/// from ordinary response content.
pub const MIN_SECRET_LEN: usize = 12;

fn with_marker(prefix: &str, total_len: usize) -> String {
    let marker = "BSV";
    let rest = total_len
        .saturating_sub(prefix.len() + marker.len())
        .clamp(20, 64);
    format!("{prefix}{marker}{}", random_fill(rest))
}

/// Format-preserving phantom token. Only well-known public provider prefixes
/// are copied; no other bytes of the secret appear in the phantom.
pub fn phantom_for(secret: &str) -> String {
    const KNOWN: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-ant-",
        "sk-proj-",
        "sk-or-",
        "sk-",
        "AIza",
    ];
    let prefix = KNOWN
        .iter()
        .find(|prefix| secret.starts_with(**prefix))
        .copied()
        .unwrap_or("");
    with_marker(prefix, secret.len())
}

pub fn contains_token(haystack: &[u8], token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    haystack
        .windows(token.len())
        .any(|window| window == token.as_bytes())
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
#[cfg(test)]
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

/// Longest needle kept per encoding. A prefix of this length is unique enough
/// and bounds the scanner's holdback for very long tokens.
const MAX_NEEDLE: usize = 64;

fn fold_b64(b: u8) -> u8 {
    match b {
        b'-' => b'+',
        b'_' => b'/',
        other => other,
    }
}

fn is_wrap_space(b: u8) -> bool {
    matches!(b, b'\n' | b'\r' | b'\t' | b' ' | 0x0b | 0x0c)
}

fn push_needle(out: &mut Vec<Vec<u8>>, mut needle: Vec<u8>) {
    needle.truncate(MAX_NEEDLE);
    if !needle.is_empty() && !out.contains(&needle) {
        out.push(needle);
    }
}

/// Literal needles for one secret: raw bytes, lowercase hex, and the
/// alignment-invariant interior of its Base64 form at all three offsets.
/// Percent-encoding, JSON escaping and line wrapping are undone by the
/// decoder in front of the matcher, so they need no needles of their own.
pub fn scrub_needles_for(secret: &str) -> Vec<Vec<u8>> {
    let raw = secret.as_bytes();
    let mut needles = Vec::new();
    if raw.is_empty() {
        return needles;
    }
    push_needle(&mut needles, raw.to_vec());
    if raw.len() < 8 {
        return needles;
    }
    push_needle(&mut needles, hex::encode(raw).into_bytes());
    push_needle(&mut needles, hex::encode_upper(raw).into_bytes());
    for pad in 0..=2usize {
        let mut buf = vec![0u8; pad];
        buf.extend_from_slice(raw);
        let encoded = encode_base64(&buf, B64_STD, false).into_bytes();
        // Skip the leading characters that mix in prefix bits and the trailing
        // character that mixes in suffix bits.
        let start = (pad * 8).div_ceil(6);
        let end = ((pad + raw.len()) * 8) / 6;
        push_needle(&mut needles, encoded[start..end].to_vec());
    }
    needles
}

/// Aho-Corasick automaton compiled to a dense transition table.
struct Automaton {
    table: Vec<[u32; 256]>,
    depth: Vec<u32>,
    hit: Vec<bool>,
    max_len: usize,
}

impl Automaton {
    fn new(needles: &[Vec<u8>]) -> Self {
        const NONE: u32 = u32::MAX;
        let mut table = vec![[NONE; 256]];
        let mut depth = vec![0u32];
        let mut hit = vec![false];
        for needle in needles {
            let mut node = 0usize;
            for &b in needle {
                let next = table[node][b as usize];
                node = if next == NONE {
                    let id = table.len();
                    table.push([NONE; 256]);
                    depth.push(depth[node] + 1);
                    hit.push(false);
                    table[node][b as usize] = id as u32;
                    id
                } else {
                    next as usize
                };
            }
            if node != 0 {
                hit[node] = true;
            }
        }
        let mut fail = vec![0u32; table.len()];
        let mut queue = std::collections::VecDeque::new();
        for slot in table[0].iter_mut() {
            if *slot == NONE {
                *slot = 0;
            } else {
                queue.push_back(*slot as usize);
            }
        }
        while let Some(node) = queue.pop_front() {
            let f = fail[node] as usize;
            if hit[f] {
                hit[node] = true;
            }
            for b in 0..256 {
                let next = table[node][b];
                if next == NONE {
                    table[node][b] = table[f][b];
                } else {
                    fail[next as usize] = table[f][b];
                    queue.push_back(next as usize);
                }
            }
        }
        Self {
            table,
            depth,
            hit,
            max_len: needles.iter().map(Vec::len).max().unwrap_or(0),
        }
    }
}

/// Compiled matcher shared by every response in a session.
pub struct SecretMatcher {
    raw: Automaton,
    decoded: Automaton,
    empty: bool,
}

impl SecretMatcher {
    pub fn new(secrets: &[&str]) -> std::sync::Arc<Self> {
        let mut raw = Vec::new();
        let mut decoded = Vec::new();
        for secret in secrets {
            for needle in scrub_needles_for(secret) {
                let norm: Vec<u8> = needle
                    .iter()
                    .copied()
                    .filter(|b| !is_wrap_space(*b))
                    .map(fold_b64)
                    .collect();
                push_needle(&mut decoded, norm);
                push_needle(&mut raw, needle);
            }
        }
        std::sync::Arc::new(Self {
            empty: raw.is_empty(),
            raw: Automaton::new(&raw),
            decoded: Automaton::new(&decoded),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.empty
    }

    pub fn contains(&self, data: &[u8]) -> bool {
        if self.empty {
            return false;
        }
        let mut scan = Scanner::new();
        scan.feed(self, data, 0)
    }
}

/// One matcher lane with the raw offsets of its most recent input bytes.
struct Lane {
    state: u32,
    offsets: std::collections::VecDeque<u64>,
}

impl Lane {
    fn new() -> Self {
        Self {
            state: 0,
            offsets: std::collections::VecDeque::new(),
        }
    }

    #[inline]
    fn step(&mut self, auto: &Automaton, b: u8, offset: u64) -> bool {
        self.state = auto.table[self.state as usize][b as usize];
        if self.state == 0 {
            if !self.offsets.is_empty() {
                self.offsets.clear();
            }
            return false;
        }
        self.offsets.push_back(offset);
        if self.offsets.len() > auto.max_len {
            self.offsets.pop_front();
        }
        auto.hit[self.state as usize]
    }

    fn start(&self, auto: &Automaton) -> Option<u64> {
        let depth = auto.depth[self.state as usize] as usize;
        if depth == 0 {
            return None;
        }
        self.offsets
            .get(self.offsets.len().saturating_sub(depth))
            .copied()
    }
}

fn hex_val(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Incremental single-pass percent decoder.
#[derive(Default)]
struct PercentDecoder {
    held: Vec<u8>,
    at: u64,
}

impl PercentDecoder {
    fn push(&mut self, b: u8, at: u64, out: &mut Vec<(u8, u64)>) {
        match self.held.len() {
            0 => {
                if b == b'%' {
                    self.held.push(b);
                    self.at = at;
                } else {
                    out.push((b, at));
                }
            }
            1 if hex_val(b).is_some() => self.held.push(b),
            2 if hex_val(b).is_some() => {
                let v = hex_val(self.held[1]).unwrap_or(0) * 16 + hex_val(b).unwrap_or(0);
                self.held.clear();
                out.push((v, self.at));
            }
            _ => {
                for h in self.held.drain(..) {
                    out.push((h, self.at));
                }
                self.push(b, at, out);
            }
        }
    }
}

/// Incremental JSON string unescaper. Doubled backslashes (JSON nested inside
/// a JSON string) are collapsed so `\\n` is treated like `\n`.
#[derive(Default)]
struct JsonDecoder {
    held: Vec<u8>,
    at: u64,
}

impl JsonDecoder {
    fn push(&mut self, b: u8, at: u64, out: &mut Vec<(u8, u64)>) {
        match self.held.len() {
            0 => {
                if b == b'\\' {
                    self.held.push(b);
                    self.at = at;
                } else {
                    out.push((b, at));
                }
            }
            1 => {
                let mapped = match b {
                    b'\\' => return,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'b' | b'f' => b' ',
                    b'u' => {
                        self.held.push(b);
                        return;
                    }
                    other => other,
                };
                self.held.clear();
                out.push((mapped, self.at));
            }
            n => {
                if hex_val(b).is_none() {
                    for h in self.held.drain(..) {
                        out.push((h, self.at));
                    }
                    self.push(b, at, out);
                    return;
                }
                self.held.push(b);
                if n == 5 {
                    let v = self.held[2..].iter().fold(0u32, |acc, h| {
                        acc * 16 + u32::from(hex_val(*h).unwrap_or(0))
                    });
                    self.held.clear();
                    out.push((u8::try_from(v).unwrap_or(0xff), self.at));
                }
            }
        }
    }
}

struct Scanner {
    raw: Lane,
    decoded: Lane,
    pct1: PercentDecoder,
    pct2: PercentDecoder,
    json: JsonDecoder,
    a: Vec<(u8, u64)>,
    b: Vec<(u8, u64)>,
    c: Vec<(u8, u64)>,
}

impl Scanner {
    fn new() -> Self {
        Self {
            raw: Lane::new(),
            decoded: Lane::new(),
            pct1: PercentDecoder::default(),
            pct2: PercentDecoder::default(),
            json: JsonDecoder::default(),
            a: Vec::with_capacity(8),
            b: Vec::with_capacity(8),
            c: Vec::with_capacity(8),
        }
    }

    fn feed(&mut self, m: &SecretMatcher, data: &[u8], base: u64) -> bool {
        for (i, &byte) in data.iter().enumerate() {
            let at = base + i as u64;
            if self.raw.step(&m.raw, byte, at) {
                return true;
            }
            if byte != b'%'
                && byte != b'\\'
                && self.pct1.held.is_empty()
                && self.pct2.held.is_empty()
                && self.json.held.is_empty()
            {
                if !is_wrap_space(byte) && self.decoded.step(&m.decoded, fold_b64(byte), at) {
                    return true;
                }
                continue;
            }
            self.pct1.push(byte, at, &mut self.a);
            for &(b, o) in &self.a {
                self.pct2.push(b, o, &mut self.b);
            }
            self.a.clear();
            for &(b, o) in &self.b {
                self.json.push(b, o, &mut self.c);
            }
            self.b.clear();
            for &(b, o) in &self.c {
                if !is_wrap_space(b) && self.decoded.step(&m.decoded, fold_b64(b), o) {
                    return true;
                }
            }
            self.c.clear();
        }
        false
    }

    fn hold_from(&self, m: &SecretMatcher) -> Option<u64> {
        match (self.raw.start(&m.raw), self.decoded.start(&m.decoded)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// Upper bound on bytes held back while a partial match is in progress.
const MAX_HOLDBACK: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum ScanVerdict {
    /// A secret, or one of its encodings, appeared in the stream.
    Reflected,
    /// A partial match stayed open longer than the scanner will buffer.
    Unscannable,
}

/// Streaming fail-closed scanner. Bytes that could begin a secret are held
/// back until the match is resolved, so no part of a detected secret is ever
/// released. All other bytes pass through immediately.
pub struct StreamScrubber {
    matcher: std::sync::Arc<SecretMatcher>,
    scan: Scanner,
    pending: Vec<u8>,
    pending_at: u64,
    seen: u64,
    failed: bool,
}

impl StreamScrubber {
    pub fn new(secrets: &[&str]) -> Self {
        Self::with_matcher(SecretMatcher::new(secrets))
    }

    pub fn with_matcher(matcher: std::sync::Arc<SecretMatcher>) -> Self {
        Self {
            matcher,
            scan: Scanner::new(),
            pending: Vec::new(),
            pending_at: 0,
            seen: 0,
            failed: false,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<u8>, ScanVerdict> {
        if self.failed {
            return Err(ScanVerdict::Reflected);
        }
        if self.matcher.is_empty() {
            return Ok(chunk.to_vec());
        }
        let hit = self.scan.feed(&self.matcher, chunk, self.seen);
        self.seen += chunk.len() as u64;
        if hit {
            return self.fail(ScanVerdict::Reflected);
        }
        let keep_from = self.scan.hold_from(&self.matcher).unwrap_or(self.seen);
        self.pending.extend_from_slice(chunk);
        let release = (keep_from.saturating_sub(self.pending_at) as usize).min(self.pending.len());
        if self.pending.len() - release > MAX_HOLDBACK {
            return self.fail(ScanVerdict::Unscannable);
        }
        let rest = self.pending.split_off(release);
        self.pending_at += release as u64;
        Ok(std::mem::replace(&mut self.pending, rest))
    }

    fn fail(&mut self, verdict: ScanVerdict) -> Result<Vec<u8>, ScanVerdict> {
        use zeroize::Zeroize;
        self.failed = true;
        self.pending.zeroize();
        Err(verdict)
    }

    /// Release the held tail once the stream has ended cleanly.
    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }
}

impl Drop for StreamScrubber {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.pending.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "ghp_realStreamScrubCanaryToken99xyz0";

    fn scan(data: &[u8], step: usize) -> (Vec<u8>, bool) {
        let mut s = StreamScrubber::new(&[SECRET]);
        let mut out = Vec::new();
        for chunk in data.chunks(step) {
            match s.push(chunk) {
                Ok(bytes) => out.extend(bytes),
                Err(_) => return (out, true),
            }
        }
        out.extend(s.finish());
        (out, false)
    }

    fn wrap(text: &str, width: usize, sep: &str) -> String {
        text.as_bytes()
            .chunks(width)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(sep)
    }

    fn pct(data: &[u8]) -> String {
        data.iter().map(|b| format!("%{b:02X}")).collect()
    }

    #[test]
    fn detects_every_encoding_across_chunk_boundaries() {
        let b64 = encode_base64(
            format!("{}{SECRET}\n", "#".repeat(31)).as_bytes(),
            B64_STD,
            true,
        );
        let mut cases = vec![
            SECRET.to_string(),
            pct(SECRET.as_bytes()),
            pct(pct(SECRET.as_bytes()).as_bytes()),
            hex::encode(SECRET),
            hex::encode_upper(SECRET),
            encode_base64(SECRET.as_bytes(), B64_STD, true),
            encode_base64(format!("\u{7f}\u{7f}{SECRET}").as_bytes(), B64_URL, false),
            SECRET
                .bytes()
                .map(|b| format!("\\u{b:04x}"))
                .collect::<String>(),
        ];
        for prefix in ["oauth2:", "user:", "x-access-token:"] {
            cases.push(encode_base64(
                format!("{prefix}{SECRET}!").as_bytes(),
                B64_STD,
                true,
            ));
        }
        for width in [60, 64, 76] {
            for sep in [
                "\n",
                "\r\n",
                "\\n",
                "\\r\\n",
                "\\u000a",
                "\\u000D\\u000A",
                "\\\\n",
                "%0A",
            ] {
                cases.push(wrap(&b64, width, sep));
            }
        }
        for case in cases {
            let doc = format!("{{\"content\":\"{case}\"}}");
            for step in [1, 7, 4096] {
                let (out, hit) = scan(doc.as_bytes(), step);
                assert!(hit, "missed {case} at step {step}");
                assert!(out.len() <= 12 + 44, "released too much for {case}");
            }
        }
    }

    #[test]
    fn holds_back_partial_secret_and_passes_clean_data() {
        let mut s = StreamScrubber::new(&[SECRET]);
        let normal = b"data: {\"delta\":\"hello world\"}\n\n";
        assert_eq!(s.push(normal).unwrap(), normal);
        let out = s.push(b"leak: ghp_realStr").unwrap();
        assert_eq!(out, b"leak: ");
        assert_eq!(
            s.push(b"eamScrubCanaryToken99xyz0"),
            Err(ScanVerdict::Reflected)
        );
        assert!(s.finish().is_empty());

        let clean: Vec<u8> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        let (out, hit) = scan(&clean, 4093);
        assert!(!hit);
        assert_eq!(out, clean);
    }

    #[test]
    fn endless_partial_match_fails_closed() {
        let mut s = StreamScrubber::new(&[SECRET]);
        s.push(b"ghp_re").unwrap();
        assert_eq!(s.push(&vec![b'\n'; 20_000]), Err(ScanVerdict::Unscannable));
    }

    #[test]
    fn phantom_copies_only_public_prefixes() {
        let p = phantom_for("zzzzSECRETvalue123");
        assert!(p.starts_with("BSV") && p.len() >= 23);
        assert!(phantom_for(SECRET).starts_with("ghp_BSV"));
        assert_ne!(phantom_for(SECRET), phantom_for(SECRET));
    }
}

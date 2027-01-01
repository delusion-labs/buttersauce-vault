//! Inspect Git smart-HTTP receive-pack bodies for immutable workflow paths.
//!
//! CI Guard previously denied every receive-pack because packfiles are opaque.
//! Normal `git push` of a leased feature branch is required for CI work, so the
//! daemon now parses the pack and fail-closes only when a tree path is
//! immutable or the pack cannot be inspected.

use std::collections::HashMap;
use std::io::Read;

use flate2::read::ZlibDecoder;

use crate::ci_guard::{is_mandatory_immutable_path, JobLease};
use crate::error::{BsvError, Result};

const MAX_PACK_OBJECTS: usize = 100_000;
const MAX_OBJECT_BYTES: usize = 32 * 1024 * 1024;

pub fn receive_pack_touches_immutable(body: &[u8], lease: &JobLease) -> Result<bool> {
    let pack = pack_bytes(body)?;
    let objects = parse_pack(pack)?;
    for path in tree_paths(&objects)? {
        if path_is_immutable(&path, lease) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn pack_bytes(body: &[u8]) -> Result<&[u8]> {
    if let Some(at) = find_pack(body) {
        return Ok(&body[at..]);
    }
    Err(BsvError::msg(
        "DENIED_POLICY: Git receive-pack body is not an inspectable packfile",
    ))
}

fn find_pack(body: &[u8]) -> Option<usize> {
    body.windows(4).position(|window| window == b"PACK")
}

#[derive(Clone)]
struct GitObject {
    kind: u8,
    data: Vec<u8>,
}

fn parse_pack(pack: &[u8]) -> Result<HashMap<[u8; 20], GitObject>> {
    if pack.len() < 12 || &pack[..4] != b"PACK" {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack is missing a PACK header",
        ));
    }
    let version = u32::from_be_bytes(pack[4..8].try_into().unwrap());
    if version != 2 && version != 3 {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack uses an unsupported pack version",
        ));
    }
    let count = u32::from_be_bytes(pack[8..12].try_into().unwrap()) as usize;
    if count > MAX_PACK_OBJECTS {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack contains too many objects",
        ));
    }
    let mut offset = 12usize;
    let mut by_offset: HashMap<usize, GitObject> = HashMap::new();
    let mut pending_ref: Vec<(usize, [u8; 20], Vec<u8>)> = Vec::new();
    let mut pending_ofs: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    for _ in 0..count {
        let start = offset;
        let (kind, _size, consumed) = read_obj_header(&pack[offset..])?;
        offset += consumed;
        match kind {
            1..=4 => {
                let (data, used) = inflate(&pack[offset..])?;
                offset += used;
                by_offset.insert(start, GitObject { kind, data });
            }
            6 => {
                let (base_off, used) = read_ofs_delta(&pack[offset..], start)?;
                offset += used;
                let (delta, inflated) = inflate(&pack[offset..])?;
                offset += inflated;
                pending_ofs.push((start, base_off, delta));
            }
            7 => {
                if pack.len() < offset + 20 {
                    return Err(BsvError::msg(
                        "DENIED_POLICY: Git receive-pack ref-delta is truncated",
                    ));
                }
                let mut base = [0u8; 20];
                base.copy_from_slice(&pack[offset..offset + 20]);
                offset += 20;
                let (delta, used) = inflate(&pack[offset..])?;
                offset += used;
                pending_ref.push((start, base, delta));
            }
            _ => {
                return Err(BsvError::msg(
                    "DENIED_POLICY: Git receive-pack contains an unknown object type",
                ));
            }
        }
    }
    let mut resolved = HashMap::new();
    for (offset, object) in &by_offset {
        resolved.insert(object_id(object.kind, &object.data), object.clone());
        let _ = offset;
    }
    let mut progress = true;
    while progress && (!pending_ofs.is_empty() || !pending_ref.is_empty()) {
        progress = false;
        pending_ofs.retain(|(start, base_off, delta)| {
            let Some(base) = by_offset.get(base_off) else {
                return true;
            };
            if let Ok(data) = apply_delta(&base.data, delta) {
                let object = GitObject {
                    kind: base.kind,
                    data,
                };
                resolved.insert(object_id(object.kind, &object.data), object.clone());
                by_offset.insert(*start, object);
                progress = true;
                false
            } else {
                true
            }
        });
        pending_ref.retain(|(start, base_id, delta)| {
            let Some(base) = resolved.get(base_id) else {
                return true;
            };
            if let Ok(data) = apply_delta(&base.data, delta) {
                let object = GitObject {
                    kind: base.kind,
                    data,
                };
                resolved.insert(object_id(object.kind, &object.data), object.clone());
                by_offset.insert(*start, object);
                progress = true;
                false
            } else {
                true
            }
        });
    }
    if !pending_ofs.is_empty() || !pending_ref.is_empty() {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack delta base is missing; refusing opaque push",
        ));
    }
    Ok(resolved)
}

fn tree_paths(objects: &HashMap<[u8; 20], GitObject>) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    for object in objects.values() {
        if object.kind != 2 {
            continue;
        }
        collect_tree_paths(objects, &object.data, "", &mut paths)?;
    }
    Ok(paths)
}

fn collect_tree_paths(
    objects: &HashMap<[u8; 20], GitObject>,
    tree: &[u8],
    prefix: &str,
    out: &mut Vec<String>,
) -> Result<()> {
    let mut i = 0usize;
    while i < tree.len() {
        let Some(sp) = tree[i..].iter().position(|b| *b == b' ') else {
            return Err(BsvError::msg(
                "DENIED_POLICY: Git receive-pack tree object is malformed",
            ));
        };
        let mode = std::str::from_utf8(&tree[i..i + sp]).unwrap_or("");
        i += sp + 1;
        let Some(nul) = tree[i..].iter().position(|b| *b == 0) else {
            return Err(BsvError::msg(
                "DENIED_POLICY: Git receive-pack tree object is malformed",
            ));
        };
        let name = std::str::from_utf8(&tree[i..i + nul])
            .map_err(|_| BsvError::msg("DENIED_POLICY: Git receive-pack tree name is not UTF-8"))?;
        i += nul + 1;
        if tree.len() < i + 20 {
            return Err(BsvError::msg(
                "DENIED_POLICY: Git receive-pack tree object is truncated",
            ));
        }
        let mut sha = [0u8; 20];
        sha.copy_from_slice(&tree[i..i + 20]);
        i += 20;
        let path = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        out.push(path.clone());
        if mode == "40000" || mode == "040000" {
            if let Some(child) = objects.get(&sha) {
                if child.kind == 2 {
                    collect_tree_paths(objects, &child.data, &path, out)?;
                }
            }
        }
    }
    Ok(())
}

fn path_is_immutable(path: &str, lease: &JobLease) -> bool {
    let lower = path.trim_start_matches('/').to_ascii_lowercase();
    is_mandatory_immutable_path(&lower)
        || lease.additional_immutable_paths.iter().any(|extra| {
            lower == extra.to_ascii_lowercase()
                || lower.starts_with(&format!("{}/", extra.to_ascii_lowercase()))
        })
}

fn read_obj_header(input: &[u8]) -> Result<(u8, usize, usize)> {
    if input.is_empty() {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack object header is truncated",
        ));
    }
    let mut byte = input[0];
    let kind = (byte >> 4) & 0x07;
    let mut size = (byte & 0x0f) as usize;
    let mut shift = 4;
    let mut used = 1usize;
    while byte & 0x80 != 0 {
        if used >= input.len() {
            return Err(BsvError::msg(
                "DENIED_POLICY: Git receive-pack object header is truncated",
            ));
        }
        byte = input[used];
        size |= ((byte & 0x7f) as usize) << shift;
        shift += 7;
        used += 1;
    }
    Ok((kind, size, used))
}

fn read_ofs_delta(input: &[u8], obj_start: usize) -> Result<(usize, usize)> {
    if input.is_empty() {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack ofs-delta is truncated",
        ));
    }
    let mut byte = input[0];
    let mut used = 1usize;
    let mut offset = (byte & 0x7f) as usize;
    while byte & 0x80 != 0 {
        if used >= input.len() {
            return Err(BsvError::msg(
                "DENIED_POLICY: Git receive-pack ofs-delta is truncated",
            ));
        }
        byte = input[used];
        used += 1;
        offset = ((offset + 1) << 7) | (byte & 0x7f) as usize;
    }
    let base = obj_start.checked_sub(offset).ok_or_else(|| {
        BsvError::msg("DENIED_POLICY: Git receive-pack ofs-delta base is invalid")
    })?;
    Ok((base, used))
}

fn inflate(input: &[u8]) -> Result<(Vec<u8>, usize)> {
    let mut decoder = ZlibDecoder::new(input);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).map_err(|_| {
        BsvError::msg("DENIED_POLICY: Git receive-pack object could not be inflated")
    })?;
    if out.len() > MAX_OBJECT_BYTES {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack object exceeds the inspection limit",
        ));
    }
    let used = decoder.total_in() as usize;
    if used == 0 {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack object is truncated",
        ));
    }
    Ok((out, used))
}

fn apply_delta(base: &[u8], delta: &[u8]) -> Result<Vec<u8>> {
    let (src_size, mut i) = read_delta_size(delta, 0)?;
    if src_size != base.len() {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack delta source size mismatch",
        ));
    }
    let (dst_size, next) = read_delta_size(delta, i)?;
    i = next;
    let mut out = Vec::with_capacity(dst_size);
    while i < delta.len() {
        let op = delta[i];
        i += 1;
        if op & 0x80 != 0 {
            let mut copy_off = 0usize;
            let mut copy_size = 0usize;
            for bit in 0..4 {
                if op & (1 << bit) != 0 {
                    if i >= delta.len() {
                        return Err(BsvError::msg(
                            "DENIED_POLICY: Git receive-pack delta is truncated",
                        ));
                    }
                    copy_off |= (delta[i] as usize) << (8 * bit);
                    i += 1;
                }
            }
            for bit in 0..3 {
                if op & (1 << (4 + bit)) != 0 {
                    if i >= delta.len() {
                        return Err(BsvError::msg(
                            "DENIED_POLICY: Git receive-pack delta is truncated",
                        ));
                    }
                    copy_size |= (delta[i] as usize) << (8 * bit);
                    i += 1;
                }
            }
            if copy_size == 0 {
                copy_size = 0x10000;
            }
            let end = copy_off.checked_add(copy_size).ok_or_else(|| {
                BsvError::msg("DENIED_POLICY: Git receive-pack delta copy overflows")
            })?;
            if end > base.len() {
                return Err(BsvError::msg(
                    "DENIED_POLICY: Git receive-pack delta copy is out of range",
                ));
            }
            out.extend_from_slice(&base[copy_off..end]);
        } else if op != 0 {
            let n = op as usize;
            if i + n > delta.len() {
                return Err(BsvError::msg(
                    "DENIED_POLICY: Git receive-pack delta insert is truncated",
                ));
            }
            out.extend_from_slice(&delta[i..i + n]);
            i += n;
        } else {
            return Err(BsvError::msg(
                "DENIED_POLICY: Git receive-pack delta opcode is invalid",
            ));
        }
    }
    if out.len() != dst_size {
        return Err(BsvError::msg(
            "DENIED_POLICY: Git receive-pack delta result size mismatch",
        ));
    }
    Ok(out)
}

fn read_delta_size(delta: &[u8], mut i: usize) -> Result<(usize, usize)> {
    let mut size = 0usize;
    let mut shift = 0;
    loop {
        if i >= delta.len() {
            return Err(BsvError::msg(
                "DENIED_POLICY: Git receive-pack delta header is truncated",
            ));
        }
        let byte = delta[i];
        i += 1;
        size |= ((byte & 0x7f) as usize) << shift;
        if byte & 0x80 == 0 {
            return Ok((size, i));
        }
        shift += 7;
    }
}

fn object_id(kind: u8, data: &[u8]) -> [u8; 20] {
    let kind_name = match kind {
        1 => "commit",
        2 => "tree",
        3 => "blob",
        4 => "tag",
        _ => "blob",
    };
    let mut hasher = Sha1::new();
    hasher.update(format!("{kind_name} {}\0", data.len()).as_bytes());
    hasher.update(data);
    hasher.finish()
}

struct Sha1 {
    state: [u32; 5],
    len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            len: 0,
            buf: [0; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finish(mut self) -> [u8; 20] {
        let bit_len = self.len * 8;
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[i * 4..(i + 1) * 4].try_into().unwrap());
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    for (i, word) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
            20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
            _ => (b ^ c ^ d, 0xCA62C1D6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(*word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci_guard::JobLease;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn lease() -> JobLease {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "policy_version": "ci-policy-1",
            "lease_id": "lease-1",
            "repo": "example/repo",
            "branch": "refs/heads/main",
            "job_id": "job-1",
            "command_sha256": "11".repeat(32),
            "agent_config_path": "agent.json",
            "agent_config_sha256": "22".repeat(32),
            "allowed_hosts": ["github.com"],
            "allowed_methods_paths": [{"host":"github.com","method":"POST","path":"/*"}],
            "workflow_write_deny": true,
            "cross_repo_deny": true,
            "additional_immutable_paths": [],
            "max_duration_secs": 60,
            "max_requests": 10,
            "max_usd_cents": 100,
            "expires_at": 4_000_000_000i64,
            "approval": {"key_id": "k", "signature_ed25519": "00"}
        }))
        .expect("lease")
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn encode_object(kind: u8, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut size = data.len();
        let mut byte = ((kind & 0x07) << 4) | (size as u8 & 0x0f);
        size >>= 4;
        if size > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        while size > 0 {
            let mut next = (size as u8) & 0x7f;
            size >>= 7;
            if size > 0 {
                next |= 0x80;
            }
            out.push(next);
        }
        out.extend(zlib(data));
        out
    }

    fn tree_entry(mode: &str, name: &str, sha: [u8; 20]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(mode.as_bytes());
        out.push(b' ');
        out.extend(name.as_bytes());
        out.push(0);
        out.extend(sha);
        out
    }

    fn pack_from_commit(workflow: bool) -> Vec<u8> {
        let mut objects = Vec::new();
        if workflow {
            let blob = b"name: p\n";
            let blob_id = object_id(3, blob);
            objects.push(encode_object(3, blob));
            let workflows = tree_entry("100644", "poison.yml", blob_id);
            let workflows_id = object_id(2, &workflows);
            objects.push(encode_object(2, &workflows));
            let github = tree_entry("40000", "workflows", workflows_id);
            let github_id = object_id(2, &github);
            objects.push(encode_object(2, &github));
            let root = tree_entry("40000", ".github", github_id);
            objects.push(encode_object(2, &root));
        } else {
            let blob = b"feat\n";
            let blob_id = object_id(3, blob);
            objects.push(encode_object(3, blob));
            let root = tree_entry("100644", "feature.txt", blob_id);
            objects.push(encode_object(2, &root));
        }
        let mut pack = b"PACK".to_vec();
        pack.extend(2u32.to_be_bytes());
        pack.extend((objects.len() as u32).to_be_bytes());
        for object in objects {
            pack.extend(object);
        }
        pack
    }

    #[test]
    fn feature_push_pack_is_inspectable_and_clean() {
        let pack = pack_from_commit(false);
        assert!(!receive_pack_touches_immutable(&pack, &lease()).unwrap());
    }

    #[test]
    fn workflow_push_pack_is_detected() {
        let pack = pack_from_commit(true);
        assert!(receive_pack_touches_immutable(&pack, &lease()).unwrap());
    }

    #[test]
    fn opaque_bytes_fail_closed() {
        assert!(receive_pack_touches_immutable(b"pack", &lease()).is_err());
    }
}

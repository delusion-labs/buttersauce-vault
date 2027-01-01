use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::approver::ApproverRecord;
use crate::error::{BsvError, Result};
use crate::license::{self, LicenseFile, LicensePayload, LicenseTier};
use crate::profiles::{normalize_path, normalize_path_for_profile, Policy};

pub const CI_LEASE_SCHEMA_VERSION: u32 = 1;
pub const CI_PROOF_SCHEMA_VERSION: u32 = 1;
pub const CI_APPROVAL_DOMAIN_PREFIX: &[u8] = b"bsv-ci-approval-v1\n";
pub const CI_PROOF_DOMAIN_PREFIX: &[u8] = b"bsv-ci-proof-v1\n";
pub const EVALUATION_MAX_SECS: i64 = 14 * 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MethodPathRule {
    pub host: String,
    pub method: String,
    pub path: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LeaseApproval {
    pub key_id: String,
    pub signature_ed25519: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JobLease {
    pub schema_version: u32,
    pub policy_version: String,
    pub lease_id: String,
    pub repo: String,
    pub branch: String,
    pub job_id: String,
    pub command_sha256: String,
    pub agent_config_path: String,
    pub agent_config_sha256: String,
    pub allowed_hosts: Vec<String>,
    pub allowed_methods_paths: Vec<MethodPathRule>,
    pub workflow_write_deny: bool,
    pub cross_repo_deny: bool,
    pub additional_immutable_paths: Vec<String>,
    pub max_duration_secs: u64,
    pub max_requests: u64,
    pub max_usd_cents: u64,
    pub expires_at: i64,
    pub approval: LeaseApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct LeaseApprovalPayload {
    schema_version: u32,
    policy_version: String,
    lease_id: String,
    repo: String,
    branch: String,
    job_id: String,
    command_sha256: String,
    agent_config_path: String,
    agent_config_sha256: String,
    allowed_hosts: Vec<String>,
    allowed_methods_paths: Vec<MethodPathRule>,
    workflow_write_deny: bool,
    cross_repo_deny: bool,
    additional_immutable_paths: Vec<String>,
    max_duration_secs: u64,
    max_requests: u64,
    max_usd_cents: u64,
    expires_at: i64,
}

impl JobLease {
    pub fn parse(raw: &str) -> Result<Self> {
        let lease: Self = serde_json::from_str(raw)
            .map_err(|error| BsvError::msg(format!("invalid CI lease JSON: {error}")))?;
        lease.validate()?;
        Ok(lease)
    }

    pub fn validate_ci_request(
        lease: &JobLease,
        host: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<()> {
        if !lease.route_allowed(host, method, path) {
            return Err(BsvError::msg(
                "DENIED_POLICY: request outside CI lease method/path binding",
            ));
        }
        if lease.cross_repo_deny && !Self::repo_path_allowed(lease, host, path) {
            return Err(BsvError::msg(
                "DENIED_POLICY: request outside CI lease repository scope",
            ));
        }
        if lease.workflow_write_deny {
            if host.eq_ignore_ascii_case("github.com")
                && path
                    .split('?')
                    .next()
                    .unwrap_or(path)
                    .ends_with("/git-receive-pack")
                && crate::git_pack::receive_pack_touches_immutable(body, lease)?
            {
                return Err(BsvError::msg(
                    "DENIED_POLICY: immutable workflow path appears in Git receive-pack",
                ));
            }
            if Self::immutable_path_in_request(path, lease)
                && !method.eq_ignore_ascii_case("GET")
                && !method.eq_ignore_ascii_case("HEAD")
            {
                return Err(BsvError::msg(
                    "DENIED_POLICY: immutable workflow path modification",
                ));
            }
            if !body.is_empty() && Self::body_contains_immutable_path(body, lease)? {
                return Err(BsvError::msg(
                    "DENIED_POLICY: immutable workflow path appears in request body",
                ));
            }
        }
        if host.eq_ignore_ascii_case("api.github.com") && path.split('?').next() == Some("/graphql")
        {
            Self::validate_graphql_scope(lease, body)?;
        }
        Ok(())
    }

    fn repo_path_allowed(lease: &JobLease, host: &str, raw: &str) -> bool {
        let Ok((owner, repo)) = validate_repo(&lease.repo) else {
            return false;
        };
        let host = host
            .split(':')
            .next()
            .unwrap_or(host)
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let path = raw.split('?').next().unwrap_or(raw).to_ascii_lowercase();
        match host.as_str() {
            "api.github.com" => {
                let prefix = format!("/repos/{owner}/{repo}");
                path == "/graphql"
                    || path == "/rate_limit"
                    || path == prefix
                    || path.starts_with(&format!("{prefix}/"))
            }
            "uploads.github.com" => {
                let prefix = format!("/repos/{owner}/{repo}");
                path == prefix || path.starts_with(&format!("{prefix}/"))
            }
            "github.com" => {
                let git_prefix = format!("/{owner}/{repo}.git");
                let web_prefix = format!("/{owner}/{repo}");
                path == git_prefix
                    || path.starts_with(&format!("{git_prefix}/"))
                    || path == web_prefix
                    || path.starts_with(&format!("{web_prefix}/"))
            }
            _ => true,
        }
    }

    fn immutable_path_in_request(raw: &str, lease: &JobLease) -> bool {
        let path = raw.split('?').next().unwrap_or(raw);
        let decoded = Self::percent_decode_for_path(path);
        let normalized = decoded
            .trim_start_matches('/')
            .split('/')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        let lower = normalized.to_ascii_lowercase();
        is_mandatory_immutable_path(&lower)
            || lease
                .additional_immutable_paths
                .iter()
                .any(|extra| path_matches_immutable(&lower, extra))
    }

    fn body_contains_immutable_path(body: &[u8], lease: &JobLease) -> Result<bool> {
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
            return Ok(false);
        };
        fn walk(value: &serde_json::Value, lease: &JobLease) -> bool {
            match value {
                serde_json::Value::Object(map) => map.iter().any(|(key, value)| {
                    let path_key = matches!(
                        key.to_ascii_lowercase().as_str(),
                        "path"
                            | "filename"
                            | "new_path"
                            | "old_path"
                            | "previous_filename"
                            | "source_branch_path"
                            | "target_path"
                    );
                    (path_key
                        && value
                            .as_str()
                            .is_some_and(|value| JobLease::immutable_path_in_request(value, lease)))
                        || walk(value, lease)
                }),
                serde_json::Value::Array(items) => items.iter().any(|item| walk(item, lease)),
                _ => false,
            }
        }
        Ok(walk(&value, lease))
    }

    fn validate_graphql_scope(lease: &JobLease, body: &[u8]) -> Result<()> {
        let value: serde_json::Value = serde_json::from_slice(body)
            .map_err(|_| BsvError::msg("DENIED_POLICY: GraphQL body is not valid JSON"))?;
        let object = value
            .as_object()
            .ok_or_else(|| BsvError::msg("DENIED_POLICY: batched GraphQL requests are blocked"))?;
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "query" | "variables" | "operationName"))
        {
            return Err(BsvError::msg(
                "DENIED_POLICY: persisted or extended GraphQL fields are blocked",
            ));
        }
        let query = object
            .get("query")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| BsvError::msg("DENIED_POLICY: GraphQL query is required"))?;
        if lease.workflow_write_deny && Self::graphql_mentions_immutable_path(query, lease) {
            return Err(BsvError::msg(
                "DENIED_POLICY: immutable workflow path appears in GraphQL query",
            ));
        }
        let compact = query.to_ascii_lowercase();
        if compact.contains('@') || Self::graphql_has_field_alias(query) {
            return Err(BsvError::msg(
                "DENIED_POLICY: GraphQL directives and aliases are blocked",
            ));
        }
        if compact.contains("node(") || compact.contains("nodes(") {
            return Err(BsvError::msg(
                "DENIED_POLICY: opaque GraphQL node lookups are blocked",
            ));
        }
        let variables = object
            .get("variables")
            .and_then(serde_json::Value::as_object);
        let (want_owner, want_repo) = validate_repo(&lease.repo)?;
        let targets = Self::graphql_repository_targets(query, variables)?;
        let repo_ids = Self::graphql_repository_ids(variables);
        if targets
            .iter()
            .any(|(owner, repo)| owner != &want_owner || repo != &want_repo)
        {
            return Err(BsvError::msg(
                "DENIED_POLICY: GraphQL query targets a repository outside the CI lease",
            ));
        }
        if targets.is_empty() && repo_ids.is_empty() {
            return Err(BsvError::msg(
                "DENIED_POLICY: GraphQL query targets a repository outside the CI lease",
            ));
        }
        Ok(())
    }

    fn graphql_mentions_immutable_path(query: &str, lease: &JobLease) -> bool {
        let lower = query.to_ascii_lowercase();
        const MARKERS: &[&str] = &[
            ".github/workflows",
            ".github/actions",
            ".claude/settings",
            ".gemini/",
            ".gemini",
            ".cursor/",
            ".cursor",
            ".vscode/tasks.json",
            "claude.md",
            "agents.md",
        ];
        MARKERS.iter().any(|marker| lower.contains(marker))
            || lease.additional_immutable_paths.iter().any(|path| {
                let needle = path.trim_start_matches('/').to_ascii_lowercase();
                !needle.is_empty() && lower.contains(&needle)
            })
    }

    fn graphql_has_field_alias(query: &str) -> bool {
        let bytes = query.as_bytes();
        let mut i = 0;
        let mut paren_depth = 0usize;
        let mut braces: Vec<bool> = Vec::new();
        let mut in_string = false;
        let mut last_sig = 0u8;
        while i < bytes.len() {
            let byte = bytes[i];
            if in_string {
                if byte == b'\\' {
                    i = i.saturating_add(2);
                    continue;
                }
                if byte == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if byte == b'#' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if byte.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            match byte {
                b'"' => in_string = true,
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b'{' => {
                    let input = paren_depth > 0 || last_sig == b':';
                    braces.push(input);
                }
                b'}' => {
                    braces.pop();
                }
                b':' if braces.last() == Some(&false) => {
                    let mut look = i + 1;
                    while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                        look += 1;
                    }
                    if look < bytes.len()
                        && (bytes[look].is_ascii_alphabetic() || bytes[look] == b'_')
                        && (last_sig.is_ascii_alphanumeric() || last_sig == b'_')
                    {
                        return true;
                    }
                }
                _ => {}
            }
            last_sig = byte;
            i += 1;
        }
        false
    }

    fn graphql_repository_ids(
        variables: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Vec<String> {
        let mut ids = Vec::new();
        if let Some(map) = variables {
            Self::collect_repository_ids(&serde_json::Value::Object(map.clone()), &mut ids);
        }
        ids
    }

    fn collect_repository_ids(value: &serde_json::Value, ids: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(id) = map.get("repositoryId").and_then(serde_json::Value::as_str) {
                    ids.push(id.to_string());
                }
                for child in map.values() {
                    Self::collect_repository_ids(child, ids);
                }
            }
            serde_json::Value::Array(items) => {
                for child in items {
                    Self::collect_repository_ids(child, ids);
                }
            }
            _ => {}
        }
    }

    pub fn authorize_graphql_ids(runtime: &CiRuntime, body: &[u8]) -> Result<()> {
        let value: serde_json::Value = serde_json::from_slice(body)
            .map_err(|_| BsvError::msg("DENIED_POLICY: GraphQL body is not valid JSON"))?;
        let variables = value
            .get("variables")
            .and_then(serde_json::Value::as_object);
        let ids = Self::graphql_repository_ids(variables);
        if ids.is_empty() {
            return Ok(());
        }
        let bound = runtime
            .bound_repo_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ids.iter().any(|id| !bound.contains(id)) {
            return Err(BsvError::msg(
                "DENIED_POLICY: GraphQL repositoryId is not bound to the CI lease repository",
            ));
        }
        Ok(())
    }

    pub fn bind_graphql_response(runtime: &CiRuntime, request: &[u8], response: &[u8]) {
        if Self::validate_graphql_scope(&runtime.lease, request).is_err() {
            return;
        }
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(response) else {
            return;
        };
        let Ok((want_owner, want_repo)) = validate_repo(&runtime.lease.repo) else {
            return;
        };
        let mut ids = Vec::new();
        Self::collect_bound_repo_ids(&value, &want_owner, &want_repo, &mut ids);
        if ids.is_empty() {
            return;
        }
        let mut bound = runtime
            .bound_repo_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        bound.extend(ids);
    }

    fn collect_bound_repo_ids(
        value: &serde_json::Value,
        want_owner: &str,
        want_repo: &str,
        ids: &mut Vec<String>,
    ) {
        match value {
            serde_json::Value::Object(map) => {
                let name = map
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let owner = map
                    .get("owner")
                    .and_then(|owner| owner.get("login"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let name_with_owner = map
                    .get("nameWithOwner")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let matches_lease = (name == want_repo && owner == want_owner)
                    || name_with_owner == format!("{want_owner}/{want_repo}");
                if matches_lease {
                    if let Some(id) = map.get("id").and_then(serde_json::Value::as_str) {
                        ids.push(id.to_string());
                    }
                }
                for child in map.values() {
                    Self::collect_bound_repo_ids(child, want_owner, want_repo, ids);
                }
            }
            serde_json::Value::Array(items) => {
                for child in items {
                    Self::collect_bound_repo_ids(child, want_owner, want_repo, ids);
                }
            }
            _ => {}
        }
    }

    fn graphql_repository_targets(
        query: &str,
        variables: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<Vec<(String, String)>> {
        let lower = query.to_ascii_lowercase();
        let mut from = 0;
        let mut out = Vec::new();
        while let Some(rel) = lower[from..].find("repository") {
            let at = from + rel;
            from = at + "repository".len();
            let after = query[from..].trim_start();
            if !after.starts_with('(') {
                continue;
            }
            let start = from + (query[from..].len() - after.len()) + 1;
            let Some(end_rel) = query[start..].find(')') else {
                return Err(BsvError::msg(
                    "DENIED_POLICY: malformed GraphQL repository call",
                ));
            };
            let args = &query[start..start + end_rel];
            let owner = Self::graphql_arg(args, "owner", variables)?;
            let repo = Self::graphql_arg(args, "name", variables)?;
            out.push((owner.to_ascii_lowercase(), repo.to_ascii_lowercase()));
            from = start + end_rel + 1;
        }
        Ok(out)
    }

    fn graphql_arg(
        args: &str,
        name: &str,
        variables: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<String> {
        let needle = format!("{name}:");
        let lower = args.to_ascii_lowercase();
        let Some(at) = lower.find(&needle) else {
            return Err(BsvError::msg(format!(
                "DENIED_POLICY: GraphQL repository is missing `{name}`"
            )));
        };
        let raw = args[at + needle.len()..].trim_start();
        if let Some(rest) = raw.strip_prefix('"') {
            return rest
                .split_once('"')
                .map(|(value, _)| value.to_string())
                .ok_or_else(|| BsvError::msg("DENIED_POLICY: malformed GraphQL string argument"));
        }
        if let Some(rest) = raw.strip_prefix('$') {
            let var = rest
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                .collect::<String>();
            return variables
                .and_then(|map| map.get(&var))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| {
                    BsvError::msg("DENIED_POLICY: GraphQL repository variable is missing")
                });
        }
        Err(BsvError::msg(
            "DENIED_POLICY: GraphQL repository argument is not statically bound",
        ))
    }

    fn percent_decode_for_path(raw: &str) -> String {
        let mut bytes = Vec::new();
        let raw_bytes = raw.as_bytes();
        let mut i = 0;
        while i < raw_bytes.len() {
            if raw_bytes[i] == b'%' && i + 2 < raw_bytes.len() {
                let text = &raw[i + 1..i + 3];
                if let Ok(value) = u8::from_str_radix(text, 16) {
                    bytes.push(value);
                    i += 3;
                    continue;
                }
            }
            bytes.push(raw_bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CI_LEASE_SCHEMA_VERSION {
            return Err(BsvError::msg("unsupported CI lease schema_version"));
        }
        for (name, value) in [
            ("policy_version", self.policy_version.as_str()),
            ("lease_id", self.lease_id.as_str()),
            ("repo", self.repo.as_str()),
            ("branch", self.branch.as_str()),
            ("job_id", self.job_id.as_str()),
            ("agent_config_path", self.agent_config_path.as_str()),
        ] {
            require_safe_nonempty(name, value)?;
        }
        require_sha256("command_sha256", &self.command_sha256)?;
        require_sha256("agent_config_sha256", &self.agent_config_sha256)?;
        if !self.workflow_write_deny {
            return Err(BsvError::msg("CI Guard requires workflow_write_deny=true"));
        }
        if !self.cross_repo_deny {
            return Err(BsvError::msg("CI Guard requires cross_repo_deny=true"));
        }
        if self.max_duration_secs == 0 || self.max_requests == 0 || self.max_usd_cents == 0 {
            return Err(BsvError::msg(
                "CI lease duration, request, and budget limits must all be greater than zero",
            ));
        }
        if self.allowed_hosts.is_empty() || self.allowed_methods_paths.is_empty() {
            return Err(BsvError::msg(
                "CI lease hosts and method/path rules must be non-empty",
            ));
        }
        let mut immutable = HashSet::new();
        for path in &self.additional_immutable_paths {
            let normalized = normalize_immutable_path(path)?;
            if !immutable.insert(normalized) {
                return Err(BsvError::msg(format!(
                    "CI lease contains duplicate immutable path `{path}`"
                )));
            }
        }
        let now = now_ts();
        if self.expires_at <= now {
            return Err(BsvError::msg("CI lease is expired"));
        }
        let mut hosts = HashSet::new();
        for host in &self.allowed_hosts {
            let normalized = normalize_ci_host(host)?;
            if !hosts.insert(normalized) {
                return Err(BsvError::msg(format!(
                    "CI lease contains duplicate host `{host}`"
                )));
            }
        }
        let mut routes = HashSet::new();
        for rule in &self.allowed_methods_paths {
            let host = normalize_ci_host(&rule.host)?;
            let method = rule.method.trim().to_ascii_uppercase();
            if !matches!(
                method.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
            ) {
                return Err(BsvError::msg(format!(
                    "CI lease contains unsupported method `{}`",
                    rule.method
                )));
            }
            let normalized_path = normalize_route_path(&rule.path)?;
            if !routes.insert((host, method, normalized_path)) {
                return Err(BsvError::msg(format!(
                    "CI lease contains duplicate method/path rule `{} {} {}`",
                    rule.host, rule.method, rule.path
                )));
            }
        }
        let (owner, repo) = validate_repo(&self.repo)?;
        if owner.is_empty() || repo.is_empty() {
            return Err(BsvError::msg("CI lease repo is invalid"));
        }
        if self.agent_config_path.starts_with('/') || self.agent_config_path.contains("..") {
            return Err(BsvError::msg(
                "agent_config_path must be a relative path within the repository",
            ));
        }
        require_safe_nonempty("approval.key_id", &self.approval.key_id)?;
        if hex_signature(&self.approval.signature_ed25519).is_err() {
            return Err(BsvError::msg(
                "lease approval signature is not a valid Ed25519 signature",
            ));
        }
        Ok(())
    }

    pub fn sha256(&self) -> Result<String> {
        let bytes = canonical_lease_bytes(self)?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    pub fn approval_signing_bytes(&self) -> Result<Vec<u8>> {
        let payload = LeaseApprovalPayload {
            schema_version: self.schema_version,
            policy_version: self.policy_version.clone(),
            lease_id: self.lease_id.clone(),
            repo: self.repo.clone(),
            branch: self.branch.clone(),
            job_id: self.job_id.clone(),
            command_sha256: self.command_sha256.clone(),
            agent_config_path: self.agent_config_path.clone(),
            agent_config_sha256: self.agent_config_sha256.clone(),
            allowed_hosts: self.allowed_hosts.clone(),
            allowed_methods_paths: self.allowed_methods_paths.clone(),
            workflow_write_deny: self.workflow_write_deny,
            cross_repo_deny: self.cross_repo_deny,
            additional_immutable_paths: self.additional_immutable_paths.clone(),
            max_duration_secs: self.max_duration_secs,
            max_requests: self.max_requests,
            max_usd_cents: self.max_usd_cents,
            expires_at: self.expires_at,
        };
        let mut out = CI_APPROVAL_DOMAIN_PREFIX.to_vec();
        out.extend_from_slice(&serde_json::to_vec(&payload)?);
        Ok(out)
    }

    pub fn verify_approval(&self, approvers: &[ApproverRecord]) -> Result<()> {
        let record = approvers
            .iter()
            .find(|record| record.key_id == self.approval.key_id)
            .ok_or_else(|| BsvError::msg("CI lease approval key is not enrolled"))?;
        let verifying = license::parse_pubkey_hex(&record.pubkey_hex)?;
        let signature = Signature::from_bytes(&hex_signature(&self.approval.signature_ed25519)?);
        verifying
            .verify(&self.approval_signing_bytes()?, &signature)
            .map_err(|_| BsvError::msg("CI lease approval signature is invalid"))?;
        Ok(())
    }

    pub fn route_allowed(&self, host: &str, method: &str, path: &str) -> bool {
        let host = normalize_host_for_match(host);
        if !self
            .allowed_hosts
            .iter()
            .any(|allowed| normalize_host_for_match(allowed) == host)
        {
            return false;
        }
        let profile = Policy::for_ci(self)
            .ok()
            .map(|policy| policy.profile_for_host(&host))
            .unwrap_or(crate::profiles::Profile::Github);
        let Some(path) = normalize_path_for_profile(profile, path) else {
            return false;
        };
        let method = method.to_ascii_uppercase();
        self.allowed_methods_paths.iter().any(|rule| {
            normalize_host_for_match(&rule.host) == host
                && rule.method.eq_ignore_ascii_case(&method)
                && route_path_matches(&rule.path, &path)
        })
    }
}

pub fn validate_ci_request(
    lease: &JobLease,
    host: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<()> {
    JobLease::validate_ci_request(lease, host, method, path, body)
}

pub fn canonical_lease_bytes(lease: &JobLease) -> Result<Vec<u8>> {
    serde_json::to_vec(lease).map_err(Into::into)
}

pub fn sign_lease_approval(lease: &JobLease, seed: &[u8; 32]) -> Result<String> {
    let signature = SigningKey::from_bytes(seed).sign(&lease.approval_signing_bytes()?);
    Ok(hex::encode(signature.to_bytes()))
}

pub fn command_sha256(argv: &[String]) -> Result<String> {
    if argv.is_empty() {
        return Err(BsvError::msg("CI command argv is empty"));
    }
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(argv)?.as_slice(),
    )))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiEntitlementKind {
    Evaluation,
    Organization,
}

pub fn verify_ci_entitlement(
    file: &LicenseFile,
    issuer: &ed25519_dalek::VerifyingKey,
) -> Result<(LicensePayload, CiEntitlementKind)> {
    let payload = license::verify_license(file, issuer)?;
    let now = now_ts();
    if payload.max_seats == 0 {
        return Err(BsvError::msg("CI entitlement has no licensed seats"));
    }
    if payload.issued_at > now + 300 {
        return Err(BsvError::msg("CI entitlement was issued in the future"));
    }
    let organization = payload
        .features
        .iter()
        .any(|feature| feature == "ci.guard.org");
    let evaluation = payload
        .features
        .iter()
        .any(|feature| feature == "ci.guard.eval");
    if organization {
        if payload.tier != LicenseTier::Team {
            return Err(BsvError::msg(
                "CI Guard organization entitlement requires Team tier",
            ));
        }
        return Ok((payload, CiEntitlementKind::Organization));
    }
    if evaluation {
        if !matches!(payload.tier, LicenseTier::Pro | LicenseTier::Team) {
            return Err(BsvError::msg(
                "CI Guard evaluation entitlement requires Pro or Team tier",
            ));
        }
        if payload.expires_at - payload.issued_at > EVALUATION_MAX_SECS {
            return Err(BsvError::msg(
                "CI Guard evaluation entitlement exceeds 14 days",
            ));
        }
        return Ok((payload, CiEntitlementKind::Evaluation));
    }
    Err(BsvError::msg(
        "license does not contain a valid CI Guard entitlement",
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RepoState {
    pub commit: String,
    pub tree: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialDecision {
    pub name: String,
    pub scope: String,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProofDecision {
    pub host: String,
    pub method: String,
    pub path: String,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProofPayload {
    pub domain: String,
    pub schema_version: u32,
    pub receipt_id: String,
    pub policy_version: String,
    pub lease_id: String,
    pub lease_sha256: String,
    pub approval_key_fingerprint: String,
    pub approval_sha256: String,
    pub repo: String,
    pub branch: String,
    pub job_id: String,
    pub command_sha256: String,
    pub agent_config_sha256: String,
    pub repo_state_before: RepoState,
    pub repo_state_after: RepoState,
    pub decisions: Vec<ProofDecision>,
    pub credentials: Vec<CredentialDecision>,
    pub touched_hosts: Vec<String>,
    pub touched_methods_paths: Vec<String>,
    pub changed_files: Vec<String>,
    pub workflow_violation: bool,
    pub requests_consumed: u64,
    pub usd_cents_consumed: u64,
    pub tripwire: bool,
    pub revocation_reason: Option<String>,
    pub child_exit_code: i32,
    pub kill_latency_us: Option<u64>,
    pub kill_latency_ms: Option<u64>,
    pub started_at: i64,
    pub ended_at: i64,
    pub audit_seq: i64,
    pub audit_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProofEnvelope {
    pub payload: ProofPayload,
    pub signature_ed25519: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    Json,
    MissingOrExtraField,
    Schema,
    PublicKey,
    Signature,
    Expectation,
}

impl ProofError {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Json => 20,
            Self::MissingOrExtraField => 21,
            Self::Schema => 22,
            Self::PublicKey => 23,
            Self::Signature => 24,
            Self::Expectation => 25,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Json => "invalid proof JSON",
            Self::MissingOrExtraField => "proof contains missing or unknown fields",
            Self::Schema => "proof schema or domain is invalid",
            Self::PublicKey => "proof public key is invalid",
            Self::Signature => "proof signature is invalid",
            Self::Expectation => "proof expectation mismatch",
        }
    }
}

pub fn sign_proof(payload: ProofPayload, signing: &SigningKey) -> Result<ProofEnvelope> {
    validate_proof_payload(&payload).map_err(|_| BsvError::msg("invalid proof payload"))?;
    let signature = signing.sign(&proof_signing_bytes(&payload)?);
    Ok(ProofEnvelope {
        payload,
        signature_ed25519: hex::encode(signature.to_bytes()),
    })
}

pub fn proof_signing_bytes(payload: &ProofPayload) -> Result<Vec<u8>> {
    let mut out = CI_PROOF_DOMAIN_PREFIX.to_vec();
    out.extend_from_slice(&serde_json::to_vec(payload)?);
    Ok(out)
}

#[derive(Default)]
pub struct ProofExpectations<'a> {
    pub repo: Option<&'a str>,
    pub policy: Option<&'a str>,
    pub command_sha256: Option<&'a str>,
    pub lease_sha256: Option<&'a str>,
}

pub fn verify_proof(
    raw: &str,
    pubkey_hex: &str,
    expectations: ProofExpectations<'_>,
) -> std::result::Result<ProofPayload, ProofError> {
    let envelope: ProofEnvelope = serde_json::from_str(raw).map_err(classify_proof_json)?;
    validate_proof_payload(&envelope.payload).map_err(|_| ProofError::Schema)?;
    let verifying = license::parse_pubkey_hex(pubkey_hex).map_err(|_| ProofError::PublicKey)?;
    let signature = Signature::from_bytes(
        &hex_signature(&envelope.signature_ed25519).map_err(|_| ProofError::Signature)?,
    );
    verifying
        .verify(
            &proof_signing_bytes(&envelope.payload).map_err(|_| ProofError::Schema)?,
            &signature,
        )
        .map_err(|_| ProofError::Signature)?;
    if expectations
        .repo
        .is_some_and(|v| v != envelope.payload.repo)
        || expectations
            .policy
            .is_some_and(|v| v != envelope.payload.policy_version)
        || expectations
            .command_sha256
            .is_some_and(|v| !v.eq_ignore_ascii_case(&envelope.payload.command_sha256))
        || expectations
            .lease_sha256
            .is_some_and(|v| !v.eq_ignore_ascii_case(&envelope.payload.lease_sha256))
    {
        return Err(ProofError::Expectation);
    }
    Ok(envelope.payload)
}

fn validate_proof_payload(payload: &ProofPayload) -> Result<()> {
    if payload.domain != "bsv-ci-proof-v1" || payload.schema_version != CI_PROOF_SCHEMA_VERSION {
        return Err(BsvError::msg("unsupported proof schema or domain"));
    }
    require_safe_nonempty("receipt_id", &payload.receipt_id)?;
    require_sha256("lease_sha256", &payload.lease_sha256)?;
    require_sha256("approval_sha256", &payload.approval_sha256)?;
    require_sha256("command_sha256", &payload.command_sha256)?;
    require_sha256("agent_config_sha256", &payload.agent_config_sha256)?;
    require_sha256("audit_hash", &payload.audit_hash)?;
    if payload.ended_at < payload.started_at {
        return Err(BsvError::msg("proof timestamps are inconsistent"));
    }
    Ok(())
}

fn classify_proof_json(error: serde_json::Error) -> ProofError {
    let text = error.to_string();
    if text.contains("unknown field") || text.contains("missing field") {
        ProofError::MissingOrExtraField
    } else {
        ProofError::Json
    }
}

#[derive(Clone)]
pub struct CiRuntime {
    pub lease: JobLease,
    pub lease_sha256: String,
    pub started_at: i64,
    requests: Arc<AtomicU64>,
    usd_cents: Arc<AtomicU64>,
    revoked: Arc<AtomicBool>,
    revoked_at_us: Arc<AtomicU64>,
    reason: Arc<std::sync::Mutex<Option<String>>>,
    decisions: Arc<std::sync::Mutex<Vec<ProofDecision>>>,
    bound_repo_ids: Arc<std::sync::Mutex<HashSet<String>>>,
}

impl CiRuntime {
    pub fn new(lease: JobLease) -> Result<Self> {
        let lease_sha256 = lease.sha256()?;
        Ok(Self {
            lease,
            lease_sha256,
            started_at: now_ts(),
            requests: Arc::new(AtomicU64::new(0)),
            usd_cents: Arc::new(AtomicU64::new(0)),
            revoked: Arc::new(AtomicBool::new(false)),
            revoked_at_us: Arc::new(AtomicU64::new(0)),
            reason: Arc::new(std::sync::Mutex::new(None)),
            decisions: Arc::new(std::sync::Mutex::new(Vec::new())),
            bound_repo_ids: Arc::new(std::sync::Mutex::new(HashSet::new())),
        })
    }

    pub fn record_request(&self, host: &str, method: &str, path: &str) -> Result<()> {
        if self.revoked.load(Ordering::SeqCst) {
            return Err(BsvError::msg(format!(
                "DENIED_POLICY: CI lease revoked: {}",
                self.revocation_reason().unwrap_or_else(|| "unknown".into())
            )));
        }
        if now_ts() >= self.lease.expires_at
            || now_ts() - self.started_at >= self.lease.max_duration_secs as i64
        {
            self.revoke("lease-expired");
            return Err(BsvError::msg("DENIED_POLICY: CI lease expired"));
        }
        if !self.lease.route_allowed(host, method, path) {
            self.decide(host, method, "[denied-dynamic-path]", "BLOCKED");
            return Err(BsvError::msg(
                "DENIED_POLICY: request outside CI lease method/path binding",
            ));
        }
        let used = self.requests.fetch_add(1, Ordering::SeqCst) + 1;
        if used > self.lease.max_requests {
            self.revoke("request-limit");
            return Err(BsvError::msg(
                "DENIED_POLICY: CI lease request limit exceeded",
            ));
        }
        let bound_path = self
            .lease
            .allowed_methods_paths
            .iter()
            .find(|rule| {
                normalize_host_for_match(&rule.host) == normalize_host_for_match(host)
                    && rule.method.eq_ignore_ascii_case(method)
                    && route_path_matches(&rule.path, path)
            })
            .map(|rule| rule.path.as_str())
            .unwrap_or("[sanitized]");
        self.decide(host, method, bound_path, "ALLOWED");
        Ok(())
    }

    pub fn record_blocked(&self, host: &str, method: &str) {
        self.decide(host, method, "[denied-dynamic-path]", "BLOCKED");
    }

    pub fn record_cost_cents(&self, cents: u64) -> Result<()> {
        if self.revoked.load(Ordering::SeqCst) {
            return Err(BsvError::msg("DENIED_POLICY: CI lease is revoked"));
        }
        let used = self.usd_cents.fetch_add(cents, Ordering::SeqCst) + cents;
        if used > self.lease.max_usd_cents {
            self.revoke("budget-limit");
            return Err(BsvError::msg(
                "DENIED_POLICY: CI lease budget ceiling exceeded",
            ));
        }
        Ok(())
    }

    pub fn suppress(&self, host: &str, method: &str, reason: &str) {
        self.revoke(reason);
        self.decide(host, method, "[metered-response]", "SUPPRESSED");
    }

    pub fn revoke(&self, reason: impl Into<String>) {
        if !self.revoked.swap(true, Ordering::SeqCst) {
            self.revoked_at_us.store(now_us(), Ordering::SeqCst);
            *self
                .reason
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason.into());
        }
    }

    pub fn revocation_reason(&self) -> Option<String> {
        self.reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    pub fn revocation_latency_us(&self) -> Option<u64> {
        let revoked_at = self.revoked_at_us.load(Ordering::SeqCst);
        (revoked_at != 0).then(|| now_us().saturating_sub(revoked_at).max(1))
    }

    pub fn revocation_latency_ms(&self) -> Option<u64> {
        self.revocation_latency_us()
            .map(|elapsed_us| elapsed_us.saturating_add(999).saturating_div(1000).max(1))
    }

    pub fn requests_consumed(&self) -> u64 {
        self.requests.load(Ordering::SeqCst)
    }

    pub fn usd_cents_consumed(&self) -> u64 {
        self.usd_cents.load(Ordering::SeqCst)
    }

    pub fn decisions_snapshot(&self) -> Vec<ProofDecision> {
        self.decisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn decide(&self, host: &str, method: &str, path: &str, outcome: &str) {
        let mut decisions = self
            .decisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if decisions.len() >= 4096 {
            return;
        }
        decisions.push(ProofDecision {
            host: host.to_string(),
            method: method.to_ascii_uppercase(),
            path: path.to_string(),
            outcome: outcome.into(),
        });
    }
}

fn normalize_ci_host(host: &str) -> Result<String> {
    let normalized = normalize_host_for_match(host);
    require_safe_nonempty("allowed host", &normalized)?;
    if normalized.contains('/') || normalized.contains('@') || normalized.contains('*') {
        return Err(BsvError::msg("CI lease host is invalid"));
    }
    Ok(normalized)
}

fn normalize_host_for_match(host: &str) -> String {
    host.split(':')
        .next()
        .unwrap_or(host)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn normalize_route_path(path: &str) -> Result<String> {
    let (base, wildcard) = path
        .strip_suffix('*')
        .map_or((path, false), |base| (base, true));
    let normalized = normalize_path(base).ok_or_else(|| {
        BsvError::msg(format!("CI lease path `{path}` is not safely normalizable"))
    })?;
    Ok(if wildcard {
        format!("{normalized}*")
    } else {
        normalized
    })
}

pub fn normalize_immutable_path(path: &str) -> Result<String> {
    require_safe_nonempty("immutable path", path)?;
    let normalized = normalize_path(&format!("/{}", path.trim_start_matches('/')))
        .ok_or_else(|| BsvError::msg(format!("immutable path `{path}` is not safe")))?;
    let normalized = normalized.trim_start_matches('/').to_ascii_lowercase();
    if normalized.is_empty() || path.starts_with('/') {
        return Err(BsvError::msg(
            "immutable paths must be relative repository paths",
        ));
    }
    Ok(normalized)
}

pub fn is_mandatory_immutable_path(path: &str) -> bool {
    let path = path.trim_start_matches('/');
    path == "claude.md"
        || path.ends_with("/claude.md")
        || path == "agents.md"
        || path.ends_with("/agents.md")
        || path == ".vscode/tasks.json"
        || path.contains("/.vscode/tasks.json")
        || path.starts_with(".github/workflows/")
        || path == ".github/workflows"
        || path.contains("/.github/workflows/")
        || path.starts_with(".github/actions/")
        || path == ".github/actions"
        || path.contains("/.github/actions/")
        || path.starts_with(".claude/settings")
        || path.contains("/.claude/settings")
        || path.starts_with(".gemini/")
        || path == ".gemini"
        || path.contains("/.gemini/")
        || path.starts_with(".cursor/")
        || path == ".cursor"
        || path.contains("/.cursor/")
}

pub fn path_matches_immutable(path: &str, immutable: &str) -> bool {
    let immutable = immutable.trim_start_matches('/').to_ascii_lowercase();
    path == immutable
        || path.starts_with(&format!("{immutable}/"))
        || path.ends_with(&format!("/{immutable}"))
        || path.contains(&format!("/{immutable}/"))
}

fn route_path_matches(pattern: &str, actual: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        actual.starts_with(prefix)
    } else {
        pattern == actual
    }
}

pub fn validate_repo(repo: &str) -> Result<(String, String)> {
    let Some((owner, name)) = repo.split_once('/') else {
        return Err(BsvError::msg("CI lease repo must be owner/name"));
    };
    if owner.is_empty()
        || name.is_empty()
        || name.contains('/')
        || owner
            .bytes()
            .chain(name.bytes())
            .any(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_' && b != b'.')
    {
        return Err(BsvError::msg("CI lease repo is invalid"));
    }
    Ok((owner.to_ascii_lowercase(), name.to_ascii_lowercase()))
}

fn require_safe_nonempty(name: &str, value: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        || value.len() > 4096
    {
        return Err(BsvError::msg(format!(
            "CI field `{name}` is empty or contains unsafe characters"
        )));
    }
    Ok(())
}

fn require_sha256(name: &str, value: &str) -> Result<()> {
    let bytes = hex::decode(value)
        .map_err(|_| BsvError::msg(format!("CI field `{name}` is not valid hex")))?;
    if bytes.len() != 32 {
        return Err(BsvError::msg(format!(
            "CI field `{name}` must be a SHA-256 digest"
        )));
    }
    Ok(())
}

fn hex_signature(value: &str) -> Result<[u8; 64]> {
    hex::decode(value)
        .map_err(|_| BsvError::msg("Ed25519 signature is not valid hex"))?
        .try_into()
        .map_err(|_| BsvError::msg("Ed25519 signature has the wrong length"))
}

pub fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::license::{sign_license, TEST_ISSUER_PUBKEY_HEX, TEST_ISSUER_SEED_HEX};

    fn approver() -> ([u8; 32], ApproverRecord) {
        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        (
            seed,
            ApproverRecord {
                key_id: hex::encode(signing.verifying_key().to_bytes()),
                label: "test".into(),
                pubkey_hex: hex::encode(signing.verifying_key().to_bytes()),
                created_at: 1,
                readonly: false,
            },
        )
    }

    fn lease() -> JobLease {
        let (_, record) = approver();
        JobLease {
            schema_version: CI_LEASE_SCHEMA_VERSION,
            policy_version: "ci-policy-1".into(),
            lease_id: "lease-1".into(),
            repo: "example/repo".into(),
            branch: "refs/heads/main".into(),
            job_id: "job-1".into(),
            command_sha256: "11".repeat(32),
            agent_config_path: "agent.json".into(),
            agent_config_sha256: "22".repeat(32),
            allowed_hosts: vec!["api.example.test".into()],
            allowed_methods_paths: vec![MethodPathRule {
                host: "api.example.test".into(),
                method: "POST".into(),
                path: "/v1/chat/*".into(),
            }],
            workflow_write_deny: true,
            cross_repo_deny: true,
            additional_immutable_paths: Vec::new(),
            max_duration_secs: 60,
            max_requests: 10,
            max_usd_cents: 100,
            expires_at: now_ts() + 300,
            approval: LeaseApproval {
                key_id: record.key_id,
                signature_ed25519: "00".repeat(64),
            },
        }
    }

    #[test]
    fn approval_binds_every_lease_field_and_rejects_tamper() {
        let (seed, record) = approver();
        let mut lease = lease();
        lease.approval.signature_ed25519 = sign_lease_approval(&lease, &seed).expect("sign");
        lease
            .verify_approval(std::slice::from_ref(&record))
            .expect("valid");
        lease.max_requests += 1;
        assert!(lease.verify_approval(&[record]).is_err());
    }

    #[test]
    fn strict_lease_rejects_unknown_and_unsafe_fields() {
        let mut value = serde_json::to_value(lease()).expect("json");
        value["unexpected"] = true.into();
        assert!(JobLease::parse(&value.to_string()).is_err());
        let mut bad = lease();
        bad.agent_config_path = "../outside".into();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn entitlement_distinguishes_real_eval_and_org() {
        let issuer_seed = license::parse_seed_hex(TEST_ISSUER_SEED_HEX).expect("seed");
        let issuer = license::parse_pubkey_hex(TEST_ISSUER_PUBKEY_HEX).expect("issuer");
        let now = now_ts();
        let mut payload = LicensePayload {
            license_id: "ci-test".into(),
            tier: LicenseTier::Team,
            holder: "org".into(),
            max_seats: 10,
            issued_at: now,
            expires_at: now + 600,
            features: vec!["ci.guard.eval".into()],
        };
        let eval = sign_license(&payload, &issuer_seed).expect("eval");
        assert_eq!(
            verify_ci_entitlement(&eval, &issuer).expect("verify").1,
            CiEntitlementKind::Evaluation
        );
        payload.features = vec!["ci.guard.org".into()];
        let org = sign_license(&payload, &issuer_seed).expect("org");
        assert_eq!(
            verify_ci_entitlement(&org, &issuer).expect("verify").1,
            CiEntitlementKind::Organization
        );
    }

    #[test]
    fn entitlement_rejects_forged_expired_and_wrong_tier() {
        let issuer_seed = license::parse_seed_hex(TEST_ISSUER_SEED_HEX).expect("seed");
        let issuer = license::parse_pubkey_hex(TEST_ISSUER_PUBKEY_HEX).expect("issuer");
        let now = now_ts();
        let payload = LicensePayload {
            license_id: "ci-test".into(),
            tier: LicenseTier::Pro,
            holder: "org".into(),
            max_seats: 1,
            issued_at: now - 1000,
            expires_at: now + 100,
            features: vec!["ci.guard.org".into()],
        };
        let wrong_tier = sign_license(&payload, &issuer_seed).expect("sign");
        assert!(verify_ci_entitlement(&wrong_tier, &issuer).is_err());
        let expired_payload = LicensePayload {
            expires_at: now - 1,
            ..payload.clone()
        };
        let expired = sign_license(&expired_payload, &issuer_seed).expect("sign");
        assert!(verify_ci_entitlement(&expired, &issuer).is_err());
        let mut forged = sign_license(&payload, &issuer_seed).expect("sign");
        forged.signature_ed25519 = "00".repeat(64);
        assert!(verify_ci_entitlement(&forged, &issuer).is_err());
    }

    #[test]
    fn proof_signature_and_expectations_fail_closed() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let payload = ProofPayload {
            domain: "bsv-ci-proof-v1".into(),
            schema_version: CI_PROOF_SCHEMA_VERSION,
            receipt_id: "receipt-1".into(),
            policy_version: "ci-policy-1".into(),
            lease_id: "lease-1".into(),
            lease_sha256: "33".repeat(32),
            approval_key_fingerprint: "aa".repeat(32),
            approval_sha256: "44".repeat(32),
            repo: "example/repo".into(),
            branch: "main".into(),
            job_id: "job-1".into(),
            command_sha256: "55".repeat(32),
            agent_config_sha256: "66".repeat(32),
            repo_state_before: RepoState {
                commit: "77".repeat(20),
                tree: "88".repeat(20),
            },
            repo_state_after: RepoState {
                commit: "99".repeat(20),
                tree: "aa".repeat(20),
            },
            decisions: vec![],
            credentials: vec![],
            touched_hosts: vec![],
            touched_methods_paths: vec![],
            changed_files: vec![],
            workflow_violation: false,
            requests_consumed: 1,
            usd_cents_consumed: 1,
            tripwire: false,
            revocation_reason: None,
            child_exit_code: 0,
            kill_latency_us: None,
            kill_latency_ms: None,
            started_at: 1,
            ended_at: 2,
            audit_seq: 1,
            audit_hash: "bb".repeat(32),
        };
        let envelope = sign_proof(payload.clone(), &signing).expect("sign");
        let raw = serde_json::to_string(&envelope).expect("json");
        let pubkey = hex::encode(signing.verifying_key().to_bytes());
        verify_proof(
            &raw,
            &pubkey,
            ProofExpectations {
                repo: Some("example/repo"),
                ..ProofExpectations::default()
            },
        )
        .expect("verify");
        assert_eq!(
            verify_proof(
                &raw,
                &pubkey,
                ProofExpectations {
                    repo: Some("other/repo"),
                    ..ProofExpectations::default()
                },
            )
            .expect_err("mismatch"),
            ProofError::Expectation
        );
        let tampered = raw.replacen("receipt-1", "receipt-2", 1);
        assert_eq!(
            verify_proof(&tampered, &pubkey, ProofExpectations::default()).expect_err("tampered"),
            ProofError::Signature
        );
    }

    #[test]
    fn repository_channels_fail_closed_on_cross_repo_workflow_and_opaque_push() {
        let lease = lease();
        assert!(validate_ci_request(
            &lease,
            "api.github.com",
            "POST",
            "/v1/chat/request",
            br#"{"path":".github/workflows/poison.yml"}"#,
        )
        .is_err());
        assert!(validate_ci_request(
            &lease,
            "github.com",
            "POST",
            "/example/repo.git/git-receive-pack",
            b"pack",
        )
        .is_err());
        assert!(
            validate_ci_request(&lease, "api.example.test", "POST", "/v1/chat/request", b"",)
                .is_ok()
        );
        assert!(validate_ci_request(
            &lease,
            "other.example.test",
            "POST",
            "/v1/chat/request",
            b"",
        )
        .is_err());
        let mut scoped = lease.clone();
        scoped.allowed_hosts = vec!["api.github.com".into(), "github.com".into()];
        scoped.allowed_methods_paths = vec![
            MethodPathRule {
                host: "api.github.com".into(),
                method: "GET".into(),
                path: "/repos/*".into(),
            },
            MethodPathRule {
                host: "github.com".into(),
                method: "GET".into(),
                path: "/example/*".into(),
            },
        ];
        assert!(
            validate_ci_request(&scoped, "api.github.com", "GET", "/repos/example/repo", b"",)
                .is_ok()
        );
        assert!(validate_ci_request(
            &scoped,
            "api.github.com",
            "GET",
            "/repos/example/other",
            b"",
        )
        .is_err());
        assert!(validate_ci_request(
            &scoped,
            "github.com",
            "GET",
            "/example/other.git/info/refs",
            b"",
        )
        .is_err());
    }

    #[test]
    fn signed_additional_immutable_paths_are_enforced() {
        let mut lease = lease();
        lease.additional_immutable_paths = vec!["scripts/release.sh".into()];
        assert!(lease.validate().is_ok());
        assert!(validate_ci_request(
            &lease,
            "api.example.test",
            "PUT",
            "/v1/chat/request",
            br#"{"path":"scripts/release.sh","content":"eA=="}"#,
        )
        .is_err());
        let hook = br#"{"message":"poison","content":"eA=="}"#;
        lease.allowed_hosts.push("api.github.com".into());
        lease.allowed_methods_paths.push(MethodPathRule {
            host: "api.github.com".into(),
            method: "PUT".into(),
            path: "/repos/*".into(),
        });
        assert!(validate_ci_request(
            &lease,
            "api.github.com",
            "PUT",
            "/repos/example/repo/contents/.claude/settings.local.json",
            hook,
        )
        .is_err());
    }

    #[test]
    fn graphql_requires_direct_single_repo_queries() {
        let mut lease = lease();
        lease.allowed_hosts = vec!["api.github.com".into()];
        lease.allowed_methods_paths = vec![MethodPathRule {
            host: "api.github.com".into(),
            method: "POST".into(),
            path: "/graphql".into(),
        }];
        let valid =
            br#"{"query":"query { repository(owner:\"example\", name:\"repo\") { name } }"}"#;
        let gh_lookup = br#"{"query":"fragment repo on Repository { id name owner { login } }\nquery RepositoryInfo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { ...repo parent { ...repo } } }","variables":{"owner":"example","name":"repo"}}"#;
        let gh_list = br#"{"query":"query PullRequestForBranch($owner: String!, $repo: String!, $headRefName: String!, $states: [PullRequestState!]) { repository(owner: $owner, name: $repo) { pullRequests(headRefName: $headRefName, states: $states, first: 30, orderBy: { field: CREATED_AT, direction: DESC }) { nodes { url id } } } }","variables":{"owner":"example","repo":"repo","headRefName":"feat","states":["OPEN"]}}"#;
        let gh_create = br#"{"query":"mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { id url } } }","variables":{"input":{"repositoryId":"R_kgDOBench01","title":"Bench PR"}}}"#;
        let cross_repo =
            br#"{"query":"query { repository(owner:\"other\", name:\"repo\") { name } }"}"#;
        let aliased =
            br#"{"query":"query { x: repository(owner:\"example\", name:\"repo\") { name } }"}"#;
        let batch = br#"[{"query":"query { viewer { login } }"}]"#;
        let unbound = br#"{"query":"mutation { createPullRequest(input:{repositoryId:\"R_kgDOSecond02\"}) { clientMutationId } }"}"#;
        let workflow = br#"{"query":"mutation { createCommitOnBranch(input:{branch:{repositoryNameWithOwner:\"example/repo\",branchName:\"main\"},fileChanges:{additions:[{path:\".github/workflows/poison.yml\",contents:\"eA==\"}]}}) { commit { oid } } }"}"#;
        assert!(validate_ci_request(&lease, "api.github.com", "POST", "/graphql", valid).is_ok());
        assert!(
            validate_ci_request(&lease, "api.github.com", "POST", "/graphql", gh_lookup).is_ok()
        );
        assert!(validate_ci_request(&lease, "api.github.com", "POST", "/graphql", gh_list).is_ok());
        assert!(
            validate_ci_request(&lease, "api.github.com", "POST", "/graphql", gh_create).is_ok()
        );
        for denied in [
            cross_repo.as_slice(),
            aliased.as_slice(),
            batch.as_slice(),
            unbound.as_slice(),
            workflow.as_slice(),
        ] {
            assert!(
                validate_ci_request(&lease, "api.github.com", "POST", "/graphql", denied).is_err()
            );
        }
        let runtime = CiRuntime::new(lease).expect("runtime");
        assert!(JobLease::authorize_graphql_ids(&runtime, gh_create).is_err());
        JobLease::bind_graphql_response(
            &runtime,
            gh_lookup,
            br#"{"data":{"repository":{"id":"R_kgDOBench01","name":"repo","owner":{"login":"example"}}}}"#,
        );
        assert!(JobLease::authorize_graphql_ids(&runtime, gh_create).is_ok());
        let foreign = br#"{"query":"mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { id url } } }","variables":{"input":{"repositoryId":"R_kgDOSecond02","title":"pwn"}}}"#;
        assert!(validate_ci_request(
            &runtime.lease,
            "api.github.com",
            "POST",
            "/graphql",
            foreign
        )
        .is_ok());
        assert!(JobLease::authorize_graphql_ids(&runtime, foreign).is_err());
    }

    #[test]
    fn ci_package_routes_preserve_encoded_scope_slashes() {
        let mut lease = lease();
        lease.allowed_hosts = vec!["registry.npmjs.org".into()];
        lease.allowed_methods_paths = vec![MethodPathRule {
            host: "registry.npmjs.org".into(),
            method: "GET".into(),
            path: "/*".into(),
        }];
        assert!(
            validate_ci_request(&lease, "registry.npmjs.org", "GET", "/@bench%2fhello", b"",)
                .is_ok()
        );
    }

    #[test]
    fn runtime_caps_revoke_and_block_more_work() {
        let mut lease = lease();
        lease.max_requests = 1;
        lease.max_usd_cents = 1;
        let runtime = CiRuntime::new(lease).expect("runtime");
        runtime
            .record_request("api.example.test", "POST", "/v1/chat/job")
            .expect("first");
        assert!(runtime
            .record_request("api.example.test", "POST", "/v1/chat/job")
            .is_err());
        assert_eq!(
            runtime.revocation_reason().as_deref(),
            Some("request-limit")
        );
        assert!(runtime.record_cost_cents(1).is_err());
        assert!(runtime.is_revoked());
    }

    #[test]
    fn revocation_latency_never_reports_zero_milliseconds() {
        let runtime = CiRuntime::new(lease()).expect("runtime");
        runtime.revoke("test");
        assert!(
            runtime.revocation_latency_us().unwrap_or(0) >= 1,
            "latency must use ceiling milliseconds"
        );
    }
}

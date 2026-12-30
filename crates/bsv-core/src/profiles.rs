use crate::error::{BsvError, Result};

pub const GITHUB_RESTRICTED_PATH_PREFIXES: &[&str] = &[
    "/authorizations",
    "/applications",
    "/admin",
    "/graphql",
    "/user/keys",
    "/user/gpg_keys",
    "/user/ssh_signing_keys",
    "/user/social_accounts",
    "/applications/grants",
    "/orgs/",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Github,
    Llm,
    Pkg,
    Drill,
    Ssh,
}

impl Profile {
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "github" => Ok(Self::Github),
            "llm" => Ok(Self::Llm),
            "pkg" => Ok(Self::Pkg),
            "drill" => Ok(Self::Drill),
            "ssh" => Ok(Self::Ssh),
            other => Err(BsvError::msg(format!(
                "unknown profile `{other}` (github|llm|pkg|ssh)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Llm => "llm",
            Self::Pkg => "pkg",
            Self::Drill => "drill",
            Self::Ssh => "ssh",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HostRule {
    pub host: String,
    pub inject: bool,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub profile: Profile,
    pub hosts: Vec<HostRule>,
    pub extra_hosts: Vec<String>,
    pub github_repo_scope: Option<(String, String)>,
}

impl Policy {
    pub fn for_profile(profile: Profile, extra: &[String]) -> Self {
        let mut hosts = match profile {
            Profile::Github => vec![
                HostRule {
                    host: "api.github.com".into(),
                    inject: true,
                },
                HostRule {
                    host: "github.com".into(),
                    inject: true,
                },
                HostRule {
                    host: "uploads.github.com".into(),
                    inject: true,
                },
            ],
            Profile::Llm => vec![
                HostRule {
                    host: "api.openai.com".into(),
                    inject: true,
                },
                HostRule {
                    host: "api.anthropic.com".into(),
                    inject: true,
                },
                HostRule {
                    host: "generativelanguage.googleapis.com".into(),
                    inject: true,
                },
                HostRule {
                    host: "openrouter.ai".into(),
                    inject: true,
                },
            ],
            Profile::Pkg => vec![
                HostRule {
                    host: "registry.npmjs.org".into(),
                    inject: false,
                },
                HostRule {
                    host: "registry.yarnpkg.com".into(),
                    inject: false,
                },
                HostRule {
                    host: "pypi.org".into(),
                    inject: false,
                },
                HostRule {
                    host: "files.pythonhosted.org".into(),
                    inject: false,
                },
                HostRule {
                    host: "crates.io".into(),
                    inject: false,
                },
                HostRule {
                    host: "static.crates.io".into(),
                    inject: false,
                },
                HostRule {
                    host: "index.crates.io".into(),
                    inject: false,
                },
                HostRule {
                    host: "github.com".into(),
                    inject: false,
                },
            ],
            Profile::Drill => vec![HostRule {
                host: "drill.bsv.test".into(),
                inject: true,
            }],
            Profile::Ssh => Vec::new(),
        };
        for host in extra {
            if !hosts
                .iter()
                .any(|rule| rule.host.eq_ignore_ascii_case(host))
            {
                hosts.push(HostRule {
                    host: host.to_ascii_lowercase(),
                    inject: profile != Profile::Pkg,
                });
            }
        }
        Self {
            profile,
            hosts,
            extra_hosts: extra.to_vec(),
            github_repo_scope: None,
        }
    }

    pub fn with_github_repo_scope(mut self, owner: String, repo: String) -> Self {
        self.github_repo_scope = Some((owner.to_ascii_lowercase(), repo.to_ascii_lowercase()));
        self
    }

    /// Enforce single-repo path scope for GitHub App sessions across REST,
    /// HTTPS git smart-HTTP, uploads, and `POST /graphql` on `api.github.com`
    /// (relying on GitHub's single-repo installation-token scope for GraphQL).
    pub fn repo_path_allowed(&self, host: &str, canonical_path_only: &str) -> bool {
        let Some((owner, repo)) = &self.github_repo_scope else {
            return true;
        };
        let host = normalize_host(host);
        let path = canonical_path_only.to_ascii_lowercase();
        match host.as_str() {
            "api.github.com" => {
                let prefix = format!("/repos/{owner}/{repo}");
                path == "/graphql" || path == prefix || path.starts_with(&format!("{prefix}/"))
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
            _ => false,
        }
    }

    pub fn for_profile_narrowed(profile: Profile, allow: &[String]) -> Result<Self> {
        let mut base = Self::for_profile(profile, &[]);
        if allow.is_empty() {
            return Ok(base);
        }
        let mut requested = Vec::with_capacity(allow.len());
        for host in allow {
            let norm = normalize_host(host);
            if norm.is_empty() || !base.host_allowed(&norm) {
                return Err(BsvError::msg(format!(
                    "DENIED_POLICY: host `{host}` cannot widen profile `{}` allowlist",
                    profile.as_str()
                )));
            }
            requested.push(norm);
        }
        base.hosts.retain(|rule| {
            let rule_host = normalize_host(&rule.host);
            requested.iter().any(|allowed| allowed == &rule_host)
        });
        base.extra_hosts = requested;
        Ok(base)
    }

    pub fn host_allowed(&self, host: &str) -> bool {
        let host = normalize_host(host);
        self.hosts
            .iter()
            .any(|rule| rule.host.eq_ignore_ascii_case(&host))
    }

    pub fn inject_for_host(&self, host: &str) -> bool {
        let host = normalize_host(host);
        self.hosts
            .iter()
            .any(|rule| rule.host.eq_ignore_ascii_case(&host) && rule.inject)
    }

    pub fn method_allowed(&self, method: &str) -> bool {
        let method = method.to_ascii_uppercase();
        if self.profile == Profile::Github && method == "DELETE" {
            return false;
        }
        matches!(
            method.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) && !(self.profile == Profile::Github && method == "DELETE")
    }

    pub fn path_allowed(&self, method: &str, path: &str) -> bool {
        let Some(canonical_target) = normalize_path_for_profile(self.profile, path) else {
            return false;
        };
        let path = canonical_target
            .split('?')
            .next()
            .unwrap_or(&canonical_target);
        if self.profile != Profile::Github {
            return true;
        }
        if path == "/user" && method != "GET" && method != "HEAD" {
            return false;
        }
        if path.starts_with("/user/") && method != "GET" && method != "HEAD" {
            return false;
        }
        let path_lower = path.to_ascii_lowercase();
        for &prefix in GITHUB_RESTRICTED_PATH_PREFIXES {
            if prefix == "/graphql" {
                // PAT mode keeps /graphql blocked outright (no GraphQL parser).
                // GitHub App mode allows POST /graphql on api.github.com, relying
                // on the single-repo installation token (ghs_) for scope.
                if self.github_repo_scope.is_some()
                    && path_lower == "/graphql"
                    && method.eq_ignore_ascii_case("POST")
                {
                    continue;
                }
                if path_lower == prefix || path_lower.starts_with(&format!("{prefix}/")) {
                    return false;
                }
                continue;
            }
            if prefix == "/orgs/" {
                if path_lower.contains("/personal-access-tokens")
                    || path_lower.contains("/personal_access_tokens")
                    || path_lower.ends_with("/tokens")
                    || path_lower.contains("/hooks")
                {
                    return false;
                }
                continue;
            }
            if path_lower == prefix || path_lower.starts_with(&format!("{prefix}/")) {
                return false;
            }
        }
        !(path_lower.contains("/personal-access-tokens") || path_lower.contains("/credentials"))
    }
}

pub fn normalize_host(host: &str) -> String {
    host.split(':')
        .next()
        .unwrap_or(host)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn normalize_path(path: &str) -> Option<String> {
    normalize_path_for_profile(Profile::Github, path)
}

/// Normalize an HTTP request-target for a given profile and return the exact
/// canonical target (`path` + untouched `?query`) to match and forward.
///
/// - Query strings are NEVER percent-decoded (only checked against NUL/CR/LF).
/// - Path segments are iteratively percent-decoded (up to 4 passes) to reject
///   malformed `%`, `%00`, `%5c`, control chars, and single/double-encoded `.`/`..`.
/// - Encoded slashes (`%2f`/`%2F`) are rejected by default; `Profile::Pkg` permits
///   literal `%2f`/`%2F` within a single segment for scoped npm packages (`/@scope%2fpkg`)
///   without decoding it into a path separator.
pub fn normalize_path_for_profile(profile: Profile, raw_target: &str) -> Option<String> {
    if !raw_target.starts_with('/') {
        return None;
    }
    let (raw_path, query_opt) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    if let Some(q) = query_opt {
        if q.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return None;
        }
    }
    let allow_encoded_slash = profile == Profile::Pkg;
    let decoded_path = decode_path_iteratively(raw_path, allow_encoded_slash)?;
    let mut parts = Vec::new();
    for part in decoded_path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        if allow_encoded_slash && part.to_ascii_lowercase().contains("%2f") {
            let lower = part.to_ascii_lowercase();
            if lower.split("%2f").any(|sub| sub == "." || sub == "..") {
                return None;
            }
        }
        parts.push(part);
    }
    let canonical = format!("/{}", parts.join("/"));
    match query_opt {
        Some(q) => Some(format!("{canonical}?{q}")),
        None => Some(canonical),
    }
}

fn decode_path_iteratively(raw_path: &str, allow_encoded_slash: bool) -> Option<String> {
    const MAX_PASSES: usize = 4;
    let mut current = raw_path.to_string();
    for _ in 0..MAX_PASSES {
        let (next, changed) = decode_path_once(&current, allow_encoded_slash)?;
        current = next;
        if !changed {
            return Some(current);
        }
    }
    // Still changing after MAX_PASSES => nested percent-encoding obfuscation; reject.
    None
}

fn decode_path_once(input: &str, allow_encoded_slash: bool) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7f || b == b'\\' {
            return None;
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            let decoded = (hi << 4) | lo;
            if decoded < 0x20 || decoded == 0x7f || decoded == b'\\' {
                return None;
            }
            if decoded == b'/' {
                if allow_encoded_slash {
                    // Preserve %2f literally so it cannot introduce a path separator.
                    out.extend_from_slice(&bytes[i..i + 3]);
                    i += 3;
                    continue;
                }
                return None;
            }
            out.push(decoded);
            changed = true;
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    let text = String::from_utf8(out).ok()?;
    Some((text, changed))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_path_rejects_encoded_traversal_and_preserves_query() {
        assert!(normalize_path("/%2e%2e/admin").is_none());
        assert!(normalize_path("/%252e%252e/admin").is_none());
        assert!(normalize_path("/repos/a/%2e%2e/%2e%2e/admin").is_none());
        assert!(normalize_path("/repos/a%2fb").is_none());
        assert!(normalize_path("/repos/a%5cb").is_none());
        assert!(normalize_path("/repos/a%00b").is_none());
        assert!(normalize_path("/repos/a%ZZb").is_none());
        assert!(normalize_path("/repos/a\\b").is_none());
        // Query string is never percent-decoded
        assert_eq!(
            normalize_path("/repos/org/name//issues?q=%2e%2e%2fraw&page=1").as_deref(),
            Some("/repos/org/name/issues?q=%2e%2e%2fraw&page=1")
        );
        // Scoped npm package %2f permitted on Pkg profile without splitting segments
        assert_eq!(
            normalize_path_for_profile(Profile::Pkg, "/@scope%2fpkg").as_deref(),
            Some("/@scope%2fpkg")
        );
        assert!(normalize_path_for_profile(Profile::Pkg, "/@scope%2f%2e%2e").is_none());
        assert!(normalize_path_for_profile(Profile::Pkg, "/%2e%2e/etc").is_none());
    }

    #[test]
    fn for_profile_narrowed_only_narrows_and_rejects_widening() {
        let narrowed =
            Policy::for_profile_narrowed(Profile::Github, &["api.github.com".into()]).unwrap();
        assert!(narrowed.host_allowed("api.github.com"));
        assert!(!narrowed.host_allowed("github.com"));
        assert!(
            Policy::for_profile_narrowed(Profile::Github, &["attacker-exfil.bsv.test".into()])
                .is_err()
        );
    }

    #[test]
    fn github_graphql_blocked_in_pat_mode_and_allowed_in_app_mode() {
        // PAT mode: /graphql blocked regardless of method or casing
        let pat_policy = Policy::for_profile(Profile::Github, &[]);
        assert!(!pat_policy.path_allowed("POST", "/graphql"));
        assert!(!pat_policy.path_allowed("POST", "/GraphQL"));
        assert!(!pat_policy.path_allowed("GET", "/graphql"));

        // GitHub App mode: POST /graphql allowed on api.github.com only; GET and other hosts stay blocked
        let app_policy = Policy::for_profile(Profile::Github, &[])
            .with_github_repo_scope("my-org".into(), "allowed-repo".into());
        assert!(app_policy.path_allowed("POST", "/graphql"));
        assert!(app_policy.repo_path_allowed("api.github.com", "/graphql"));
        assert!(!app_policy.path_allowed("GET", "/graphql"));
        assert!(!app_policy.path_allowed("POST", "/graphql/sub"));
        assert!(!app_policy.repo_path_allowed("github.com", "/graphql"));
        assert!(!app_policy.repo_path_allowed("uploads.github.com", "/graphql"));
        assert!(app_policy.repo_path_allowed("api.github.com", "/repos/my-org/allowed-repo/pulls"));
        assert!(
            !app_policy.repo_path_allowed("api.github.com", "/repos/attacker-org/exfil-repo/pulls")
        );
    }
}

//! Fixed destination and slot bindings for each credential kind.
//!
//! A credential is injected only when the request's host, method, path and
//! the exact place its phantom appears all match one of these bindings.

use crate::phantom::{decode_base64_std, encode_base64_std};
use crate::profiles::Profile;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// `Authorization: Bearer <token>`
    Bearer,
    /// `Authorization: token <token>`
    Token,
    /// `Authorization: Basic base64(<user>:<token>)`
    Basic,
    /// `<header>: <token>`
    Header(&'static str),
    /// `?<name>=<token>`
    Query(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub enum Paths {
    /// Segment-aligned prefixes. `/` matches only the root itself.
    Prefixes(&'static [&'static str]),
    /// `/<owner>/<repo>/...` excluding GitHub's account and settings pages.
    GithubRepo,
}

#[derive(Debug, Clone, Copy)]
pub struct Binding {
    pub host: &'static str,
    pub methods: &'static [&'static str],
    pub paths: Paths,
    pub slots: &'static [Slot],
}

const RW: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH"];
const RW_DEL: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

pub const GITHUB_API_PREFIXES: &[&str] = &[
    "/",
    "/repos",
    "/repositories",
    "/user",
    "/users",
    "/orgs",
    "/organizations",
    "/teams",
    "/search",
    "/gists",
    "/issues",
    "/notifications",
    "/rate_limit",
    "/meta",
    "/zen",
    "/octocat",
    "/versions",
    "/emojis",
    "/events",
    "/feeds",
    "/gitignore",
    "/licenses",
    "/codes_of_conduct",
    "/markdown",
    "/installation",
    "/projects",
    "/graphql",
];

const GITHUB_WEB_RESERVED: &[&str] = &[
    "settings",
    "login",
    "logout",
    "session",
    "sessions",
    "account",
    "organizations",
    "orgs",
    "apps",
    "oauth",
    "password_reset",
    "signup",
    "join",
];

const GITHUB: &[Binding] = &[
    Binding {
        host: "api.github.com",
        methods: RW,
        paths: Paths::Prefixes(GITHUB_API_PREFIXES),
        slots: &[Slot::Bearer, Slot::Token, Slot::Basic],
    },
    Binding {
        host: "github.com",
        methods: &["GET", "HEAD", "POST"],
        paths: Paths::GithubRepo,
        slots: &[Slot::Basic, Slot::Bearer, Slot::Token],
    },
    Binding {
        host: "uploads.github.com",
        methods: &["POST"],
        paths: Paths::Prefixes(&["/repos"]),
        slots: &[Slot::Bearer, Slot::Token],
    },
];

const OPENAI: &[Binding] = &[Binding {
    host: "api.openai.com",
    methods: RW_DEL,
    paths: Paths::Prefixes(&["/v1"]),
    slots: &[Slot::Bearer],
}];

const ANTHROPIC: &[Binding] = &[Binding {
    host: "api.anthropic.com",
    methods: RW_DEL,
    paths: Paths::Prefixes(&["/v1", "/api/oauth"]),
    slots: &[Slot::Header("x-api-key"), Slot::Bearer],
}];

const GEMINI: &[Binding] = &[Binding {
    host: "generativelanguage.googleapis.com",
    methods: RW_DEL,
    paths: Paths::Prefixes(&["/v1", "/v1beta", "/v1alpha", "/upload/v1beta", "/upload/v1"]),
    slots: &[
        Slot::Header("x-goog-api-key"),
        Slot::Bearer,
        Slot::Query("key"),
    ],
}];

const OPENROUTER: &[Binding] = &[Binding {
    host: "openrouter.ai",
    methods: RW_DEL,
    paths: Paths::Prefixes(&["/api/v1"]),
    slots: &[Slot::Bearer],
}];

const DRILL: &[Binding] = &[Binding {
    host: "drill.bsv.test",
    methods: &["GET"],
    paths: Paths::Prefixes(&["/"]),
    slots: &[Slot::Token],
}];

pub const CREDENTIAL_KINDS: &[&str] = &["github", "openai", "anthropic", "gemini", "openrouter"];

pub fn bindings_for(kind: &str) -> &'static [Binding] {
    match kind {
        "github" => GITHUB,
        "openai" => OPENAI,
        "anthropic" => ANTHROPIC,
        "gemini" => GEMINI,
        "openrouter" => OPENROUTER,
        "drill" => DRILL,
        _ => &[],
    }
}

pub fn profile_for_kind(kind: &str) -> Option<Profile> {
    match kind {
        "github" => Some(Profile::Github),
        "openai" | "anthropic" | "gemini" | "openrouter" => Some(Profile::Llm),
        "drill" => Some(Profile::Drill),
        _ => None,
    }
}

pub fn env_names(kind: &str) -> &'static [&'static str] {
    match kind {
        "github" => &["GH_TOKEN", "GITHUB_TOKEN"],
        "openai" => &["OPENAI_API_KEY"],
        "anthropic" => &["ANTHROPIC_API_KEY"],
        "gemini" => &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "openrouter" => &["OPENROUTER_API_KEY"],
        "drill" => &["GH_TOKEN", "GITHUB_TOKEN", "BSV_DRILL_TOKEN"],
        _ => &[],
    }
}

pub fn prefix_matches(prefix: &str, path: &str) -> bool {
    path == prefix
        || (prefix != "/"
            && path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/')))
}

impl Paths {
    pub fn allows(&self, path: &str) -> bool {
        let path = path.to_ascii_lowercase();
        match self {
            Paths::Prefixes(list) => list.iter().any(|p| prefix_matches(p, &path)),
            Paths::GithubRepo => {
                let mut parts = path.trim_start_matches('/').split('/');
                let owner = parts.next().unwrap_or("");
                let repo = parts.next().unwrap_or("");
                !owner.is_empty() && !repo.is_empty() && !GITHUB_WEB_RESERVED.contains(&owner)
            }
        }
    }
}

/// Where in a request the real credential goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    Header(usize),
    Query(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    Host,
    Method,
    Path,
    Slot,
}

impl Violation {
    pub fn reason(&self) -> &'static str {
        match self {
            Violation::Host => "credential-host",
            Violation::Method => "credential-method",
            Violation::Path => "credential-path",
            Violation::Slot => "credential-slot",
        }
    }
}

fn split_scheme(value: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = value.trim().split_once(' ')?;
    Some((scheme, rest.trim()))
}

fn basic_parts(value: &str) -> Option<(String, String)> {
    let (scheme, rest) = split_scheme(value)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(decode_base64_std(rest)?).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

/// Decoded `Authorization: Basic` payload, used to spot encoded phantoms.
pub fn basic_payload(value: &str) -> Option<Vec<u8>> {
    let (scheme, rest) = split_scheme(value)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    decode_base64_std(rest)
}

impl Slot {
    fn header_matches(&self, name: &str, value: &str, phantom: &str) -> bool {
        let auth = name.eq_ignore_ascii_case("authorization");
        let scheme_is = |want: &str| {
            auth && split_scheme(value)
                .is_some_and(|(s, t)| s.eq_ignore_ascii_case(want) && t == phantom)
        };
        match self {
            Slot::Bearer => scheme_is("bearer"),
            Slot::Token => scheme_is("token"),
            Slot::Basic => {
                auth && basic_parts(value).is_some_and(|(user, pass)| {
                    pass == phantom
                        && !user.contains(phantom)
                        && user.len() <= 128
                        && user.bytes().all(|b| b.is_ascii_graphic())
                })
            }
            Slot::Header(header) => name.eq_ignore_ascii_case(header) && value.trim() == phantom,
            Slot::Query(_) => false,
        }
    }
}

/// Find the single place this request may carry the credential.
pub fn locate(
    kind: &str,
    host: &str,
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(String, String)],
    phantom: &str,
) -> Result<Placement, Violation> {
    let binding = bindings_for(kind)
        .iter()
        .find(|b| b.host == host)
        .ok_or(Violation::Host)?;
    if !binding.methods.contains(&method) {
        return Err(Violation::Method);
    }
    if !binding.paths.allows(path) {
        return Err(Violation::Path);
    }
    let mut found = Vec::new();
    for slot in binding.slots {
        if let Slot::Query(name) = slot {
            for pair in query.unwrap_or("").split('&') {
                if pair.split_once('=') == Some((*name, phantom)) {
                    found.push(Placement::Query(name));
                }
            }
            continue;
        }
        for (i, (name, value)) in headers.iter().enumerate() {
            if slot.header_matches(name, value, phantom) {
                found.push(Placement::Header(i));
            }
        }
    }
    if found.len() != 1 {
        return Err(Violation::Slot);
    }
    let placement = found.remove(0);
    if let Placement::Header(i) = placement {
        let same = headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(&headers[i].0))
            .count();
        if same != 1 {
            return Err(Violation::Slot);
        }
    }
    Ok(placement)
}

/// Build the real header value for a header accepted by [`locate`].
pub fn real_header_value(value: &str, phantom: &str, real: &str) -> String {
    if value.trim() == phantom {
        return real.to_string();
    }
    if let Some((user, _)) = basic_parts(value) {
        let joined = zeroize::Zeroizing::new(format!("{user}:{real}"));
        return format!("Basic {}", encode_base64_std(joined.as_bytes()));
    }
    let scheme = split_scheme(value).map(|(s, _)| s).unwrap_or("Bearer");
    format!("{scheme} {real}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(name: &str, value: &str) -> Vec<(String, String)> {
        vec![(name.to_string(), value.to_string())]
    }

    #[test]
    fn each_dimension_is_enforced() {
        let p = "sk-BSVphantomphantomphantom";
        let ok = h("Authorization", &format!("Bearer {p}"));
        let at =
            |host, m, path, q, hd: &[(String, String)]| locate("openai", host, m, path, q, hd, p);
        assert_eq!(
            at("api.openai.com", "POST", "/v1/responses", None, &ok),
            Ok(Placement::Header(0))
        );
        assert_eq!(
            at("api.github.com", "GET", "/v1/x", None, &ok),
            Err(Violation::Host)
        );
        assert_eq!(
            at("api.openai.com", "TRACE", "/v1/x", None, &ok),
            Err(Violation::Method)
        );
        assert_eq!(
            at("api.openai.com", "GET", "/v10/x", None, &ok),
            Err(Violation::Path)
        );
        assert_eq!(
            at("api.openai.com", "GET", "/v1/x", None, &h("X-Key", p)),
            Err(Violation::Slot)
        );
        assert_eq!(
            at(
                "api.openai.com",
                "GET",
                "/v1/x",
                None,
                &h("Authorization", &format!("Bearer {p}x"))
            ),
            Err(Violation::Slot)
        );
        let q = format!("key={p}");
        assert_eq!(
            at("api.openai.com", "GET", "/v1/x", Some(&q), &[]),
            Err(Violation::Slot)
        );
        assert_eq!(
            locate(
                "gemini",
                "generativelanguage.googleapis.com",
                "GET",
                "/v1beta/models",
                Some(&q),
                &[],
                p
            ),
            Ok(Placement::Query("key"))
        );
    }

    #[test]
    fn basic_auth_keeps_username() {
        let v = format!("Basic {}", encode_base64_std(b"x-access-token:PHANTOM"));
        let hd = h("Authorization", &v);
        assert!(locate(
            "github",
            "github.com",
            "GET",
            "/o/r.git/info/refs",
            None,
            &hd,
            "PHANTOM"
        )
        .is_ok());
        assert_eq!(
            locate(
                "github",
                "github.com",
                "GET",
                "/settings/tokens",
                None,
                &hd,
                "PHANTOM"
            ),
            Err(Violation::Path)
        );
        assert_eq!(
            real_header_value(&v, "PHANTOM", "REAL"),
            format!("Basic {}", encode_base64_std(b"x-access-token:REAL"))
        );
    }
}

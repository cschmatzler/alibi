//! Shared OAuth redirect URI syntax and loopback host checks.

use ::url::{Position, Url};

pub const INSECURE_REDIRECT_URI: &str =
    "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)";

pub fn syntax_issue(uri: &str) -> Option<&'static str> {
    let Ok(url) = Url::parse(uri) else {
        return Some("Invalid URL");
    };
    if super::url::is_dangerous_scheme(url.scheme()) {
        return Some("URL cannot use javascript:, data:, or vbscript: scheme");
    }
    if uri.contains('#') {
        return Some("Redirect URI must not contain a fragment component");
    }
    None
}

pub fn loopback_host(url: &Url) -> bool {
    url.host_str().is_some_and(super::host::is_loopback_host)
}

/// Apply the standard redirect URI syntax and HTTP transport checks.
#[must_use]
pub fn safe_uri_issues(uri: &str) -> Vec<&'static str> {
    let mut issues = syntax_issue(uri).into_iter().collect::<Vec<_>>();
    if Url::parse(uri).is_ok_and(|url| url.scheme() == "http" && !loopback_host(&url)) {
        issues.push(INSECURE_REDIRECT_URI);
    }
    issues
}

/// Match the authority-free, reverse-domain private-use form from RFC 8252.
#[must_use]
pub fn is_reverse_domain_private_use_redirect_uri(url: &Url) -> bool {
    let scheme_specific_part = url[Position::AfterScheme..]
        .strip_prefix(':')
        .unwrap_or_default();
    if url.host().is_some()
        || !scheme_specific_part.starts_with('/')
        || scheme_specific_part.starts_with("//")
    {
        return false;
    }
    let scheme = url.scheme();
    scheme.contains('.')
        && scheme.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Match a reverse-domain URI or a non-reserved custom scheme with a host and path.
#[must_use]
pub fn is_native_private_use_redirect_uri(url: &Url) -> bool {
    is_reverse_domain_private_use_redirect_uri(url)
        || (!matches!(
            url.scheme(),
            "http"
                | "https"
                | "ws"
                | "wss"
                | "file"
                | "ftp"
                | "mailto"
                | "blob"
                | "about"
                | "view-source"
        ) && !super::url::is_dangerous_scheme(url.scheme())
            && url.host_str().is_some_and(|host| !host.is_empty())
            && url.path().starts_with('/'))
}

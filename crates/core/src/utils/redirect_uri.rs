//! Shared OAuth redirect URI syntax and loopback host checks.

pub const INSECURE_REDIRECT_URI: &str =
    "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)";

pub fn syntax_issue(uri: &str) -> Option<&'static str> {
    let Ok(url) = url::Url::parse(uri) else {
        return Some("Invalid URL");
    };
    if ["javascript", "data", "vbscript"].contains(&url.scheme()) {
        return Some("URL cannot use javascript:, data:, or vbscript: scheme");
    }
    if uri.contains('#') {
        return Some("Redirect URI must not contain a fragment component");
    }
    None
}

pub fn loopback_host(url: &url::Url) -> bool {
    url.host_str().is_some_and(super::host::is_loopback_host)
}

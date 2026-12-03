use super::AuthConfig;
use crate::utils::wildcard;
use crate::{AuthError, AuthRequest, AuthResult};
use async_trait::async_trait;
use regex::Regex;
use std::{collections::HashMap, sync::LazyLock};

/// Protocol used when resolving a dynamic base URL. `None` on the config
/// infers the request scheme, while trusting HTTPS (and HTTP loopback) origins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseUrlProtocol {
    Http,
    Https,
    Auto,
}

/// Better Auth 1.7.6 dynamic `baseURL` policy. Hosts include ports; `*` and `?`
/// patterns are supported. A fallback is used when the source host is absent
/// or outside the allowlist, and never makes that source host trusted.
#[derive(Clone, Debug)]
pub struct DynamicBaseUrl {
    pub allowed_hosts: Vec<String>,
    pub protocol: Option<BaseUrlProtocol>,
    pub fallback: Option<String>,
}

/// Async application policy evaluated with the original transport request.
/// Return additional trusted patterns; these never replace the configured
/// base-origin policy. Errors abort dispatch before authentication side effects.
#[async_trait]
pub trait TrustedOriginsResolver: Send + Sync {
    /// Resolve origins when no request exists, including at initialization and
    /// when a direct call uses the dynamic base URL fallback without a source.
    async fn resolve_initial(&self) -> AuthResult<Vec<String>> {
        Ok(Vec::new())
    }

    async fn resolve(&self, request: &AuthRequest) -> AuthResult<Vec<String>>;
}

/// Request-dependent account-linking trust policy. Initialization passes `None`;
/// HTTP dispatch passes the original request before hooks and authority checks.
/// This selects trusted provider IDs, not provider factories or credentials.
/// Initialization failures propagate from the builder. Request failures abort
/// before routing as an empty HTTP 500, including explicit API errors thrown
/// at this stage; the private cause is discarded rather than logged.
#[async_trait]
pub trait TrustedProvidersResolver: Send + Sync {
    async fn resolve(&self, request: Option<&AuthRequest>) -> AuthResult<Vec<String>>;
}

impl std::fmt::Debug for dyn TrustedProvidersResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrustedProvidersResolver")
    }
}

impl DynamicBaseUrl {
    /// Origin patterns contributed by the allowed hosts and fallback URL.
    #[must_use]
    pub fn trusted_origins(&self) -> Vec<String> {
        let mut origins = Vec::new();
        for host in &self.allowed_hosts {
            if host.contains("://") {
                origins.push(host.clone());
                continue;
            }
            if self.protocol != Some(BaseUrlProtocol::Http) {
                origins.push(format!("https://{host}"));
            }
            if matches!(
                self.protocol,
                Some(BaseUrlProtocol::Http | BaseUrlProtocol::Auto)
            ) || crate::utils::host::is_loopback_host(host)
            {
                origins.push(format!("http://{host}"));
            }
        }
        if let Some(fallback) = &self.fallback
            && let Ok(url) = url::Url::parse(fallback)
        {
            origins.push(url.origin().ascii_serialization());
        }
        origins
    }

    fn resolve_source(
        &self,
        request: Option<&AuthRequest>,
        trust_proxy: bool,
    ) -> AuthResult<String> {
        let host = request
            .and_then(|request| request_base_host(request, trust_proxy))
            .filter(|value| !value.is_empty());
        if let Some(request) = request
            && let Some(host) = host.as_deref().filter(|host| {
                self.allowed_hosts
                    .iter()
                    .any(|pattern| matches_base_host_pattern(host, pattern))
            })
        {
            let protocol = request_base_protocol(request, self.protocol, trust_proxy);
            return Ok(format!("{protocol}://{host}"));
        }
        if let Some(fallback) = self
            .fallback
            .as_ref()
            .filter(|fallback| !fallback.is_empty())
        {
            return Ok(fallback.clone());
        }
        Err(AuthError::config(host.map_or_else(
            || "Could not determine host from request headers. Please provide a fallback URL in your baseURL config.".into(),
            |host| format!("Host \"{host}\" is not in the allowed hosts list. Allowed hosts: {}. Add this host to your allowedHosts config or provide a fallback URL.", self.allowed_hosts.join(", ")),
        )))
    }

    /// Resolve the complete auth URL using the allowed hosts and fallback policy.
    ///
    /// # Errors
    /// Fails when no permitted host or fallback exists, or when the selected URL is invalid.
    pub fn resolve_base_url(
        &self,
        request: &AuthRequest,
        path: &str,
        trust_proxy: bool,
    ) -> AuthResult<String> {
        base_url_with_path(&self.resolve_source(Some(request), trust_proxy)?, path)
    }
}

enum RequestSource<'a> {
    Request(&'a AuthRequest),
    Headers(AuthRequest),
    Absent,
}

impl RequestSource<'_> {
    const fn request(&self) -> Option<&AuthRequest> {
        match self {
            Self::Request(request) => Some(request),
            Self::Headers(request) => Some(request),
            Self::Absent => None,
        }
    }
}

impl AuthConfig {
    pub(crate) fn infer_request_origin(&self, request: &AuthRequest) -> Option<String> {
        if self.advanced.trust_forwarded_host
            && let Some(base) = forwarded_base_url(request)
        {
            return super::extract_origin(&base);
        }
        request
            .url()
            .and_then(|url| super::extract_origin(url.as_str()))
    }

    #[must_use]
    pub fn dynamic_base_url(mut self, config: DynamicBaseUrl) -> Self {
        self.dynamic_base_url = Some(config);
        self
    }

    #[must_use]
    pub fn trusted_origins_resolver(
        mut self,
        resolver: impl TrustedOriginsResolver + 'static,
    ) -> Self {
        self.trusted_origins_resolver = Some(std::sync::Arc::new(resolver));
        self
    }

    /// Replace static account-linking trust with an async application policy.
    #[must_use]
    pub fn trusted_providers_resolver(
        mut self,
        resolver: impl TrustedProvidersResolver + 'static,
    ) -> Self {
        self.account.account_linking.trusted_providers_resolver =
            Some(std::sync::Arc::new(resolver));
        self
    }

    /// Resolve the URL and origin policy without mutating the shared instance.
    ///
    /// # Errors
    /// Fails when no permitted host or fallback exists, the fallback is invalid,
    /// or an application trust resolver fails.
    pub async fn resolve_request(&self, request: &AuthRequest) -> AuthResult<Self> {
        self.resolve_request_source(RequestSource::Request(request))
            .await
    }

    /// Resolve the dynamic URL and trust policy for a direct endpoint call.
    /// Only logical headers that carry a host participate in URL resolution.
    /// Trust callbacks receive the physical request or a GET to the resolved
    /// URL with the supplied headers. With no source they receive no request.
    ///
    /// # Errors
    /// Fails when a dynamic URL or an application trust policy fails to resolve.
    #[doc(hidden)]
    pub async fn resolve_direct_request(
        &self,
        request: Option<&AuthRequest>,
        headers: Option<&HashMap<String, String>>,
    ) -> AuthResult<Self> {
        let source = if let Some(request) = request {
            RequestSource::Request(request)
        } else if let Some(headers) = headers.filter(|headers| {
            headers.contains_key("host") || headers.contains_key("x-forwarded-host")
        }) {
            let mut request = AuthRequest::new(crate::HttpMethod::Get, &self.base_path);
            request.headers = headers.clone();
            RequestSource::Headers(request)
        } else {
            if self
                .dynamic_base_url
                .as_ref()
                .is_some_and(|dynamic| dynamic.fallback.as_ref().is_none_or(String::is_empty))
            {
                return Err(AuthError::config(
                    "Dynamic baseURL could not be resolved for this direct auth.api call. Pass `headers: request.headers` (or `request`) to the call, or add `fallback` to your baseURL config.",
                ));
            }
            RequestSource::Absent
        };
        self.resolve_request_source(source).await
    }

    async fn resolve_request_source(&self, mut source: RequestSource<'_>) -> AuthResult<Self> {
        let mut config = self.clone();
        if let Some(dynamic) = &self.dynamic_base_url {
            let base =
                dynamic.resolve_source(source.request(), self.advanced.trust_forwarded_host)?;
            let parsed = validate_base_url(&base)?;
            let auth_url = base_url_with_path(&base, &self.base_path)?;
            if let RequestSource::Headers(mut request) = source {
                let url = validate_base_url(&auth_url)?;
                url.path().clone_into(&mut request.path);
                source = RequestSource::Headers(request.with_url(url));
            }
            config.base_url = if parsed.path().trim_end_matches('/').is_empty() {
                base.trim_end_matches('/').to_owned()
            } else {
                parsed.path().clone_into(&mut config.base_path);
                parsed.origin().ascii_serialization()
            };
            config.set_resolved_auth_url(auth_url);
            config.session.cookie_secure =
                url::Url::parse(&config.base_url).is_ok_and(|url| url.scheme() == "https");
            if self.advanced.cross_sub_domain_cookies.is_some()
                && self.advanced.use_secure_cookies.is_none()
            {
                config.advanced.use_secure_cookies = Some(config.session.cookie_secure);
            }
            config.session.cookie_name =
                crate::utils::cookie_utils::related_cookie_name(&config, "session_token");
            config
                .trusted_origins
                .splice(..0, dynamic.trusted_origins());
        } else if config.base_url.is_empty()
            && let Some(request) = source.request()
            && let Some(base) = resolve_static_base_url(
                None,
                &config.base_path,
                Some(request),
                true,
                self.advanced.trust_forwarded_host,
            )?
        {
            config.base_url = validate_base_url(&base)?.origin().ascii_serialization();
            config.set_resolved_auth_url(base);
        }
        if let Some(resolver) = &self.trusted_origins_resolver {
            let origins = match source.request() {
                Some(request) => resolver.resolve(request).await?,
                None => resolver.resolve_initial().await?,
            };
            config
                .trusted_origins
                .extend(origins.into_iter().filter(|origin| !origin.is_empty()));
        }
        if let Some(resolver) = &self.account.account_linking.trusted_providers_resolver {
            config.account.account_linking.trusted_providers = resolver
                .resolve(source.request())
                .await
                .map_err(|_| {
                    AuthError::CallbackFailure(Box::new(AuthError::internal(
                        "Trusted provider resolution failed",
                    )))
                })?
                .into_iter()
                .filter(|provider| !provider.is_empty())
                .collect();
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dynamic_hosts_only_unescape_patterns_with_wildcards() {
        let mut request = AuthRequest::new(crate::HttpMethod::Get, "/");
        _ = request.headers.insert("host".into(), "example.com".into());
        for (pattern, expected) in [
            (r"example\.com", "https://fallback.test"),
            ("EXAMPLE.COM", "https://example.com"),
            (r"example\.*", "https://example.com"),
        ] {
            let config = AuthConfig::default().dynamic_base_url(DynamicBaseUrl {
                allowed_hosts: vec![pattern.into()],
                protocol: Some(BaseUrlProtocol::Https),
                fallback: Some("https://fallback.test".into()),
            });
            assert_eq!(
                config.resolve_request(&request).await.unwrap().base_url,
                expected,
                "{pattern}"
            );
        }
    }
}

fn header<'a>(request: &'a AuthRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.as_str()))
}

/// Get the request host used by dynamic auth URL resolution.
#[must_use]
pub fn request_base_host(request: &AuthRequest, trust_proxy: bool) -> Option<String> {
    trust_proxy
        .then(|| header(request, "x-forwarded-host"))
        .flatten()
        .filter(|host| valid_host(host))
        .or_else(|| header(request, "host").filter(|host| valid_host(host)))
        .map(str::to_owned)
        .or_else(|| {
            request
                .url()
                .map(|url| url[url::Position::BeforeHost..url::Position::AfterPort].to_owned())
        })
}

/// Determine the scheme used by dynamic auth URL resolution.
#[must_use]
pub fn request_base_protocol(
    request: &AuthRequest,
    configured: Option<BaseUrlProtocol>,
    trust_proxy: bool,
) -> &'static str {
    fn web_scheme(value: &str) -> Option<&'static str> {
        match value {
            "http" => Some("http"),
            "https" => Some("https"),
            _ => None,
        }
    }
    match configured {
        Some(BaseUrlProtocol::Http) => "http",
        Some(BaseUrlProtocol::Https) => "https",
        _ => trust_proxy
            .then(|| header(request, "x-forwarded-proto").and_then(web_scheme))
            .flatten()
            .or_else(|| request.url().and_then(|url| web_scheme(url.scheme())))
            .unwrap_or_else(|| {
                if request_base_host(request, trust_proxy)
                    .as_deref()
                    .is_some_and(loopback)
                {
                    "http"
                } else {
                    "https"
                }
            }),
    }
}

/// Check a dynamic host against a case-insensitive exact or wildcard pattern.
#[must_use]
pub fn matches_base_host_pattern(host: &str, pattern: &str) -> bool {
    if host.is_empty() || pattern.is_empty() {
        return false;
    }
    let host = normalize_host_pattern(host);
    let pattern = normalize_host_pattern(pattern);
    if pattern.contains(['*', '?']) {
        wildcard::matches(&pattern, &host)
    } else {
        pattern == host
    }
}

fn forwarded_base_url(request: &AuthRequest) -> Option<String> {
    let host = header(request, "x-forwarded-host").filter(|host| valid_host(host))?;
    let protocol = header(request, "x-forwarded-proto")
        .filter(|protocol| matches!(*protocol, "http" | "https"))?;
    let base = format!("{protocol}://{host}");
    validate_base_url(&base).ok()?;
    Some(base)
}

/// Resolve an auth URL from a static URL, the Better Auth environment, or a request.
///
/// # Errors
/// Fails when a selected static URL is invalid or a request has no URL origin.
pub fn resolve_static_base_url(
    configured: Option<&str>,
    path: &str,
    request: Option<&AuthRequest>,
    load_env: bool,
    trust_proxy: bool,
) -> AuthResult<Option<String>> {
    if let Some(base) = configured.filter(|value| !value.is_empty()) {
        return base_url_with_path(base, path).map(Some);
    }
    if load_env {
        const SOURCES: &[&str] = &[
            "BETTER_AUTH_URL",
            "NEXT_PUBLIC_BETTER_AUTH_URL",
            "PUBLIC_BETTER_AUTH_URL",
            "NUXT_PUBLIC_BETTER_AUTH_URL",
            "NUXT_PUBLIC_AUTH_URL",
            "BASE_URL",
        ];
        if let Some(base) = SOURCES.iter().find_map(|name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty() && (*name != "BASE_URL" || value != "/"))
        }) {
            return base_url_with_path(&base, path).map(Some);
        }
    }
    let Some(request) = request else {
        return Ok(None);
    };
    if trust_proxy && let Some(base) = forwarded_base_url(request) {
        return base_url_with_path(&base, path).map(Some);
    }
    let base = request
        .url()
        .filter(|url| url.origin().is_tuple())
        .map(|url| url.origin().ascii_serialization())
        .ok_or_else(|| {
            AuthError::config("Could not get origin from request. Please provide a valid base URL.")
        })?;
    base_url_with_path(&base, path).map(Some)
}

fn base_url_with_path(base: &str, path: &str) -> AuthResult<String> {
    if !validate_base_url(base)?
        .path()
        .trim_end_matches('/')
        .is_empty()
    {
        return Ok(base.to_owned());
    }
    let base = base.trim_end_matches('/');
    match path {
        "" | "/" => Ok(base.to_owned()),
        path if path.starts_with('/') => Ok(format!("{base}{path}")),
        path => Ok(format!("{base}/{path}")),
    }
}

fn validate_base_url(base: &str) -> AuthResult<url::Url> {
    let parsed = url::Url::parse(base).map_err(|_| {
        AuthError::config(format!(
            "Invalid base URL: {base}. Please provide a valid base URL."
        ))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AuthError::config(format!(
            "Invalid base URL: {base}. URL must include 'http://' or 'https://'"
        )));
    }
    Ok(parsed)
}

fn normalize_host_pattern(value: &str) -> String {
    value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .unwrap_or(value)
        .split('/')
        .next()
        .unwrap_or_default()
        .to_lowercase()
}

fn loopback(host: &str) -> bool {
    let host = normalize_host_pattern(host);
    let hostname = host
        .trim_start_matches('[')
        .split(']')
        .next()
        .unwrap_or(&host);
    let hostname = if hostname.contains("::") {
        hostname
    } else {
        hostname.split(':').next().unwrap_or(hostname)
    };
    hostname == "localhost"
        || hostname.ends_with(".localhost")
        || hostname == "::1"
        || hostname.starts_with("127.")
}

/// Source `validateProxyHeader`: DNS labels, IPv4 or bracketed IPv6 and a
/// one-to-five digit port; no whitespace, userinfo, path or delimiter tricks.
fn valid_host(host: &str) -> bool {
    static HOST: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?$")
            .ok()
    });
    !host.contains("..") && HOST.as_ref().is_some_and(|pattern| pattern.is_match(host))
}

pub(super) fn matches_origin(value: &str, pattern: &str) -> bool {
    if value.starts_with('/') {
        return false;
    }
    let parsed = url::Url::parse(value).ok();
    let has_wildcard = pattern.contains(['*', '?']);
    if has_wildcard && !pattern.contains("://") {
        return parsed.as_ref().is_some_and(|url| {
            let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
            url.host_str().is_some()
                && wildcard::matches(pattern, authority)
                && allowed_ipv4_host(pattern, authority)
        });
    }
    if parsed
        .as_ref()
        .is_none_or(|url| matches!(url.scheme(), "http" | "https"))
    {
        return parsed.is_some_and(|url| {
            if !has_wildcard {
                return url.origin().ascii_serialization() == pattern;
            }
            let url::Origin::Tuple(..) = url.origin() else {
                return false;
            };
            let origin = url.origin().ascii_serialization();
            wildcard::matches(pattern, &origin)
                && allowed_ipv4_host(
                    pattern.split_once("://").map_or(pattern, |(_, host)| host),
                    &url[url::Position::BeforeHost..url::Position::AfterPort],
                )
        });
    }
    let (Some((scheme, authority, path)), Some((pattern_scheme, pattern_authority, pattern_path))) = (
        custom_parts(value, false),
        custom_parts(pattern, has_wildcard),
    ) else {
        return false;
    };
    if scheme != pattern_scheme {
        return false;
    }
    if has_wildcard {
        return !authority.contains('@')
            && (pattern_authority.is_empty()
                || wildcard::matches(&pattern_authority, &authority)
                    && allowed_ipv4_host(&pattern_authority, &authority))
            && (pattern_path.is_empty()
                || wildcard::matches(&pattern_path, if path.is_empty() { "/" } else { &path }));
    }
    scheme == pattern_scheme
        && (pattern_authority.is_empty() || authority == pattern_authority)
        && (pattern_path.is_empty()
            || path == pattern_path
            || path.starts_with(&format!("{pattern_path}/")))
}

fn allowed_ipv4_host(pattern: &str, authority: &str) -> bool {
    let host = pattern.split(':').next().unwrap_or_default();
    let ip_pattern = host.bytes().any(|c| c.is_ascii_digit())
        && host
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'*' | b'?'));
    !ip_pattern
        || authority
            .split(':')
            .next()
            .unwrap_or_default()
            .parse::<std::net::Ipv4Addr>()
            .is_ok()
}

fn custom_parts(value: &str, wildcard_pattern: bool) -> Option<(String, String, String)> {
    if value
        .chars()
        .any(|c| matches!(c, '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}'))
    {
        return None;
    }
    let (scheme, mut rest) = value.split_once(':')?;
    if scheme.is_empty() {
        return None;
    }
    let mut authority = "";
    if let Some(after) = rest.strip_prefix("//") {
        let end = after
            .find(|c| matches!(c, '/' | '#') || !wildcard_pattern && c == '?')
            .unwrap_or(after.len());
        authority = after.get(..end)?;
        rest = after.get(end..)?;
    }
    let path = rest
        .split(|c| c == '#' || !wildcard_pattern && c == '?')
        .next()
        .unwrap_or_default();
    // decodeURIComponent leaves the entire input unchanged on invalid escapes.
    let valid_escapes = path.as_bytes().iter().enumerate().all(|(i, c)| {
        *c != b'%'
            || path
                .as_bytes()
                .get(i + 1)
                .is_some_and(u8::is_ascii_hexdigit)
                && path
                    .as_bytes()
                    .get(i + 2)
                    .is_some_and(u8::is_ascii_hexdigit)
    });
    let decoded = if valid_escapes {
        percent_encoding::percent_decode_str(path)
            .decode_utf8()
            .ok()
    } else {
        None
    };
    let mut segments = Vec::new();
    for segment in decoded.as_deref().unwrap_or(path).split('/') {
        match segment {
            ".." => {
                _ = segments.pop();
            }
            "." | "" => {}
            value => segments.push(value),
        }
    }
    let path = if segments.is_empty() {
        String::new()
    } else {
        format!("/{}", segments.join("/"))
    };
    Some((scheme.to_ascii_lowercase(), authority.to_lowercase(), path))
}

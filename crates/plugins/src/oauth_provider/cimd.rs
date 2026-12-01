//! Client ID Metadata Document validation for OAuth client discovery.
mod config;
mod fetch;
mod resolver;
mod transport;
use super::OAuthClientMetadata;
pub use config::{CimdClientEvent, CimdFetchPolicy, CimdHooks, CimdOptions};
pub use resolver::create_cimd_client_discovery;
pub use transport::DnsPinnedCimdTransport;

impl super::OAuthProviderPlugin {
    /// Add automatic discovery for Client ID Metadata Documents.
    pub fn with_cimd_client_discovery<S: alibi_core::AuthSchema>(
        mut self,
        options: CimdOptions,
    ) -> alibi_core::AuthResult<Self> {
        self.config
            .client_discoveries
            .push(create_cimd_client_discovery::<S>(options)?);
        Ok(self)
    }
}

use alibi_core::utils::{json::JsValue, redirect_uri::loopback_host};
use serde_json::Value;
use std::sync::LazyLock;
use url::Url;

/// Metadata profiles supported by the Client ID Metadata Document validator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CimdMetadataProfile {
    /// OAuth Client ID Metadata Document draft-02.
    #[default]
    Draft02,
    /// MCP's July 2026 profile, which requires a client name and redirect URIs.
    Mcp20260728,
}

#[derive(Clone, Debug, Default)]
pub struct CimdMetadataValidationOptions {
    /// Fields whose URLs must share the client ID origin.
    /// The default binds post-logout redirects. An empty list binds no fields.
    pub origin_bound_fields: Option<Vec<String>>,
    pub metadata_profile: CimdMetadataProfile,
}

#[derive(Clone, Debug)]
pub struct CimdValidatedMetadata {
    pub metadata: OAuthClientMetadata,
    pub warnings: Vec<&'static str>,
}

/// Match an HTTPS-shaped client ID before applying fetch security policy.
#[must_use]
pub fn is_cimd_client_id_url_candidate(client_id: &str) -> bool {
    Url::parse(client_id).is_ok_and(|url| url.scheme() == "https")
}

/// Validate the raw client identifier before resolving its host or fetching it.
/// The fetch transport must still resolve and pin a public address and reject redirects.
pub fn validate_client_id_url(client_id: &str) -> Result<Url, &'static str> {
    static DOT_SEGMENT: LazyLock<regex::Regex> = LazyLock::new(|| {
        #[expect(clippy::expect_used, reason = "constant CIMD dot-segment grammar")]
        regex::Regex::new(r"(?i)/(?:\.|%2e)(?:\.|%2e)?(?:/|$|#|\?)").expect("valid CIMD grammar")
    });
    if DOT_SEGMENT.is_match(client_id) {
        return Err("client_id URL MUST NOT contain dot segments");
    }
    if client_id.contains('#') {
        return Err("client_id URL MUST NOT contain a fragment");
    }
    let parsed = Url::parse(client_id).map_err(|_| "client_id is not a valid URL")?;
    if parsed.scheme() != "https" {
        return Err("client_id URL must use HTTPS");
    }
    let explicit = "https://";
    let authority_error = "client_id URL MUST use an explicit HTTPS authority form";
    if client_id.contains('\\')
        || !client_id
            .get(..explicit.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(explicit))
    {
        return Err(authority_error);
    }
    let suffix = client_id.get(explicit.len()..).ok_or(authority_error)?;
    if suffix.starts_with(['/', '?', '#']) {
        return Err(authority_error);
    }
    if suffix
        .split_once('/')
        .is_none_or(|(authority, _)| authority.contains('?'))
    {
        return Err("client_id URL MUST contain an explicit path component");
    }
    if has_credentials(&parsed) {
        return Err("client_id URL MUST NOT contain credentials");
    }
    if !crate::sso::endpoint_host::public(parsed.host_str().unwrap_or_default()) {
        return Err("client_id URL must not target a private or reserved address");
    }
    Ok(parsed)
}

const FORBIDDEN: &[&str] = &[
    "disabled",
    "client_secret",
    "client_secret_expires_at",
    "client_id_issued_at",
    "skip_consent",
    "enable_end_session",
    "require_pkce",
    "reference_id",
    "user_id",
    "resources",
    "clientSecret",
    "clientDiscoveryId",
    "skipConsent",
    "enableEndSession",
    "requirePKCE",
    "referenceId",
    "userId",
    "clientId",
    "applicationType",
    "tokenEndpointAuthMethod",
    "redirectUris",
    "postLogoutRedirectUris",
    "grantTypes",
    "responseTypes",
    "scopes",
    "expiresAt",
    "createdAt",
    "updatedAt",
    "softwareId",
    "softwareVersion",
    "softwareStatement",
    "backchannelLogoutUri",
    "backchannelLogoutSessionRequired",
    "jwksUri",
    "dpopBoundAccessTokens",
    "subjectType",
];

/// Validate a fetched JSON document. The client ID must equal the fetch URL byte for byte.
/// Unknown document members are discarded before return.
pub fn validate_cimd_metadata(
    client_id: &str,
    raw: &Value,
    options: &CimdMetadataValidationOptions,
) -> Result<CimdValidatedMetadata, String> {
    let forbidden = |field: &str| format!("metadata document MUST NOT contain \"{field}\"");
    let Some(raw) = raw.as_object() else {
        return Err(if raw.is_array() {
            "metadata document: Invalid input: expected object, received array".into()
        } else {
            "metadata document is not a JSON object".into()
        });
    };
    if let Some(field) = raw.keys().find(|field| FORBIDDEN.contains(&field.as_str())) {
        return Err(forbidden(field));
    }
    let raw = JsValue::from(Value::Object(raw.clone()));
    let parsed = super::clients::validate_document(&raw)
        .map_err(|error| first_schema_issue(&error.to_string()))?;
    let mut document: OAuthClientMetadata =
        alibi_core::utils::json::from_value(parsed.clone()).map_err(|error| error.to_string())?;
    if document.client_id != client_id {
        return Err(format!(
            "client_id \"{}\" does not match the metadata document URL",
            document.client_id
        ));
    }
    let mcp = options.metadata_profile == CimdMetadataProfile::Mcp20260728;
    if mcp && document.metadata.client_name.is_none() {
        return Err("client_name must be a non-empty string".into());
    }
    for field in [
        "backchannel_logout_uri",
        "backchannel_logout_session_required",
    ] {
        if parsed.get(field).is_some() {
            return Err(forbidden(field));
        }
    }
    let metadata = &mut document.metadata;
    let method = metadata
        .token_endpoint_auth_method
        .get_or_insert_with(|| "none".into());
    match method.as_str() {
        "none" => {}
        "private_key_jwt" if metadata.jwks.is_none() && metadata.jwks_uri.as_deref().is_none_or(str::is_empty) => {
            return Err("private_key_jwt requires either jwks or jwks_uri in the metadata document".into());
        }
        "private_key_jwt" => {}
        "client_secret_post" | "client_secret_basic" | "client_secret_jwt" => {
            return Err(format!("symmetric auth method \"{method}\" is prohibited for Client ID Metadata Document clients"));
        }
        _ => return Err("token_endpoint_auth_method must be \"none\" or \"private_key_jwt\" for Client ID Metadata Document clients".into()),
    }
    if let Some(jwks) = &metadata.jwks
        && super::clients::public_jwks_error(jwks).is_some()
    {
        return Err("jwks must contain only structurally valid public keys".into());
    }
    if let Some(uri) = metadata.jwks_uri.as_deref().filter(|uri| !uri.is_empty()) {
        let url = Url::parse(uri).map_err(|_| "jwks_uri must be a valid URL")?;
        if has_credentials(&url) {
            return Err("jwks_uri must not contain credentials".into());
        }
        if uri.contains('#') {
            return Err("jwks_uri must not contain a fragment".into());
        }
    }
    if (mcp && metadata.redirect_uris.is_none())
        || metadata.redirect_uris.as_ref().is_some_and(|uris| {
            uris.iter()
                .any(|uri| !Url::parse(uri).is_ok_and(|url| web(&url) || private_use(&url)))
        })
    {
        return Err(
            "redirect_uris must be a non-empty array of absolute HTTP(S) or private-use URIs"
                .into(),
        );
    }
    for (field, value) in [
        ("client_uri", &metadata.client_uri),
        ("logo_uri", &metadata.logo_uri),
        ("tos_uri", &metadata.tos_uri),
        ("policy_uri", &metadata.policy_uri),
    ] {
        if let Some(value) = value {
            validate_public_uri(field, value)?;
        }
    }
    let client_url = Url::parse(client_id).map_err(|_| "client_id is not a valid URL")?;
    let origin = client_url.origin().ascii_serialization();
    if let Some(fields) = &options.origin_bound_fields {
        for field in fields {
            validate_origin_bound_field(&parsed, field, &origin)?;
        }
    } else {
        validate_origin_bound_field(&parsed, "post_logout_redirect_uris", &origin)?;
    }
    let mut warnings = Vec::new();
    if client_url.path() == "/" {
        warnings.push("client_id URL path / is NOT RECOMMENDED (§3)");
    }
    if client_url.query().is_some_and(|query| !query.is_empty()) {
        warnings.push("client_id URL SHOULD NOT contain a query string (§3)");
    }
    Ok(CimdValidatedMetadata {
        metadata: document,
        warnings,
    })
}

fn first_schema_issue(message: &str) -> String {
    let message = message.split("; ").next().unwrap_or(message);
    let Some((path, issue)) = message
        .strip_prefix("[document")
        .and_then(|tail| tail.split_once("] "))
    else {
        return message.into();
    };
    format!(
        "{}: {issue}",
        path.strip_prefix('.').unwrap_or("metadata document")
    )
}

fn validate_public_uri(field: &str, value: &str) -> Result<(), String> {
    let url = Url::parse(value).map_err(|_| format!("{field} is not a valid URL"))?;
    if !web(&url) {
        return Err(format!("{field} must use HTTP(S)"));
    }
    if has_credentials(&url) {
        return Err(format!("{field} must not contain credentials"));
    }
    if !crate::sso::endpoint_host::public(url.host_str().unwrap_or_default()) {
        return Err(format!(
            "{field} must not point to a private or reserved address"
        ));
    }
    Ok(())
}

fn validate_origin_bound_field(parsed: &JsValue, field: &str, origin: &str) -> Result<(), String> {
    let Some(value) = parsed.get(field) else {
        return Ok(());
    };
    let strings = || format!("{field} must be a string or an array of strings");
    match value {
        JsValue::String(value) => {
            validate_origin_bound_uri(field, value.as_str().ok_or_else(strings)?, origin)
        }
        JsValue::Array(values) if values.iter().all(|value| value.as_str().is_some()) => {
            for value in values {
                validate_origin_bound_uri(field, value.as_str().ok_or_else(strings)?, origin)?;
            }
            Ok(())
        }
        _ => Err(strings()),
    }
}

fn validate_origin_bound_uri(field: &str, uri: &str, origin: &str) -> Result<(), String> {
    let url = Url::parse(uri).map_err(|_| format!("{field} contains an invalid URL: \"{uri}\""))?;
    let redirect = matches!(field, "redirect_uris" | "post_logout_redirect_uris");
    let native = redirect && private_use(&url);
    if !web(&url) && !native {
        return Err(format!(
            "all values for {field} must use HTTP(S) or a private-use scheme"
        ));
    }
    if native && (field == "redirect_uris" || reverse_domain_uri(&url)) {
        return Ok(());
    }
    if url.origin().ascii_serialization() == origin || redirect && web(&url) && loopback_host(&url)
    {
        return Ok(());
    }
    Err(format!(
        "{field} value \"{uri}\" must have the same origin as client_id ({origin})"
    ))
}

fn web(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
}

fn has_credentials(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some_and(|password| !password.is_empty())
}

fn reverse_domain_uri(url: &Url) -> bool {
    static REVERSE_DOMAIN: LazyLock<regex::Regex> = LazyLock::new(|| {
        #[expect(clippy::expect_used, reason = "constant RFC 8252 scheme grammar")]
        regex::Regex::new(
            r"(?i)^[a-z](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$",
        )
        .expect("valid private-use scheme grammar")
    });
    url.host().is_none()
        && url.path().starts_with('/')
        && !url
            .as_str()
            .split_once(':')
            .is_some_and(|(_, rest)| rest.starts_with("//"))
        && REVERSE_DOMAIN.is_match(url.scheme())
}

fn private_use(url: &Url) -> bool {
    reverse_domain_uri(url)
        || (!matches!(
            url.scheme(),
            "http"
                | "https"
                | "ws"
                | "wss"
                | "file"
                | "ftp"
                | "mailto"
                | "javascript"
                | "data"
                | "vbscript"
                | "blob"
                | "about"
                | "view-source"
        ) && url.host().is_some()
            && url.path().starts_with('/'))
}

//! OIDC discovery hydration for registered enterprise providers.
use super::discovery_error::api_mapping;
pub use super::discovery_error::{DiscoveryError, DiscoveryFailure};
use super::{AuthContext, AuthError, AuthResult, AuthSchema, Value, json};
use alibi_core::utils::json::{JsObject, JsString, JsValue};
use reqwest::StatusCode;
use std::{net::SocketAddr, time::Duration};

/// Default deadline for an OIDC discovery request.
pub const DEFAULT_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) const ENDPOINT_FIELDS: &[&str] = &[
    "authorizationEndpoint",
    "tokenEndpoint",
    "userInfoEndpoint",
    "jwksEndpoint",
    "discoveryEndpoint",
];
pub(super) fn validate_endpoints(input: &Value, trusted: &impl Fn(&str) -> bool) -> AuthResult<()> {
    for field in ENDPOINT_FIELDS {
        if let Some(value) = input
            .get(*field)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            _ = validate_endpoint(field, value, trusted)?;
        }
    }
    Ok(())
}

fn validate_endpoint(
    field: &str,
    value: &str,
    trusted: &impl Fn(&str) -> bool,
) -> Result<url::Url, DiscoveryError> {
    let url = absolute(field, value)?;
    let host = url.host_str().unwrap_or_default();
    if !super::endpoint_host::public(host) && !trusted(url.as_str()) {
        return Err(DiscoveryError::new(
            "discovery_private_host",
            format!(
                "The {field} URL ({url}) is not publicly routable: {host}. If this is an internal IdP, add its origin to trustedOrigins."
            ),
            json!({"endpoint":field,"url":value,"hostname":host}),
        ));
    }
    Ok(url)
}

async fn server_endpoint(
    field: &str,
    value: &str,
    is_trusted: &impl Fn(&str) -> bool,
    allow_dns_error: bool,
) -> Result<(url::Url, Vec<SocketAddr>), DiscoveryFailure> {
    let url = validate_endpoint(field, value, is_trusted)?;
    if let Some(url::Host::Domain(host)) = url.host()
        && !is_trusted(url.as_str())
    {
        let addresses =
            match tokio::net::lookup_host((host, url.port_or_known_default().unwrap_or(443))).await
            {
                Ok(addresses) => addresses.collect::<Vec<_>>(),
                Err(_) if allow_dns_error => Vec::new(),
                Err(error) => return Err(AuthError::internal(error.to_string()).into()),
            };
        if let Some(address) = addresses
            .iter()
            .map(SocketAddr::ip)
            .find(|address| !super::endpoint_host::public(&address.to_string()))
        {
            return Err(DiscoveryError::new(
                "discovery_private_host",
                format!(
                    "The {field} host \"{host}\" resolves to a non-publicly-routable address ({address}). If this is an internal IdP, add its origin to trustedOrigins."
                ),
                json!({"endpoint":field,"url":value,"hostname":host,"resolved":address.to_string()}),
            ).into());
        }
        if addresses.is_empty() && !allow_dns_error {
            return Err(AuthError::internal("OIDC endpoint did not resolve to an address").into());
        }
        return Ok((url, addresses));
    }
    Ok((url, Vec::new()))
}

pub(super) async fn outbound_client<S: AuthSchema>(
    field: &str,
    endpoint: &str,
    ctx: &AuthContext<S>,
) -> AuthResult<(reqwest::Client, url::Url)> {
    pinned_client(
        field,
        endpoint,
        &|url| ctx.config.is_redirect_target_trusted(url),
        Some(DEFAULT_DISCOVERY_TIMEOUT),
    )
    .await
    .map_err(Into::into)
}

async fn pinned_client(
    field: &str,
    endpoint: &str,
    is_trusted: &impl Fn(&str) -> bool,
    timeout: Option<Duration>,
) -> Result<(reqwest::Client, url::Url), DiscoveryFailure> {
    let (url, addresses) = server_endpoint(field, endpoint, is_trusted, false).await?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthError::internal("Invalid OIDC endpoint URL").into());
    }
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        // Node Fetch uses a transport inactivity timeout even after Better Fetch
        // clears its application deadline when it receives the response headers.
        .read_timeout(Duration::from_secs(300))
        .no_proxy();
    if let Some(timeout) = timeout {
        builder = builder.timeout(timeout);
    }
    if let Some(host) = url.host_str().filter(|_| !addresses.is_empty()) {
        builder = builder.resolve_to_addrs(host, &addresses);
    }
    let client = builder
        .build()
        .map_err(|error| AuthError::internal(error.to_string()))?;
    Ok((client, url))
}

/// Required fields in an OpenID Connect discovery document.
pub const REQUIRED_DISCOVERY_FIELDS: &[&str] = &[
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
];
/// Derive the discovery endpoint from the configured issuer, removing one trailing slash.
#[must_use]
pub fn compute_discovery_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.strip_suffix('/').unwrap_or(issuer)
    )
}

/// Resolve an absolute or relative endpoint against the issuer's path.
///
/// # Errors
/// Returns a discovery URL error if the resulting endpoint is invalid.
pub fn normalize_url(name: &str, endpoint: &str, issuer: &str) -> Result<url::Url, DiscoveryError> {
    match absolute(name, endpoint) {
        Ok(url) => Ok(url),
        Err(_) => normalize_relative_url(name, endpoint, issuer),
    }
}

/// Validate the URL and trust policy for the main discovery endpoint.
///
/// # Errors
/// Returns a discovery error for invalid URLs and refused origins.
pub fn validate_discovery_url(
    endpoint: &str,
    is_trusted: impl Fn(&str) -> bool,
) -> Result<url::Url, DiscoveryError> {
    let url = absolute("discoveryEndpoint", endpoint)?;
    trusted(&url, "main discovery endpoint", &is_trusted)?;
    Ok(url)
}

/// Fetch and decode the discovery response using the OIDC endpoint policy.
///
/// # Errors
/// Returns a discovery error for failed requests or responses without a document.
pub async fn fetch_discovery_document(
    endpoint: &str,
    timeout: Duration,
    is_trusted: impl Fn(&str) -> bool,
) -> Result<JsValue, DiscoveryFailure> {
    let (client, url) = pinned_client("discoveryEndpoint", endpoint, &is_trusted, None)
        .await
        .map_err(|error| match error {
            DiscoveryFailure::Discovery(_) => error,
            DiscoveryFailure::Runtime(cause) => {
                failed_discovery_request(endpoint, "fetch failed", cause).into()
            }
        })?;
    let request = client.get(url).send();
    let response = if timeout.is_zero() {
        request.await
    } else {
        tokio::time::timeout(timeout, request)
            .await
            .map_err(|_| discovery_timeout(endpoint, timeout))?
    }
    .map_err(|error| failed_discovery_request(endpoint, "fetch failed", error))?;
    let status = response.status();
    if !status.is_success() {
        let redirect = endpoint_redirect_error(&response, "discoveryEndpoint", endpoint);
        let status_text = crate::better_fetch::status_text(&response).into_owned();
        let body = response
            .bytes()
            .await
            .map_err(|error| failed_discovery_request(endpoint, "terminated", error))?;
        if let Some(redirect) = redirect {
            return Err(redirect.into());
        }
        if status == StatusCode::NOT_FOUND {
            return Err(DiscoveryError::new(
                "discovery_not_found",
                "Discovery endpoint not found",
                json!({"url":endpoint,"status":404}),
            )
            .into());
        }
        if status == StatusCode::REQUEST_TIMEOUT {
            return Err(discovery_timeout(endpoint, timeout).into());
        }
        let text = String::from_utf8_lossy(&body);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let mut details = JsObject::from_iter([("url".into(), JsValue::String(endpoint.into()))]);
        if let Ok(error_body) = alibi_core::utils::json::parse_value(text) {
            details.extend(error_body.spread());
        }
        _ = details.insert("status".into(), JsValue::Number(f64::from(status.as_u16())));
        _ = details.insert(
            "statusText".into(),
            JsValue::String(status_text.as_str().into()),
        );
        return Err(DiscoveryError::new(
            "discovery_unexpected_error",
            format!("Unexpected discovery error: {status_text}"),
            JsValue::Object(details),
        )
        .into());
    }
    let document = crate::better_fetch::read_body(response)
        .await
        .map_err(|error| failed_discovery_request(endpoint, "terminated", error))?;
    if !document.is_truthy() || document.is_string() {
        let reason = if document.is_truthy() {
            "invalid JSON"
        } else {
            "an empty response"
        };
        let mut details = JsObject::new();
        _ = details.insert("url".into(), JsValue::String(endpoint.into()));
        if document.is_truthy()
            && let Some(text) = document.as_js_string()
        {
            let units = text.code_units();
            _ = details.insert(
                "bodyPreview".into(),
                JsValue::String(JsString::from_code_units(&units[..units.len().min(200)])),
            );
        }
        return Err(DiscoveryError::new(
            "discovery_invalid_json",
            format!("Discovery endpoint returned {reason}"),
            JsValue::Object(details),
        )
        .into());
    }
    Ok(document)
}

/// Fetch and hydrate an issuer's endpoint configuration.
///
/// The application trust callback governs the discovery URL and normalized endpoint origins.
/// An explicit discovery endpoint takes precedence for the request. Existing configuration
/// values take precedence in the returned metadata.
///
/// # Errors
/// Returns a discovery error if fetching, validating, or normalizing the document fails.
pub async fn discover_oidc_config(
    issuer: &str,
    existing: Option<&Value>,
    discovery_endpoint: Option<&str>,
    timeout: Duration,
    is_trusted: impl Fn(&str) -> bool,
) -> Result<Value, DiscoveryFailure> {
    let existing = existing.unwrap_or(&Value::Null);
    let endpoint = discovery_endpoint
        .filter(|value| !value.is_empty())
        .or_else(|| {
            existing
                .get("discoveryEndpoint")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
        })
        .map_or_else(|| compute_discovery_url(issuer), str::to_owned);
    _ = validate_discovery_url(&endpoint, &is_trusted)?;
    let document = fetch_discovery_document(&endpoint, timeout, &is_trusted).await?;
    validate_discovery_document(&document, issuer)?;
    let document = document
        .as_object()
        .ok_or_else(|| AuthError::internal("Invalid OIDC discovery document"))?;
    let document = normalize_discovery_urls(document, issuer, is_trusted)?;
    let explicit_auth = existing
        .get("tokenEndpointAuthentication")
        .and_then(Value::as_str);
    let selected_auth = select_token_endpoint_auth_method(&document, explicit_auth)?;
    let mut output = serde_json::Map::new();
    for (field, default) in [
        ("issuer", json!(issuer)),
        ("discoveryEndpoint", json!(endpoint)),
        ("tokenEndpointAuthentication", json!(selected_auth)),
    ] {
        let value = existing
            .get(field)
            .filter(|value| !value.is_null())
            .cloned()
            .unwrap_or(default);
        _ = output.insert(field.into(), value);
    }
    for (field, source) in [
        ("tokenEndpoint", "token_endpoint"),
        ("authorizationEndpoint", "authorization_endpoint"),
        ("jwksEndpoint", "jwks_uri"),
        ("userInfoEndpoint", "userinfo_endpoint"),
        ("scopesSupported", "scopes_supported"),
    ] {
        let value = if let Some(value) = existing.get(field).filter(|value| !value.is_null()) {
            value.clone()
        } else if let Some(value) = document.get(source) {
            value.to_json_value().map_err(AuthError::from)?
        } else {
            continue;
        };
        _ = output.insert(field.into(), value);
    }
    Ok(Value::Object(output))
}

pub(super) async fn resolve<S: AuthSchema>(
    input: &Value,
    issuer: &str,
    ctx: &AuthContext<S>,
) -> AuthResult<Value> {
    let mut output = input
        .as_object()
        .cloned()
        .ok_or_else(|| AuthError::internal("Invalid OIDC configuration"))?;
    let resolved = discover_oidc_config(
        issuer,
        Some(input),
        None,
        DEFAULT_DISCOVERY_TIMEOUT,
        |url| ctx.config.is_redirect_target_trusted(url),
    )
    .await?;
    if let Value::Object(hydrated) = resolved {
        output.extend(hydrated);
    }
    Ok(Value::Object(output))
}

/// Require the discovery fields and compare the reported issuer verbatim.
///
/// # Errors
/// Returns a discovery error for missing fields or a different issuer.
pub fn validate_discovery_document(
    document: &JsValue,
    issuer: &str,
) -> Result<(), DiscoveryFailure> {
    let missing = REQUIRED_DISCOVERY_FIELDS
        .iter()
        .filter(|field| !document.get(**field).is_some_and(JsValue::is_truthy))
        .copied()
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(DiscoveryError::new(
            "discovery_incomplete",
            format!(
                "Discovery document is missing required fields: {}",
                missing.join(", ")
            ),
            json!({"missingFields":missing}),
        )
        .into());
    }
    let discovered = document
        .get("issuer")
        .filter(|value| value.is_truthy())
        .ok_or_else(|| AuthError::internal("Invalid discovery issuer"))?;
    // OIDC Discovery 1.0 section 4.3 requires exact equality, trailing slash included.
    if discovered.as_str() != Some(issuer) {
        let displayed = discovered.coerce_string().map_err(AuthError::internal)?;
        let details = JsObject::from_iter([
            ("discovered".into(), discovered.clone()),
            ("configured".into(), JsValue::String(issuer.into())),
        ]);
        return Err(DiscoveryError::new(
            "issuer_mismatch",
            format!(
                "Discovered issuer \"{displayed}\" does not match configured issuer \"{issuer}\""
            ),
            JsValue::Object(details),
        )
        .into());
    }
    Ok(())
}

/// Normalize the advertised endpoints and apply the configured origin policy to each one.
///
/// # Errors
/// Returns a discovery error if an endpoint cannot be resolved or its origin is refused.
pub fn normalize_discovery_urls(
    document: &JsObject,
    issuer: &str,
    is_trusted: impl Fn(&str) -> bool,
) -> Result<JsObject, DiscoveryFailure> {
    let mut normalized = document.clone();
    for name in [
        "token_endpoint",
        "authorization_endpoint",
        "jwks_uri",
        "userinfo_endpoint",
        "revocation_endpoint",
        "end_session_endpoint",
        "introspection_endpoint",
    ] {
        let value = document.get(name);
        let required = matches!(
            name,
            "token_endpoint" | "authorization_endpoint" | "jwks_uri"
        );
        if !required && !value.is_some_and(JsValue::is_truthy) {
            continue;
        }
        let value = value.unwrap_or(&JsValue::Undefined);
        let url = if let Some(endpoint) = value.as_str() {
            normalize_url(name, endpoint, issuer)?
        } else {
            let endpoint = value.coerce_string().map_err(AuthError::internal)?;
            absolute(name, &endpoint)
                .map_err(|_| AuthError::internal("Invalid OIDC endpoint URL"))?
        };
        trusted(&url, name, &is_trusted)?;
        _ = normalized.insert(name.into(), JsValue::String(url.as_str().into()));
    }
    Ok(normalized)
}

/// Choose an application override or the first supported token authentication method.
///
/// # Errors
/// Returns an error when the advertised methods cannot be searched.
pub fn select_token_endpoint_auth_method<'a>(
    document: &JsObject,
    existing: Option<&'a str>,
) -> AuthResult<&'a str> {
    if let Some(existing) = existing.filter(|value| !value.is_empty()) {
        return Ok(existing);
    }
    token_authentication(document.get("token_endpoint_auth_methods_supported"))
}

fn token_authentication(supported: Option<&JsValue>) -> AuthResult<&'static str> {
    let order = [
        "client_secret_basic",
        "client_secret_post",
        "private_key_jwt",
    ];
    let selected = match supported {
        Some(JsValue::Array(entries)) => order
            .into_iter()
            .find(|method| entries.iter().any(|entry| entry.as_str() == Some(*method))),
        Some(JsValue::String(value)) => order
            .into_iter()
            .find(|method| value.contains(&JsString::from(*method))),
        Some(value)
            if value.is_truthy() && value.get("length").and_then(JsValue::as_f64) != Some(0.0) =>
        {
            return Err(AuthError::internal("supported.includes is not a function"));
        }
        _ => None,
    };
    Ok(selected.unwrap_or("client_secret_basic"))
}

fn discovery_timeout(endpoint: &str, timeout: Duration) -> DiscoveryError {
    DiscoveryError::new(
        "discovery_timeout",
        "Discovery request timed out",
        json!({"url":endpoint,"timeout":timeout.as_secs_f64() * 1000.0}),
    )
}

pub(super) fn reject_endpoint_redirect(
    response: reqwest::Response,
    field: &str,
    endpoint: &str,
) -> Result<reqwest::Response, DiscoveryError> {
    endpoint_redirect_error(&response, field, endpoint).map_or(Ok(response), Err)
}

fn endpoint_redirect_error(
    response: &reqwest::Response,
    field: &str,
    endpoint: &str,
) -> Option<DiscoveryError> {
    let status = response.status();
    if !status.is_redirection() {
        return None;
    }
    let locations = response
        .headers()
        .get_all(reqwest::header::LOCATION)
        .iter()
        .map(|value| {
            value
                .as_bytes()
                .iter()
                .copied()
                .map(char::from)
                .collect::<String>()
        })
        .collect::<Vec<_>>();
    let location = (!locations.is_empty()).then(|| locations.join(", "));
    Some(DiscoveryError::new(
        "oidc_endpoint_redirect",
        format!(
            "The {field} ({endpoint}) returned an HTTP {} redirect. Configure the final OIDC endpoint URL instead of a redirecting URL.",
            status.as_u16()
        ),
        json!({"endpoint":field,"url":endpoint,"status":status.as_u16(),"location":location}),
    ))
}

fn failed_discovery_request(
    endpoint: &str,
    failure: &str,
    cause: impl std::error::Error + Send + Sync + 'static,
) -> DiscoveryError {
    DiscoveryError::new(
        "discovery_unexpected_error",
        format!("Unexpected error during discovery: {failure}"),
        json!({"url":endpoint}),
    )
    .caused_by(cause)
}
fn absolute(name: &str, value: &str) -> Result<url::Url, DiscoveryError> {
    parse_http_url(name, value, None)
}

fn parse_http_url(
    name: &str,
    value: &str,
    base: Option<&url::Url>,
) -> Result<url::Url, DiscoveryError> {
    match url::Url::options().base_url(base).parse(value) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => Ok(url),
        Ok(url) => Err(DiscoveryError::new(
            "discovery_invalid_url",
            format!("The url \"{name}\" must use the http or https supported protocols: {value}"),
            json!({"url":value,"protocol":format!("{}:",url.scheme())}),
        )),
        Err(error) => Err(DiscoveryError::new(
            "discovery_invalid_url",
            format!("The url \"{name}\" must be valid: {value}"),
            json!({"url":value}),
        )
        .caused_by(error)),
    }
}
fn normalize_relative_url(
    name: &str,
    value: &str,
    issuer: &str,
) -> Result<url::Url, DiscoveryError> {
    let base = absolute(name, issuer)?;
    let path = format!(
        "{}/{}",
        base.path().trim_end_matches('/'),
        value.trim_start_matches('/')
    );
    let origin = absolute(name, &base.origin().ascii_serialization())?;
    parse_http_url(name, &path, Some(&origin))
}
fn trusted(
    url: &url::Url,
    name: &str,
    is_trusted: &impl Fn(&str) -> bool,
) -> Result<(), DiscoveryError> {
    if !is_trusted(url.as_str()) {
        let details = if name == "main discovery endpoint" {
            json!({"url":url.as_str()})
        } else {
            json!({"endpoint":name,"url":url.as_str()})
        };
        return Err(DiscoveryError::new(
            "discovery_untrusted_origin",
            format!("The {name} \"{url}\" is not trusted by your trusted origins configuration."),
            details,
        ));
    }
    Ok(())
}

/// Whether the configured endpoints must be hydrated before starting OIDC.
#[must_use]
pub fn needs_runtime_discovery(input: Option<&Value>) -> bool {
    ["authorizationEndpoint", "tokenEndpoint", "jwksEndpoint"]
        .into_iter()
        .any(|field| match input.and_then(|input| input.get(field)) {
            None | Some(Value::Null | Value::Bool(false)) => true,
            Some(Value::Number(value)) => value.as_f64() == Some(0.0),
            Some(Value::String(value)) => value.is_empty(),
            Some(Value::Bool(true) | Value::Array(_) | Value::Object(_)) => false,
        })
}

pub(super) async fn ensure<S: AuthSchema>(
    input: &Value,
    issuer: &str,
    ctx: &AuthContext<S>,
) -> AuthResult<Value> {
    let mut output = input
        .as_object()
        .cloned()
        .ok_or_else(|| AuthError::internal("Invalid OIDC configuration"))?;
    if needs_runtime_discovery(Some(input)) {
        let hydrated = resolve(input, issuer, ctx).await?;
        for field in [
            "authorizationEndpoint",
            "tokenEndpoint",
            "jwksEndpoint",
            "userInfoEndpoint",
            "tokenEndpointAuthentication",
        ] {
            if let Some(value) = hydrated.get(field) {
                _ = output.insert(field.into(), value.clone());
            }
        }
    }
    for field in ["tokenEndpoint", "userInfoEndpoint", "jwksEndpoint"] {
        if let Some(endpoint) = output
            .get(field)
            .and_then(Value::as_str)
            .filter(|endpoint| !endpoint.is_empty())
        {
            // A DNS error alone is deferred until the fetch, which must pin a vetted answer.
            _ = server_endpoint(
                field,
                endpoint,
                &|url| ctx.config.is_redirect_target_trusted(url),
                true,
            )
            .await?;
        }
    }
    Ok(Value::Object(output))
}
pub(super) fn callback_error_message(error: &AuthError) -> &str {
    let AuthError::Api {
        code: Some(code),
        message,
        ..
    } = error
    else {
        return "unexpected_discovery_error";
    };
    let (_, prefix) = api_mapping(code);
    message.strip_prefix(prefix).unwrap_or(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    async fn wire_peer(chunks: Vec<(Duration, Vec<u8>)>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/discovery", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = Vec::new();
            while stream.read_until(b'\n', &mut line).await.unwrap() != 0 && line != b"\r\n" {
                line.clear();
            }
            for (delay, chunk) in chunks {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                stream.get_mut().write_all(&chunk).await.unwrap();
            }
            stream.get_mut().shutdown().await.unwrap();
        });
        (endpoint, server)
    }

    async fn observe_wire_failure(response: Vec<u8>) -> (String, DiscoveryError) {
        let (endpoint, server) = wire_peer(vec![(Duration::ZERO, response)]).await;
        let result = fetch_discovery_document(&endpoint, Duration::from_secs(2), |_| true)
            .await
            .unwrap_err();
        server.await.unwrap();
        let DiscoveryFailure::Discovery(error) = result else {
            panic!("expected a discovery diagnostic, received {result}");
        };
        (endpoint, error)
    }

    #[tokio::test]
    async fn discovery_distinguishes_closed_connections_from_truncated_bodies() {
        let (endpoint, error) = observe_wire_failure(Vec::new()).await;
        assert_eq!(error.code, "discovery_unexpected_error");
        assert_eq!(
            error.message,
            "Unexpected error during discovery: fetch failed"
        );
        assert_eq!(error.details, json!({"url": endpoint}));
        assert!(error.source().is_some());

        for status in [
            "200 OK",
            "302 Found",
            "404 Not Found",
            "408 Request Timeout",
            "502 Bad Gateway",
        ] {
            let response = format!(
                "HTTP/1.1 {status}\r\nLocation: /unused\r\nContent-Type: application/json\r\nContent-Length: 8\r\nConnection: close\r\n\r\n{{",
            );
            let (endpoint, error) = observe_wire_failure(response.into_bytes()).await;
            assert_eq!(error.code, "discovery_unexpected_error", "{status}");
            assert_eq!(
                error.message,
                "Unexpected error during discovery: terminated"
            );
            assert_eq!(error.details, json!({"url": endpoint}));
            assert!(error.source().is_some());
        }
    }

    #[tokio::test]
    async fn discovery_redirects_keep_combined_byte_string_locations() {
        let response = b"HTTP/1.1 302 Found\r\nLocation: /caf\xe9\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (endpoint, error) = observe_wire_failure(response.to_vec()).await;
        assert_eq!(error.code, "oidc_endpoint_redirect");
        assert_eq!(
            error.details,
            json!({"endpoint":"discoveryEndpoint","url":endpoint,"status":302,"location":"/café, /next"})
        );
    }

    #[tokio::test]
    async fn discovery_deadline_expires_only_while_waiting_for_headers() {
        let headers = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";
        let deadline = Duration::from_millis(150);
        let delay = Duration::from_millis(350);
        let (endpoint, server) = wire_peer(vec![
            (Duration::ZERO, headers.to_vec()),
            (delay, b"{}".to_vec()),
        ])
        .await;
        assert_eq!(
            fetch_discovery_document(&endpoint, deadline, |_| true)
                .await
                .unwrap(),
            json!({}),
        );
        server.await.unwrap();

        let response = [headers.as_slice(), b"{}"].concat();
        let (endpoint, server) = wire_peer(vec![(delay, response.clone())]).await;
        let failure = fetch_discovery_document(&endpoint, deadline, |_| true)
            .await
            .unwrap_err();
        let DiscoveryFailure::Discovery(error) = failure else {
            panic!("expected a discovery diagnostic, received {failure}");
        };
        assert_eq!(error.code, "discovery_timeout");
        assert_eq!(error.details, json!({"url": endpoint, "timeout": 150.0}));
        server.abort();

        let (endpoint, server) = wire_peer(vec![(delay, response)]).await;
        assert_eq!(
            fetch_discovery_document(&endpoint, Duration::ZERO, |_| true)
                .await
                .unwrap(),
            json!({}),
        );
        server.await.unwrap();
    }
}

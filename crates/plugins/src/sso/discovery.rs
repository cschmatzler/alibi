//! OIDC discovery hydration for registered enterprise providers.
use super::{AuthContext, AuthError, AuthResult, AuthSchema, Value, json};
use alibi_core::utils::json::{JsString, JsValue};
use reqwest::StatusCode;
use std::{net::SocketAddr, time::Duration};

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
            validate_endpoint(field, value, trusted)?;
        }
    }
    Ok(())
}

fn validate_endpoint(
    field: &str,
    value: &str,
    trusted: &impl Fn(&str) -> bool,
) -> AuthResult<url::Url> {
    let url = absolute(field, value)?;
    let host = url.host_str().unwrap_or_default();
    if !super::endpoint_host::public(host) && !trusted(url.as_str()) {
        return Err(failure(
            400,
            "discovery_private_host",
            format!(
                "The {field} URL ({url}) is not publicly routable: {host}. If this is an internal IdP, add its origin to trustedOrigins."
            ),
        ));
    }
    Ok(url)
}

async fn server_endpoint<S: AuthSchema>(
    field: &str,
    value: &str,
    ctx: &AuthContext<S>,
    allow_dns_error: bool,
) -> AuthResult<(url::Url, Vec<SocketAddr>)> {
    let is_trusted = |url: &str| ctx.config.is_redirect_target_trusted(url);
    let url = validate_endpoint(field, value, &is_trusted)?;
    if let Some(url::Host::Domain(host)) = url.host()
        && !is_trusted(url.as_str())
    {
        let addresses =
            match tokio::net::lookup_host((host, url.port_or_known_default().unwrap_or(443))).await
            {
                Ok(addresses) => addresses.collect::<Vec<_>>(),
                Err(_) if allow_dns_error => Vec::new(),
                Err(error) => return Err(AuthError::internal(error.to_string())),
            };
        if let Some(address) = addresses
            .iter()
            .map(SocketAddr::ip)
            .find(|address| !super::endpoint_host::public(&address.to_string()))
        {
            return Err(failure(
                400,
                "discovery_private_host",
                format!(
                    "The {field} host \"{host}\" resolves to a non-publicly-routable address ({address}). If this is an internal IdP, add its origin to trustedOrigins."
                ),
            ));
        }
        if addresses.is_empty() && !allow_dns_error {
            return Err(AuthError::internal(
                "OIDC endpoint did not resolve to an address",
            ));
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
    let (url, addresses) = server_endpoint(field, endpoint, ctx, false).await?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthError::internal("Invalid OIDC endpoint URL"));
    }
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .no_proxy();
    if let Some(host) = url.host_str().filter(|_| !addresses.is_empty()) {
        builder = builder.resolve_to_addrs(host, &addresses);
    }
    let client = builder
        .build()
        .map_err(|error| AuthError::internal(error.to_string()))?;
    Ok((client, url))
}

const REQUIRED: &[&str] = &[
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
];
pub(super) async fn resolve<S: AuthSchema>(
    input: &Value,
    issuer: &str,
    ctx: &AuthContext<S>,
) -> AuthResult<Value> {
    let endpoint = input
        .get("discoveryEndpoint")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map_or_else(
            || {
                format!(
                    "{}/.well-known/openid-configuration",
                    issuer.strip_suffix('/').unwrap_or(issuer)
                )
            },
            str::to_owned,
        );
    let url = absolute("discoveryEndpoint", &endpoint)?;
    trusted(&url, "main discovery endpoint", ctx)?;
    let (client, url) = outbound_client("discoveryEndpoint", url.as_str(), ctx).await?;
    let response = reject_endpoint_redirect(
        client
            .get(url)
            .send()
            .await
            .map_err(discovery_fetch_error)?,
        "discoveryEndpoint",
        &endpoint,
    )?;
    let status = response.status();
    if status == StatusCode::NOT_FOUND {
        return Err(failure(400,"discovery_not_found","OIDC discovery endpoint not found. The issuer may not support OIDC discovery, or the URL is incorrect. Discovery endpoint not found".into()));
    }
    if status == StatusCode::REQUEST_TIMEOUT {
        return Err(discovery_timeout());
    }
    if !status.is_success() {
        return Err(failure(
            502,
            "discovery_unexpected_error",
            format!(
                "OIDC discovery failed: Unexpected discovery error: {}",
                crate::better_fetch::status_text(&response)
            ),
        ));
    }
    let document = crate::better_fetch::read_body(response)
        .await
        .map_err(discovery_fetch_error)?;
    if !document.is_truthy() || document.is_string() {
        let reason = if document.is_truthy() {
            "invalid JSON"
        } else {
            "an empty response"
        };
        return Err(failure(
            400,
            "discovery_invalid_json",
            format!("OIDC discovery returned invalid data: Discovery endpoint returned {reason}"),
        ));
    }
    let missing = REQUIRED
        .iter()
        .filter(|field| !document.get(**field).is_some_and(JsValue::is_truthy))
        .copied()
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(failure(
            400,
            "discovery_incomplete",
            format!(
                "OIDC discovery document is missing required fields: Discovery document is missing required fields: {}",
                missing.join(", ")
            ),
        ));
    }
    let discovered = document
        .get("issuer")
        .filter(|value| value.is_truthy())
        .ok_or_else(|| AuthError::internal("Invalid discovery issuer"))?;
    // OIDC Discovery 1.0 section 4.3 requires exact equality, trailing slash included.
    if discovered.as_str() != Some(issuer) {
        let discovered = discovered.coerce_string().map_err(AuthError::internal)?;
        return Err(failure(
            400,
            "issuer_mismatch",
            format!(
                "OIDC issuer mismatch: Discovered issuer \"{discovered}\" does not match configured issuer \"{issuer}\""
            ),
        ));
    }
    let mut output = input
        .as_object()
        .cloned()
        .ok_or_else(|| AuthError::internal("Invalid OIDC configuration"))?;
    _ = output.insert("issuer".into(), json!(issuer));
    if output.get("discoveryEndpoint").is_none_or(Value::is_null) {
        _ = output.insert("discoveryEndpoint".into(), json!(endpoint));
    }
    for (field, source) in [
        ("tokenEndpoint", "token_endpoint"),
        ("authorizationEndpoint", "authorization_endpoint"),
        ("jwksEndpoint", "jwks_uri"),
        ("userInfoEndpoint", "userinfo_endpoint"),
        ("revocationEndpoint", "revocation_endpoint"),
        ("endSessionEndpoint", "end_session_endpoint"),
        ("introspectionEndpoint", "introspection_endpoint"),
    ] {
        let Some(value) = document.get(source) else {
            continue;
        };
        let normalized = if value.is_truthy() {
            let url = normalize(source, value, issuer)?;
            trusted(&url, source, ctx)?;
            json!(url.as_str())
        } else if field == "userInfoEndpoint" {
            value.to_json_value()?
        } else {
            continue;
        };
        if matches!(
            field,
            "authorizationEndpoint" | "tokenEndpoint" | "jwksEndpoint" | "userInfoEndpoint"
        ) && output.get(field).is_none_or(Value::is_null)
        {
            _ = output.insert(field.into(), normalized);
        }
    }
    if output
        .get("tokenEndpointAuthentication")
        .is_none_or(Value::is_null)
    {
        let method = token_authentication(document.get("token_endpoint_auth_methods_supported"))?;
        _ = output.insert("tokenEndpointAuthentication".into(), json!(method));
    }
    Ok(Value::Object(output))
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

fn discovery_timeout() -> AuthError {
    failure(
        502,
        "discovery_timeout",
        "OIDC discovery timed out: Discovery request timed out".into(),
    )
}

pub(super) fn reject_endpoint_redirect(
    response: reqwest::Response,
    field: &str,
    endpoint: &str,
) -> AuthResult<reqwest::Response> {
    let status = response.status();
    if status.is_redirection() {
        return Err(failure(
            400,
            "oidc_endpoint_redirect",
            format!(
                "The {field} ({endpoint}) returned an HTTP {} redirect. Configure the final OIDC endpoint URL instead of a redirecting URL.",
                status.as_u16()
            ),
        ));
    }
    Ok(response)
}

fn discovery_fetch_error(error: reqwest::Error) -> AuthError {
    if error.is_timeout() {
        return discovery_timeout();
    }
    failure(
        502,
        "discovery_unexpected_error",
        format!("OIDC discovery failed: Unexpected error during discovery: {error}"),
    )
}
fn absolute(name: &str, value: &str) -> AuthResult<url::Url> {
    match url::Url::parse(value) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => Ok(url),
        Ok(_) => Err(failure(
            400,
            "discovery_invalid_url",
            format!(
                "Invalid OIDC endpoint URL: The url \"{name}\" must use the http or https supported protocols: {value}"
            ),
        )),
        Err(_) => Err(failure(
            400,
            "discovery_invalid_url",
            format!("Invalid OIDC endpoint URL: The url \"{name}\" must be valid: {value}"),
        )),
    }
}
fn normalize(name: &str, value: &JsValue, issuer: &str) -> AuthResult<url::Url> {
    let coerced = value.coerce_string().map_err(AuthError::internal)?;
    if let Ok(url) = absolute(name, &coerced) {
        return Ok(url);
    }
    let base = absolute(name, issuer)?;
    let value = value
        .as_str()
        .ok_or_else(|| AuthError::internal("Invalid OIDC endpoint URL"))?;
    absolute(
        name,
        &format!(
            "{}{}/{}",
            base.origin().ascii_serialization(),
            base.path().trim_end_matches('/'),
            value.trim_start_matches('/')
        ),
    )
}
fn trusted<S: AuthSchema>(url: &url::Url, name: &str, ctx: &AuthContext<S>) -> AuthResult<()> {
    if !ctx.config.is_redirect_target_trusted(url.as_str()) {
        return Err(failure(
            400,
            "discovery_untrusted_origin",
            format!(
                "Untrusted OIDC discovery URL: The {name} \"{url}\" is not trusted by your trusted origins configuration."
            ),
        ));
    }
    Ok(())
}
fn failure(status: u16, code: &str, message: String) -> AuthError {
    AuthError::Api {
        status,
        code: Some(code.into()),
        message,
    }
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
    if ["authorizationEndpoint", "tokenEndpoint", "jwksEndpoint"]
        .into_iter()
        .any(|field| {
            input
                .get(field)
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        })
    {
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
            server_endpoint(field, endpoint, ctx, true).await?;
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
    let prefix = match code.as_str() {
        "discovery_timeout" => "OIDC discovery timed out: ",
        "discovery_unexpected_error" => "OIDC discovery failed: ",
        "discovery_not_found" => {
            "OIDC discovery endpoint not found. The issuer may not support OIDC discovery, or the URL is incorrect. "
        }
        "discovery_invalid_url" => "Invalid OIDC endpoint URL: ",
        "discovery_untrusted_origin" => "Untrusted OIDC discovery URL: ",
        "discovery_invalid_json" => "OIDC discovery returned invalid data: ",
        "discovery_incomplete" => "OIDC discovery document is missing required fields: ",
        "issuer_mismatch" => "OIDC issuer mismatch: ",
        _ => "",
    };
    message.strip_prefix(prefix).unwrap_or(message)
}

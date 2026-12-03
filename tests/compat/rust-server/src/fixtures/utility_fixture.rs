use alibi::AuthError;
use alibi::plugins::access::{self, ActionRequest, AuthorizeResponse, Connector};
use alibi::session::cookie_cache::runtime::chunked_cookie_value;
use alibi::utils::{
    cookie_utils::{
        SetCookieAttribute, apply_set_cookies, get_session_cookie, parse_cookie_header,
        parse_set_cookie_header, set_request_cookie, strip_secure_cookie_prefix,
    },
    email::create_placeholder_email,
    fetch_metadata::is_browser_fetch_request,
    host::{classify_host, is_loopback_host, is_loopback_ip, is_public_routable_host},
    ip::{
        create_rate_limit_key, find_invalid_trusted_proxies, get_ip_from_header, is_valid_ip,
        normalize_ip,
    },
    redirect_uri::{
        is_native_private_use_redirect_uri, is_reverse_domain_private_use_redirect_uri,
        safe_uri_issues, syntax_issue,
    },
    string::{
        capitalize_first_letter, to_camel_case, to_kebab_case, to_pascal_case, to_snake_case,
    },
    url::{append_query_params, is_safe_url_scheme, normalize_pathname},
};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum Probe {
    Valid {
        value: String,
    },
    Normalize {
        value: String,
        prefix: Option<f64>,
    },
    Header {
        value: String,
        prefix: Option<f64>,
        trusted_proxies: Vec<String>,
    },
    InvalidProxies {
        entries: Vec<String>,
    },
    RateKey {
        ip: String,
        path: String,
    },
}

async fn observe_ip(Json(probes): Json<Vec<Probe>>) -> Json<Vec<Value>> {
    Json(
        probes
            .into_iter()
            .map(|probe| match probe {
                Probe::Valid { value } => json!(is_valid_ip(&value)),
                Probe::Normalize { value, prefix } => json!(normalize_ip(&value, prefix)),
                Probe::Header {
                    value,
                    prefix,
                    trusted_proxies,
                } => {
                    json!(get_ip_from_header(&value, &trusted_proxies, prefix))
                }
                Probe::InvalidProxies { entries } => json!(find_invalid_trusted_proxies(&entries)),
                Probe::RateKey { ip, path } => json!(create_rate_limit_key(&ip, &path)),
            })
            .collect(),
    )
}

type HeaderPairs = Vec<(String, String)>;

async fn observe_fetch_metadata(Json(inputs): Json<Vec<Option<HeaderPairs>>>) -> Json<Vec<bool>> {
    Json(
        inputs
            .iter()
            .map(|headers| {
                is_browser_fetch_request(
                    headers.iter().flatten().map(|(name, value)| (name, value)),
                )
            })
            .collect(),
    )
}

async fn observe_placeholder_email(Json(inputs): Json<Vec<(String, String)>>) -> Json<Vec<Value>> {
    Json(
        inputs
            .iter()
            .map(
                |(identifier, namespace)| match create_placeholder_email(identifier, namespace) {
                    Ok(value) => json!({ "value": value }),
                    Err(error) => json!({ "error": error.to_string() }),
                },
            )
            .collect(),
    )
}

async fn observe_host(Json(hosts): Json<Vec<String>>) -> Json<Vec<Value>> {
    Json(
        hosts
            .iter()
            .map(|host| {
                json!({
                    "classification": classify_host(host),
                    "loopbackHost": is_loopback_host(host),
                    "loopbackIp": is_loopback_ip(host),
                    "publiclyRoutable": is_public_routable_host(host),
                })
            })
            .collect(),
    )
}

async fn observe_casing(Json(inputs): Json<Vec<String>>) -> Json<Vec<Value>> {
    Json(
        inputs
            .iter()
            .map(|input| {
                json!({
                    "capitalized": capitalize_first_letter(input),
                    "camel": to_camel_case(input),
                    "kebab": to_kebab_case(input),
                    "pascal": to_pascal_case(input),
                    "snake": to_snake_case(input),
                })
            })
            .collect(),
    )
}

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum UrlProbe {
    Append {
        input: String,
        pairs: Vec<(String, String)>,
    },
    Normalize {
        input: String,
        base_path: String,
    },
    SafeScheme {
        input: String,
    },
    SafeUri {
        input: String,
    },
    RedirectSyntax {
        input: String,
    },
    NativePrivateUse {
        input: String,
    },
    ReverseDomainPrivateUse {
        input: String,
    },
}

async fn observe_url(Json(probes): Json<Vec<UrlProbe>>) -> Json<Vec<Value>> {
    Json(
        probes
            .into_iter()
            .map(|probe| match probe {
                UrlProbe::Append { input, pairs } => match append_query_params(&input, pairs) {
                    Ok(value) => json!(value),
                    Err(AuthError::CallbackFailure(error)) => match *error {
                        AuthError::Internal(message) => json!({"error": message}),
                        error => json!({"error": error.to_string()}),
                    },
                    Err(error) => json!({"error": error.to_string()}),
                },
                UrlProbe::Normalize { input, base_path } => {
                    json!(normalize_pathname(&input, &base_path))
                }
                UrlProbe::SafeScheme { input } => json!(is_safe_url_scheme(&input)),
                UrlProbe::SafeUri { input } => json!(safe_uri_issues(&input).is_empty()),
                UrlProbe::RedirectSyntax { input } => json!(syntax_issue(&input).is_none()),
                UrlProbe::NativePrivateUse { input } => json!(
                    url::Url::parse(&input)
                        .is_ok_and(|url| is_native_private_use_redirect_uri(&url))
                ),
                UrlProbe::ReverseDomainPrivateUse { input } => json!(
                    url::Url::parse(&input)
                        .is_ok_and(|url| is_reverse_domain_private_use_redirect_uri(&url))
                ),
            })
            .collect(),
    )
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "camelCase")]
enum CookieProbe {
    Parse {
        header: String,
    },
    Chunked {
        header: Option<String>,
        name: String,
    },
    Set {
        header: Option<String>,
        name: String,
        value: String,
    },
    StripPrefix {
        name: String,
    },
    SetCookieDetails {
        header: String,
    },
    MergeSetCookies {
        header: Option<String>,
        values: Vec<String>,
    },
    Session {
        header: Option<String>,
        prefix: Option<String>,
        name: Option<String>,
    },
}

fn set_cookie_attribute(attribute: &SetCookieAttribute) -> Option<Value> {
    match attribute {
        SetCookieAttribute::Text(text) => Some(json!(text)),
        SetCookieAttribute::Flag => Some(json!(true)),
        SetCookieAttribute::MaxAge(age) => Some(json!(age)),
        SetCookieAttribute::Expires(milliseconds) => Some(json!(milliseconds)),
        SetCookieAttribute::Missing => None,
    }
}

async fn observe_cookie(Json(probes): Json<Vec<CookieProbe>>) -> Json<Vec<Value>> {
    Json(
        probes
            .into_iter()
            .map(|probe| match probe {
                CookieProbe::Parse { header } => {
                    json!(parse_cookie_header(&header).into_iter().collect::<Vec<_>>())
                }
                CookieProbe::Set {
                    header,
                    name,
                    value,
                } => {
                    json!(set_request_cookie(
                        header.as_deref().unwrap_or(""),
                        &name,
                        &value
                    ))
                }
                CookieProbe::StripPrefix { name } => json!(strip_secure_cookie_prefix(&name)),
                CookieProbe::SetCookieDetails { header } => {
                    let parsed = parse_set_cookie_header(&header)
                        .into_iter()
                        .map(|(name, cookie)| {
                            let options = cookie
                                .cookie_options()
                                .filter_map(|(name, attribute)| {
                                    set_cookie_attribute(attribute).map(|value| (name, value))
                                })
                                .collect::<BTreeMap<_, _>>();
                            let mut attributes = cookie
                                .attributes
                                .iter()
                                .filter_map(|(name, attribute)| {
                                    set_cookie_attribute(attribute)
                                        .map(|value| (name.as_str(), value))
                                })
                                .collect::<BTreeMap<_, _>>();
                            _ = attributes.insert("value", json!(cookie.value));
                            json!([name, attributes, options])
                        })
                        .collect::<Vec<_>>();
                    json!(parsed)
                }
                CookieProbe::MergeSetCookies { header, values } => json!(apply_set_cookies(
                    header.as_deref().unwrap_or_default(),
                    values.iter().map(String::as_str),
                )),
                CookieProbe::Session {
                    header,
                    prefix,
                    name,
                } => json!(get_session_cookie(
                    header.as_deref().unwrap_or_default(),
                    prefix.as_deref(),
                    name.as_deref(),
                )),
                CookieProbe::Chunked { header, name } => {
                    let mut headers = std::collections::HashMap::new();
                    if let Some(header) = header {
                        headers.insert("cookie".to_owned(), header);
                    }
                    json!(chunked_cookie_value(&headers, &name))
                }
            })
            .collect(),
    )
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum RequestedConnector {
    And,
    Or,
}

impl From<RequestedConnector> for Connector {
    fn from(value: RequestedConnector) -> Self {
        match value {
            RequestedConnector::And => Self::And,
            RequestedConnector::Or => Self::Or,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RequestedActions {
    Plain(Vec<String>),
    Rule {
        actions: Vec<String>,
        connector: RequestedConnector,
    },
}

#[derive(Deserialize)]
struct AccessProbe {
    declared: Option<access::Statements>,
    grants: access::Statements,
    request: Vec<(String, RequestedActions)>,
    connector: Option<RequestedConnector>,
}

async fn observe_access(Json(probes): Json<Vec<AccessProbe>>) -> Json<Vec<Value>> {
    Json(
        probes
            .into_iter()
            .map(|probe| {
                let role = if let Some(declared) = probe.declared {
                    access::create_access_control(declared).new_role(probe.grants)
                } else {
                    access::role(probe.grants)
                };
                let request = probe.request.into_iter().map(|(name, actions)| {
                    let actions = match actions {
                        RequestedActions::Plain(actions) => ActionRequest::Actions(actions),
                        RequestedActions::Rule { actions, connector } => ActionRequest::Rule {
                            actions,
                            connector: connector.into(),
                        },
                    };
                    (name, actions)
                }).collect();
                let response = match probe.connector {
                    Some(connector) => role.authorize_with_connector(&request, connector.into()),
                    None => role.authorize(&request),
                };
                match response {
                    AuthorizeResponse::Success => json!({ "success": true }),
                    AuthorizeResponse::Denied(error) => json!({ "success": false, "error": error }),
                }
            })
            .collect(),
    )
}

pub(crate) fn router() -> Router {
    Router::new()
        .route("/api/auth/__test/ip-utilities", post(observe_ip))
        .route(
            "/api/auth/__test/fetch-metadata",
            post(observe_fetch_metadata),
        )
        .route(
            "/api/auth/__test/placeholder-email",
            post(observe_placeholder_email),
        )
        .route("/api/auth/__test/host-classification", post(observe_host))
        .route("/api/auth/__test/string-casing", post(observe_casing))
        .route("/api/auth/__test/cookie-utilities", post(observe_cookie))
        .route("/api/auth/__test/access-utilities", post(observe_access))
        .route("/api/auth/__test/url-utilities", post(observe_url))
}

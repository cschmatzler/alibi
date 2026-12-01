use alibi::utils::{
    email::create_placeholder_email,
    fetch_metadata::is_browser_fetch_request,
    host::{classify_host, is_loopback_host, is_loopback_ip, is_public_routable_host},
    ip::{
        create_rate_limit_key, find_invalid_trusted_proxies, get_ip_from_header, is_valid_ip,
        normalize_ip,
    },
    string::{
        capitalize_first_letter, to_camel_case, to_kebab_case, to_pascal_case, to_snake_case,
    },
};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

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
}

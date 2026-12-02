use alibi::plugins::oauth::authorization_url::{AuthorizationUrl, RESERVED_AUTHORIZATION_PARAMS};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Map, Value, json};

#[derive(Deserialize)]
#[serde(untagged)]
enum ClientIds {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Options {
    client_id: Option<ClientIds>,
    authorization_endpoint: Option<String>,
    #[serde(rename = "redirectURI")]
    redirect_uri: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    options: Options,
    authorization_endpoint: String,
    state: String,
    #[serde(rename = "redirectURI")]
    redirect_uri: String,
    code_verifier: Option<String>,
    scopes: Option<Vec<String>>,
    scope_joiner: Option<String>,
    claims: Option<Vec<String>>,
    duration: Option<String>,
    prompt: Option<String>,
    access_type: Option<String>,
    response_type: Option<String>,
    display: Option<String>,
    login_hint: Option<String>,
    nonce: Option<String>,
    #[serde(rename = "hd")]
    hosted_domain: Option<String>,
    response_mode: Option<String>,
    #[serde(default)]
    additional_params: Map<String, Value>,
}

fn refs(values: &[String]) -> Vec<&str> {
    values.iter().map(String::as_str).collect()
}

fn observe(input: &Input) -> Value {
    let client_id = match input.options.client_id.as_ref() {
        Some(ClientIds::Single(id)) => id.as_str(),
        Some(ClientIds::Multiple(ids)) => ids.first().map_or("", String::as_str),
        None => "",
    };
    let mut additional_params = alibi::utils::json::JsObject::new();
    for (name, value) in &input.additional_params {
        _ = additional_params.insert(name.as_str().into(), value.into());
    }
    let additional_params = additional_params
        .iter()
        .filter_map(|(name, value)| Some((name.as_str()?.to_owned(), value.as_str()?.to_owned())))
        .collect::<Vec<_>>();
    let result = AuthorizationUrl {
        client_id,
        authorization_endpoint: &input.authorization_endpoint,
        authorization_endpoint_override: input.options.authorization_endpoint.as_deref(),
        state: &input.state,
        redirect_uri: &input.redirect_uri,
        redirect_uri_override: input.options.redirect_uri.as_deref(),
        code_verifier: input.code_verifier.as_deref(),
        scopes: &refs(input.scopes.as_deref().unwrap_or_default()),
        scope_joiner: input.scope_joiner.as_deref(),
        claims: input.claims.as_deref().map(refs).as_deref(),
        duration: input.duration.as_deref(),
        prompt: input.prompt.as_deref(),
        access_type: input.access_type.as_deref(),
        response_type: input.response_type.as_deref(),
        display: input.display.as_deref(),
        login_hint: input.login_hint.as_deref(),
        nonce: input.nonce.as_deref(),
        hosted_domain: input.hosted_domain.as_deref(),
        response_mode: input.response_mode.as_deref(),
        additional_params: &additional_params,
    }
    .build();
    match result {
        Ok(url) => json!(url.as_str()),
        Err(alibi::AuthError::Internal(message)) => json!({"error": message}),
        Err(error) => json!({"error": error.to_string()}),
    }
}

async fn run(Json(inputs): Json<Vec<Input>>) -> Json<Value> {
    Json(json!({
        "urls": inputs.iter().map(observe).collect::<Vec<_>>(),
        "reserved": RESERVED_AUTHORIZATION_PARAMS,
    }))
}

pub(crate) fn router() -> Router {
    Router::new().route("/api/auth/__test/oauth-authorization-urls", post(run))
}

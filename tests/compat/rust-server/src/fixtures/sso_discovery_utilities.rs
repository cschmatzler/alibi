use alibi::plugins::sso::discovery::{self, DiscoveryFailure};
use alibi::utils::json::JsValue;
use alibi::{AuthError, AuthResult};
use serde_json::{Value, json};

pub(super) fn observe(input: &Value) -> AuthResult<Value> {
    let text = |field| {
        input[field].as_str().ok_or_else(|| {
            AuthError::bad_request(format!("Missing discovery fixture field {field}"))
        })
    };
    match text("operation")? {
        "compute" => Ok(json!(discovery::compute_discovery_url(text("issuer")?))),
        "normalize" => observed(
            discovery::normalize_url(text("field")?, text("endpoint")?, text("issuer")?)
                .map(|url| json!(url.as_str()))
                .map_err(Into::into),
        ),
        "needs" => Ok(json!(discovery::needs_runtime_discovery(
            input.get("config")
        ))),
        "select" => {
            let document = JsValue::from(&input["document"]);
            let document = document
                .as_object()
                .ok_or_else(|| AuthError::bad_request("Missing discovery fixture document"))?;
            Ok(json!(discovery::select_token_endpoint_auth_method(
                document,
                input["existing"].as_str()
            )?))
        }
        "validate-url" => observed(
            discovery::validate_discovery_url(text("endpoint")?, |_| input["trusted"] == true)
                .map(|_| Value::Null)
                .map_err(Into::into),
        ),
        "normalize-document" => {
            let document = JsValue::from(&input["document"]);
            let document = document
                .as_object()
                .ok_or_else(|| AuthError::bad_request("Missing discovery fixture document"))?;
            let denied = input["denied"]
                .as_array()
                .ok_or_else(|| AuthError::bad_request("Missing discovery fixture trust rules"))?;
            observed(
                discovery::normalize_discovery_urls(document, text("issuer")?, |url| {
                    !denied.iter().any(|entry| entry.as_str() == Some(url))
                })
                .and_then(|document| {
                    let document = JsValue::Object(document)
                        .to_json_value()
                        .map_err(AuthError::from)?;
                    Ok(json!({"document": document}))
                }),
            )
        }
        "validate" => observed(
            discovery::validate_discovery_document(
                &JsValue::from(&input["document"]),
                text("issuer")?,
            )
            .map(|()| Value::Null),
        ),
        _ => Err(AuthError::bad_request(
            "Unknown discovery fixture operation",
        )),
    }
}

fn observed(result: Result<Value, DiscoveryFailure>) -> AuthResult<Value> {
    match result {
        Ok(value) => Ok(value),
        Err(DiscoveryFailure::Discovery(error)) => Ok(json!({"error":{
            "code":error.code, "message":error.message, "details":error.details.to_json_value()?,
        }})),
        Err(DiscoveryFailure::Runtime(error)) => Err(error),
    }
}

pub(super) async fn hydrate(input: &Value, trusted_origin: &str) -> AuthResult<Value> {
    let issuer = input["issuer"]
        .as_str()
        .ok_or_else(|| AuthError::bad_request("Missing discovery fixture issuer"))?;
    discovery::discover_oidc_config(
        issuer,
        input.get("existingConfig"),
        input["discoveryEndpoint"].as_str(),
        discovery::DEFAULT_DISCOVERY_TIMEOUT,
        |url| {
            url::Url::parse(url)
                .is_ok_and(|url| url.origin().ascii_serialization() == trusted_origin)
        },
    )
    .await
    .map_err(Into::into)
}

pub(super) async fn fetch_diagnostic(input: &Value, trusted_origin: &str) -> AuthResult<Value> {
    let endpoint = input["endpoint"]
        .as_str()
        .ok_or_else(|| AuthError::bad_request("Missing discovery fixture endpoint"))?;
    observed(
        discovery::fetch_discovery_document(
            endpoint,
            discovery::DEFAULT_DISCOVERY_TIMEOUT,
            |url| {
                url::Url::parse(url)
                    .is_ok_and(|url| url.origin().ascii_serialization() == trusted_origin)
            },
        )
        .await
        .and_then(|document| {
            document
                .to_json_value()
                .map_err(AuthError::from)
                .map_err(Into::into)
        }),
    )
}

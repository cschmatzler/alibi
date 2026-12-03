use alibi::plugins::sso::discovery;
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
        "normalize" => Ok(json!(
            discovery::normalize_url(text("field")?, text("endpoint")?, text("issuer")?)?.as_str()
        )),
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
        "validate" => {
            discovery::validate_discovery_document(
                &JsValue::from(&input["document"]),
                text("issuer")?,
            )?;
            Ok(Value::Null)
        }
        _ => Err(AuthError::bad_request(
            "Unknown discovery fixture operation",
        )),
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
}

use alibi::plugins::oauth_provider::cimd::{
    CimdMetadataProfile, CimdMetadataValidationOptions, is_cimd_client_id_url_candidate,
    validate_cimd_metadata, validate_client_id_url,
};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ValidationRequest {
    client_id: String,
    document: Value,
    #[serde(default)]
    options: Options,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ValidationInput {
    Single(ValidationRequest),
    Batch(Vec<ValidationRequest>),
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Options {
    origin_bound_fields: Option<Vec<String>>,
    metadata_profile: Option<String>,
}

pub(crate) fn router() -> Router {
    Router::new().route("/__test/cimd/validate", post(validate))
}

async fn validate(Json(input): Json<ValidationInput>) -> Json<Value> {
    Json(match input {
        ValidationInput::Single(input) => validate_one(input),
        ValidationInput::Batch(inputs) => {
            Value::Array(inputs.into_iter().map(validate_one).collect())
        }
    })
}

fn validate_one(input: ValidationRequest) -> Value {
    let options = CimdMetadataValidationOptions {
        origin_bound_fields: input.options.origin_bound_fields,
        metadata_profile: if input.options.metadata_profile.as_deref() == Some("mcp-2026-07-28") {
            CimdMetadataProfile::Mcp20260728
        } else {
            CimdMetadataProfile::Draft02
        },
    };
    let document = match validate_cimd_metadata(&input.client_id, &input.document, &options) {
        Ok(document) if document.warnings.is_empty() => {
            json!({"valid": true, "metadata": document.metadata})
        }
        Ok(document) => {
            json!({"valid": true, "metadata": document.metadata, "warnings": document.warnings})
        }
        Err(error) => json!({"valid": false, "error": error}),
    };
    json!({
        "candidate": is_cimd_client_id_url_candidate(&input.client_id),
        "urlError": validate_client_id_url(&input.client_id).err(),
        "document": document,
    })
}

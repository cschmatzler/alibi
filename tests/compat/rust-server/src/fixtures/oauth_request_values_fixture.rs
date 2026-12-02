use alibi::plugins::oauth_provider::request_values::{
    Parameters, SignedQueryTime, is_session_fresh_for_signed_query, normalize_timestamp_millis,
    remove_max_age_from_query, remove_prompt_from_query, resolve_session_auth_time_millis,
    search_params_to_query, signed_query_issued_at,
};
use alibi::utils::json::JsValue;
use alibi::utils::oauth_basic::{decode_basic_credentials, encode_basic_credentials};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum ClockInput {
    Undefined,
    Nan,
    Date { millis: i64 },
    Json { value: Value },
}

impl From<ClockInput> for JsValue {
    fn from(clock: ClockInput) -> Self {
        match clock {
            ClockInput::Undefined => Self::Undefined,
            ClockInput::Nan => Self::Number(f64::NAN),
            ClockInput::Date { millis } => chrono::DateTime::from_timestamp_millis(millis)
                .map_or(Self::Number(f64::NAN), Self::Date),
            ClockInput::Json { value } => Self::from(value),
        }
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum Probe {
    Query {
        pairs: Parameters,
    },
    RemovePrompt {
        pairs: Parameters,
        prompt: String,
    },
    RemoveMaxAge {
        pairs: Parameters,
    },
    IssuedAt {
        query: String,
    },
    Fresh {
        value: ClockInput,
        issued_at: Option<i64>,
    },
    Normalize {
        value: ClockInput,
    },
    AuthTime {
        value: ClockInput,
    },
    EncodeBasic {
        id: String,
        secret: String,
    },
    DecodeBasic {
        header: String,
    },
}

fn observe(probe: Probe) -> Value {
    match probe {
        Probe::Query { pairs } => Value::Object(search_params_to_query(pairs)),
        Probe::RemovePrompt { mut pairs, prompt } => {
            remove_prompt_from_query(&mut pairs, &prompt);
            json!(pairs)
        }
        Probe::RemoveMaxAge { mut pairs } => {
            remove_max_age_from_query(&mut pairs);
            json!(pairs)
        }
        Probe::IssuedAt { query } => match signed_query_issued_at(&query) {
            Some(SignedQueryTime::Milliseconds(millis)) => json!(millis),
            Some(SignedQueryTime::InvalidDate) => json!("invalid-date"),
            None => Value::Null,
        },
        Probe::Fresh { value, issued_at } => {
            json!(is_session_fresh_for_signed_query(
                &JsValue::from(value),
                issued_at.map(SignedQueryTime::Milliseconds)
            ))
        }
        Probe::Normalize { value } => json!(normalize_timestamp_millis(&JsValue::from(value))),
        Probe::AuthTime { value } => json!(resolve_session_auth_time_millis(&JsValue::from(value))),
        Probe::EncodeBasic { id, secret } => json!(encode_basic_credentials(&id, &secret)),
        Probe::DecodeBasic { header } => match decode_basic_credentials(&header) {
            Ok((id, secret)) => json!({"clientId": id, "clientSecret": secret}),
            Err(error) => json!({"error": error}),
        },
    }
}

async fn run(Json(probes): Json<Vec<Probe>>) -> Json<Vec<Value>> {
    Json(probes.into_iter().map(observe).collect())
}

pub(crate) fn router() -> Router {
    Router::new().route("/api/auth/__test/oauth-request-values", post(run))
}

//! Values shared by OAuth authorization continuations and token grants.

use alibi_core::utils::{datetime::parse_date_millis, javascript, json::JsValue};
use serde_json::{Map, Value};

pub type Parameters = Vec<(String, String)>;
pub const SIGNED_QUERY_ISSUED_AT_PARAM: &str = "ba_iat";

pub enum SignedQueryTime {
    Milliseconds(i64),
    InvalidDate,
}

pub fn search_params_to_query(
    params: impl IntoIterator<Item = (String, String)>,
) -> Map<String, Value> {
    let mut query = Map::new();
    for (name, value) in params {
        match query.entry(name) {
            serde_json::map::Entry::Vacant(entry) => {
                _ = entry.insert(Value::String(value));
            }
            serde_json::map::Entry::Occupied(mut entry) => {
                let value = Value::String(value);
                if let Value::Array(values) = entry.get_mut() {
                    values.push(value);
                } else {
                    let old = std::mem::take(entry.get_mut());
                    _ = entry.insert(Value::Array(vec![old, value]));
                }
            }
        }
    }
    query
}

pub fn remove_prompt_from_query(params: &mut Parameters, prompt: &str) {
    let Some(value) = first_parameter(params, "prompt") else {
        return;
    };
    let mut prompts = value.split(' ').collect::<Vec<_>>();
    let Some(index) = prompts.iter().position(|value| *value == prompt) else {
        return;
    };
    _ = prompts.remove(index);
    replace_parameter(
        params,
        "prompt",
        (!prompts.is_empty()).then(|| prompts.join(" ")),
    );
}

pub fn remove_max_age_from_query(params: &mut Parameters) {
    replace_parameter(params, "max_age", None);
}

pub(super) fn first_parameter<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

pub(super) fn replace_parameter(params: &mut Parameters, name: &str, mut value: Option<String>) {
    params.retain_mut(|(key, current)| {
        if key != name {
            true
        } else if let Some(value) = value.take() {
            *current = value;
            true
        } else {
            false
        }
    });
    if let Some(value) = value {
        params.push((name.into(), value));
    }
}

pub fn signed_query_issued_at(query: &str) -> Option<SignedQueryTime> {
    url::form_urlencoded::parse(query.strip_prefix('?').unwrap_or(query).as_bytes())
        .find(|(name, _)| name == SIGNED_QUERY_ISSUED_AT_PARAM)
        .and_then(|(_, value)| javascript::string_to_number(&value))
        .filter(|value| value.is_finite() && *value > 0.0)
        .map(|value| {
            time_clip(value).map_or(SignedQueryTime::InvalidDate, SignedQueryTime::Milliseconds)
        })
}

pub fn is_session_fresh_for_signed_query(
    value: &JsValue,
    issued_at: Option<SignedQueryTime>,
) -> bool {
    matches!(issued_at, Some(SignedQueryTime::Milliseconds(issued_at))
        if normalize_timestamp_millis(value).is_some_and(|created| created >= issued_at))
}

pub fn normalize_timestamp_millis(value: &JsValue) -> Option<i64> {
    if let Some(date) = value.as_date() {
        return Some(date.timestamp_millis());
    }
    match value {
        JsValue::Number(value) => time_clip(*value),
        JsValue::String(value) => {
            let value = javascript::trim(value.as_str()?);
            if value.is_empty() {
                return None;
            }
            match javascript::string_to_number(value).filter(|number| number.is_finite()) {
                Some(number) => time_clip(number),
                None => parse_date_millis(value),
            }
        }
        _ => None,
    }
}

pub fn resolve_session_auth_time_millis(value: &JsValue) -> Option<i64> {
    let Some(fields) = value.as_object() else {
        return normalize_timestamp_millis(value);
    };
    let created_at = |fields: &alibi_core::utils::json::JsObject| {
        fields
            .get("createdAt")
            .and_then(normalize_timestamp_millis)
            .or_else(|| {
                fields
                    .get("created_at")
                    .and_then(normalize_timestamp_millis)
            })
    };
    created_at(fields).or_else(|| {
        fields
            .get("session")
            .and_then(JsValue::as_object)
            .and_then(created_at)
    })
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "TimeClip bounds the truncated JavaScript value to the exact integer range"
)]
fn time_clip(value: f64) -> Option<i64> {
    (value.is_finite() && value.abs() <= 8_640_000_000_000_000.0).then(|| value.trunc() as i64)
}

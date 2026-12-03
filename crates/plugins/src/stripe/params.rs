use super::client::{StripeApi, StripeApiError, StripeRequestOptions};
use alibi_core::{HttpMethod, utils::json::number_to_string};
use serde_json::{Map, Value};

/// Stripe's REST API accepts nested objects in bracketed form parameters.
pub(super) async fn post(
    client: &dyn StripeApi,
    path: &[&str],
    body: &Value,
) -> Result<Value, StripeApiError> {
    post_with_options(client, path, body, &StripeRequestOptions::default()).await
}

pub(super) async fn post_with_options(
    client: &dyn StripeApi,
    path: &[&str],
    body: &Value,
    options: &StripeRequestOptions,
) -> Result<Value, StripeApiError> {
    let mut fields = Vec::new();
    if let Some(body) = body.as_object() {
        for (key, value) in body {
            flatten(key.clone(), value, &mut fields);
        }
    }
    let fields: Vec<(&str, &str)> = fields
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    client
        .request_with_options(HttpMethod::Post, path, &fields, options)
        .await
}

fn flatten(name: String, value: &Value, fields: &mut Vec<(String, String)>) {
    match value {
        Value::Null => fields.push((name, String::new())),
        Value::Bool(_) => fields.push((name, value.to_string())),
        Value::Number(number) => fields.push((
            name,
            number_to_string(number).unwrap_or_else(|_| number.to_string()),
        )),
        Value::String(value) => fields.push((name, value.clone())),
        Value::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                flatten(format!("{name}[{index}]"), value, fields);
            }
        }
        Value::Object(fields_value) => {
            for (key, value) in fields_value {
                flatten(format!("{name}[{key}]"), value, fields);
            }
        }
    }
}

pub(super) fn price(id: &str, quantity: Option<Value>) -> Value {
    let mut fields = Map::from_iter([("price".into(), Value::String(id.into()))]);
    if let Some(quantity) = quantity {
        _ = fields.insert("quantity".into(), quantity);
    }
    Value::Object(fields)
}

pub(super) fn expandable_id(value: &Value) -> Option<&str> {
    value
        .as_str()
        .or_else(|| value.get("id").and_then(Value::as_str))
}

//! Admit scope arrays before registering or updating durable OIDC configuration.
use super::{AuthResult, JsValue};
use crate::authentication_helpers::json_type;

pub(super) fn validate_at(scopes: &JsValue, path: &str) -> AuthResult<()> {
    let issues = issues(scopes, path);
    if issues.is_empty() {
        Ok(())
    } else {
        Err(crate::endpoint::validation(issues.join("; ")))
    }
}

pub(super) fn issues(scopes: &JsValue, path: &str) -> Vec<String> {
    let Some(values) = scopes.as_array() else {
        return vec![format!(
            "[{path}] Invalid input: expected array, received {}",
            json_type(Some(scopes))
        )];
    };
    values
        .iter()
        .enumerate()
        .filter(|(_, value)| !value.is_string())
        .map(|(index, value)| {
            format!(
                "[{path}.{index}] Invalid input: expected string, received {}",
                json_type(Some(value))
            )
        })
        .collect()
}

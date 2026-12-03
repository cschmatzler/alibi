//! Operand preparation for organization member filters.

use crate::utils::json::JsValue;
use crate::{AuthError, AuthResult, UserFilterValue};

pub enum Operand {
    Scalar(String),
    Set { values: Vec<String>, negated: bool },
}

impl Operand {
    pub fn new(value: &UserFilterValue, operator: &str) -> AuthResult<Self> {
        let value = value.native();
        let text = |value: &JsValue| value.coerce_string().map_err(AuthError::internal);
        match operator {
            "in" | "not_in" => {
                let values = match value {
                    JsValue::Array(values) => values.iter().map(text).collect::<AuthResult<_>>()?,
                    value if operator == "not_in" => vec![text(&value)?],
                    _ => return Err(AuthError::bad_request("Value must be an array")),
                };
                Ok(Self::Set {
                    values,
                    negated: operator == "not_in",
                })
            }
            _ => Ok(Self::Scalar(text(&value)?)),
        }
    }
}

/// Pattern interpolation used by the pinned relational adapter.
#[must_use]
pub fn like_pattern(operator: &str, value: &str) -> Option<String> {
    match operator {
        "contains" => Some(format!("%{value}%")),
        "starts_with" => Some(format!("{value}%")),
        "ends_with" => Some(format!("%{value}")),
        _ => None,
    }
}

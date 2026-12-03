//! Provider HTTP outcomes shared by the OIDC token and UserInfo requests.
use super::{AuthError, AuthResult, JsValue, Value};

pub(super) enum Endpoint {
    Token,
    UserInfo,
}

impl Endpoint {
    pub(super) async fn read(self, response: reqwest::Response, url: &str) -> AuthResult<Value> {
        let field = match self {
            Self::Token => "tokenEndpoint",
            Self::UserInfo => "userInfoEndpoint",
        };
        let response = super::discovery::reject_endpoint_redirect(response, field, url)?;
        let status = response.status();
        if !status.is_success() {
            let reason = response
                .extensions()
                .get::<hyper::ext::ReasonPhrase>()
                .map_or_else(
                    || status.canonical_reason().unwrap_or_default().into(),
                    |phrase| String::from_utf8_lossy(phrase.as_bytes()),
                )
                .into_owned();
            let body = response
                .bytes()
                .await
                .map_err(|error| AuthError::internal(error.to_string()))?;
            let detail = crate::better_fetch::parse_body(&body, true);
            let description = match self {
                Self::Token => token_error_description(&detail, &reason, status),
                Self::UserInfo => user_info_error_description(&detail, reason)?,
            };
            return Err(AuthError::bad_request(description));
        }
        let value = crate::better_fetch::read_body(response)
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        match self {
            Self::Token if !value.is_truthy() => Err(AuthError::bad_request(
                "Token endpoint returned an empty response",
            )),
            Self::UserInfo if value.is_null() => {
                Err(AuthError::bad_request("userinfo_response_not_found"))
            }
            _ => Ok(value.to_json_value()?),
        }
    }
}

fn token_error_description(detail: &JsValue, reason: &str, status: reqwest::StatusCode) -> String {
    let nested = detail.get("error");
    [
        nested.and_then(|error| error.get("error_description")),
        detail.get("error_description"),
        nested.and_then(|error| error.get("message")),
        detail.get("message"),
    ]
    .into_iter()
    .flatten()
    .find_map(nonempty_string)
    .or_else(|| (!reason.is_empty()).then_some(reason))
    .or_else(|| {
        nested
            .and_then(|error| error.get("error"))
            .and_then(nonempty_string)
    })
    .or_else(|| nested.and_then(nonempty_string))
    .map_or_else(|| format!("HTTP {}", status.as_u16()), str::to_owned)
}

fn nonempty_string(value: &JsValue) -> Option<&str> {
    value.as_str().filter(|value| !value.is_empty())
}

fn user_info_error_description(detail: &JsValue, reason: String) -> AuthResult<String> {
    if let Some(message) = detail.get("message").filter(|message| message.is_truthy()) {
        return message.coerce_string().map_err(AuthError::internal);
    }
    if reason.is_empty() {
        return Ok("userinfo_response_error".into());
    }
    Ok(reason)
}

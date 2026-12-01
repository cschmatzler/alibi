use reqwest::{StatusCode, header::HeaderMap};
use serde_json::Value;
use std::{
    fmt,
    sync::LazyLock,
    time::{Duration, SystemTime},
};

pub(crate) struct Failure {
    name: &'static str,
    message: String,
    retryable: bool,
}

impl Failure {
    fn new(name: &'static str, message: impl Into<String>) -> Self {
        Self {
            name,
            message: message.into(),
            retryable: false,
        }
    }

    pub(super) fn unauthenticated() -> Self {
        if crate::release::environment("NODE_ENV").as_deref() == Some("production") {
            Self::new(
                "GatewayError",
                "Unauthenticated. Configure AI_GATEWAY_API_KEY or use a provider module. Learn more: https://ai-sdk.dev/unauthenticated-ai-gateway",
            )
        } else {
            Self::new(
                "GatewayAuthenticationError",
                concat!(
                    "\x1b[1m\x1b[31mUnauthenticated request to AI Gateway.\x1b[0m\n\n",
                    "To authenticate, set the \x1b[33mAI_GATEWAY_API_KEY\x1b[0m environment variable with your API key.\n\n",
                    "Alternatively, you can use a provider module instead of the AI Gateway.\n\n",
                    "Learn more: \x1b[34mhttps://ai-sdk.dev/unauthenticated-ai-gateway\x1b[0m\n\n",
                ),
            )
        }
    }

    pub(super) fn invalid_response(retryable: bool) -> Self {
        Self {
            retryable,
            ..Self::new(
                "GatewayResponseError",
                "Invalid error response format: Gateway request failed",
            )
        }
    }

    pub(super) fn http(status: StatusCode, body: &Value) -> Self {
        let retryable = status.is_server_error() || matches!(status.as_u16(), 408 | 409 | 429);
        let kind = body.pointer("/error/type").unwrap_or(&Value::Null);
        let code = body.pointer("/error/code").unwrap_or(&Value::Null);
        let generation_id = body.get("generationId").unwrap_or(&Value::Null);
        let Some(message) = body
            .pointer("/error/message")
            .and_then(Value::as_str)
            .filter(|_| {
                matches!(kind, Value::Null | Value::String(_))
                    && matches!(code, Value::Null | Value::String(_) | Value::Number(_))
                    && matches!(generation_id, Value::Null | Value::String(_))
            })
        else {
            return Self::invalid_response(retryable);
        };
        let name = match kind.as_str() {
            Some("authentication_error") => return Self::unauthenticated(),
            Some("invalid_request_error") => "GatewayInvalidRequestError",
            Some("rate_limit_exceeded") => "GatewayRateLimitError",
            Some("model_not_found") => "GatewayModelNotFoundError",
            Some("not_found") => "GatewayNotFoundError",
            Some("failed_dependency") => "GatewayFailedDependencyError",
            Some("forbidden") => "GatewayForbiddenError",
            _ => "GatewayInternalServerError",
        };
        let message = generation_id
            .as_str()
            .filter(|id| !id.is_empty())
            .map_or_else(|| message.to_owned(), |id| format!("{message} [{id}]"));
        Self {
            retryable,
            ..Self::new(name, message)
        }
    }

    pub(super) fn retry_delay(&self, attempt: u32, headers: &HeaderMap) -> Option<Duration> {
        if !self.retryable || attempt >= 3 {
            return None;
        }
        static FLOAT: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(
                r"^[+-]?(?:Infinity|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)",
            )
            .expect("valid regex for the number prefix of a Retry-After header")
        });
        let parse_float =
            |value: &str| FLOAT.find(value.trim_start())?.as_str().parse::<f64>().ok();
        let header = |key| headers.get(key).and_then(|value| value.to_str().ok());
        let delay = header("retry-after-ms").and_then(parse_float).or_else(|| {
            let retry_after = header("retry-after")?;
            parse_float(retry_after)
                .map(|seconds| seconds * 1000.0)
                .or_else(|| {
                    httpdate::parse_http_date(retry_after)
                        .ok()?
                        .duration_since(SystemTime::now())
                        .ok()
                        .map(|delay| delay.as_secs_f64() * 1000.0)
                })
        });
        Some(delay.filter(|ms| (0.0..60_000.0).contains(ms)).map_or_else(
            || Duration::from_secs(1 << attempt),
            |ms| Duration::from_secs_f64(ms / 1000.0),
        ))
    }

    pub(super) fn final_attempt(self, attempt: u32) -> Self {
        match attempt {
            1 => self,
            2 => Self::new(
                "AI_RetryError",
                format!(
                    "Failed after 2 attempts with non-retryable error: '{}'",
                    self.diagnostic(),
                ),
            ),
            _ => Self::new(
                "AI_RetryError",
                format!(
                    "Failed after {attempt} attempts. Last error: {}",
                    self.diagnostic(),
                ),
            ),
        }
    }

    pub(super) fn type_error(message: String) -> Self {
        Self::new("TypeError", message)
    }

    fn diagnostic(&self) -> String {
        format!("{}: {}", self.name, self.message)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(formatter)
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::new("Error", message)
    }
}

impl From<Failure> for String {
    fn from(error: Failure) -> Self {
        if error.name == "Error" {
            error.message
        } else {
            error.diagnostic()
        }
    }
}

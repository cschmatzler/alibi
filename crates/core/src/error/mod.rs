pub mod codes;

pub mod page;

use crate::types::{AuthRequest, AuthResponse, ErrorCodeMessageResponse};
use codes::upstream_code;
use thiserror::Error;

/// Authentication framework error types.
///
/// Each variant maps to an HTTP status code via [`AuthError::status_code`].
/// Use [`AuthError::to_auth_response`] to produce a standardized JSON response
/// matching the better-auth `OpenAPI` spec: `{ "message": "..." }`.
#[derive(Error, Debug)]
pub enum AuthError {
    /// An intentional public API error from application policy or input validation.
    ///
    /// The supplied message is returned verbatim, including for a 500 status.
    /// Use internal error variants for database failures or other private details.
    #[error("{message}")]
    Api {
        status: u16,
        code: Option<String>,
        message: String,
    },

    /// An intentional API error with a protocol-specific response body.
    #[error("{message}")]
    ApiDocument {
        status: u16,
        message: String,
        body: Box<crate::utils::json::JsValue>,
    },

    /// A documented upstream API error whose message is safe to return publicly.
    #[error("{message}")]
    Upstream {
        /// HTTP response status defined by the upstream endpoint.
        status: u16,
        /// Stable upstream error code.
        code: &'static str,
        /// Documented public error message. Never include internal failure details.
        message: &'static str,
    },

    #[error("{0}")]
    BadRequest(String),

    #[error("Invalid request: {0}")]
    InvalidRequest(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Invalid email or password")]
    InvalidCredentials,

    #[error("Authentication required")]
    Unauthenticated,

    #[error("{0}")]
    AuthenticationFailed(String),

    #[error("Session not found or expired")]
    SessionNotFound,

    #[error("{0}")]
    Forbidden(String),

    /// A session-create lifecycle hook explicitly cancelled creation.
    /// Callers may apply endpoint-specific null-session behavior; the default
    /// public response retains the existing cancellation status and message.
    #[error("session creation cancelled by database hook")]
    SessionCreationCancelled,

    /// A user-create database hook explicitly cancelled creation.
    /// Endpoint owners may map the absent user differently from a genuine
    /// application Forbidden error with the same text.
    #[error("user creation cancelled by database hook")]
    UserCreationCancelled,

    #[error("{0}")]
    BannedUser(String),

    #[error("Insufficient permissions")]
    Unauthorized,

    #[error("User not found")]
    UserNotFound,

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Conflict(String),

    #[error("{0}")]
    MethodNotAllowed(String),

    #[error("{0}")]
    PayloadTooLarge(String),

    #[error("{0}")]
    UnprocessableEntity(String),

    /// `retry_after` is the number of seconds until the next request is
    /// admitted; responses publish it as `X-Retry-After`.
    #[error("Too many requests")]
    RateLimited { retry_after: Option<f64> },

    #[error("{0}")]
    NotImplemented(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error(transparent)]
    SchemaMismatch(#[from] crate::store::SchemaMismatch),

    #[error("Database error: {0}")]
    Database(#[from] DatabaseError),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Plugin error: {plugin} - {message}")]
    Plugin { plugin: String, message: String },

    #[error("Internal server error: {0}")]
    Internal(String),

    /// Authentication or encoding of encrypted persistence data failed.
    /// HTTP callers receive an empty 500; private details are logged.
    #[error("Encrypted authentication data failed: {0}")]
    Encryption(String),

    /// An ordinary application callback failure whose HTTP contract is an empty 500.
    /// The private cause is logged, never sent to the client. Explicit API errors
    /// retain their own response and must not be wrapped in this variant.
    #[error("Application callback failed: {0}")]
    CallbackFailure(Box<Self>),

    #[error("Password hashing error: {0}")]
    PasswordHash(String),

    #[error("JWT error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),
}

impl AuthError {
    #[must_use]
    pub const fn verification_creation_failed() -> Self {
        Self::Upstream {
            status: 500,
            code: codes::FAILED_TO_CREATE_VERIFICATION,
            message: "Unable to create verification",
        }
    }

    /// Whether the database identified a unique constraint violation.
    #[must_use]
    pub fn is_unique_violation(&self) -> bool {
        let mut error = self;
        while let Self::CallbackFailure(wrapped) = error {
            error = wrapped;
        }
        let Self::Database(database) = error else {
            return false;
        };
        let mut error = database;
        while let DatabaseError::RetryableTransaction { error: inner, .. } = error {
            error = inner;
        }
        match error {
            DatabaseError::DriverConstraint { unique, .. } => *unique,
            DatabaseError::Constraint(message) => {
                let message = message.to_ascii_lowercase();
                message.contains("unique constraint")
                    || message.contains("unique key constraint")
                    || message.contains("duplicate entry")
                    || message.contains("duplicate key")
                    || message.contains("e11000")
            }
            _ => false,
        }
    }

    /// HTTP status code for this error.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Api { status, .. }
            | Self::ApiDocument { status, .. }
            | Self::Upstream { status, .. } => *status,
            Self::BadRequest(_) | Self::InvalidRequest(_) | Self::Validation(_) => 400,
            Self::InvalidCredentials
            | Self::Unauthenticated
            | Self::AuthenticationFailed(_)
            | Self::SessionNotFound => 401,
            Self::Forbidden(_)
            | Self::SessionCreationCancelled
            | Self::UserCreationCancelled
            | Self::BannedUser(_)
            | Self::Unauthorized => 403,
            Self::UserNotFound | Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::MethodNotAllowed(_) => 405,
            Self::PayloadTooLarge(_) => 413,
            Self::UnprocessableEntity(_) => 422,
            Self::RateLimited { .. } => 429,
            Self::NotImplemented(_) => 501,
            Self::Config(_)
            | Self::Database(_)
            | Self::SchemaMismatch(_)
            | Self::Serialization(_)
            | Self::Plugin { .. }
            | Self::Internal(_)
            | Self::Encryption(_)
            | Self::CallbackFailure(_)
            | Self::PasswordHash(_)
            | Self::Jwt(_) => 500,
        }
    }

    pub(crate) fn api_document(&self) -> Option<&crate::utils::json::JsValue> {
        match self {
            Self::ApiDocument { body, .. } => Some(body.as_ref()),
            _ => None,
        }
    }

    /// Mark an ordinary application callback failure, whose HTTP contract is an
    /// empty 500. Explicit API errors keep their own public response.
    pub(crate) fn into_callback_failure(self) -> Self {
        match self {
            Self::Api { .. }
            | Self::ApiDocument { .. }
            | Self::Upstream { .. }
            | Self::CallbackFailure(_) => self,
            other => Self::CallbackFailure(Box::new(other)),
        }
    }

    /// Resolve the wire error code for a message, if upstream defines one.
    ///
    /// better-auth 1.5 replaced message-derived codes with explicit constants,
    /// and only errors built from one of those constants carry a `code` at all
    /// (`APIError.from` sets it; a plain `new APIError(status, { message })`
    /// does not). So an unknown message yields `None` and the field is omitted,
    /// rather than being back-derived from the text.
    pub fn code_from_message(message: &str) -> Option<String> {
        upstream_code(message).map(str::to_owned)
    }

    /// Compute the HTTP status, error code, and user-facing message.
    ///
    /// The code is `None` for messages upstream has no constant for; those
    /// responses carry only a `message`.
    ///
    /// Internal errors (500) are logged and replaced with a generic message
    /// to avoid leaking details.
    pub fn error_payload(&self) -> (u16, Option<String>, String) {
        let status = self.status_code();
        let (code, message) = match self {
            Self::Api { code, message, .. } => (code.clone(), message.clone()),
            Self::ApiDocument { message, .. } => (None, message.clone()),
            Self::Upstream { code, message, .. } => {
                (Some((*code).to_owned()), (*message).to_owned())
            }
            Self::BannedUser(message) => (Some(codes::BANNED_USER.to_owned()), message.clone()),
            _ => {
                let message = match status {
                    500 => {
                        tracing::error!(error = %self, "Internal server error");
                        "Internal server error".to_owned()
                    }
                    _ => self.to_string(),
                };
                let code = Self::code_from_message(&message);
                (code, message)
            }
        };
        (status, code, message)
    }

    /// Convert this error into a standardized [`AuthResponse`] matching the
    /// better-auth spec: `{ "code": "...", "message": "..." }`.
    ///
    /// Named `to_auth_response` to avoid collision with Axum's
    /// `IntoResponse::into_response` when the `axum` feature is enabled.
    #[must_use]
    pub fn to_auth_response(self) -> AuthResponse {
        if let Self::ApiDocument {
            status,
            message,
            body,
        } = &self
        {
            return AuthResponse::json_value(*status, body)
                .unwrap_or_else(|_| AuthResponse::text(*status, message));
        }
        if matches!(&self, Self::CallbackFailure(_) | Self::Encryption(_)) {
            tracing::error!(error = %self, "Authentication operation failed");
            return AuthResponse::new(500);
        }
        let ordinary = self.status_code() == 500 && !crate::endpoint::is_endpoint_api_error(&self);
        let retry_after = self.retry_after_header();
        let (status, code, message) = self.error_payload();
        let response = AuthResponse::json(
            status,
            &ErrorCodeMessageResponse {
                code,
                message: message.clone(),
            },
        )
        .unwrap_or_else(|_| AuthResponse::text(status, &message));
        let response = if ordinary {
            response.with_header("Content-Type", "application/json;charset=utf-8")
        } else {
            response
        };
        match retry_after {
            Some(seconds) => response.with_header("X-Retry-After", seconds),
            None => response,
        }
    }

    /// The `X-Retry-After` value of a rate-limit rejection, formatted as the
    /// rate-limit middleware publishes it.
    fn retry_after_header(&self) -> Option<String> {
        match self {
            Self::RateLimited {
                retry_after: Some(seconds),
            } => Some(ryu_js::Buffer::new().format(*seconds).to_owned()),
            _ => None,
        }
    }

    /// A `429` rejection that tells the client to retry after `retry_after` seconds,
    /// such as [`RateLimitDecision::Blocked`](crate::middleware::RateLimitDecision::Blocked)'s.
    #[must_use]
    pub const fn rate_limited(retry_after: f64) -> Self {
        Self::RateLimited {
            retry_after: Some(retry_after),
        }
    }

    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest(message.into())
    }

    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden(message.into())
    }

    #[must_use]
    pub fn banned_user(message: impl Into<String>) -> Self {
        Self::BannedUser(message.into())
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    #[must_use]
    pub fn method_not_allowed(message: impl Into<String>) -> Self {
        Self::MethodNotAllowed(message.into())
    }

    #[must_use]
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::PayloadTooLarge(message.into())
    }

    #[must_use]
    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self::NotImplemented(message.into())
    }

    #[must_use]
    pub fn plugin(plugin: &str, message: impl Into<String>) -> Self {
        Self::Plugin {
            plugin: plugin.to_owned(),
            message: message.into(),
        }
    }

    #[must_use]
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config(message.into())
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    #[must_use]
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation(message.into())
    }

    #[must_use]
    pub fn authentication_failed(message: impl Into<String>) -> Self {
        Self::AuthenticationFailed(message.into())
    }
}

#[derive(Error, Debug)]
pub enum DatabaseError {
    /// Multiple physical rows share a provider identity; ownership is ambiguous.
    #[error(
        "Multiple accounts match the same accountId for provider {provider:?}. Resolve duplicate account identities before continuing."
    )]
    AmbiguousAccount { provider: String },

    #[error("Connection error: {0}")]
    Connection(String),

    #[error("Query error: {0}")]
    Query(String),

    #[error("Migration error: {0}")]
    Migration(String),

    #[error("Constraint violation: {0}")]
    Constraint(String),

    /// A native driver classified the constraint independently of the diagnostic text.
    #[error("Constraint violation: {message}")]
    DriverConstraint { message: String, unique: bool },

    #[error("Transaction error: {0}")]
    Transaction(String),

    /// A driver classified the current transaction attempt as retryable.
    #[error("{error}")]
    RetryableTransaction {
        error: Box<DatabaseError>,
        #[source]
        driver: Box<dyn std::error::Error + Send + Sync>,
    },
}

pub type AuthResult<T> = Result<T, AuthError>;

#[cfg(feature = "axum")]
impl axum::response::IntoResponse for AuthError {
    fn into_response(self) -> axum::response::Response {
        self.to_auth_response().into_response()
    }
}

/// Convert `validator::ValidationErrors` into a standardized error response body.
///
/// Returns a 400 response with `{ "code": "VALIDATION_ERROR", "message": "[body.field] ..." }`
/// matching the TS better-auth error shape.
#[must_use]
pub fn validation_error_response(errors: &validator::ValidationErrors) -> AuthResponse {
    let messages: Vec<String> = errors
        .field_errors()
        .into_iter()
        .flat_map(|(field, errs)| {
            errs.iter().map(move |e| {
                let msg = e
                    .message
                    .as_ref()
                    .map_or_else(|| format!("Invalid value for {field}"), ToString::to_string);
                format!("[body.{field}] {msg}")
            })
        })
        .collect();
    let message = messages.join("; ");
    let body = ErrorCodeMessageResponse {
        code: Some(codes::VALIDATION_ERROR.to_owned()),
        message,
    };

    // Upstream answers 400, not 422, for validation failures.
    AuthResponse::json(400, &body).unwrap_or_else(|_| AuthResponse::text(400, "Validation failed"))
}

/// Validate a request body, returning a parsed + validated value or an error response.
///
/// # Errors
///
/// Returns an error response if the request body is missing, malformed, or fails validation.
pub fn validate_request_body<T>(req: &AuthRequest) -> Result<T, AuthResponse>
where
    T: serde::de::DeserializeOwned + validator::Validate + 'static,
{
    let value: T = req.body_as_json().map_err(|e| {
        let message = format!("Invalid JSON: {e}");
        let code = AuthError::code_from_message(&message);
        AuthResponse::json(400, &ErrorCodeMessageResponse { code, message })
            .unwrap_or_else(|_| AuthResponse::text(400, "Invalid JSON"))
    })?;

    value
        .validate()
        .map_err(|e| validation_error_response(&e))?;
    Ok(value)
}

// LCOV_EXCL_START
#[cfg(test)]
mod tests {
    #[test]
    fn driver_constraint_classification_takes_precedence_over_the_message() {
        use super::{AuthError, DatabaseError};

        let recognized = AuthError::Database(DatabaseError::DriverConstraint {
            message: "La clave ya existe".into(),
            unique: true,
        });
        let foreign_key = AuthError::Database(DatabaseError::DriverConstraint {
            message: "insert on table \"duplicate key\" violates foreign key constraint".into(),
            unique: false,
        });
        assert!(recognized.is_unique_violation());
        assert!(!AuthError::CallbackFailure(Box::new(foreign_key)).is_unique_violation());
    }

    use super::*;

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn bad_request_is_400() {
        assert_eq!(AuthError::bad_request("oops").status_code(), 400);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn invalid_request_is_400() {
        assert_eq!(AuthError::InvalidRequest("x".into()).status_code(), 400);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn validation_is_400() {
        assert_eq!(AuthError::validation("x").status_code(), 400);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn invalid_credentials_is_401() {
        assert_eq!(AuthError::InvalidCredentials.status_code(), 401);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn unauthenticated_is_401() {
        assert_eq!(AuthError::Unauthenticated.status_code(), 401);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn session_not_found_is_401() {
        assert_eq!(AuthError::SessionNotFound.status_code(), 401);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn forbidden_is_403() {
        assert_eq!(AuthError::forbidden("nope").status_code(), 403);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn unauthorized_is_403() {
        assert_eq!(AuthError::Unauthorized.status_code(), 403);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn not_found_is_404() {
        assert_eq!(AuthError::not_found("gone").status_code(), 404);
        assert_eq!(AuthError::UserNotFound.status_code(), 404);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn conflict_is_409() {
        assert_eq!(AuthError::conflict("dup").status_code(), 409);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn unprocessable_entity_is_422() {
        assert_eq!(
            AuthError::UnprocessableEntity("x".into()).status_code(),
            422
        );
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn rate_limited_is_429() {
        assert_eq!(
            AuthError::RateLimited { retry_after: None }.status_code(),
            429
        );
    }

    // Application routes answer with the built-in middleware's retry header.
    #[test]
    fn rate_limited_responses_publish_retry_after() {
        for (seconds, header) in [(9.0, "9"), (2.5, "2.5")] {
            let response = AuthError::rate_limited(seconds).to_auth_response();
            assert_eq!(response.status, 429);
            assert_eq!(
                response.headers.get("X-Retry-After").map(String::as_str),
                Some(header)
            );
            #[cfg(feature = "axum")]
            {
                let response =
                    axum::response::IntoResponse::into_response(AuthError::rate_limited(seconds));
                assert_eq!(response.status(), 429);
                assert_eq!(response.headers()["x-retry-after"], header);
            }
        }
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn not_implemented_is_501() {
        assert_eq!(AuthError::not_implemented("todo").status_code(), 501);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn internal_errors_are_500() {
        assert_eq!(AuthError::config("bad").status_code(), 500);
        assert_eq!(AuthError::internal("fail").status_code(), 500);
        assert_eq!(AuthError::plugin("p", "m").status_code(), 500);
        assert_eq!(AuthError::PasswordHash("h".into()).status_code(), 500);
        assert_eq!(
            AuthError::Database(DatabaseError::Connection("c".into())).status_code(),
            500
        );
    }

    // Upstream reference: BASE_ERROR_CODES in @better-auth/core — a message
    // upstream defines a constant for carries that constant.
    #[test]
    fn code_from_message_returns_the_upstream_constant() {
        assert_eq!(
            AuthError::code_from_message("User not found").as_deref(),
            Some("USER_NOT_FOUND")
        );
    }

    // Upstream reference: packages/core/src/error/index.ts :: `APIError.from`
    // attaches a code, while `new APIError(status, { message })` does not — so
    // a message outside every upstream table has no code on the wire.
    #[test]
    fn code_from_message_is_none_for_unknown_messages() {
        assert_eq!(AuthError::code_from_message("invalid email!"), None);
        assert_eq!(AuthError::code_from_message("Email is the same"), None);
        assert_eq!(AuthError::code_from_message(""), None);
    }

    // Upstream reference: plugin tables built with `defineErrorCodes` are part
    // of the same vocabulary, not just the base set.
    #[test]
    fn code_from_message_covers_plugin_tables() {
        assert_eq!(
            AuthError::code_from_message("Username is already taken. Please try another.")
                .as_deref(),
            Some("USERNAME_IS_ALREADY_TAKEN")
        );
    }

    // Upstream reference: BASE_ERROR_CODES in @better-auth/core ::
    // packages/core/src/error/codes.ts — codes are explicit constants since
    // better-auth 1.5, so these must not be re-derived from the message.
    #[test]
    fn base_error_codes_are_not_derived_from_the_message() {
        for (message, expected) in [
            ("Invalid callbackURL", "INVALID_CALLBACK_URL"),
            ("Invalid redirectURL", "INVALID_REDIRECT_URL"),
            ("Invalid errorCallbackURL", "INVALID_ERROR_CALLBACK_URL"),
            (
                "Invalid newUserCallbackURL",
                "INVALID_NEW_USER_CALLBACK_URL",
            ),
            ("Email is already verified", "EMAIL_ALREADY_VERIFIED"),
            (
                "Verification email isn't enabled",
                "VERIFICATION_EMAIL_NOT_ENABLED",
            ),
            (
                "Session expired. Re-authenticate to perform this action.",
                "SESSION_EXPIRED",
            ),
            (
                "Cross-site navigation login blocked. This request appears to be a CSRF attack.",
                "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED",
            ),
        ] {
            assert_eq!(
                AuthError::code_from_message(message).as_deref(),
                Some(expected),
                "message {message:?} must carry the upstream constant"
            );
        }
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn error_payload_for_client_error() {
        // Not an upstream message, so it goes out without a code.
        let (status, code, message) = AuthError::bad_request("Missing field").error_payload();
        assert_eq!(status, 400);
        assert_eq!(code, None);
        assert_eq!(message, "Missing field");

        let (status_2, code_2, message_2) =
            AuthError::bad_request("Field is required").error_payload();
        assert_eq!(status_2, 400);
        assert_eq!(code_2.as_deref(), Some("MISSING_FIELD"));
        assert_eq!(message_2, "Field is required");
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn error_payload_for_internal_error_hides_details() {
        let (status, _code, message) = AuthError::internal("secret detail").error_payload();
        assert_eq!(status, 500);
        assert_eq!(message, "Internal server error");
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn to_auth_response_returns_correct_status() {
        let resp = AuthError::bad_request("oops").to_auth_response();
        assert_eq!(resp.status, 400);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn to_auth_response_body_contains_code_and_message() {
        let resp = AuthError::UserNotFound.to_auth_response();
        assert_eq!(resp.status, 404);
        let body: serde_json::Value =
            serde_json::from_slice(&resp.body).expect("response body should be valid JSON");
        assert_eq!(
            (*(body).get("code").unwrap_or(&serde_json::Value::Null)),
            "USER_NOT_FOUND"
        );
        assert_eq!(
            (*(body).get("message").unwrap_or(&serde_json::Value::Null)),
            "User not found"
        );
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn constructor_helpers_produce_correct_variants() {
        // Each helper should produce the expected Display output
        assert_eq!(AuthError::bad_request("x").to_string(), "x");
        assert_eq!(AuthError::forbidden("x").to_string(), "x");
        assert_eq!(AuthError::not_found("x").to_string(), "x");
        assert_eq!(AuthError::conflict("x").to_string(), "x");
        assert_eq!(AuthError::not_implemented("x").to_string(), "x");
        assert_eq!(AuthError::config("x").to_string(), "Configuration error: x");
        assert_eq!(
            AuthError::internal("x").to_string(),
            "Internal server error: x"
        );
        assert_eq!(
            AuthError::validation("x").to_string(),
            "Validation error: x"
        );
        assert_eq!(
            AuthError::plugin("p", "m").to_string(),
            "Plugin error: p - m"
        );
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn database_error_display() {
        let e = DatabaseError::Connection("timeout".into());
        assert_eq!(e.to_string(), "Connection error: timeout");
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn database_error_converts_to_auth_error() {
        let db_err = DatabaseError::Query("bad sql".into());
        let auth_err: AuthError = db_err.into();
        assert_eq!(auth_err.status_code(), 500);
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn validation_error_response_serializes_field_errors() {
        let mut errors = validator::ValidationErrors::new();
        let mut error = validator::ValidationError::new("email");
        error.message = Some("Email is invalid".into());
        errors.add("email", error);

        let resp = validation_error_response(&errors);
        assert_eq!(resp.status, 400);
        let body: serde_json::Value =
            serde_json::from_slice(&resp.body).expect("response body should be valid JSON");
        assert_eq!(
            (*(body).get("code").unwrap_or(&serde_json::Value::Null)),
            "VALIDATION_ERROR"
        );
        assert_eq!(
            (*(body).get("message").unwrap_or(&serde_json::Value::Null)),
            "[body.email] Email is invalid"
        );
    }

    // Rust-specific surface: `AuthError` and Rust-side response/error conversion behavior are public Rust library APIs with no direct TS analogue.
    #[test]
    fn fixed_message_variants_display() {
        assert_eq!(
            AuthError::InvalidCredentials.to_string(),
            "Invalid email or password"
        );
        assert_eq!(
            AuthError::Unauthenticated.to_string(),
            "Authentication required"
        );
        assert_eq!(
            AuthError::SessionNotFound.to_string(),
            "Session not found or expired"
        );
        assert_eq!(
            AuthError::Unauthorized.to_string(),
            "Insufficient permissions"
        );
        assert_eq!(AuthError::UserNotFound.to_string(), "User not found");
        assert_eq!(
            AuthError::RateLimited { retry_after: None }.to_string(),
            "Too many requests"
        );
    }

    // The framework-neutral response conversion is distinct from Axum's HTTP path.
    #[test]
    fn callback_failure_transport_preserves_empty_body_and_public_api_errors() {
        let response = AuthError::CallbackFailure(Box::new(AuthError::internal("private cause")))
            .to_auth_response();
        assert_eq!(response.status, 500);
        assert_eq!(response.body, Vec::<u8>::new());
        assert!(response.headers.get("content-type").is_none());

        let internal = AuthError::internal("private cause").to_auth_response();
        assert_eq!(internal.status, 500);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&internal.body).unwrap(),
            serde_json::json!({"message":"Internal server error"})
        );
        let explicit = AuthError::Api {
            status: 500,
            code: Some("APPLICATION_ERROR".into()),
            message: "public error".into(),
        }
        .to_auth_response();
        assert_eq!(explicit.status, 500);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&explicit.body).unwrap(),
            serde_json::json!({"code":"APPLICATION_ERROR","message":"public error"})
        );
    }
}
// LCOV_EXCL_STOP

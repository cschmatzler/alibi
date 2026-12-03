//! Diagnostics returned by standalone OIDC discovery and mapped at the SSO API boundary.

use alibi_core::{AuthError, utils::json::JsValue};
use std::{error::Error, fmt};

/// A classified failure from the issuer's discovery configuration or response.
#[derive(Debug)]
pub struct DiscoveryError {
    /// Stable discovery error code.
    pub code: &'static str,
    /// Diagnostic before the SSO endpoint adds its public message prefix.
    pub message: String,
    /// Structured details specific to the diagnostic.
    pub details: JsValue,
    cause: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl DiscoveryError {
    pub(super) fn new(
        code: &'static str,
        message: impl Into<String>,
        details: impl Into<JsValue>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            details: details.into(),
            cause: None,
        }
    }

    pub(super) fn caused_by(
        mut self,
        cause: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        self.cause = Some(Box::new(cause));
        self
    }
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for DiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause.as_deref().map(|cause| cause as &dyn Error)
    }
}

/// A discovery diagnostic or an underlying runtime error.
#[derive(Debug)]
pub enum DiscoveryFailure {
    Discovery(DiscoveryError),
    Runtime(AuthError),
}

impl fmt::Display for DiscoveryFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovery(error) => fmt::Display::fmt(error, formatter),
            Self::Runtime(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl Error for DiscoveryFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Discovery(error) => Some(error),
            Self::Runtime(error) => Some(error),
        }
    }
}

impl From<DiscoveryError> for DiscoveryFailure {
    fn from(error: DiscoveryError) -> Self {
        Self::Discovery(error)
    }
}

impl From<AuthError> for DiscoveryFailure {
    fn from(error: AuthError) -> Self {
        Self::Runtime(error)
    }
}

impl From<DiscoveryFailure> for AuthError {
    fn from(error: DiscoveryFailure) -> Self {
        match error {
            DiscoveryFailure::Discovery(error) => error.into(),
            DiscoveryFailure::Runtime(error) => error,
        }
    }
}

impl From<DiscoveryError> for AuthError {
    fn from(error: DiscoveryError) -> Self {
        let (status, prefix) = api_mapping(error.code);
        Self::Api {
            status,
            code: Some(error.code.into()),
            message: format!("{prefix}{}", error.message),
        }
    }
}

pub(super) fn api_mapping(code: &str) -> (u16, &'static str) {
    match code {
        "discovery_timeout" => (502, "OIDC discovery timed out: "),
        "discovery_unexpected_error" => (502, "OIDC discovery failed: "),
        "discovery_not_found" => (
            400,
            "OIDC discovery endpoint not found. The issuer may not support OIDC discovery, or the URL is incorrect. ",
        ),
        "discovery_invalid_url" => (400, "Invalid OIDC endpoint URL: "),
        "discovery_untrusted_origin" => (400, "Untrusted OIDC discovery URL: "),
        "discovery_invalid_json" => (400, "OIDC discovery returned invalid data: "),
        "discovery_incomplete" => (400, "OIDC discovery document is missing required fields: "),
        "issuer_mismatch" => (400, "OIDC issuer mismatch: "),
        "unsupported_token_auth_method" => (400, "Incompatible OIDC provider: "),
        "discovery_private_host" | "oidc_endpoint_redirect" => (400, ""),
        _ => (500, "Unexpected discovery error: "),
    }
}

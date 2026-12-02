//! WHATWG URL composition and scheme checks shared by auth handlers.

use crate::{AuthError, AuthResult};
use ::url::{Position, Url, form_urlencoded};

const REFERENCE_ORIGIN: &str = "https://better-auth.invalid";

pub(super) fn is_dangerous_scheme(scheme: &str) -> bool {
    matches!(scheme, "javascript" | "data" | "vbscript")
}

/// Allow relative paths and absolute URLs with non-executable schemes.
#[must_use]
pub fn is_safe_url_scheme(value: &str) -> bool {
    !Url::parse(value).is_ok_and(|url| is_dangerous_scheme(url.scheme()))
}

/// Remove the auth base path and trailing slashes from an absolute URL's pathname.
#[must_use]
pub fn normalize_pathname(request_url: &str, base_path: &str) -> String {
    Url::parse(request_url).map_or_else(
        |_| "/".to_owned(),
        |url| super::normalize_auth_path(url.path(), base_path).to_owned(),
    )
}

/// Append form-encoded pairs before the fragment of an absolute or root-relative URL.
/// Existing query text and parameter order are preserved. Callers validate untrusted input.
///
/// # Errors
/// Returns an error when the URL cannot be parsed or a relative URL changes authority.
pub fn append_query_params<K: AsRef<str>, V: AsRef<str>>(
    input: &str,
    params: impl IntoIterator<Item = (K, V)>,
) -> AuthResult<String> {
    let invalid_relative =
        || AuthError::internal("Expected an absolute or root-relative URL").into_callback_failure();
    if input.starts_with("//") || input.starts_with("/\\") {
        return Err(invalid_relative());
    }
    let relative = input.starts_with('/');
    let parsed = if relative {
        Url::parse(REFERENCE_ORIGIN).and_then(|origin| origin.join(input))
    } else {
        Url::parse(input)
    };
    let mut url = parsed.map_err(|_| AuthError::internal("Invalid URL").into_callback_failure())?;
    if relative && url.origin().ascii_serialization() != REFERENCE_ORIGIN {
        return Err(invalid_relative());
    }

    let mut query = form_urlencoded::Serializer::new(String::new());
    _ = query.extend_pairs(params);
    let query = query.finish();
    if query.is_empty() {
        return Ok(input.to_owned());
    }
    let existing = url.query().unwrap_or_default();
    let separator = if existing.is_empty() || existing.ends_with('&') {
        ""
    } else {
        "&"
    };
    url.set_query(Some(&format!("{existing}{separator}{query}")));
    Ok(if relative {
        url[Position::BeforePath..].to_owned()
    } else {
        url.into()
    })
}

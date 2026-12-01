//! Email validation and reserved placeholder addresses.

// This is the exact practical-email grammar used by the pinned Zod runtime.
// The HTML5/validator grammar accepts addresses such as `x@y.c` and local
// punctuation which Better Auth rejects, so those validators are unsuitable.
#[must_use]
pub fn is_valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty() || local.split('.').any(str::is_empty) {
        return false;
    }
    if !local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_'+-.".contains(&b))
        || !local
            .as_bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b"_+-".contains(b))
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() > 1
        && labels
            .last()
            .is_some_and(|last| last.len() >= 2 && last.bytes().all(|b| b.is_ascii_alphabetic()))
        && labels.iter().all(|label| {
            label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// The source identifier and namespace do not form a valid placeholder address.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("Invalid placeholder email")]
pub struct InvalidPlaceholderEmail;

/// Produce a stable, non-routable email address on the reserved placeholder domain.
pub fn create_placeholder_email(
    identifier: &str,
    namespace: &str,
) -> Result<String, InvalidPlaceholderEmail> {
    let email = format!("{identifier}@{namespace}.placeholder.invalid");
    if is_valid_email(&email) {
        Ok(email)
    } else {
        Err(InvalidPlaceholderEmail)
    }
}

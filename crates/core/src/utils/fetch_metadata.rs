//! Read the Fetch Metadata mode without treating repeated fields as one value.

/// Return the Fetch Metadata mode when the request sent exactly one value.
#[must_use]
pub fn fetch_mode<'a>(
    headers: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> Option<&'a str> {
    let mut values = headers
        .into_iter()
        .filter_map(|(name, value)| name.eq_ignore_ascii_case("sec-fetch-mode").then_some(value));
    let value = values.next()?;
    values
        .next()
        .is_none()
        .then(|| value.trim_matches([' ', '\t', '\r', '\n']))
}

/// Detect a browser fetch with the CORS mode.
#[must_use]
pub fn is_browser_fetch_request<'a>(
    headers: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> bool {
    fetch_mode(headers) == Some("cors")
}

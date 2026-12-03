use super::{
    decode_cookie_value, parse_cookie_header, serialize_request_cookies, valid_cookie_name,
};
use crate::utils::{datetime::parse_date_millis, javascript::trim};
use indexmap::IndexMap;

/// Attribute values from an outbound `Set-Cookie` header.
#[derive(Clone, Debug, PartialEq)]
pub enum SetCookieAttribute {
    Text(String),
    Flag,
    MaxAge(f64),
    Expires(Option<i64>),
    Missing,
}

/// A cookie value and its parsed response attributes.
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedSetCookie {
    pub value: String,
    pub attributes: IndexMap<String, SetCookieAttribute>,
}

impl ParsedSetCookie {
    #[must_use]
    pub fn max_age(&self) -> Option<f64> {
        match self.attributes.get("max-age") {
            Some(SetCookieAttribute::MaxAge(age)) => Some(*age),
            _ => None,
        }
    }

    /// The standard attributes, using the names accepted by cookie setters.
    pub fn cookie_options(&self) -> impl Iterator<Item = (&'static str, &SetCookieAttribute)> {
        [
            ("max-age", "maxAge"),
            ("expires", "expires"),
            ("domain", "domain"),
            ("path", "path"),
            ("secure", "secure"),
            ("httponly", "httpOnly"),
            ("samesite", "sameSite"),
            ("partitioned", "partitioned"),
        ]
        .into_iter()
        .filter_map(|(attribute, option)| {
            self.attributes.get(attribute).map(|value| (option, value))
        })
    }
}

/// Split joined `Set-Cookie` lines while keeping commas inside expiry dates.
#[must_use]
pub fn split_set_cookie_header(header: &str) -> Vec<&str> {
    let bytes = header.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    for (index, _) in header.match_indices(',') {
        let next = bytes[index + 1..]
            .iter()
            .find(|byte| matches!(byte, b'=' | b';' | b','));
        if next == Some(&b'=') {
            let part = trim(&header[start..index]);
            if !part.is_empty() {
                parts.push(part);
            }
            start = index + 1;
        }
    }
    let last = trim(&header[start..]);
    if !last.is_empty() {
        parts.push(last);
    }
    parts
}

/// Parse outbound cookie names, decoded values, and original attributes.
#[must_use]
pub fn parse_set_cookie_header(header: &str) -> IndexMap<String, ParsedSetCookie> {
    split_set_cookie_header(header)
        .into_iter()
        .filter_map(|cookie| {
            let mut parts = cookie.split(';').map(trim);
            let name_value = parts.next().unwrap_or_default();
            let (name, value) = name_value.split_once('=').unwrap_or((name_value, ""));
            if name.is_empty() {
                return None;
            }
            let value = value
                .strip_prefix('"')
                .and_then(|inner| inner.strip_suffix('"'))
                .unwrap_or(value);
            let attributes = parts.map(parse_attribute).collect();
            Some((
                name.to_owned(),
                ParsedSetCookie {
                    value: decode_cookie_value(value).into_owned(),
                    attributes,
                },
            ))
        })
        .collect()
}

fn parse_attribute(attribute: &str) -> (String, SetCookieAttribute) {
    use SetCookieAttribute::{Expires, Flag, MaxAge, Missing, Text};
    let (name, value) = attribute.split_once('=').unwrap_or((attribute, ""));
    let name = trim(name).to_lowercase();
    let trimmed = trim(value);
    let parsed = match name.as_str() {
        "secure" | "httponly" | "partitioned" => Flag,
        "max-age" if !value.is_empty() => MaxAge(decimal_prefix(trimmed)),
        "expires" if !value.is_empty() => Expires(parse_date_millis(trimmed)),
        "samesite" if !value.is_empty() => Text(trimmed.to_lowercase()),
        "path" | "domain" if !value.is_empty() => Text(trimmed.to_owned()),
        "max-age" | "expires" | "samesite" | "path" | "domain" => Missing,
        _ if value.is_empty() => Flag,
        _ => Text(trimmed.to_owned()),
    };
    (name, parsed)
}

fn decimal_prefix(value: &str) -> f64 {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    let offset = value.len() - digits.len();
    let length = digits.bytes().take_while(u8::is_ascii_digit).count();
    value[..offset + length].parse().unwrap_or(f64::NAN)
}

/// Merge response cookies into a request's `Cookie` header.
#[must_use]
pub fn apply_set_cookies<'a>(header: &str, values: impl IntoIterator<Item = &'a str>) -> String {
    let mut cookies = parse_cookie_header(header);
    for value in values {
        for (name, cookie) in parse_set_cookie_header(value) {
            if valid_cookie_name(&name) {
                _ = cookies.insert(name, cookie.value);
            }
        }
    }
    serialize_request_cookies(&cookies)
}

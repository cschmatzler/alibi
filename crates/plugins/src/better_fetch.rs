//! Response-body handling shared by plugins that use Better Fetch upstream.

use alibi_core::utils::json::{JsObject, JsValue, parse_value};

pub(crate) fn status_text(response: &reqwest::Response) -> std::borrow::Cow<'_, str> {
    response
        .extensions()
        .get::<hyper::ext::ReasonPhrase>()
        .map_or_else(
            || {
                response
                    .status()
                    .canonical_reason()
                    .unwrap_or_default()
                    .into()
            },
            |phrase| String::from_utf8_lossy(phrase.as_bytes()),
        )
}

pub(crate) fn is_text_response(content_type: &str) -> bool {
    let media = content_type.split(';').next().unwrap_or_default();
    let json = media
        .to_ascii_lowercase()
        .strip_prefix("application/")
        .is_some_and(|subtype| {
            subtype == "json"
                || subtype.strip_suffix("+json").is_some_and(|prefix| {
                    prefix
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_!#$%&*.^`~-".contains(&byte))
                })
        });
    content_type.is_empty()
        || json
        || media.starts_with("text/")
        || matches!(
            media,
            "image/svg" | "application/xml" | "application/xhtml" | "application/html"
        )
}

pub(crate) fn parse_body(body: &[u8], textual: bool) -> JsValue {
    if !textual {
        // A Blob is truthy and exposes none of the JSON fields callers read.
        return JsValue::Object(JsObject::new());
    }
    let text = String::from_utf8_lossy(body);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    parse_value(text).unwrap_or_else(|_| JsValue::String(text.into()))
}

pub(crate) async fn read_body(response: reqwest::Response) -> Result<JsValue, reqwest::Error> {
    let textual = is_text_response(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default(),
    );
    Ok(parse_body(&response.bytes().await?, textual))
}

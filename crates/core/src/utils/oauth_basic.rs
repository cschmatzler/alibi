//! Form-encoded HTTP Basic credentials for OAuth client authentication.

use base64::{Engine as _, engine::general_purpose::STANDARD};

/// Encode each credential as an OAuth form value before applying HTTP Basic.
#[must_use]
pub fn encode_basic_credentials(client_id: &str, client_secret: &str) -> String {
    let encode = |value: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_key_only(value)
            .finish()
    };
    let credentials = STANDARD.encode(format!("{}:{}", encode(client_id), encode(client_secret)));
    format!("Basic {credentials}")
}

/// Decode a Basic header using the pinned OAuth form and base64 rules.
pub fn decode_basic_credentials(authorization: &str) -> Result<(String, String), String> {
    let encoded = authorization
        .get(..5)
        .filter(|scheme| scheme.eq_ignore_ascii_case("Basic"))
        .and_then(|_| authorization.get(5..)?.strip_prefix(' '))
        .filter(|value| !value.contains(['\n', '\r', '\u{2028}', '\u{2029}']))
        .ok_or("Authorization header is not a Basic credential")?
        .trim_start_matches(' ');
    // The pinned decoder selects the alphabet before it reads the first byte.
    let alphabet = if encoded.contains(['-', '_']) {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    let mut bytes = Vec::new();
    for character in encoded.chars().take_while(|character| *character != '=') {
        let value = alphabet
            .iter()
            .zip(0_u32..)
            .find_map(|(&byte, value)| (char::from(byte) == character).then_some(value))
            .ok_or_else(|| format!("Invalid Base64 character: {character}"))?;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits).to_le_bytes()[0]);
        }
    }
    let decoded = String::from_utf8_lossy(&bytes);
    let decoded = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded);
    let (id, secret) = decoded
        .split_once(':')
        .ok_or("Basic credential is missing the client id/secret separator")?;
    if id.is_empty() || secret.is_empty() {
        return Err("Basic credential client id and secret must both be non-empty".into());
    }
    Ok((decode_form_value(id)?, decode_form_value(secret)?))
}

fn decode_form_value(raw: &str) -> Result<String, String> {
    url::form_urlencoded::parse(format!("v={raw}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .ok_or_else(|| "form-url-encoded value could not be decoded".into())
}

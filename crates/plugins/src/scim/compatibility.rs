//! HTTP input normalization for Microsoft Entra provisioning clients.
use alibi_core::HttpMethod;
use alibi_core::utils::javascript::{is_whitespace, trim};
use alibi_core::utils::json::JsValue;

const LEGACY_GROUP: &str =
    "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group";
const USER_PREFIX: &str = "urn:ietf:params:scim:schemas:core:2.0:User:";
const PRIMARY_ATTRIBUTES: [&str; 5] = [
    "emails",
    "phoneNumbers",
    "addresses",
    "roles",
    "entitlements",
];

fn normalize_boolean(value: &mut JsValue) {
    match value.as_str() {
        Some(text) if text.eq_ignore_ascii_case("true") => *value = JsValue::Bool(true),
        Some(text) if text.eq_ignore_ascii_case("false") => *value = JsValue::Bool(false),
        _ => {}
    }
}

fn normalize_primary(value: &mut JsValue) {
    if let JsValue::Array(entries) = value {
        for entry in entries {
            normalize_primary_entry(entry);
        }
    } else {
        normalize_primary_entry(value);
    }
}

fn normalize_primary_entry(value: &mut JsValue) {
    if let JsValue::Object(fields) = value
        && let Some(primary) = fields.get_mut("primary")
    {
        normalize_boolean(primary);
    }
}

pub(super) fn normalize_user(value: &mut JsValue) {
    let JsValue::Object(fields) = value else {
        return;
    };
    if let Some(active) = fields.get_mut("active") {
        normalize_boolean(active);
    }
    for attribute in PRIMARY_ATTRIBUTES {
        if let Some(value) = fields.get_mut(attribute) {
            normalize_primary(value);
        }
    }
}

pub(super) fn normalize_user_patch_value(path: Option<&str>, value: &mut JsValue) {
    let Some(path) = path else {
        normalize_user(value);
        return;
    };
    let path = trim(path);
    let path = path
        .get(..USER_PREFIX.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(USER_PREFIX))
        .and_then(|_| path.get(USER_PREFIX.len()..))
        .unwrap_or(path);
    if path.eq_ignore_ascii_case("active") {
        normalize_boolean(value);
        return;
    }

    let root_end = path
        .find(|character| matches!(character, '[' | '.') || is_whitespace(character))
        .unwrap_or(path.len());
    let (root, tail) = path.split_at(root_end);
    if !PRIMARY_ATTRIBUTES
        .iter()
        .any(|attribute| root.eq_ignore_ascii_case(attribute))
    {
        return;
    }
    let tail = tail.trim_start_matches(is_whitespace);
    let tail = if let Some(filter) = tail.strip_prefix('[') {
        let Some((_, rest)) = filter.split_once(']') else {
            return;
        };
        rest.trim_start_matches(is_whitespace)
    } else {
        tail
    };
    if tail.is_empty() {
        normalize_primary(value);
    } else if tail.strip_prefix('.').is_some_and(|field| {
        field
            .trim_start_matches(is_whitespace)
            .eq_ignore_ascii_case("primary")
    }) {
        normalize_boolean(value);
    }
}

pub(super) fn normalize_group(
    path: &str,
    method: &HttpMethod,
    body: &mut JsValue,
    enabled: bool,
) -> Result<bool, &'static str> {
    let Some((_, suffix)) = path.rsplit_once("/scim/v2/Groups") else {
        return Ok(false);
    };
    let create = method == &HttpMethod::Post && suffix.is_empty();
    let update = matches!(method, HttpMethod::Put | HttpMethod::Patch)
        && suffix
            .strip_prefix('/')
            .is_some_and(|id| !id.is_empty() && !id.contains('/'));
    if !create && !update {
        return Ok(false);
    }
    let JsValue::Object(fields) = body else {
        return Ok(false);
    };
    if fields.contains_key(LEGACY_GROUP) {
        return Err("The Microsoft Entra Group compatibility schema cannot contain attributes");
    }
    if !create || !enabled {
        return Ok(false);
    }
    let Some(JsValue::Array(schemas)) = fields.get_mut("schemas") else {
        return Ok(false);
    };
    let count = schemas
        .iter()
        .filter(|schema| schema.as_str() == Some(LEGACY_GROUP))
        .count();
    if count == 0 {
        return Ok(false);
    }
    if count != 1 {
        return Err("The Microsoft Entra Group compatibility schema must not be duplicated");
    }
    schemas.retain(|schema| schema.as_str() != Some(LEGACY_GROUP));
    Ok(true)
}

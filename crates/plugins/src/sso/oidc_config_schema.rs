//! Validate the shared registration and update OIDC input schema.

use super::{AuthError, AuthResult, JsValue, mapping_schema, oidc_scopes};
use crate::authentication_helpers::{JsonFieldKind, field_issue, json_type};
use crate::endpoint::validation;
use alibi_core::utils::json::JsObject;

const TOKEN_AUTHENTICATION_METHODS: &[&str] = &[
    "client_secret_post",
    "client_secret_basic",
    "private_key_jwt",
];

enum Field {
    Scalar(JsonFieldKind),
    Scopes,
    Mapping,
}

pub(super) fn validate(config: &JsValue, registration: bool) -> AuthResult<JsValue> {
    use Field::{Mapping, Scalar, Scopes};
    use JsonFieldKind::{Boolean, OneOf, String, Url};

    let fields = [
        ("clientId", Scalar(String)),
        ("clientSecret", Scalar(String)),
        ("authorizationEndpoint", Scalar(Url)),
        ("tokenEndpoint", Scalar(Url)),
        ("userInfoEndpoint", Scalar(Url)),
        (
            "tokenEndpointAuthentication",
            Scalar(OneOf(TOKEN_AUTHENTICATION_METHODS)),
        ),
        ("privateKeyId", Scalar(String)),
        ("privateKeyAlgorithm", Scalar(String)),
        ("jwksEndpoint", Scalar(Url)),
        ("discoveryEndpoint", Scalar(Url)),
        ("skipDiscovery", Scalar(Boolean)),
        ("scopes", Scopes),
        ("pkce", Scalar(Boolean)),
        ("overrideUserInfo", Scalar(Boolean)),
        ("mapping", Mapping),
    ];
    let mut issues = Vec::new();
    let mut normalized = JsObject::new();
    for (name, field) in fields {
        let value = config.get(name);
        if value.is_none() && !(registration && name == "clientId") {
            continue;
        }
        let parsed = match (field, value) {
            (Scalar(kind), value) => {
                if let Some(issue) = field_issue(kind, value, json_type(value)) {
                    issues.push(format!("[body.oidcConfig.{name}] {issue}"));
                    None
                } else {
                    value.cloned()
                }
            }
            (Scopes, Some(value)) => {
                issues.extend(oidc_scopes::issues(value, "body.oidcConfig.scopes"));
                Some(value.clone())
            }
            (Mapping, Some(value)) => match mapping_schema::oidc(value) {
                Ok(mapping) => Some(mapping),
                Err(AuthError::Api { message, .. }) => {
                    issues.push(message);
                    None
                }
                Err(error) => return Err(error),
            },
            (_, None) => None,
        };
        if let Some(parsed) = parsed {
            _ = normalized.insert(name.into(), parsed);
        }
    }
    if issues.is_empty() {
        _ = normalized
            .entry("pkce".into())
            .or_insert(JsValue::Bool(true));
        Ok(JsValue::Object(normalized))
    } else {
        Err(validation(issues.join("; ")))
    }
}

use super::super::values::{Bindings, additional_fields, id, optional_boolean, optional_text};
use crate::mssql::{Row, query_error};
use alibi_core::{
    AuthError, AuthResult,
    utils::{
        datetime::parse_date_millis,
        json::{JsValue, parse_adapter_value, to_string},
    },
};
use chrono::DateTime;
use serde_json::{Map, Value};
use tiberius::ColumnData;

const ARRAYS: &[&str] = &[
    "allowedScopes",
    "clientCredentialsScopes",
    "contacts",
    "grantTypes",
    "postLogoutRedirectUris",
    "redirectUris",
    "requestedUserInfoClaims",
    "resources",
    "responseTypes",
    "scopes",
];
const JSON: &[&str] = &["confirmation", "customClaims", "metadata"];
const BOOLEANS: &[&str] = &[
    "backchannelLogoutSessionRequired",
    "disabled",
    "dpopBoundAccessTokens",
    "dpopBoundAccessTokensRequired",
    "enableEndSession",
    "requirePKCE",
    "skipConsent",
];
const DATES: &[&str] = &[
    "authTime",
    "revoked",
    "rotatedAt",
    "rotationReplayExpiresAt",
];

pub(super) fn optional_id(row: &Row, field: &str) -> AuthResult<Option<String>> {
    match row.get_column_data(field).map_err(query_error)? {
        ColumnData::I16(None)
        | ColumnData::I32(None)
        | ColumnData::I64(None)
        | ColumnData::Guid(None)
        | ColumnData::String(None) => Ok(None),
        _ => id(row, field).map(Some),
    }
}

pub(super) fn bind(value: Value, allowed: Option<&[&str]>) -> AuthResult<Bindings> {
    let Value::Object(fields) = value else {
        return Err(AuthError::bad_request("OAuth fields must be an object"));
    };
    let mut bindings = Bindings::default();
    for (name, value) in fields {
        let field = name.as_str();
        if allowed.is_some_and(|fields| !fields.contains(&field)) {
            continue;
        }
        if DATES.contains(&field) && !value.is_null() {
            let time = value
                .as_str()
                .and_then(parse_date_millis)
                .and_then(DateTime::from_timestamp_millis)
                .ok_or_else(|| AuthError::bad_request("Invalid OAuth field date"))?;
            bindings.date(field, time);
        } else if (ARRAYS.contains(&field) && value.is_array())
            || (JSON.contains(&field) && (value.is_array() || value.is_object() || value.is_null()))
        {
            bindings.text(field, Some(to_string(&value)?));
        } else {
            bindings.native(field, &value.into())?;
        }
    }
    Ok(bindings)
}

pub(super) fn read(row: &Row, allowed: Option<&[&str]>, excluded: &[&str]) -> AuthResult<Value> {
    let mut output = Map::new();
    for (name, value) in additional_fields(row, excluded)? {
        let name = name.to_utf8_binding();
        let field = name.as_str();
        if allowed.is_some_and(|fields| !fields.contains(&field)) {
            continue;
        }
        let value = if BOOLEANS.contains(&field) {
            optional_boolean(row, field)?.map_or(JsValue::Null, JsValue::Bool)
        } else if field == "refreshId" {
            optional_id(row, field)?.map_or(JsValue::Null, |value| JsValue::String(value.into()))
        } else if (ARRAYS.contains(&field) || JSON.contains(&field))
            && let Some(text) = value.as_str()
        {
            parse_adapter_value(text)
        } else {
            value
        };
        _ = output.insert(name, value.to_json_value()?);
    }
    Ok(Value::Object(output))
}

pub(super) fn link_metadata(row: &Row) -> AuthResult<JsValue> {
    Ok(optional_text(row, "metadata")?.map_or(JsValue::Null, |text| parse_adapter_value(&text)))
}

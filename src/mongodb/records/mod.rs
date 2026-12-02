mod accounts;
mod api_keys;
mod device_codes;
mod invitations;
mod jwks;
mod members;
mod oauth;
mod organizations;
mod passkeys;
mod roles;
mod scim;
mod sessions;
mod sso;
mod stripe;
mod teams;
mod transaction;
mod two_factor;
mod users;
mod verifications;
mod wallets;

use super::{MongoError, MongoOperator, MongoPredicate, MongoResult, index::server_failure};
use ::mongodb::bson::{Bson, DateTime, Document};
pub use accounts::MongoAccount;
use alibi_core::field_policy::FieldValues;
use alibi_core::utils::json::{JsObject, JsValue};
use alibi_core::{AuthError, AuthSchema, DatabaseError, SessionView, UserView, VerificationView};
use chrono::{DateTime as ChronoDateTime, Utc};
use serde::de::DeserializeOwned;

/// Typed auth records backed by MongoDB.
pub struct MongoSchema;

impl AuthSchema for MongoSchema {
    type User = UserView;
    type Session = SessionView;
    type Account = MongoAccount;
    type Verification = VerificationView;

    fn user_from_cookie_cache(user: UserView) -> Option<UserView> {
        Some(user)
    }
}

impl From<MongoError> for AuthError {
    fn from(error: MongoError) -> Self {
        let database = match error {
            MongoError::Driver(driver) => {
                let error = match server_failure(&driver) {
                    Some((11000 | 11001, _)) => {
                        DatabaseError::Constraint("duplicate key in MongoDB".into())
                    }
                    Some((code, _)) => {
                        DatabaseError::Query(format!("MongoDB command failed ({code})"))
                    }
                    None => DatabaseError::Query("MongoDB driver error".into()),
                };
                if driver.contains_label(::mongodb::error::TRANSIENT_TRANSACTION_ERROR) {
                    DatabaseError::RetryableTransaction {
                        error: Box::new(error),
                        driver: Box::new(driver),
                    }
                } else {
                    error
                }
            }
            other => DatabaseError::Query(other.to_string()),
        };
        database.into()
    }
}

fn text(row: &Document, name: &str) -> MongoResult<String> {
    row.get_str(name)
        .map(str::to_owned)
        .map_err(|_| MongoError::InvalidField(name.to_owned()))
}

fn optional_text(row: &Document, name: &str) -> MongoResult<Option<String>> {
    match row.get(name) {
        None | Some(Bson::Null | Bson::Undefined) => Ok(None),
        Some(Bson::String(value)) => Ok(Some(value.clone())),
        _ => Err(MongoError::InvalidField(name.to_owned())),
    }
}

fn date(row: &Document, name: &str) -> MongoResult<ChronoDateTime<Utc>> {
    optional_date(row, name)?.ok_or_else(|| MongoError::InvalidField(name.to_owned()))
}

fn optional_date(row: &Document, name: &str) -> MongoResult<Option<ChronoDateTime<Utc>>> {
    let value = match row.get(name) {
        None | Some(Bson::Null | Bson::Undefined) => return Ok(None),
        Some(Bson::DateTime(value)) => {
            ChronoDateTime::from_timestamp_millis(value.timestamp_millis())
        }
        Some(Bson::String(value)) => ChronoDateTime::parse_from_rfc3339(value)
            .ok()
            .map(|value| value.with_timezone(&Utc)),
        _ => None,
    };
    value
        .map(Some)
        .ok_or_else(|| MongoError::InvalidField(name.to_owned()))
}

fn bson_date(date: ChronoDateTime<Utc>) -> DateTime {
    DateTime::from_millis(date.timestamp_millis())
}

fn compare(field: &str, operator: MongoOperator, value: impl Into<Bson>) -> MongoPredicate {
    MongoPredicate {
        operator,
        ..MongoPredicate::equal(field, value)
    }
}

/// Bind retained native values at the BSON boundary.
fn to_bson(value: &JsValue) -> Bson {
    match value {
        JsValue::Undefined | JsValue::Null => Bson::Null,
        JsValue::Bool(value) => Bson::Boolean(*value),
        JsValue::Number(value) => Bson::Double(*value),
        JsValue::String(value) => Bson::String(value.to_utf8_binding()),
        JsValue::Date(value) => Bson::DateTime(bson_date(*value)),
        JsValue::DateReference(value) => Bson::DateTime(bson_date(*value.value())),
        JsValue::Array(values) => Bson::Array(values.iter().map(to_bson).collect()),
        JsValue::Object(values) => Bson::Document(
            values
                .iter()
                .map(|(key, value)| (key.to_utf8_binding(), to_bson(value)))
                .collect(),
        ),
    }
}

fn apply_fields(document: &mut Document, fields: &FieldValues) {
    for (name, value) in fields {
        if !value.is_undefined() {
            _ = document.insert(fields.binding_name(name), to_bson(value));
        }
    }
}

fn from_bson(value: Bson) -> JsValue {
    match value {
        Bson::Undefined => JsValue::Undefined,
        Bson::Null => JsValue::Null,
        Bson::Boolean(value) => JsValue::Bool(value),
        Bson::Int32(value) => JsValue::Number(f64::from(value)),
        Bson::Int64(value) => JsValue::from(serde_json::Value::from(value)),
        Bson::Double(value) => JsValue::Number(value),
        Bson::String(value) => JsValue::String(value.into()),
        Bson::DateTime(value) => ChronoDateTime::from_timestamp_millis(value.timestamp_millis())
            .map_or(JsValue::Null, JsValue::Date),
        Bson::Array(values) => JsValue::Array(values.into_iter().map(from_bson).collect()),
        Bson::Document(value) => JsValue::Object(js_object(value)),
        other => serde_json::to_value(other).map_or(JsValue::Undefined, JsValue::from),
    }
}

fn js_object(row: Document) -> JsObject {
    row.into_iter()
        .map(|(key, value)| (key.into(), from_bson(value)))
        .collect()
}

fn decode_record<T: DeserializeOwned>(row: Document) -> alibi_core::AuthResult<T> {
    let mut fields = js_object(row);
    fields.retain(|_, value| !value.is_undefined());
    Ok(T::deserialize(JsValue::Object(fields))?)
}

#[cfg(test)]
mod error_tests {
    use super::*;
    use ::mongodb::bson::{deserialize_from_document, doc};
    use ::mongodb::error::{CommandError, ErrorKind};

    #[test]
    fn duplicate_key_detection_uses_the_driver_code() {
        for (code, message, unique) in [
            (11000, "insert failed", true),
            (11001, "update failed", true),
            (
                121,
                "document failed validation for field duplicate key",
                false,
            ),
        ] {
            let command: CommandError =
                deserialize_from_document(doc! { "code": code, "errmsg": message }).unwrap();
            let error = AuthError::from(MongoError::Driver(ErrorKind::Command(command).into()));
            assert_eq!(error.is_unique_violation(), unique, "MongoDB code {code}");
        }
    }
}

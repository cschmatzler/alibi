use super::quote_identifier;
use alibi_core::{
    AuthError, AuthResult,
    field_policy::{FieldConfig, FieldDefault},
    store::SsoFieldType,
    utils::json::JsValue,
};

pub(in crate::mssql) fn column_definition(
    column: &str,
    field: &FieldConfig,
    default: Option<&str>,
) -> String {
    let ty = match SsoFieldType::from_config(field) {
        SsoFieldType::String | SsoFieldType::Json => "varchar(8000)",
        SsoFieldType::Boolean => "smallint",
        SsoFieldType::Number => "integer",
        SsoFieldType::Date => "datetime2(3)",
    };
    let nullability = if field.required { "NOT NULL" } else { "NULL" };
    let mut definition = format!("{} {ty} {nullability}", quote_identifier(column));
    if let Some(default) = default {
        definition.push_str(" DEFAULT ");
        definition.push_str(default);
    }
    definition
}

pub(in crate::mssql) fn column_default(
    field: &FieldConfig,
    upgrade: bool,
) -> AuthResult<Option<String>> {
    Ok(match (SsoFieldType::from_config(field), &field.default) {
        (SsoFieldType::Date, Some(FieldDefault::Callback(_))) => Some("CURRENT_TIMESTAMP".into()),
        (kind, Some(FieldDefault::Value(value))) if upgrade => match (kind, value) {
            (SsoFieldType::Boolean, JsValue::Bool(value)) => Some(u8::from(*value).to_string()),
            (SsoFieldType::Number, JsValue::Number(value)) if value.is_finite() => {
                Some(value.to_string())
            }
            (SsoFieldType::String, JsValue::String(value)) => {
                let value = value
                    .to_utf8()
                    .map_err(|_| AuthError::config("Invalid SQL Server string default"))?;
                Some(format!("N'{}'", value.replace('\'', "''")))
            }
            _ => None,
        },
        _ => None,
    })
}

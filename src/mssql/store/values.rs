use crate::mssql::query_error;
use alibi_core::{
    AuthError, AuthResult, DatabaseError,
    field_policy::{AdapterFieldStorage, FieldValues},
    utils::json::{JsObject, JsValue},
};
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use tiberius::{ColumnData, FromSql, Row, ToSql};

pub(super) const FIELD_STORAGE: AdapterFieldStorage = AdapterFieldStorage {
    native_json: false,
    native_arrays: false,
    native_dates: false,
    native_booleans: false,
};

pub(in crate::mssql) fn required<'r, T: FromSql<'r>>(row: &'r Row, column: &str) -> AuthResult<T> {
    row.try_get(column)
        .map_err(query_error)?
        .ok_or_else(|| DatabaseError::Query(format!("SQL Server record omitted {column}")).into())
}

pub(in crate::mssql) fn optional_text(row: &Row, column: &str) -> AuthResult<Option<String>> {
    Ok(row
        .try_get::<&str, _>(column)
        .map_err(query_error)?
        .map(str::to_owned))
}

pub(super) fn optional_integer(row: &Row, column: &str) -> AuthResult<Option<i64>> {
    let number = match row.get_column_data(column).map_err(query_error)? {
        ColumnData::U8(value) => value.map(i64::from),
        ColumnData::I16(value) => value.map(i64::from),
        ColumnData::I32(value) => value.map(i64::from),
        ColumnData::I64(value) => *value,
        _ => {
            return Err(DatabaseError::Query(format!(
                "SQL Server field {column} is not an integer"
            ))
            .into());
        }
    };
    Ok(number)
}

pub(super) fn optional_boolean(row: &Row, column: &str) -> AuthResult<Option<bool>> {
    match row.get_column_data(column).map_err(query_error)? {
        ColumnData::Bit(value) => Ok(*value),
        _ => Ok(optional_integer(row, column)?.map(|value| value == 1)),
    }
}

pub(super) fn id(row: &Row, column: &str) -> AuthResult<String> {
    Ok(match row.get_column_data(column).map_err(query_error)? {
        ColumnData::I16(Some(id)) => id.to_string(),
        ColumnData::I32(Some(id)) => id.to_string(),
        ColumnData::I64(Some(id)) => id.to_string(),
        ColumnData::Guid(Some(id)) => id.to_string(),
        _ => required::<&str>(row, column)?.to_owned(),
    })
}

pub(super) fn timestamp(row: &Row, column: &str) -> AuthResult<DateTime<Utc>> {
    Ok(required::<NaiveDateTime>(row, column)?.and_utc())
}

pub(super) fn optional_timestamp(row: &Row, column: &str) -> AuthResult<Option<DateTime<Utc>>> {
    Ok(row
        .try_get::<NaiveDateTime, _>(column)
        .map_err(query_error)?
        .map(|date| date.and_utc()))
}

pub(super) fn iso(timestamp: DateTime<Utc>) -> String {
    timestamp.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub(super) fn additional_fields(row: &Row, canonical: &[&str]) -> AuthResult<JsObject> {
    let mut additional = JsObject::new();
    for (column, data) in row.cells() {
        if canonical.contains(&column.name()) {
            continue;
        }
        if let Some(value) = js_value(row, column.name(), data)? {
            _ = additional.insert(column.name().into(), value);
        }
    }
    Ok(additional)
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "The adapter exposes SQL integers as JavaScript numbers"
)]
fn js_value(row: &Row, column: &str, data: &ColumnData<'_>) -> AuthResult<Option<JsValue>> {
    let value = match data {
        ColumnData::String(value) => value.as_deref().map(|value| JsValue::String(value.into())),
        ColumnData::Bit(value) => value.map(JsValue::Bool),
        ColumnData::U8(value) => value.map(|value| JsValue::Number(f64::from(value))),
        ColumnData::I16(value) => value.map(|value| JsValue::Number(f64::from(value))),
        ColumnData::I32(value) => value.map(|value| JsValue::Number(f64::from(value))),
        ColumnData::I64(value) => value.map(|value| JsValue::Number(value as f64)),
        ColumnData::F32(value) => value.map(|value| JsValue::Number(f64::from(value))),
        ColumnData::F64(value) => value.map(JsValue::Number),
        ColumnData::Guid(value) => value.map(|value| JsValue::String(value.to_string().into())),
        ColumnData::DateTime2(_) | ColumnData::DateTime(_) | ColumnData::SmallDateTime(_) => {
            optional_timestamp(row, column)?.map(JsValue::Date)
        }
        _ => return Ok(None),
    };
    Ok(Some(value.unwrap_or(JsValue::Null)))
}

pub(in crate::mssql) enum Value {
    Text(Option<String>),
    Bool(bool),
    Int(i32),
    BigInt(i64),
    Float(f64),
}

impl Value {
    #[expect(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "The integer binding range is checked explicitly"
    )]
    pub(in crate::mssql) fn number(value: f64) -> AuthResult<Self> {
        if !value.is_finite() {
            return Err(AuthError::internal("SQL Server requires a finite number"));
        }
        if value.fract() != 0.0 {
            return Ok(Self::Float(value));
        }
        if (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&value) {
            return Ok(Self::Int(value as i32));
        }
        if (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&value) {
            return Ok(Self::BigInt(value as i64));
        }
        Err(AuthError::internal(
            "SQL Server BIGINT parameter is out of range",
        ))
    }

    pub(super) fn from_js(value: &JsValue) -> AuthResult<Option<Self>> {
        Ok(Some(match value {
            JsValue::Undefined => return Ok(None),
            JsValue::Null => Self::Text(None),
            JsValue::Bool(value) => Self::Bool(*value),
            JsValue::Number(value) => Self::number(*value)?,
            JsValue::String(value) => Self::Text(Some(value.to_utf8_binding())),
            JsValue::Date(value) => Self::Text(Some(iso(*value))),
            JsValue::DateReference(value) => Self::Text(Some(iso(*value.value()))),
            JsValue::Array(_) | JsValue::Object(_) => {
                return Err(AuthError::internal(
                    "SQL Server adapter input has no scalar binding",
                ));
            }
        }))
    }
}

impl ToSql for Value {
    fn to_sql(&self) -> ColumnData<'_> {
        match self {
            Self::Text(value) => value.to_sql(),
            Self::Bool(value) => value.to_sql(),
            Self::Int(value) => value.to_sql(),
            Self::BigInt(value) => value.to_sql(),
            Self::Float(value) => value.to_sql(),
        }
    }
}

#[derive(Default)]
pub(super) struct Bindings(Vec<(String, Value)>);

impl Bindings {
    pub(super) fn text(&mut self, column: &str, value: Option<String>) {
        self.push(column, Value::Text(value));
    }

    pub(super) fn date(&mut self, column: &str, value: DateTime<Utc>) {
        self.text(column, Some(iso(value)));
    }

    pub(super) fn boolean(&mut self, column: &str, value: bool) {
        self.push(column, Value::Bool(value));
    }

    pub(super) fn integer(&mut self, column: &str, value: i64) {
        self.push(
            column,
            i32::try_from(value).map_or(Value::BigInt(value), Value::Int),
        );
    }

    pub(super) async fn apply(&mut self, fields: &mut FieldValues) -> AuthResult<()> {
        fields
            .apply_adapter_transforms_with_storage(FIELD_STORAGE)
            .await?;
        for (name, value) in fields.iter() {
            self.native(fields.binding_name(name), value)?;
        }
        Ok(())
    }

    pub(super) fn native(&mut self, column: &str, value: &JsValue) -> AuthResult<()> {
        if let Some(value) = Value::from_js(value)? {
            self.push(column, value);
        }
        Ok(())
    }

    pub(super) fn parameters(&self) -> Vec<(&str, &dyn ToSql)> {
        self.0
            .iter()
            .map(|(name, value)| (name.as_str(), value as &dyn ToSql))
            .collect()
    }

    pub(super) fn push(&mut self, column: &str, value: Value) {
        if let Some((_, current)) = self.0.iter_mut().find(|(name, _)| name == column) {
            *current = value;
        } else {
            self.0.push((column.to_owned(), value));
        }
    }
}

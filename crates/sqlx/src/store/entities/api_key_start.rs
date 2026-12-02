use crate::value::{ColumnKind, SqlValue, SqlxValue, ValueTypeError};
use alibi_core::ApiKeyStartingCharacters;
use sqlx::error::BoxDynError;
#[cfg(feature = "postgres")]
use sqlx::postgres::{PgTypeInfo, PgValueRef, Postgres};
#[cfg(feature = "sqlite")]
use sqlx::sqlite::{Sqlite, SqliteTypeInfo, SqliteValueRef};
use sqlx::{Decode, Type};

/// Bind the UTF-16 prefix as ordinary database text. Older SQLite records may
/// contain surrogate bytes, so their read path still decodes bytes lossily.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiKeyStart(String);

impl ApiKeyStart {
    pub(crate) fn prepare(value: &ApiKeyStartingCharacters) -> Self {
        Self(String::from_utf16_lossy(value.as_utf16()))
    }

    fn sqlite(bytes: Vec<u8>) -> Self {
        Self(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl SqlxValue for ApiKeyStart {
    const KIND: ColumnKind = ColumnKind::Text;
    fn null() -> SqlValue {
        SqlValue::Text(None)
    }
    fn into_sql_value(self) -> SqlValue {
        SqlValue::Text(Some(self.0))
    }

    fn from_sql_value(value: SqlValue) -> Result<Self, ValueTypeError> {
        match value {
            SqlValue::Bytes(Some(bytes)) => Ok(Self::sqlite(bytes)),
            SqlValue::Text(Some(text)) => Ok(Self(text)),
            _ => Err(ValueTypeError),
        }
    }
}

#[cfg(feature = "sqlite")]
impl Type<Sqlite> for ApiKeyStart {
    fn type_info() -> SqliteTypeInfo {
        <Vec<u8> as Type<Sqlite>>::type_info()
    }
    fn compatible(ty: &SqliteTypeInfo) -> bool {
        <Vec<u8> as Type<Sqlite>>::compatible(ty)
    }
}

#[cfg(feature = "sqlite")]
impl<'r> Decode<'r, Sqlite> for ApiKeyStart {
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        <Vec<u8> as Decode<'r, Sqlite>>::decode(value).map(Self::sqlite)
    }
}

#[cfg(feature = "postgres")]
impl Type<Postgres> for ApiKeyStart {
    fn type_info() -> PgTypeInfo {
        <String as Type<Postgres>>::type_info()
    }
    fn compatible(ty: &PgTypeInfo) -> bool {
        <String as Type<Postgres>>::compatible(ty)
    }
}

#[cfg(feature = "postgres")]
impl<'r> Decode<'r, Postgres> for ApiKeyStart {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        <String as Decode<'r, Postgres>>::decode(value).map(Self)
    }
}

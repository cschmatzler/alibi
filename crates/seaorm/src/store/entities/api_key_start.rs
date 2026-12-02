use alibi_core::ApiKeyStartingCharacters;
use sea_orm::sea_query::{ArrayType, Nullable, ValueType, ValueTypeErr};
use sea_orm::{ColIdx, ColumnType, QueryResult, TryGetError, TryGetable, Value};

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

impl From<ApiKeyStart> for Value {
    fn from(value: ApiKeyStart) -> Self {
        Self::String(Some(value.0))
    }
}

impl Nullable for ApiKeyStart {
    fn null() -> Value {
        Value::String(None)
    }
}

impl ValueType for ApiKeyStart {
    fn try_from(value: Value) -> Result<Self, ValueTypeErr> {
        if let Value::Bytes(Some(bytes)) = value {
            return Ok(Self::sqlite(bytes));
        }
        <String as ValueType>::try_from(value).map(Self)
    }
    fn type_name() -> String {
        "ApiKeyStart".into()
    }
    fn array_type() -> ArrayType {
        ArrayType::String
    }
    fn column_type() -> ColumnType {
        ColumnType::Text
    }
}

impl TryGetable for ApiKeyStart {
    fn try_get_by<I: ColIdx>(result: &QueryResult, index: I) -> Result<Self, TryGetError> {
        if result.try_as_sqlite_row().is_some() {
            Vec::<u8>::try_get_by(result, index).map(Self::sqlite)
        } else {
            String::try_get_by(result, index).map(Self)
        }
    }
}

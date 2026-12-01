//! Shared SQLx model execution over a Cloudflare D1 binding.

use crate::{SqlValue, pool::SqlxRow};
use alibi_core::{
    AuthError, AuthResult, DatabaseError,
    store::d1::{D1Binding, D1Result, D1Statement},
};
use chrono::SecondsFormat;
use serde_json::{Map, Value};
use sqlx::{
    AssertSqlSafe,
    sqlite::{SqliteArguments, SqliteConnectOptions, SqlitePool, SqlitePoolOptions},
};
use std::{fmt, sync::Arc};

/// A D1 database and a SQLite connection used to decode its result values.
pub struct D1Pool {
    binding: Arc<dyn D1Binding>,
    decoder: SqlitePool,
}

impl fmt::Debug for D1Pool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("D1Pool").finish_non_exhaustive()
    }
}

impl D1Pool {
    /// Connect the model decoder. The binding owns connections to the database.
    pub async fn new(binding: Arc<dyn D1Binding>) -> AuthResult<Self> {
        let decoder = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().in_memory(true))
            .await
            .map_err(crate::error::map_sqlx_err)?;
        Ok(Self { binding, decoder })
    }

    #[must_use]
    pub fn binding(&self) -> &dyn D1Binding {
        self.binding.as_ref()
    }

    pub(crate) async fn close(&self) {
        self.decoder.close().await;
    }

    pub(crate) async fn query(&self, text: String, args: Vec<SqlValue>) -> AuthResult<D1Result> {
        self.ensure_open()?;
        self.binding.query(statement(text, args)?).await
    }

    pub(crate) async fn batch(&self, statements: Vec<D1Statement>) -> AuthResult<Vec<D1Result>> {
        self.ensure_open()?;
        if statements.is_empty() {
            return Ok(Vec::new());
        }
        let count = statements.len();
        let outcomes = self.binding.batch(statements).await?;
        if outcomes.len() != count {
            return Err(DatabaseError::Query("D1 returned an incomplete batch".into()).into());
        }
        Ok(outcomes)
    }

    fn ensure_open(&self) -> AuthResult<()> {
        if self.decoder.is_closed() {
            Err(crate::error::map_sqlx_err(sqlx::Error::PoolClosed))
        } else {
            Ok(())
        }
    }

    pub(crate) async fn execute(&self, text: String, args: Vec<SqlValue>) -> AuthResult<u64> {
        Ok(self.query(text, args).await?.meta.changes.unwrap_or(0))
    }

    pub(crate) async fn all<M: SqlxRow>(
        &self,
        text: String,
        args: Vec<SqlValue>,
    ) -> AuthResult<Vec<M>> {
        let rows = self.query(text, args).await?.results;
        self.decode(rows).await
    }

    pub(crate) async fn first<M: SqlxRow>(
        &self,
        text: String,
        args: Vec<SqlValue>,
    ) -> AuthResult<Option<M>> {
        let rows = self.query(text, args).await?.results.into_iter().take(1);
        Ok(self.decode(rows).await?.pop())
    }

    pub(crate) async fn decode<M: SqlxRow>(
        &self,
        rows: impl IntoIterator<Item = Map<String, Value>>,
    ) -> AuthResult<Vec<M>> {
        let mut rows = rows.into_iter().peekable();
        if rows.peek().is_none() {
            return Ok(Vec::new());
        }
        let mut connection = self
            .decoder
            .acquire()
            .await
            .map_err(crate::error::map_sqlx_err)?;
        let mut models = Vec::new();
        for row in rows {
            let (projection, arguments) = row_projection(row)?;
            // These statements have no FROM clause and contain only bound
            // values. Real reads and writes go through the D1 binding above.
            models.push(
                sqlx::query_as_with(AssertSqlSafe(projection), arguments)
                    .fetch_one(&mut *connection)
                    .await
                    .map_err(crate::error::map_sqlx_err)?,
            );
        }
        Ok(models)
    }
}

pub(crate) fn statement(text: String, args: Vec<SqlValue>) -> AuthResult<D1Statement> {
    let params = args
        .into_iter()
        .map(parameter)
        .collect::<AuthResult<Vec<_>>>()?;
    Ok(D1Statement::new(text).bind(params))
}

fn parameter(value: SqlValue) -> AuthResult<Value> {
    if value.is_null() {
        return Ok(Value::Null);
    }
    let value = match value {
        SqlValue::Bool(Some(value)) => Value::from(if value { 1 } else { 0 }),
        SqlValue::Int(Some(value)) => Value::from(value),
        SqlValue::BigInt(Some(value)) => Value::from(value),
        SqlValue::Float(Some(value)) => return finite(f64::from(value)),
        SqlValue::Double(Some(value)) => return finite(value),
        SqlValue::Text(Some(value)) | SqlValue::BpChar(Some(value)) => Value::from(value),
        SqlValue::Bytes(Some(value)) => Value::from(value),
        SqlValue::Json(Some(value)) => Value::from(alibi_core::utils::json::to_string(&value)?),
        SqlValue::Timestamp(Some(value)) => {
            Value::from(value.to_rfc3339_opts(SecondsFormat::Millis, true))
        }
        SqlValue::NaiveTimestamp(Some(value)) => {
            Value::from(value.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true))
        }
        SqlValue::Uuid(Some(value)) => Value::from(value.as_bytes().to_vec()),
        _ => Value::Null,
    };
    Ok(value)
}

fn finite(value: f64) -> AuthResult<Value> {
    serde_json::Number::from_f64(value)
        .map(Value::Number)
        .ok_or_else(|| AuthError::bad_request("D1 requires a finite numeric bind parameter"))
}

fn row_projection(row: Map<String, Value>) -> AuthResult<(String, SqliteArguments)> {
    let mut sql = crate::sql::Sql::with(crate::Engine::Sqlite, "SELECT ");
    for (index, (name, value)) in row.into_iter().enumerate() {
        if index != 0 {
            sql.push(", ");
        }
        sql.bind(row_value(value)?);
        sql.push(" AS ");
        sql.ident(&name);
    }
    let (text, args) = sql.into_parts();
    let arguments = crate::sql::sqlite_arguments(args)
        .map_err(|error| DatabaseError::Query(error.to_string()))?;
    Ok((text, arguments))
}

pub(crate) fn row_value(value: Value) -> AuthResult<SqlValue> {
    let value = match value {
        Value::Null => SqlValue::Text(None),
        Value::Bool(value) => value.into(),
        Value::String(value) => value.into(),
        Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                value.into()
            } else if let Some(value) = value.as_f64() {
                value.into()
            } else {
                return Err(invalid_row());
            }
        }
        Value::Array(values) => values
            .into_iter()
            .map(|value| {
                value
                    .as_u64()
                    .and_then(|byte| u8::try_from(byte).ok())
                    .ok_or_else(invalid_row)
            })
            .collect::<AuthResult<Vec<_>>>()?
            .into(),
        Value::Object(_) => return Err(invalid_row()),
    };
    Ok(value)
}

fn invalid_row() -> AuthError {
    DatabaseError::Query("D1 returned a value that SQLite cannot represent".into()).into()
}

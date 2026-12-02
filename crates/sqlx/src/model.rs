//! Column-level write staging for `SQLx` models.
//!
//! An [`ActiveRow`] records, per physical column, whether a write sets it,
//! leaves a loaded value unchanged, or omits it. Inserts write every present
//! column; updates write only set columns, so concurrent changes to other
//! columns survive. Both return the stored row.

use crate::error::record_not_inserted;
use crate::pool::{Engine, Exec, SqlxRow};
use crate::sql::{Sql, select};
use crate::value::{ColumnKind, SqlValue};
use alibi_core::error::{AuthError, AuthResult};

/// One column's write state.
#[derive(Clone, Debug, PartialEq)]
pub enum ActiveValue {
    /// Written by the next insert or update.
    Set(SqlValue),
    /// Loaded from the database and not written by an update.
    Unchanged(SqlValue),
    /// Omitted, so the database default applies on insert.
    NotSet,
}

impl ActiveValue {
    #[must_use]
    pub const fn is_set(&self) -> bool {
        matches!(self, Self::Set(_))
    }

    #[must_use]
    pub const fn is_not_set(&self) -> bool {
        matches!(self, Self::NotSet)
    }

    /// The staged or loaded value.
    #[must_use]
    pub const fn value(&self) -> Option<&SqlValue> {
        match self {
            Self::Set(value) | Self::Unchanged(value) => Some(value),
            Self::NotSet => None,
        }
    }

    #[must_use]
    pub fn into_value(self) -> Option<SqlValue> {
        match self {
            Self::Set(value) | Self::Unchanged(value) => Some(value),
            Self::NotSet => None,
        }
    }
}

/// Per-column write state of one model row, in model column order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ActiveRow {
    columns: Vec<(&'static str, ActiveValue)>,
}

impl ActiveRow {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            columns: Vec::new(),
        }
    }

    fn slot(&mut self, column: &'static str) -> &mut ActiveValue {
        let index = self
            .columns
            .iter()
            .position(|(name, _)| *name == column)
            .unwrap_or_else(|| {
                self.columns.push((column, ActiveValue::NotSet));
                self.columns.len() - 1
            });
        // The index was found or pushed above.
        #[expect(
            clippy::indexing_slicing,
            reason = "the slot index was located or appended immediately above"
        )]
        &mut self.columns[index].1
    }

    /// Stage a written value.
    pub fn set(&mut self, column: &'static str, value: impl Into<SqlValue>) {
        *self.slot(column) = ActiveValue::Set(value.into());
    }

    /// Record a loaded value which an update leaves unchanged.
    pub fn unchanged(&mut self, column: &'static str, value: impl Into<SqlValue>) {
        *self.slot(column) = ActiveValue::Unchanged(value.into());
    }

    /// Declare a column omitted from inserts.
    pub fn not_set(&mut self, column: &'static str) {
        *self.slot(column) = ActiveValue::NotSet;
    }

    #[must_use]
    pub fn get(&self, column: &str) -> Option<&ActiveValue> {
        self.columns
            .iter()
            .find(|(name, _)| *name == column)
            .map(|(_, value)| value)
    }

    /// Remove a column's state, leaving it omitted.
    pub fn take(&mut self, column: &str) -> ActiveValue {
        self.columns
            .iter_mut()
            .find(|(name, _)| *name == column)
            .map_or(ActiveValue::NotSet, |(_, value)| {
                std::mem::replace(value, ActiveValue::NotSet)
            })
    }

    pub(crate) fn present(&self) -> impl Iterator<Item = (&'static str, &SqlValue)> {
        self.columns
            .iter()
            .filter_map(|(name, value)| value.value().map(|value| (*name, value)))
    }

    pub(crate) fn changed(&self) -> impl Iterator<Item = (&'static str, &SqlValue)> {
        self.columns.iter().filter_map(|(name, value)| match value {
            ActiveValue::Set(value) => Some((*name, value)),
            ActiveValue::Unchanged(_) | ActiveValue::NotSet => None,
        })
    }
}

/// A physical model column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColumnDef {
    pub name: &'static str,
    pub kind: ColumnKind,
}

/// A table-backed `SQLx` model.
pub trait SqlxModel: SqlxRow + Clone + Send + Sync + 'static {
    /// Physical table name.
    const TABLE: &'static str;
    /// Physical columns in model field order.
    const COLUMNS: &'static [ColumnDef];
    /// The names of [`COLUMNS`](Self::COLUMNS), for select and returning lists.
    const COLUMN_NAMES: &'static [&'static str];
    /// Rust field names paired with their physical columns.
    const FIELD_COLUMNS: &'static [(&'static str, &'static str)] = &[];
    /// Physical primary-key column.
    const PRIMARY_KEY: &'static str;
    /// Provider verification column whose SQLite storage may retain raw scalars.
    /// Other model roles and handwritten models retain their existing projection.
    const PROVIDER_VERIFICATION_COLUMN: Option<&'static str> = None;

    /// Every column as an unchanged value.
    fn into_active(self) -> ActiveRow;

    /// Materialize a model without a database write. Omitted optional fields
    /// become `None`; other omitted fields fail.
    ///
    /// # Errors
    ///
    /// Returns an error if a required field is omitted or has another type.
    fn from_active(active: ActiveRow) -> AuthResult<Self>;

    /// Apply this physical column's binding override without changing its Rust
    /// String representation. Ordinary TEXT/VARCHAR columns remain unchanged.
    fn column_value(column: &str, value: SqlValue) -> SqlValue {
        match (Self::column_kind(column), value) {
            (ColumnKind::BpChar, SqlValue::Text(value)) => SqlValue::BpChar(value),
            (ColumnKind::Text, SqlValue::Json(value)) => SqlValue::Text(value.map(|value| {
                alibi_core::utils::json::to_string(&*value)
                    .expect("ordinary JSON values are serializable")
            })),
            (_, value) => value,
        }
    }

    /// Bind the auth UTC clock using this model column's timestamp wire type.
    fn timestamp_value(column: &str, value: chrono::DateTime<chrono::Utc>) -> SqlValue {
        match Self::column_kind(column) {
            ColumnKind::NaiveTimestamp => value.naive_utc().into(),
            ColumnKind::TimestampMillis => value.timestamp_millis().into(),
            _ => value.into(),
        }
    }

    #[must_use]
    fn column_kind(column: &str) -> ColumnKind {
        Self::COLUMNS
            .iter()
            .find(|definition| definition.name == column)
            .map_or(ColumnKind::Other, |definition| definition.kind)
    }
}

fn projection<M: SqlxModel>(sql: &mut Sql, qualified: bool) {
    for (index, column) in M::COLUMN_NAMES.iter().enumerate() {
        if index > 0 {
            sql.push(", ");
        }
        let raw_verification = sql.engine() == Engine::Sqlite
            && M::PROVIDER_VERIFICATION_COLUMN.is_some()
            && M::column_kind(column) == ColumnKind::Boolean;
        let emit_column = |sql: &mut Sql| {
            if qualified {
                sql.column(M::TABLE, column);
            } else {
                sql.ident(column);
            }
        };
        if sql.engine() == Engine::Sqlite && M::TABLE == "apikey" && *column == "start" {
            // Return the original bytes even across SQLite transports that decode TEXT as UTF-8.
            sql.push("CAST(");
            emit_column(sql);
            sql.push(" AS BLOB) AS ");
            sql.ident(column);
        } else if raw_verification {
            // Match the published SQLite adapter's numeric boolean conversion:
            // only 1 is true. Strings remain raw in adapter output; the typed
            // Rust accessor uses their truthiness without changing the column.
            sql.push("CASE WHEN typeof(");
            emit_column(sql);
            sql.push(") IN ('integer', 'real') THEN ");
            emit_column(sql);
            sql.push(" = 1 WHEN ");
            emit_column(sql);
            sql.push(" IS NULL THEN NULL ELSE ");
            emit_column(sql);
            sql.push(" <> '' END AS ");
            sql.ident(column);
        } else if sql.engine() == Engine::Sqlite
            && M::PROVIDER_VERIFICATION_COLUMN.is_some()
            && matches!(
                M::column_kind(column),
                ColumnKind::Other | ColumnKind::Timestamp | ColumnKind::NaiveTimestamp
            )
            && M::FIELD_COLUMNS.iter().any(|(field, physical)| {
                physical == column && matches!(*field, "created_at" | "updated_at" | "ban_expires")
            })
        {
            // Keep numeric DATE storage untouched; only adapt the typed model's
            // projection to SQLite's printable range. Raw output is read separately.
            sql.push("CASE WHEN typeof(");
            emit_column(sql);
            sql.push(") IN ('integer', 'real') THEN strftime('%Y-%m-%dT%H:%M:%fZ', CASE WHEN ");
            emit_column(sql);
            sql.push(" < -8640000000000000 OR ");
            emit_column(sql);
            sql.push(" > 253402300799999 THEN 253402300799999 WHEN ");
            emit_column(sql);
            sql.push(" < -62135596800000 THEN -62135596800000 ELSE CAST(");
            emit_column(sql);
            sql.push(" AS INTEGER) END / 1000.0, 'unixepoch') ELSE CASE WHEN ");
            emit_column(sql);
            // A retained ISO fraction must not pass through strftime's rounding.
            sql.push(" IS NULL THEN NULL WHEN ");
            emit_column(sql);
            sql.push(" GLOB '????-??-??T??:??:??.*Z' AND strftime('%Y-%m-%dT%H:%M:%S', substr(");
            emit_column(sql);
            sql.push(", 1, 19)) = substr(");
            emit_column(sql);
            sql.push(", 1, 19) AND julianday(");
            emit_column(sql);
            sql.push(") IS NOT NULL THEN ");
            emit_column(sql);
            sql.push(" ELSE COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', ");
            emit_column(sql);
            sql.push("), '1970-01-01T00:00:00.000Z') END END AS ");
            sql.ident(column);
        } else if sql.engine() == Engine::Postgres && M::column_kind(column) == ColumnKind::BigInt {
            sql.push("CAST(");
            emit_column(sql);
            sql.push(" AS BIGINT) AS ");
            sql.ident(column);
        } else {
            emit_column(sql);
        }
    }
}

pub(crate) fn select_model<M: SqlxModel>(exec: Exec<'_>) -> Sql {
    if exec.engine() == Engine::Sqlite
        && M::PROVIDER_VERIFICATION_COLUMN.is_none()
        && M::TABLE != "apikey"
    {
        return select(exec.engine(), M::TABLE, M::COLUMN_NAMES);
    }
    let mut sql = Sql::new(exec.engine());
    sql.push("SELECT ");
    projection::<M>(&mut sql, true);
    sql.push(" FROM ");
    sql.ident(M::TABLE);
    sql
}

pub(crate) fn returning<M: SqlxModel>(sql: &mut Sql) {
    sql.push(" RETURNING ");
    projection::<M>(sql, false);
}

pub(crate) fn bind_model_value<M: SqlxModel>(sql: &mut Sql, column: &str, value: SqlValue) {
    if sql.engine() == Engine::Postgres
        && matches!(
            M::column_kind(column),
            ColumnKind::Timestamp | ColumnKind::NaiveTimestamp
        )
        && matches!(&value, SqlValue::Text(_))
    {
        sql.push("CAST(");
        if let SqlValue::Text(Some(value)) = value {
            sql.push(&alibi_core::store::postgres_parameter::quoted_literal(
                &value,
            ));
        } else {
            sql.push("NULL");
        }
        sql.push(if M::column_kind(column) == ColumnKind::Timestamp {
            " AS TIMESTAMPTZ)"
        } else {
            " AS TIMESTAMP)"
        });
        return;
    }
    if sql.engine() == Engine::Postgres
        && M::column_kind(column) == ColumnKind::Json
        && matches!(&value, SqlValue::Text(_))
    {
        sql.push("CAST(");
        sql.bind(value);
        sql.push(" AS JSONB)");
        return;
    }
    if sql.engine() == Engine::Postgres && M::column_kind(column) == ColumnKind::Number {
        let text = match value {
            SqlValue::Double(value) => SqlValue::Text(value.map(|value| value.to_string())),
            SqlValue::BigInt(value) => SqlValue::Text(value.map(|value| value.to_string())),
            SqlValue::Int(value) => SqlValue::Text(value.map(|value| value.to_string())),
            value => value,
        };
        sql.push("CAST(");
        sql.bind(text);
        sql.push(" AS INTEGER)");
        return;
    }
    let cast = sql.engine() == Engine::Postgres
        && M::PROVIDER_VERIFICATION_COLUMN.is_some()
        && M::column_kind(column) == ColumnKind::Boolean
        && matches!(&value, SqlValue::Text(_));
    if cast {
        sql.push("CAST(");
    }
    sql.bind(M::column_value(column, value));
    if cast {
        sql.push(" AS BOOLEAN)");
    }
}

/// `INSERT ... RETURNING` every present column.
pub(crate) async fn insert<M: SqlxModel>(exec: Exec<'_>, active: &ActiveRow) -> AuthResult<M> {
    let mut sql = Sql::new(exec.engine());
    sql.push("INSERT INTO ");
    sql.ident(M::TABLE);
    sql.push(" (");
    let present = active.present().collect::<Vec<_>>();
    sql.column_list(&present.iter().map(|(name, _)| *name).collect::<Vec<_>>());
    sql.push(") VALUES (");
    for (index, (column, value)) in present.into_iter().enumerate() {
        if index > 0 {
            sql.push(", ");
        }
        bind_model_value::<M>(&mut sql, column, value.clone());
    }
    sql.push(")");
    returning::<M>(&mut sql);
    exec.fetch_optional::<M>(sql)
        .await?
        .ok_or_else(record_not_inserted)
}

/// `UPDATE ... RETURNING` the set columns of the row with this primary key.
/// `None` means no row matched.
pub(crate) async fn update<M: SqlxModel>(
    exec: Exec<'_>,
    active: &ActiveRow,
) -> AuthResult<Option<M>> {
    let key = active
        .get(M::PRIMARY_KEY)
        .and_then(ActiveValue::value)
        .cloned()
        .ok_or_else(|| AuthError::internal("model update requires its primary key"))?;
    update_where::<M>(exec, active, key).await
}

/// Keep the WHERE locator distinct from a staged primary-key assignment.
pub(crate) async fn update_where<M: SqlxModel>(
    exec: Exec<'_>,
    active: &ActiveRow,
    key: SqlValue,
) -> AuthResult<Option<M>> {
    if active.changed().next().is_none() {
        // Nothing to write: return the stored row, as an unchanged model update does.
        let mut sql = by_id::<M>(exec, key);
        limit_one(&mut sql);
        return exec.fetch_optional::<M>(sql).await;
    }
    update_by_column::<M>(exec, active, M::PRIMARY_KEY, key).await
}

/// Execute an update even when its SET list is empty; the driver owns that failure.
pub(crate) async fn update_by_column<M: SqlxModel>(
    exec: Exec<'_>,
    active: &ActiveRow,
    locator: &str,
    key: SqlValue,
) -> AuthResult<Option<M>> {
    let mut sql = update_statement::<M>(exec, active);
    sql.push(" WHERE ");
    sql.compare_model::<M>(M::TABLE, locator, " = ", key);
    returning::<M>(&mut sql);
    exec.fetch_optional::<M>(sql).await
}

pub(crate) fn update_statement<M: SqlxModel>(exec: Exec<'_>, active: &ActiveRow) -> Sql {
    let mut sql = Sql::new(exec.engine());
    sql.push("UPDATE ");
    sql.ident(M::TABLE);
    sql.push(" SET ");
    for (index, (column, value)) in active.changed().enumerate() {
        if index > 0 {
            sql.push(", ");
        }
        sql.ident(column);
        sql.push(" = ");
        bind_model_value::<M>(&mut sql, column, value.clone());
    }
    sql
}

/// `SELECT ... WHERE "t"."pk" = ?`.
pub(crate) fn by_id<M: SqlxModel>(exec: Exec<'_>, id: impl Into<SqlValue>) -> Sql {
    let mut sql = select_model::<M>(exec);
    sql.push(" WHERE ");
    sql.compare_model::<M>(M::TABLE, M::PRIMARY_KEY, " = ", id);
    sql
}

/// Append ` LIMIT 1`, as a single-row model lookup does.
pub(crate) fn limit_one(sql: &mut Sql) {
    sql.push(" LIMIT 1");
}

/// `DELETE FROM "t" WHERE "t"."pk" = ?`.
pub(crate) fn delete_by_id<M: SqlxModel>(exec: Exec<'_>, id: impl Into<SqlValue>) -> Sql {
    let mut sql = Sql::new(exec.engine());
    sql.push("DELETE FROM ");
    sql.ident(M::TABLE);
    sql.push(" WHERE ");
    sql.compare_model::<M>(M::TABLE, M::PRIMARY_KEY, " = ", id);
    sql
}

//! Cloudflare D1 query results and SQLite schema introspection.

use super::schema_validation::{
    ExpectedTable, SchemaColumn, SchemaMismatch, compare_schema_table, merge_expected_tables,
};
use crate::{AuthError, AuthResult, DatabaseError};
use async_trait::async_trait;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const MIGRATIONS: [&str; 2] = ["kysely_migration", "kysely_migration_lock"];

/// One prepared SQL statement and its positional bind parameters.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct D1Statement {
    pub sql: String,
    #[serde(default)]
    pub params: Vec<Value>,
}

impl D1Statement {
    #[must_use]
    pub fn new(sql: impl Into<String>) -> Self {
        Self {
            sql: sql.into(),
            params: Vec::new(),
        }
    }

    #[must_use]
    pub fn bind(mut self, params: impl IntoIterator<Item = Value>) -> Self {
        self.params.extend(params);
        self
    }
}

/// D1 metadata for inserts and mutations.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct D1Meta {
    pub changes: Option<u64>,
    pub last_row_id: Option<i64>,
}

/// Successful statement output in the shape returned by a D1 binding.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct D1Result {
    #[serde(default)]
    pub results: Vec<Map<String, Value>>,
    #[serde(default)]
    pub meta: D1Meta,
}

impl D1Result {
    fn rows<T: DeserializeOwned>(self) -> AuthResult<Vec<T>> {
        self.results
            .into_iter()
            .map(|row| Ok(serde_json::from_value(Value::Object(row))?))
            .collect()
    }
}

/// Execute D1 prepared statements through an application's database binding.
///
/// The batch operation returns one result per input statement in input order.
/// Row maps retain the order of the SQL projection for positional decoding.
/// D1 provides atomicity for batches and does not expose interactive transactions.
#[async_trait]
pub trait D1Binding: Send + Sync {
    async fn query(&self, statement: D1Statement) -> AuthResult<D1Result>;
    async fn batch(&self, statements: Vec<D1Statement>) -> AuthResult<Vec<D1Result>>;
}

/// Map a SQLite error returned by a D1 binding into an auth storage error.
#[must_use]
pub fn sql_error(message: impl Into<String>) -> AuthError {
    let message = message.into();
    let diagnostic = message.to_ascii_lowercase();
    if diagnostic.contains("unique constraint failed")
        || diagnostic.contains("foreign key constraint failed")
        || diagnostic.contains("sqlite_constraint_unique")
        || diagnostic.contains("sqlite_constraint_primarykey")
        || diagnostic.contains("sqlite_constraint_foreignkey")
    {
        DatabaseError::Constraint(message).into()
    } else {
        DatabaseError::Query(message).into()
    }
}

/// Column metadata from SQLite's table introspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct D1Column {
    pub name: String,
    pub data_type: String,
    pub is_nullable: bool,
    pub is_auto_incrementing: bool,
    pub has_default_value: bool,
}

/// A durable D1 table or view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct D1Table {
    pub name: String,
    pub is_view: bool,
    pub columns: Vec<D1Column>,
}

/// One indexed column or expression in a D1 index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct D1IndexColumn {
    pub name: Option<String>,
    pub position: usize,
    pub full_length: bool,
}

/// One D1 index, with columns in declared order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct D1Index {
    pub name: String,
    #[serde(rename = "table")]
    pub table_name: String,
    pub partial: bool,
    pub unique: bool,
    pub valid: bool,
    pub columns: Vec<D1IndexColumn>,
}

#[derive(Deserialize)]
struct RawTable {
    name: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct RawColumn {
    name: String,
    #[serde(rename = "type")]
    data_type: String,
    notnull: i32,
    dflt_value: Value,
    pk: i32,
}

#[derive(Deserialize)]
struct RawIndex {
    name: String,
    origin: String,
    partial: i32,
    unique: i32,
}

#[derive(Deserialize)]
struct RawIndexColumn {
    name: Option<String>,
    seqno: usize,
}

fn pragma(operation: &str, name: &str) -> D1Statement {
    D1Statement::new(format!(
        "PRAGMA {operation}('{}')",
        name.replace('\'', "''")
    ))
}

fn rowid_candidate(columns: &[RawColumn]) -> Option<&str> {
    let mut keys = columns.iter().filter(|column| column.pk > 0);
    let column = keys.next()?;
    (keys.next().is_none() && column.data_type.eq_ignore_ascii_case("integer"))
        .then_some(column.name.as_str())
}

/// Inspect SQLite tables and indexes through a D1 binding.
pub struct D1Introspector<'a> {
    database: &'a dyn D1Binding,
}

impl<'a> D1Introspector<'a> {
    #[must_use]
    pub const fn new(database: &'a dyn D1Binding) -> Self {
        Self { database }
    }

    async fn rows<T: DeserializeOwned>(
        &self,
        statements: Vec<D1Statement>,
    ) -> AuthResult<Vec<Vec<T>>> {
        if statements.is_empty() {
            return Ok(Vec::new());
        }
        let expected = statements.len();
        let results = self.database.batch(statements).await?;
        if results.len() != expected {
            return Err(AuthError::internal("D1 returned an incomplete batch"));
        }
        results.into_iter().map(D1Result::rows).collect()
    }

    /// List tables and views, excluding SQLite and Cloudflare's internal tables.
    pub async fn tables(&self, with_migration_tables: bool) -> AuthResult<Vec<D1Table>> {
        let sql = "SELECT name, type FROM sqlite_master WHERE type IN (?, ?) AND name NOT LIKE ? AND name NOT LIKE ?";
        let mut statement =
            D1Statement::new(sql).bind(["table", "view", "sqlite_%", "_cf_%"].map(Value::from));
        if !with_migration_tables {
            statement.sql.push_str(" AND name != ? AND name != ?");
            statement = statement.bind(MIGRATIONS.map(Value::from));
        }
        let tables = self.database.query(statement).await?.rows()?;
        self.read_tables(tables).await
    }

    async fn read_tables(&self, tables: Vec<RawTable>) -> AuthResult<Vec<D1Table>> {
        let columns = self
            .rows::<RawColumn>(
                tables
                    .iter()
                    .map(|table| {
                        D1Statement::new("SELECT * FROM pragma_table_info(?)")
                            .bind([Value::from(table.name.as_str())])
                    })
                    .collect(),
            )
            .await?;
        let candidates: Vec<_> = tables
            .iter()
            .zip(&columns)
            .enumerate()
            .filter_map(|(position, (table, columns))| {
                rowid_candidate(columns).map(|name| (position, table.name.as_str(), name))
            })
            .collect();
        let indexes = self
            .rows::<RawIndex>(
                candidates
                    .iter()
                    .map(|(_, table, _)| pragma("index_list", table))
                    .collect(),
            )
            .await?;
        let generated: BTreeMap<_, _> = candidates
            .into_iter()
            .zip(indexes)
            .filter(|(_, indexes)| !indexes.iter().any(|index| index.origin == "pk"))
            .map(|((position, _, name), _)| (position, name.to_owned()))
            .collect();
        Ok(tables
            .into_iter()
            .zip(columns)
            .enumerate()
            .map(|(position, (table, columns))| D1Table {
                name: table.name,
                is_view: table.kind == "view",
                columns: columns
                    .into_iter()
                    .map(|column| D1Column {
                        is_auto_incrementing: generated.get(&position) == Some(&column.name),
                        is_nullable: column.notnull == 0,
                        has_default_value: !column.dflt_value.is_null(),
                        name: column.name,
                        data_type: column.data_type,
                    })
                    .collect(),
            })
            .collect())
    }

    /// Inspect indexes on the supplied tables in two D1 batches.
    pub async fn indexes(&self, table_names: &[String]) -> AuthResult<Vec<D1Index>> {
        let rows = self
            .rows::<RawIndex>(
                table_names
                    .iter()
                    .map(|table| pragma("index_list", table))
                    .collect(),
            )
            .await?;
        let indexes: Vec<_> = table_names
            .iter()
            .zip(rows)
            .flat_map(|(table, indexes)| indexes.into_iter().map(move |index| (table, index)))
            .collect();
        let columns = self
            .rows::<RawIndexColumn>(
                indexes
                    .iter()
                    .map(|(_, index)| pragma("index_info", &index.name))
                    .collect(),
            )
            .await?;
        Ok(indexes
            .into_iter()
            .zip(columns)
            .map(|((table, index), columns)| D1Index {
                name: index.name,
                table_name: table.clone(),
                partial: index.partial != 0,
                unique: index.unique != 0,
                valid: true,
                columns: columns
                    .into_iter()
                    .map(|column| D1IndexColumn {
                        full_length: column.name.is_some(),
                        name: column.name,
                        position: column.seqno,
                    })
                    .collect(),
            })
            .collect())
    }

    /// Check the expected schema, with a scoped fallback for restricted D1 catalogs.
    pub async fn check_schema(&self, expected: Vec<ExpectedTable>) -> AuthResult<()> {
        let expected = merge_expected_tables(expected);
        if expected.is_empty() {
            return Ok(());
        }
        let tables = match self.tables(false).await {
            Ok(tables) => tables,
            Err(_) => {
                self.read_tables(
                    expected
                        .iter()
                        .map(|table| RawTable {
                            name: table.name.clone(),
                            kind: "table".to_owned(),
                        })
                        .collect(),
                )
                .await?
            }
        };
        let by_name = tables
            .into_iter()
            .map(|table| (table.name, table.columns))
            .collect::<BTreeMap<_, _>>();
        let mut findings = Vec::new();
        for table in &expected {
            let actual: Vec<_> = by_name
                .get(&table.name)
                .into_iter()
                .flatten()
                .map(|column| SchemaColumn {
                    name: column.name.clone(),
                    nullable: column.is_nullable,
                    has_default: column.has_default_value || column.is_auto_incrementing,
                })
                .collect();
            compare_schema_table(table, &actual, &mut findings);
        }
        if findings.is_empty() {
            Ok(())
        } else {
            Err(SchemaMismatch { findings }.into())
        }
    }
}

mod core;
pub(super) mod fields;
pub(super) mod mapping;
mod verification;

use super::{
    MssqlConnection, MssqlDatabase, lock_transaction_resource, metadata::default_schema,
    query_error,
};
use alibi_core::store::schema_validation::SchemaValidation;
use alibi_core::{AuthError, AuthResult};
use alibi_schema_registry::{MSSQL_CORE_SCHEMA, MSSQL_CORE_SERIAL_SCHEMA};
use tiberius::Query;

impl MssqlDatabase {
    /// Install missing core Better Auth tables and indexes in the default SQL Server schema.
    pub async fn migrate_core(&self) -> AuthResult<()> {
        self.migrate_core_with_ids(false).await
    }

    pub(super) async fn migrate_core_with_ids(&self, serial: bool) -> AuthResult<()> {
        let artifact = if serial {
            MSSQL_CORE_SERIAL_SCHEMA
        } else {
            MSSQL_CORE_SCHEMA
        };
        self.apply_schema_asset(artifact).await
    }

    pub(super) async fn apply_schema_asset(&self, artifact: &str) -> AuthResult<()> {
        self.apply_schema_assets(&[artifact]).await
    }

    pub(super) async fn apply_schema_assets(&self, artifacts: &[&str]) -> AuthResult<()> {
        self.apply_schema_assets_after(artifacts, async |_, _| Ok(()))
            .await
    }

    pub(super) async fn apply_schema_assets_after(
        &self,
        artifacts: &[&str],
        prepare: impl AsyncFnOnce(&mut MssqlConnection, &str) -> AuthResult<()>,
    ) -> AuthResult<()> {
        self.with_schema_migration(async move |connection, schema| {
            prepare(connection, schema).await?;
            for artifact in artifacts {
                for statement in schema_asset_statements(artifact)? {
                    let query = migration_statement(statement, schema)?;
                    _ = query.execute(connection).await.map_err(query_error)?;
                }
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn with_schema_migration(
        &self,
        work: impl AsyncFnOnce(&mut MssqlConnection, &str) -> AuthResult<()>,
    ) -> AuthResult<()> {
        let result = self
            .transaction(async move |connection| {
                let schema = default_schema(connection).await?;
                lock_transaction_resource(
                    connection,
                    &format!("Alibi Better Auth schema {schema}"),
                )
                .await?;
                work(connection, &schema).await
            })
            .await;
        SchemaValidation::with_database_identity(self.config.as_ref()).invalidate();
        result
    }
}

pub(super) fn schema_asset_statements(artifact: &str) -> AuthResult<impl Iterator<Item = &str>> {
    let (_, sql) = artifact
        .split_once("\n\n")
        .ok_or_else(|| AuthError::internal("Missing SQL Server migration artifact"))?;
    Ok(sql.split(';').map(str::trim).filter(|sql| !sql.is_empty()))
}

pub(super) fn quote_identifier(name: &str) -> String {
    format!("[{}]", name.replace(']', "]]"))
}

pub(super) async fn require_empty_for_column(
    connection: &mut MssqlConnection,
    table_sql: &str,
    table: &str,
    column: &str,
    populated: &mut Option<bool>,
) -> AuthResult<()> {
    let has_rows = match populated {
        Some(value) => *value,
        None => {
            let sql = format!("SELECT TOP (1) 1 FROM {table_sql} WITH (TABLOCKX, HOLDLOCK)");
            let found = connection
                .query(sql, &[])
                .await
                .map_err(query_error)?
                .into_row()
                .await
                .map_err(query_error)?
                .is_some();
            *populated = Some(found);
            found
        }
    };
    if has_rows {
        return Err(AuthError::config(format!(
            "Cannot add required column \"{column}\" to populated table \"{table}\": the schema declares no default value, so existing rows have no value to backfill."
        )));
    }
    Ok(())
}

pub(super) fn migration_statement<'a>(sql: &str, schema: &'a str) -> AuthResult<Query<'a>> {
    if let Some((table, column)) = sql
        .strip_prefix("alter table \"")
        .and_then(|rest| rest.split_once("\" add \""))
        .and_then(|(table, rest)| rest.split_once('"').map(|(column, _)| (table, column)))
    {
        return Ok(add_column_statement(sql, schema, table, column));
    }
    if let Some((table, _)) = sql
        .strip_prefix("create table \"")
        .and_then(|rest| rest.split_once('"'))
    {
        return Ok(create_table_statement(sql, schema, table));
    }
    if let Some((index, table, suffix)) = sql
        .strip_prefix("create index \"")
        .or_else(|| sql.strip_prefix("create unique index \""))
        .and_then(|rest| rest.split_once("\" on \""))
        .and_then(|(index, rest)| {
            rest.split_once('"')
                .map(|(table, suffix)| (index, table, suffix))
        })
    {
        let nullable_unique_key = suffix
            .strip_prefix(" (\"")
            .and_then(|rest| {
                let (column, tail) = rest.split_once("\") where \"")?;
                (tail.strip_suffix("\" is not null") == Some(column)).then_some(column)
            })
            .filter(|_| sql.starts_with("create unique index "));
        let equivalent_constraint = if nullable_unique_key.is_some() {
            r#" OR (i.is_unique = 1 AND i.is_disabled = 0 AND i.has_filter = 0 AND
                EXISTS (SELECT 1 FROM sys.index_columns AS ic
                    INNER JOIN sys.columns AS c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
                    WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.key_ordinal = 1 AND c.name = @P4)
                AND NOT EXISTS (SELECT 1 FROM sys.index_columns AS beyond
                    WHERE beyond.object_id = i.object_id AND beyond.index_id = i.index_id AND beyond.key_ordinal > 1))"#
        } else {
            ""
        };
        let mut query = Query::new(format!(
            r#"
            SET QUOTED_IDENTIFIER ON;
            IF NOT EXISTS (
                SELECT 1 FROM sys.indexes AS i INNER JOIN sys.tables AS t ON i.object_id = t.object_id
                INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
                WHERE s.name = @P1 AND t.name = @P2 AND (i.name = @P3{equivalent_constraint})
            ) BEGIN {sql}; END;
        "#
        ));
        query.bind(schema);
        query.bind(table.to_owned());
        query.bind(index.to_owned());
        if let Some(column) = nullable_unique_key {
            query.bind(column.to_owned());
        }
        return Ok(query);
    }
    Err(AuthError::internal(
        "Unexpected statement in the SQL Server migration",
    ))
}

pub(super) fn create_table_statement<'a>(sql: &str, schema: &'a str, table: &str) -> Query<'a> {
    let mut query = Query::new(format!(
        r#"
        SET QUOTED_IDENTIFIER ON;
        IF NOT EXISTS (
            SELECT 1 FROM sys.tables AS t INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
            WHERE s.name = @P1 AND t.name = @P2
        ) BEGIN {sql}; END;
    "#
    ));
    query.bind(schema);
    query.bind(table.to_owned());
    query
}

pub(super) fn add_column_statement<'a>(
    sql: &str,
    schema: &'a str,
    table: &str,
    column: &str,
) -> Query<'a> {
    let mut query = Query::new(format!(
        r#"
        SET QUOTED_IDENTIFIER ON;
        IF NOT EXISTS (
            SELECT 1 FROM sys.columns AS c INNER JOIN sys.tables AS t ON c.object_id = t.object_id
            INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
            WHERE s.name = @P1 AND t.name = @P2 AND c.name = @P3
        ) BEGIN {sql}; END;
    "#
    ));
    query.bind(schema);
    query.bind(table.to_owned());
    query.bind(column.to_owned());
    query
}

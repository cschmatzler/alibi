mod references;

use crate::mssql::{
    MssqlConnection,
    migrations::{
        migration_statement, quote_identifier as quote, require_empty_for_column,
        schema_asset_statements,
    },
    query_error,
    store::{MssqlStore, values},
};
use alibi_core::{AuthError, AuthResult};
use alibi_schema_registry::{MSSQL_OAUTH_PROVIDER_SCHEMA, MSSQL_OAUTH_PROVIDER_SERIAL_SCHEMA};
use std::collections::HashSet;

const CLIENT_RESOURCE: &str = "oauthClientResource";
const RESOURCE_LINK_INDEX: &str = "oauthClientResource_clientId_resourceId_uidx";

impl MssqlStore {
    /// Install and upgrade the OAuth Provider tables and indexes.
    pub async fn migrate_oauth_provider(&self) -> AuthResult<()> {
        let asset = if self.config.advanced.database.serial_ids() {
            MSSQL_OAUTH_PROVIDER_SERIAL_SCHEMA
        } else {
            MSSQL_OAUTH_PROVIDER_SCHEMA
        };
        self.database
            .with_schema_migration(async |connection, schema| {
                let targets = references::ReferenceTargets::resolve(connection, schema).await?;
                for statement in schema_asset_statements(asset)? {
                    if let Some((table, definitions)) = statement
                        .strip_prefix("create table \"")
                        .and_then(|sql| sql.split_once("\" ("))
                        .and_then(|(table, sql)| Some((table, sql.strip_suffix(')')?)))
                        && upgrade_table(connection, schema, table, definitions).await?
                    {
                        continue;
                    }
                    if statement.starts_with(
                        "create unique index \"oauthClientResource_clientId_resourceId_uidx\"",
                    ) {
                        check_resource_link_index(connection, schema).await?;
                    }
                    _ = migration_statement(statement, schema)?
                        .execute(connection)
                        .await
                        .map_err(query_error)?;
                }
                targets.install(connection, schema).await
            })
            .await
    }
}

async fn upgrade_table(
    connection: &mut MssqlConnection,
    schema: &str,
    table: &str,
    definitions: &str,
) -> AuthResult<bool> {
    let columns = connection
        .query(
            "SELECT c.name AS column_name FROM sys.columns AS c
         INNER JOIN sys.tables AS t ON t.object_id = c.object_id
         INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
         WHERE s.name = @P1 AND t.name = @P2",
            &[&schema, &table],
        )
        .await
        .map_err(query_error)?
        .into_first_result()
        .await
        .map_err(query_error)?;
    if columns.is_empty() {
        return Ok(false);
    }
    let existing = columns
        .iter()
        .map(|row| values::required::<&str>(row, "column_name"))
        .collect::<AuthResult<HashSet<_>>>()?;
    let table_sql = format!("{}.{}", quote(schema), quote(table));
    let mut populated = None;
    // The pinned artifact uses one quoted name per column and single-column references.
    // Splitting on the next quoted name keeps type parameters and reference clauses intact.
    let definitions = definitions
        .strip_prefix('"')
        .ok_or_else(invalid_oauth_asset)?;
    for definition in definitions.split(", \"") {
        let (column, clause) = definition
            .split_once("\" ")
            .ok_or_else(invalid_oauth_asset)?;
        if existing.contains(column) {
            continue;
        }
        let default = upgrade_default(table, column);
        if clause.contains(" not null") && default.is_empty() {
            require_empty_for_column(connection, &table_sql, table, column, &mut populated).await?;
        }
        let (clause, unique) = clause
            .strip_suffix(" unique")
            .map_or((clause, false), |rest| (rest, true));
        let column_sql = quote(column);
        _ = connection
            .execute(
                format!("ALTER TABLE {table_sql} ADD {column_sql} {clause}{default}"),
                &[],
            )
            .await
            .map_err(query_error)?;
        if unique {
            // Install the new key before the next table is allowed to reference it.
            let index = quote(&format!("{table}_{column}_uidx"));
            _ = connection
                .execute(
                    format!("CREATE UNIQUE INDEX {index} ON {table_sql} ({column_sql})"),
                    &[],
                )
                .await
                .map_err(query_error)?;
        }
    }
    Ok(true)
}

fn invalid_oauth_asset() -> AuthError {
    AuthError::internal("Unexpected SQL Server OAuth Provider migration artifact")
}

fn upgrade_default(table: &str, column: &str) -> &'static str {
    match (table, column) {
        ("oauthClient", "disabled" | "dpopBoundAccessTokens")
        | ("oauthResource", "disabled" | "dpopBoundAccessTokensRequired") => " DEFAULT 0",
        ("oauthResource", "policyVersion") => " DEFAULT 1",
        _ => "",
    }
}

async fn check_resource_link_index(
    connection: &mut MssqlConnection,
    schema: &str,
) -> AuthResult<()> {
    let indexes = connection
        .query(
            r#"
        SELECT CONVERT(bit, CASE WHEN i.is_unique = 1 AND i.is_disabled = 0
                    AND i.is_hypothetical = 0 AND i.has_filter = 0 THEN 1 ELSE 0 END) AS is_usable,
            c.name AS column_name
        FROM sys.indexes AS i
        INNER JOIN sys.tables AS t ON t.object_id = i.object_id
        INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
        LEFT JOIN sys.index_columns AS ic ON ic.object_id = i.object_id
            AND ic.index_id = i.index_id AND ic.key_ordinal > 0
        LEFT JOIN sys.columns AS c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
        WHERE s.name = @P1 AND t.name = @P2 AND i.name = @P3
        ORDER BY ic.key_ordinal
        "#,
            &[&schema, &CLIENT_RESOURCE, &RESOURCE_LINK_INDEX],
        )
        .await
        .map_err(query_error)?
        .into_first_result()
        .await
        .map_err(query_error)?;
    let fields = ["clientId", "resourceId"];
    if !indexes.is_empty() {
        let mut matches = indexes.len() == fields.len();
        for (row, field) in indexes.iter().zip(fields) {
            matches &= values::required::<bool>(row, "is_usable")?
                && values::optional_text(row, "column_name")?.as_deref() == Some(field);
        }
        if !matches {
            return Err(AuthError::config(format!(
                "Database index \"{RESOURCE_LINK_INDEX}\" on table \"{CLIENT_RESOURCE}\" does not match the configured fields and uniqueness. Rename or replace the existing index, then run the migration again."
            )));
        }
        return Ok(());
    }
    let columns = connection
        .query(
            "SELECT CONVERT(int, c.max_length) AS max_length FROM sys.columns AS c
         INNER JOIN sys.tables AS t ON t.object_id = c.object_id
         INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
         WHERE s.name = @P1 AND t.name = @P2 AND c.name IN (N'clientId', N'resourceId')",
            &[&schema, &CLIENT_RESOURCE],
        )
        .await
        .map_err(query_error)?
        .into_first_result()
        .await
        .map_err(query_error)?;
    let mut key_bytes = 0;
    for row in &columns {
        let bytes = values::required::<i32>(row, "max_length")?;
        if bytes <= 0 {
            return Err(AuthError::config(format!(
                "Cannot create database index \"{RESOURCE_LINK_INDEX}\" on \"{CLIENT_RESOURCE}\": SQL Server requires bounded key columns."
            )));
        }
        key_bytes += bytes;
    }
    if key_bytes > 1700 {
        return Err(AuthError::config(format!(
            "Cannot create database index \"{RESOURCE_LINK_INDEX}\" on \"{CLIENT_RESOURCE}\": the key exceeds SQL Server's 1700-byte limit."
        )));
    }
    Ok(())
}

use super::{
    MssqlConnection,
    mapping::{ColumnLayout, MigrationTable, ensure_column_index, execute},
    quote_identifier as quote, require_empty_for_column,
};
use crate::mssql::verification_layout::{COLUMNS, TABLE, VerificationLayout};
use alibi_core::{AuthError, AuthResult};
use std::collections::BTreeMap;

const LOGICAL_COLUMN: &str = "Alibi.VerificationField";

pub(super) async fn install(
    connection: &mut MssqlConnection,
    schema: &str,
    layout: VerificationLayout<'_>,
    create: &str,
) -> AuthResult<()> {
    let definitions = column_definitions(create)?;
    let fields = COLUMNS.map(|field| ColumnLayout {
        logical: field,
        physical: layout.column(field),
        base: true,
        enabled: true,
    });
    let name = layout.relation().table;
    let table = if let Some((table, renamed)) =
        MigrationTable::adopt(connection, schema, name, TABLE).await?
    {
        let columns = table
            .reconcile_columns(connection, &fields, renamed, LOGICAL_COLUMN)
            .await?;
        let mut populated = None;
        let table_sql = table.sql();
        for field in columns.missing {
            let definition = definitions[field.logical];
            if !definition.contains(" default ") {
                require_empty_for_column(
                    connection,
                    &table_sql,
                    &table.name,
                    field.physical,
                    &mut populated,
                )
                .await?;
            }
            table
                .add_column(connection, field.physical, definition)
                .await?;
            table
                .mark_column(connection, field.physical, field.logical, LOGICAL_COLUMN)
                .await?;
        }
        table
    } else {
        let table = MigrationTable {
            name: name.into(),
            schema: schema.into(),
        };
        let columns =
            fields.map(|field| format!("{} {}", quote(field.physical), definitions[field.logical]));
        execute(
            connection,
            format!("CREATE TABLE {} ({})", table.sql(), columns.join(", ")),
        )
        .await?;
        for field in fields {
            table
                .mark_column(connection, field.physical, field.logical, LOGICAL_COLUMN)
                .await?;
        }
        table
    };
    ensure_column_index(connection, &table, layout.column("identifier")).await
}

fn column_definitions(create: &str) -> AuthResult<BTreeMap<&str, &str>> {
    let invalid = || AuthError::internal("Unexpected SQL Server verification migration artifact");
    let definitions = create
        .strip_prefix("create table \"verification\" (")
        .and_then(|columns| columns.strip_suffix(')'))
        .ok_or_else(invalid)?;
    let parsed = definitions
        .split(", ")
        .map(|column| {
            let (name, definition) = column
                .strip_prefix('\"')
                .and_then(|column| column.split_once("\" "))
                .ok_or_else(invalid)?;
            Ok((name, definition))
        })
        .collect::<AuthResult<BTreeMap<_, _>>>()?;
    if parsed.len() != COLUMNS.len() || !COLUMNS.iter().all(|name| parsed.contains_key(name)) {
        return Err(invalid());
    }
    Ok(parsed)
}

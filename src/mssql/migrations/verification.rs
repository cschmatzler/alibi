use super::{
    MssqlConnection,
    fields::{column_default, column_definition},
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
    let fields: Vec<_> = COLUMNS
        .into_iter()
        .map(|field| ColumnLayout {
            logical: field,
            physical: layout.column(field),
            base: true,
            enabled: true,
        })
        .chain(layout.fields().map(|(logical, physical, _)| ColumnLayout {
            logical,
            physical,
            base: false,
            enabled: true,
        }))
        .collect();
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
            if let Some(definition) = definitions.get(field.logical) {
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
            } else {
                let configured = layout
                    .0
                    .additional_fields
                    .get(field.logical)
                    .ok_or_else(|| AuthError::internal("Missing configured verification field"))?;
                let default = column_default(configured, true)?;
                if configured.required && default.is_none() {
                    require_empty_for_column(
                        connection,
                        &table_sql,
                        &table.name,
                        field.physical,
                        &mut populated,
                    )
                    .await?;
                }
                let definition = column_definition(field.physical, configured, default.as_deref());
                execute(
                    connection,
                    format!("ALTER TABLE {table_sql} ADD {definition}"),
                )
                .await?;
            }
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
        let mut columns = Vec::with_capacity(fields.len());
        for field in &fields {
            if let Some(definition) = definitions.get(field.logical) {
                columns.push(format!("{} {definition}", quote(field.physical)));
            } else {
                let configured = layout
                    .0
                    .additional_fields
                    .get(field.logical)
                    .ok_or_else(|| AuthError::internal("Missing configured verification field"))?;
                let default = column_default(configured, false)?;
                columns.push(column_definition(
                    field.physical,
                    configured,
                    default.as_deref(),
                ));
            }
        }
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

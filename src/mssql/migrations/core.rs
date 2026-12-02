use super::{
    MssqlConnection, MssqlDatabase,
    fields::{column_default, column_definition},
    mapping::{execute, valid_identifier},
    migration_statement, query_error, quote_identifier as quote, require_empty_for_column,
    schema_asset_statements, verification,
};
use crate::mssql::store::values;
use crate::mssql::verification_layout::{TABLE as VERIFICATION_TABLE, VerificationLayout};
use alibi_core::{
    AuthConfig, AuthError, AuthResult,
    field_policy::{FieldConfig, FieldConfigs},
};
use alibi_schema_registry::{EntityRole, MSSQL_CORE_SCHEMA, MSSQL_CORE_SERIAL_SCHEMA, core_fields};
use std::collections::HashSet;

impl MssqlDatabase {
    pub(in crate::mssql) async fn migrate_configured_core(
        &self,
        config: &AuthConfig,
    ) -> AuthResult<()> {
        let serial = config.advanced.database.serial_ids();
        let verification = VerificationLayout(&config.verification);
        let physical_verification = config.verification.uses_database();
        let mapped_verification = physical_verification
            && (config.verification.database.is_some() || verification.fields().next().is_some());
        if mapped_verification {
            verification.validate()?;
        }
        let fields = [
            (EntityRole::User, &config.user.additional_fields),
            (EntityRole::Session, &config.session.additional_fields),
            (EntityRole::Account, &config.account.additional_fields),
        ]
        .map(|(role, fields)| Ok((role.as_str(), configured_columns(role, fields)?)));
        let fields = fields.into_iter().collect::<AuthResult<Vec<_>>>()?;
        if physical_verification
            && !mapped_verification
            && fields.iter().all(|(_, columns)| columns.is_empty())
        {
            return self.migrate_core_with_ids(serial).await;
        }
        let artifact = if serial {
            MSSQL_CORE_SERIAL_SCHEMA
        } else {
            MSSQL_CORE_SCHEMA
        };
        self.with_schema_migration(async |connection, schema| {
            for statement in schema_asset_statements(artifact)? {
                if (!physical_verification || mapped_verification)
                    && statement.starts_with(
                        "create index \"verification_identifier_idx\" on \"verification\" ",
                    )
                {
                    continue;
                }
                let table = statement
                    .strip_prefix("create table \"")
                    .and_then(|statement| statement.split_once('\"'))
                    .map(|(table, _)| table);
                if !physical_verification && table == Some(VERIFICATION_TABLE) {
                    continue;
                }
                if mapped_verification && table == Some(VERIFICATION_TABLE) {
                    verification::install(connection, schema, verification, statement).await?;
                } else if let Some(table) = table
                    && let Some((_, columns)) = fields
                        .iter()
                        .find(|(model, columns)| *model == table && !columns.is_empty())
                {
                    install_model_columns(connection, schema, table, statement, columns).await?;
                } else {
                    _ = migration_statement(statement, schema)?
                        .execute(connection)
                        .await
                        .map_err(query_error)?;
                }
            }
            Ok(())
        })
        .await
    }
}

fn configured_columns(
    role: EntityRole,
    fields: &FieldConfigs,
) -> AuthResult<Vec<(&str, &FieldConfig)>> {
    let canonical: HashSet<_> = core_fields(role)
        .iter()
        .map(|field| field.column_name.unwrap_or(field.name))
        .collect();
    let mut names: HashSet<_> = canonical.iter().map(|name| name.to_lowercase()).collect();
    let mut columns = Vec::new();
    for (name, field) in fields {
        let column = field.field_name.as_deref().unwrap_or(name);
        if canonical.contains(name.as_str()) && column == name {
            // Policy overrides still use the column defined in the pinned core asset.
            continue;
        }
        if !valid_identifier(column) || !names.insert(column.to_lowercase()) {
            return Err(AuthError::config(format!(
                "Invalid or duplicate SQL Server column \"{column}\" on \"{}\"",
                role.as_str(),
            )));
        }
        columns.push((column, field));
    }
    Ok(columns)
}

async fn install_model_columns(
    connection: &mut MssqlConnection,
    schema: &str,
    table: &str,
    create: &str,
    columns: &[(&str, &FieldConfig)],
) -> AuthResult<()> {
    let rows = connection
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
    if rows.is_empty() {
        let start = create
            .strip_suffix(')')
            .ok_or_else(|| AuthError::internal("Unexpected SQL Server core migration artifact"))?;
        let mut sql = start.to_owned();
        for (column, field) in columns {
            let default = column_default(field, false)?;
            sql.push_str(", ");
            sql.push_str(&column_definition(column, field, default.as_deref()));
        }
        sql.push(')');
        _ = migration_statement(&sql, schema)?
            .execute(connection)
            .await
            .map_err(query_error)?;
        return Ok(());
    }

    let existing = rows
        .iter()
        .map(|row| values::required::<&str>(row, "column_name"))
        .collect::<AuthResult<HashSet<_>>>()?;
    let qualified = format!("{}.{}", quote(schema), quote(table));
    let mut populated = None;
    for (column, field) in columns {
        if existing.contains(column) {
            continue;
        }
        let default = column_default(field, true)?;
        if field.required && default.is_none() {
            require_empty_for_column(connection, &qualified, table, column, &mut populated).await?;
        }
        let definition = column_definition(column, field, default.as_deref());
        execute(
            connection,
            format!("ALTER TABLE {qualified} ADD {definition}"),
        )
        .await?;
    }
    Ok(())
}

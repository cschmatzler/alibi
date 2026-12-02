use super::{COLUMNS, MssqlStore, sso_column_key};
use crate::mssql::{
    MssqlConnection,
    migrations::{
        mapping::{ColumnLayout, MigrationTable, execute, find_table, valid_identifier},
        quote_identifier as quote, require_empty_for_column,
    },
};
use alibi_core::{
    AuthError, AuthResult,
    field_policy::{FieldConfig, FieldDefault},
    store::{SsoFieldType, sso_field_column, validate_sso_fields},
    utils::json::JsValue,
};
use std::collections::HashSet;

const CANONICAL_TABLE: &str = "ssoProvider";
const LOGICAL_COLUMN: &str = "Alibi.SsoProviderField";

impl MssqlStore {
    /// Install or upgrade the configured SSO provider schema.
    pub async fn migrate_sso(&self, domain_verification: bool) -> AuthResult<()> {
        self.validate_sso_layout()?;
        self.database
            .with_schema_migration(async |connection, schema| {
                self.migrate_sso_on(connection, schema, domain_verification)
                    .await
            })
            .await
    }

    fn validate_sso_layout(&self) -> AuthResult<()> {
        let config = &self.config.advanced.database;
        validate_sso_fields(config)?;
        let table = self.sso_model().table;
        if !valid_identifier(table)
            || ["user", "session", "account", "verification"]
                .iter()
                .any(|core| core.eq_ignore_ascii_case(table))
            || config.sso_provider.as_ref().is_some_and(|mapping| {
                mapping.columns.iter().any(|(key, physical)| {
                    !valid_identifier(physical)
                        || !COLUMNS.iter().any(|logical| {
                            key.as_str() == *logical || key == sso_column_key(logical)
                        })
                })
            })
        {
            return Err(AuthError::config(
                "Invalid SQL Server SSO provider storage mapping",
            ));
        }
        let mut names = HashSet::new();
        for column in COLUMNS.iter().map(|logical| self.sso_column(logical)) {
            if !names.insert(column.to_lowercase()) {
                return Err(AuthError::config(format!(
                    "Duplicate SQL Server SSO column \"{column}\""
                )));
            }
        }
        for (name, field) in &config.sso_provider_fields.0 {
            let column = sso_field_column(name, field);
            if !valid_identifier(column)
                || COLUMNS
                    .iter()
                    .any(|logical| logical.eq_ignore_ascii_case(name))
                || !names.insert(column.to_lowercase())
            {
                return Err(AuthError::config(format!(
                    "Invalid or duplicate SQL Server SSO additional column \"{column}\""
                )));
            }
        }
        Ok(())
    }

    async fn migrate_sso_on(
        &self,
        connection: &mut MssqlConnection,
        default_schema: &str,
        domain_verification: bool,
    ) -> AuthResult<()> {
        let desired = self.sso_model().table;
        let existing =
            MigrationTable::adopt(connection, default_schema, desired, CANONICAL_TABLE).await?;
        let extensions = &self.config.advanced.database.sso_provider_fields.0;
        let Some((table, canonical_source)) = existing else {
            let table = MigrationTable {
                schema: default_schema.into(),
                name: desired.into(),
            };
            let mut definitions = Vec::new();
            for logical in active_columns(domain_verification) {
                let column = self.sso_column(logical);
                let definition = self
                    .builtin_definition(connection, default_schema, logical)
                    .await?;
                definitions.push(format!("{} {definition}", quote(column)));
            }
            for (name, field) in extensions {
                let default = extension_default(field, false)?;
                definitions.push(extension_definition(name, field, default.as_deref()));
            }
            execute(
                connection,
                format!("CREATE TABLE {} ({})", table.sql(), definitions.join(", ")),
            )
            .await?;
            for logical in active_columns(domain_verification) {
                table
                    .mark_column(
                        connection,
                        self.sso_column(logical),
                        logical,
                        LOGICAL_COLUMN,
                    )
                    .await?;
            }
            return Ok(());
        };

        let layout: Vec<_> = COLUMNS
            .iter()
            .copied()
            .map(|logical| ColumnLayout {
                logical,
                physical: self.sso_column(logical),
                base: logical != "domainVerified",
                enabled: domain_verification || logical != "domainVerified",
            })
            .collect();
        let mapped = table
            .reconcile_columns(connection, &layout, canonical_source, LOGICAL_COLUMN)
            .await?;
        let mut populated = None;
        let table_sql = table.sql();
        for field in mapped.missing {
            if matches!(
                field.logical,
                "id" | "issuer" | "domain" | "providerId" | "userId"
            ) {
                require_empty_for_column(
                    connection,
                    &table_sql,
                    &table.name,
                    field.physical,
                    &mut populated,
                )
                .await?;
            }
            let definition = self
                .builtin_definition(connection, default_schema, field.logical)
                .await?;
            table
                .add_column(connection, field.physical, &definition)
                .await?;
            table
                .mark_column(connection, field.physical, field.logical, LOGICAL_COLUMN)
                .await?;
        }
        for (name, field) in extensions {
            let column = sso_field_column(name, field);
            if mapped.names.contains(&column.to_lowercase()) {
                continue;
            }
            let default = extension_default(field, true)?;
            if field.required && default.is_none() {
                require_empty_for_column(
                    connection,
                    &table_sql,
                    &table.name,
                    column,
                    &mut populated,
                )
                .await?;
            }
            let definition = extension_definition(name, field, default.as_deref());
            execute(
                connection,
                format!("ALTER TABLE {table_sql} ADD {definition}"),
            )
            .await?;
        }
        Ok(())
    }

    async fn builtin_definition(
        &self,
        connection: &mut MssqlConnection,
        schema: &str,
        logical: &str,
    ) -> AuthResult<String> {
        let serial = self.config.advanced.database.serial_ids();
        Ok(match logical {
            "id" if serial => "integer IDENTITY NOT NULL PRIMARY KEY".into(),
            "id" => "varchar(36) NOT NULL PRIMARY KEY".into(),
            "issuer" | "domain" => "varchar(8000) NOT NULL".into(),
            "oidcConfig" | "samlConfig" | "organizationId" => "varchar(8000) NULL".into(),
            "providerId" => "varchar(255) NOT NULL UNIQUE".into(),
            "domainVerified" => "smallint NULL".into(),
            "userId" => {
                let owner = find_table(connection, schema, "user")
                    .await?
                    .ok_or_else(|| {
                        AuthError::config("Install the SQL Server core user table before SSO")
                    })?;
                let id_type = if serial { "integer" } else { "varchar(36)" };
                format!(
                    "{id_type} NOT NULL REFERENCES {} ([id]) ON DELETE CASCADE",
                    owner.sql()
                )
            }
            _ => return Err(AuthError::internal("Unknown SQL Server SSO provider field")),
        })
    }
}

fn active_columns(domain_verification: bool) -> impl Iterator<Item = &'static str> {
    COLUMNS
        .iter()
        .copied()
        .filter(move |name| domain_verification || *name != "domainVerified")
}

fn extension_definition(name: &str, field: &FieldConfig, default: Option<&str>) -> String {
    let column = quote(sso_field_column(name, field));
    let ty = match SsoFieldType::from_config(field) {
        SsoFieldType::String | SsoFieldType::Json => "varchar(8000)",
        SsoFieldType::Boolean => "smallint",
        SsoFieldType::Number => "integer",
        SsoFieldType::Date => "datetime2(3)",
    };
    let nullable = if field.required { "NOT NULL" } else { "NULL" };
    let mut definition = format!("{column} {ty} {nullable}");
    if let Some(default) = default {
        definition.push_str(" DEFAULT ");
        definition.push_str(default);
    }
    definition
}

fn extension_default(field: &FieldConfig, upgrade: bool) -> AuthResult<Option<String>> {
    let kind = SsoFieldType::from_config(field);
    Ok(match (kind, &field.default) {
        (SsoFieldType::Date, Some(FieldDefault::Callback(_))) => Some("CURRENT_TIMESTAMP".into()),
        (_, Some(FieldDefault::Value(value))) if upgrade => match (kind, value) {
            (SsoFieldType::Boolean, JsValue::Bool(value)) => Some(u8::from(*value).to_string()),
            (SsoFieldType::Number, JsValue::Number(value)) if value.is_finite() => {
                Some(value.to_string())
            }
            (SsoFieldType::String, JsValue::String(value)) => {
                let value = value
                    .to_utf8()
                    .map_err(|_| AuthError::config("Invalid SQL Server SSO string default"))?;
                Some(format!("N'{}'", value.replace('\'', "''")))
            }
            _ => None,
        },
        _ => None,
    })
}

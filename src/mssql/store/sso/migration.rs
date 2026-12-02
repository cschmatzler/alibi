use super::{COLUMNS, MssqlStore, sso_column_key};
use crate::mssql::{
    MssqlConnection, lock_transaction_resource,
    migrations::{quote_identifier as quote, require_empty_for_column},
    query_error,
    store::values,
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
        let lookup = async |connection: &mut MssqlConnection| -> AuthResult<Option<(Table, bool)>> {
            if let Some(table) = find_table(connection, default_schema, desired).await? {
                return Ok(Some((table, false)));
            }
            if desired == CANONICAL_TABLE {
                return Ok(None);
            }
            Ok(find_table(connection, default_schema, CANONICAL_TABLE)
                .await?
                .map(|table| (table, true)))
        };
        let mut existing = lookup(connection).await?;
        if default_schema != "dbo"
            && existing
                .as_ref()
                .is_some_and(|(table, _)| table.schema == "dbo")
        {
            lock_transaction_resource(connection, "Alibi Better Auth schema dbo").await?;
            existing = lookup(connection).await?;
        }
        let extensions = &self.config.advanced.database.sso_provider_fields.0;
        let Some((mut table, canonical_source)) = existing else {
            let table = Table {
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
                    .mark_column(connection, self.sso_column(logical), logical)
                    .await?;
            }
            return Ok(());
        };

        if canonical_source {
            rename(connection, &table.sql(), desired, "OBJECT").await?;
            table.name = desired.to_owned();
        }
        let columns = table.columns(connection).await?;
        let sources = self.sso_sources(&columns, canonical_source, domain_verification);
        let temporary_id = uuid::Uuid::new_v4().simple();
        let mut renames = Vec::new();
        for (logical, source) in &sources {
            let Some(source) = source else { continue };
            let destination = self.sso_column(logical);
            if source.name != destination {
                let temporary = format!("__alibi_sso_{temporary_id}_{}", renames.len());
                table
                    .rename_column(connection, &source.name, &temporary)
                    .await?;
                renames.push((temporary, destination));
            }
        }
        for (temporary, destination) in renames {
            table
                .rename_column(connection, &temporary, destination)
                .await?;
        }
        let mut present = columns
            .iter()
            .map(|column| column.name.to_lowercase())
            .collect::<HashSet<_>>();
        for (_, source) in &sources {
            if let Some(source) = source {
                present.remove(&source.name.to_lowercase());
            }
        }
        let mut populated = None;
        let table_sql = table.sql();
        for (logical, source) in sources {
            let column = self.sso_column(logical);
            if source.is_none() {
                if matches!(
                    logical,
                    "id" | "issuer" | "domain" | "providerId" | "userId"
                ) {
                    require_empty_for_column(
                        connection,
                        &table_sql,
                        &table.name,
                        column,
                        &mut populated,
                    )
                    .await?;
                }
                let definition = self
                    .builtin_definition(connection, default_schema, logical)
                    .await?;
                table.add_column(connection, column, &definition).await?;
            }
            if source.is_none_or(|source| source.logical.is_none()) {
                table.mark_column(connection, column, logical).await?;
            }
            present.insert(column.to_lowercase());
        }
        for (name, field) in extensions {
            let column = sso_field_column(name, field);
            if present.contains(&column.to_lowercase()) {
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

    fn sso_sources<'a>(
        &self,
        columns: &'a [CatalogColumn],
        canonical_source: bool,
        domain_verification: bool,
    ) -> Vec<(&'static str, Option<&'a CatalogColumn>)> {
        let find = |name: &str| {
            columns
                .iter()
                .find(|column| column.name.eq_ignore_ascii_case(name))
        };
        // An unmarked table with every destination is adopted as already mapped.
        // If only the canonical layout is complete, resolve rename chains from it.
        let canonical_first = canonical_source
            || (active_columns(false).all(|name| find(name).is_some())
                && !active_columns(false).all(|name| find(self.sso_column(name)).is_some()));
        let mut claimed = HashSet::new();
        let mut result = Vec::new();
        for logical in COLUMNS.iter().copied() {
            let marker = columns
                .iter()
                .find(|column| column.logical.as_deref() == Some(logical));
            if let Some(column) = marker {
                claimed.insert(column.name.as_str());
            }
            result.push((logical, marker));
        }
        for (logical, source) in &mut result {
            if source.is_some() {
                continue;
            }
            let physical = self.sso_column(logical);
            let candidates = if canonical_first {
                [*logical, physical]
            } else {
                [physical, *logical]
            };
            for name in candidates {
                if let Some(column) = find(name).filter(|column| column.logical.is_none())
                    && claimed.insert(column.name.as_str())
                {
                    *source = Some(column);
                    break;
                }
            }
        }
        if !domain_verification {
            result.retain(|(logical, source)| *logical != "domainVerified" || source.is_some());
        }
        result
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

fn valid_identifier(name: &str) -> bool {
    !name.is_empty() && !name.contains('\0') && name.encode_utf16().count() <= 128
}

struct Table {
    schema: String,
    name: String,
}

struct CatalogColumn {
    name: String,
    logical: Option<String>,
}

impl Table {
    fn sql(&self) -> String {
        format!("{}.{}", quote(&self.schema), quote(&self.name))
    }

    async fn columns(&self, connection: &mut MssqlConnection) -> AuthResult<Vec<CatalogColumn>> {
        let rows = connection
            .query(
                r#"
                SELECT c.name AS column_name, CONVERT(nvarchar(128), p.value) AS logical_name
                FROM sys.tables AS t
                INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
                INNER JOIN sys.columns AS c ON c.object_id = t.object_id
                LEFT JOIN sys.extended_properties AS p ON p.class = 1
                    AND p.major_id = c.object_id AND p.minor_id = c.column_id AND p.name = @P3
                WHERE s.name = @P1 AND t.name = @P2
                "#,
                &[&self.schema, &self.name, &LOGICAL_COLUMN],
            )
            .await
            .map_err(query_error)?
            .into_first_result()
            .await
            .map_err(query_error)?;
        rows.iter()
            .map(|row| {
                Ok(CatalogColumn {
                    name: values::required::<&str>(row, "column_name")?.to_owned(),
                    logical: values::optional_text(row, "logical_name")?,
                })
            })
            .collect()
    }

    async fn rename_column(
        &self,
        connection: &mut MssqlConnection,
        from: &str,
        to: &str,
    ) -> AuthResult<()> {
        rename(
            connection,
            &format!("{}.{}", self.sql(), quote(from)),
            to,
            "COLUMN",
        )
        .await
    }

    async fn mark_column(
        &self,
        connection: &mut MssqlConnection,
        column: &str,
        logical: &str,
    ) -> AuthResult<()> {
        _ = connection
            .execute(
                "EXEC sys.sp_addextendedproperty @name=@P1, @value=@P2, @level0type=N'SCHEMA',
              @level0name=@P3, @level1type=N'TABLE', @level1name=@P4,
              @level2type=N'COLUMN', @level2name=@P5",
                &[&LOGICAL_COLUMN, &logical, &self.schema, &self.name, &column],
            )
            .await
            .map_err(query_error)?;
        Ok(())
    }

    async fn add_column(
        &self,
        connection: &mut MssqlConnection,
        column: &str,
        definition: &str,
    ) -> AuthResult<()> {
        execute(
            connection,
            format!(
                "ALTER TABLE {} ADD {} {definition}",
                self.sql(),
                quote(column)
            ),
        )
        .await
    }
}

async fn find_table(
    connection: &mut MssqlConnection,
    schema: &str,
    name: &str,
) -> AuthResult<Option<Table>> {
    let row = connection
        .query(
            "SELECT TOP (1) s.name AS schema_name, t.name AS table_name
         FROM sys.tables AS t INNER JOIN sys.schemas AS s ON t.schema_id = s.schema_id
         WHERE (s.name = @P1 OR s.name = N'dbo') AND t.name = @P2
         ORDER BY CASE WHEN s.name = @P1 THEN 0 ELSE 1 END",
            &[&schema, &name],
        )
        .await
        .map_err(query_error)?
        .into_row()
        .await
        .map_err(query_error)?;
    row.map(|row| {
        Ok(Table {
            schema: values::required::<&str>(&row, "schema_name")?.to_owned(),
            name: values::required::<&str>(&row, "table_name")?.to_owned(),
        })
    })
    .transpose()
}

async fn rename(
    connection: &mut MssqlConnection,
    from: &str,
    to: &str,
    kind: &str,
) -> AuthResult<()> {
    _ = connection
        .execute(
            "EXEC sys.sp_rename @objname=@P1, @newname=@P2, @objtype=@P3",
            &[&from, &to, &kind],
        )
        .await
        .map_err(query_error)?;
    Ok(())
}

async fn execute(connection: &mut MssqlConnection, sql: String) -> AuthResult<()> {
    _ = connection.execute(sql, &[]).await.map_err(query_error)?;
    Ok(())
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

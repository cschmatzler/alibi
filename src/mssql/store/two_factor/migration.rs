use super::{COUNT, LOCK, MssqlStore, TABLE, canonical_factor_column};
use crate::mssql::{
    MssqlConnection, lock_transaction_resource,
    migrations::{
        mapping::{ColumnLayout, MigrationTable, execute, find_table, valid_identifier},
        quote_identifier as quote, require_empty_for_column,
    },
    query_error,
};
use alibi_core::{AuthError, AuthResult};
use std::collections::HashSet;

const COLUMNS: [&str; 7] = [
    "id",
    "secret",
    "backup_codes",
    "user_id",
    "verified",
    COUNT,
    LOCK,
];
const LOGICAL_COLUMN: &str = "Alibi.TwoFactorField";

impl MssqlStore {
    /// Install or upgrade the configured Two Factor storage after the core schema.
    pub async fn migrate_two_factor(&self) -> AuthResult<()> {
        let table = self.factor().table;
        if !valid_identifier(table)
            || ["user", "session", "account", "verification"]
                .iter()
                .any(|core| core.eq_ignore_ascii_case(table))
            || self
                .config
                .advanced
                .database
                .two_factor
                .as_ref()
                .is_some_and(|mapping| {
                    mapping.columns.iter().any(|(logical, physical)| {
                        !COLUMNS.contains(&logical.as_str()) || !valid_identifier(physical)
                    })
                })
        {
            return Err(AuthError::config(
                "Invalid SQL Server Two Factor storage mapping",
            ));
        }
        let fields = COLUMNS.map(|field| ColumnLayout {
            logical: canonical_factor_column(field),
            physical: self.factor_column(field),
            base: matches!(field, "id" | "secret" | "backup_codes" | "user_id"),
            enabled: true,
        });
        let mut columns = HashSet::new();
        for field in &fields {
            if !columns.insert(field.physical.to_lowercase()) {
                return Err(AuthError::config(format!(
                    "Duplicate SQL Server Two Factor column \"{}\"",
                    field.physical
                )));
            }
        }
        self.database
            .with_schema_migration(async |connection, schema| {
                let owner = find_table(connection, schema, "user")
                    .await?
                    .ok_or_else(|| {
                        AuthError::config(
                            "Install the SQL Server core user table before Two Factor",
                        )
                    })?;
                if schema != "dbo" && owner.schema == "dbo" {
                    lock_transaction_resource(connection, "Alibi Better Auth schema dbo").await?;
                }
                let owner_sql = owner.sql();
                _ = connection
                    .execute(
                        format!(
                            "IF COL_LENGTH(@P1, N'twoFactorEnabled') IS NULL
                    ALTER TABLE {owner_sql} ADD [twoFactorEnabled] smallint NULL DEFAULT 0"
                        ),
                        &[&owner_sql],
                    )
                    .await
                    .map_err(query_error)?;

                let serial = self.config.advanced.database.serial_ids();
                let table = if let Some((table, canonical_source)) =
                    MigrationTable::adopt(connection, schema, table, TABLE).await?
                {
                    let columns = table
                        .reconcile_columns(connection, &fields, canonical_source, LOGICAL_COLUMN)
                        .await?;
                    let mut populated = None;
                    let table_sql = table.sql();
                    for field in columns.missing {
                        if field.base {
                            require_empty_for_column(
                                connection,
                                &table_sql,
                                &table.name,
                                field.physical,
                                &mut populated,
                            )
                            .await?;
                        }
                        let definition =
                            factor_definition(field.logical, &owner_sql, serial, true)?;
                        table
                            .add_column(connection, field.physical, &definition)
                            .await?;
                        table
                            .mark_column(connection, field.physical, field.logical, LOGICAL_COLUMN)
                            .await?;
                    }
                    table
                } else {
                    let table = MigrationTable {
                        schema: schema.into(),
                        name: table.into(),
                    };
                    let definitions = fields
                        .iter()
                        .map(|field| {
                            let definition =
                                factor_definition(field.logical, &owner_sql, serial, false)?;
                            Ok(format!("{} {definition}", quote(field.physical)))
                        })
                        .collect::<AuthResult<Vec<_>>>()?;
                    execute(
                        connection,
                        format!("CREATE TABLE {} ({})", table.sql(), definitions.join(", ")),
                    )
                    .await?;
                    for field in fields {
                        table
                            .mark_column(connection, field.physical, field.logical, LOGICAL_COLUMN)
                            .await?;
                    }
                    table
                };
                for name in ["secret", "user_id"] {
                    ensure_factor_index(connection, &table, self.factor_column(name)).await?;
                }
                Ok(())
            })
            .await
    }
}

fn factor_definition(
    logical: &str,
    owner: &str,
    serial: bool,
    upgrade: bool,
) -> AuthResult<String> {
    let id_type = if serial { "integer" } else { "varchar(36)" };
    Ok(match logical {
        "id" if serial => "integer IDENTITY NOT NULL PRIMARY KEY".into(),
        "id" => "varchar(36) NOT NULL PRIMARY KEY".into(),
        "secret" | "backupCodes" => "varchar(8000) NOT NULL".into(),
        "userId" => format!("{id_type} NOT NULL REFERENCES {owner} ([id]) ON DELETE CASCADE"),
        "verified" if upgrade => "smallint NULL DEFAULT 1".into(),
        "verified" => "smallint NULL".into(),
        "failedVerificationCount" if upgrade => "integer NULL DEFAULT 0".into(),
        "failedVerificationCount" => "integer NULL".into(),
        "lockedUntil" => "datetime2(3) NULL".into(),
        _ => return Err(AuthError::internal("Unknown SQL Server Two Factor field")),
    })
}

fn field_index_name(table: &str, column: &str) -> String {
    let name = format!("{table}_{column}_idx");
    if name.len() <= 63 {
        return name;
    }
    let hash = name.encode_utf16().fold(0x811c_9dc5_u32, |hash, unit| {
        (hash ^ u32::from(unit)).wrapping_mul(0x0100_0193)
    });
    let boundary = name.floor_char_boundary(50);
    format!("{}_{hash:08x}_idx", &name[..boundary])
}

async fn ensure_factor_index(
    connection: &mut MssqlConnection,
    table: &MigrationTable,
    column: &str,
) -> AuthResult<()> {
    let name = field_index_name(&table.name, column);
    _ = connection.execute(
        format!(r#"
        IF NOT EXISTS (
            SELECT 1 FROM sys.indexes AS i INNER JOIN sys.tables AS t ON i.object_id = t.object_id
            INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
            WHERE s.name = @P1 AND t.name = @P2 AND (i.name = @P3 OR
                (i.is_disabled = 0 AND i.is_hypothetical = 0 AND i.has_filter = 0
                    AND EXISTS (SELECT 1 FROM sys.index_columns AS ic
                        INNER JOIN sys.columns AS c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
                        WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.key_ordinal = 1 AND c.name = @P4)
                    AND NOT EXISTS (SELECT 1 FROM sys.index_columns AS ic
                        WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.key_ordinal > 1)))
        ) CREATE INDEX {} ON {} ({})
        "#, quote(&name), table.sql(), quote(column)),
        &[&table.schema, &table.name, &name, &column],
    ).await.map_err(query_error)?;
    Ok(())
}

use super::{MssqlConnection, lock_transaction_resource, query_error, quote_identifier as quote};
use crate::mssql::store::values;
use alibi_core::AuthResult;
use std::collections::HashSet;

pub(in crate::mssql) fn valid_identifier(name: &str) -> bool {
    !name.is_empty() && !name.contains('\0') && name.encode_utf16().count() <= 128
}

pub(in crate::mssql) struct MigrationTable {
    pub name: String,
    pub schema: String,
}

#[derive(Clone, Copy)]
pub(in crate::mssql) struct ColumnLayout<'a> {
    pub logical: &'static str,
    pub physical: &'a str,
    pub base: bool,
    pub enabled: bool,
}

pub(in crate::mssql) struct MappedColumns<'a> {
    pub names: HashSet<String>,
    pub missing: Vec<ColumnLayout<'a>>,
}

struct CatalogColumn {
    name: String,
    logical: Option<String>,
}

impl MigrationTable {
    pub(in crate::mssql) async fn adopt(
        connection: &mut MssqlConnection,
        schema: &str,
        desired: &str,
        canonical: &str,
    ) -> AuthResult<Option<(Self, bool)>> {
        let lookup = async |connection: &mut MssqlConnection| -> AuthResult<Option<(Self, bool)>> {
            if let Some(table) = find_table(connection, schema, desired).await? {
                return Ok(Some((table, false)));
            }
            if desired == canonical {
                return Ok(None);
            }
            Ok(find_table(connection, schema, canonical)
                .await?
                .map(|table| (table, true)))
        };
        let mut existing = lookup(connection).await?;
        if schema != "dbo"
            && existing
                .as_ref()
                .is_some_and(|(table, _)| table.schema == "dbo")
        {
            lock_transaction_resource(connection, "Alibi Better Auth schema dbo").await?;
            existing = lookup(connection).await?;
        }
        if let Some((table, true)) = &mut existing {
            rename(connection, &table.sql(), desired, "OBJECT").await?;
            table.name = desired.to_owned();
        }
        Ok(existing)
    }

    pub(in crate::mssql) async fn reconcile_columns<'a>(
        &self,
        connection: &mut MssqlConnection,
        layout: &[ColumnLayout<'a>],
        canonical_source: bool,
        property: &str,
    ) -> AuthResult<MappedColumns<'a>> {
        let columns = self.columns(connection, property).await?;
        let sources = column_sources(&columns, layout, canonical_source);
        let nonce = alibi_core::utils::id::generate_id(24);
        let mut renames = Vec::new();
        let mut names = columns
            .iter()
            .map(|column| column.name.to_lowercase())
            .collect::<HashSet<_>>();
        for (field, source) in &sources {
            let Some(source) = source else { continue };
            _ = names.remove(&source.name.to_lowercase());
            if source.name != field.physical {
                let temporary = format!("__alibi_rename_{nonce}_{}", renames.len());
                self.rename_column(connection, &source.name, &temporary)
                    .await?;
                renames.push((temporary, field.physical));
            }
        }
        for (temporary, destination) in renames {
            self.rename_column(connection, &temporary, destination)
                .await?;
        }
        let mut missing = Vec::new();
        for (field, source) in sources {
            if let Some(source) = source {
                _ = names.insert(field.physical.to_lowercase());
                if source.logical.is_none() {
                    self.mark_column(connection, field.physical, field.logical, property)
                        .await?;
                }
            } else if field.enabled {
                missing.push(field);
            }
        }
        Ok(MappedColumns { names, missing })
    }

    pub(in crate::mssql) fn sql(&self) -> String {
        format!("{}.{}", quote(&self.schema), quote(&self.name))
    }

    async fn columns(
        &self,
        connection: &mut MssqlConnection,
        property: &str,
    ) -> AuthResult<Vec<CatalogColumn>> {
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
                &[&self.schema, &self.name, &property],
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

    pub(in crate::mssql) async fn mark_column(
        &self,
        connection: &mut MssqlConnection,
        column: &str,
        logical: &str,
        property: &str,
    ) -> AuthResult<()> {
        _ = connection
            .execute(
                "EXEC sys.sp_addextendedproperty @name=@P1, @value=@P2, @level0type=N'SCHEMA',
              @level0name=@P3, @level1type=N'TABLE', @level1name=@P4,
              @level2type=N'COLUMN', @level2name=@P5",
                &[&property, &logical, &self.schema, &self.name, &column],
            )
            .await
            .map_err(query_error)?;
        Ok(())
    }

    pub(in crate::mssql) async fn add_column(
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

fn column_sources<'a, 'b>(
    columns: &'a [CatalogColumn],
    layout: &[ColumnLayout<'b>],
    canonical_source: bool,
) -> Vec<(ColumnLayout<'b>, Option<&'a CatalogColumn>)> {
    let find = |name: &str| {
        columns
            .iter()
            .find(|column| column.name.eq_ignore_ascii_case(name))
    };
    let base = layout.iter().filter(|field| field.base);
    // An unmarked destination with the complete mapped layout keeps its values.
    // When only a complete canonical layout exists, rename from that layout.
    let canonical_first = canonical_source
        || (base.clone().all(|field| find(field.logical).is_some())
            && !base.clone().all(|field| find(field.physical).is_some()));
    let mut claimed = HashSet::new();
    let mut result = Vec::new();
    for field in layout.iter().copied() {
        let marker = columns
            .iter()
            .find(|column| column.logical.as_deref() == Some(field.logical));
        if let Some(column) = marker {
            _ = claimed.insert(column.name.as_str());
        }
        result.push((field, marker));
    }
    for (field, source) in &mut result {
        if source.is_some() {
            continue;
        }
        let names = if canonical_first {
            [field.logical, field.physical]
        } else {
            [field.physical, field.logical]
        };
        for name in names {
            if let Some(column) = find(name).filter(|column| column.logical.is_none())
                && claimed.insert(column.name.as_str())
            {
                *source = Some(column);
                break;
            }
        }
    }
    result
}

pub(in crate::mssql) async fn find_table(
    connection: &mut MssqlConnection,
    schema: &str,
    name: &str,
) -> AuthResult<Option<MigrationTable>> {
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
        Ok(MigrationTable {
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

pub(in crate::mssql) async fn execute(
    connection: &mut MssqlConnection,
    sql: String,
) -> AuthResult<()> {
    _ = connection.execute(sql, &[]).await.map_err(query_error)?;
    Ok(())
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

pub(in crate::mssql) async fn ensure_column_index(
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

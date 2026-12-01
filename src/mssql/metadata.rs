use super::{MssqlConnection, MssqlDatabase, query_error};
use alibi_core::{
    AuthResult, DatabaseError,
    store::schema_validation::{
        ExpectedTable, SchemaColumn, SchemaFinding, SchemaMismatch, compare_schema_table,
    },
};
use serde::Serialize;
use tiberius::{FromSql, Query, Row};

/// One SQL Server table or view and the columns visible to the connection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MssqlTable {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    pub is_view: bool,
    pub is_foreign: bool,
    pub columns: Vec<MssqlColumn>,
}

/// SQL Server type, identity, default, and nullability metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MssqlColumn {
    pub name: String,
    pub data_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_type_schema: Option<String>,
    pub is_nullable: bool,
    pub is_auto_incrementing: bool,
    pub has_default_value: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// One key column of a SQL Server index. Included columns have no key ordinal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MssqlIndexColumn {
    pub name: String,
    pub position: i32,
    pub full_length: bool,
}

/// Physical index metadata used by the pinned migration planner.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MssqlIndex {
    pub table: String,
    pub name: String,
    pub unique: bool,
    pub partial: bool,
    pub valid: bool,
    pub columns: Vec<MssqlIndexColumn>,
}

/// An expected physical table. Unqualified names follow SQL Server resolution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MssqlExpectedTable {
    pub table: ExpectedTable,
    pub schema: Option<String>,
}

impl MssqlDatabase {
    /// Resolve the connection principal's default schema, falling back to dbo.
    pub async fn default_schema(&self) -> AuthResult<String> {
        default_schema(&mut self.connect().await?).await
    }

    /// Read tables and views in the same order as the Kysely introspector.
    pub async fn tables(&self, with_internal_kysely_tables: bool) -> AuthResult<Vec<MssqlTable>> {
        tables(&mut self.connect().await?, with_internal_kysely_tables).await
    }

    /// Read named index keys in one schema, including disabled and filtered indexes.
    pub async fn indexes(&self, schema: &str) -> AuthResult<Vec<MssqlIndex>> {
        let mut connection = self.connect().await?;
        let mut query = Query::new(INDEXES);
        query.bind(schema);
        let rows = query
            .query(&mut connection)
            .await
            .map_err(query_error)?
            .into_first_result()
            .await
            .map_err(query_error)?;
        let mut indexes: Vec<MssqlIndex> = Vec::new();
        for row in rows {
            let table: &str = required(&row, "table_name")?;
            let name: &str = required(&row, "index_name")?;
            if indexes
                .last()
                .is_none_or(|index| index.table != table || index.name != name)
            {
                indexes.push(MssqlIndex {
                    table: table.to_owned(),
                    name: name.to_owned(),
                    unique: required(&row, "is_unique")?,
                    partial: required(&row, "is_partial")?,
                    valid: required(&row, "is_valid")?,
                    columns: Vec::new(),
                });
            }
            if let Some(index) = indexes.last_mut() {
                index.columns.push(MssqlIndexColumn {
                    name: required::<&str>(&row, "column_name")?.to_owned(),
                    position: required(&row, "column_position")?,
                    full_length: true,
                });
            }
        }
        Ok(indexes)
    }

    /// Find missing and unwritable columns in the physical SQL Server schema.
    pub async fn schema_findings(
        &self,
        expected: &[MssqlExpectedTable],
    ) -> AuthResult<Vec<SchemaFinding>> {
        // Resolve both observations on one login just as Kysely does.
        let mut connection = self.connect().await?;
        let default = default_schema(&mut connection).await?;
        let tables = tables(&mut connection, false).await?;
        let mut findings = Vec::new();
        for expected in expected {
            let find = |schema: &str| {
                tables.iter().find(|table| {
                    table.name == expected.table.name && table.schema.as_deref() == Some(schema)
                })
            };
            let table = match expected.schema.as_deref() {
                Some(schema) => find(schema),
                None => find(&default).or_else(|| find("dbo")),
            };
            let columns = table.map_or_else(Vec::new, |table| {
                table
                    .columns
                    .iter()
                    .map(|column| SchemaColumn {
                        name: column.name.clone(),
                        nullable: column.is_nullable,
                        has_default: column.has_default_value,
                    })
                    .collect()
            });
            compare_schema_table(&expected.table, &columns, &mut findings);
        }
        Ok(findings)
    }

    /// Return the shared schema mismatch error when the live database is incompatible.
    pub async fn check_schema(&self, expected: &[MssqlExpectedTable]) -> AuthResult<()> {
        let findings = self.schema_findings(expected).await?;
        if findings.is_empty() {
            Ok(())
        } else {
            Err(SchemaMismatch { findings }.into())
        }
    }
}

pub(super) async fn default_schema(connection: &mut MssqlConnection) -> AuthResult<String> {
    let row = connection
        .query("SELECT SCHEMA_NAME() AS schema_name", &[])
        .await
        .map_err(query_error)?
        .into_row()
        .await
        .map_err(query_error)?;
    let schema = match row.as_ref() {
        Some(row) => row.try_get::<&str, _>("schema_name").map_err(query_error)?,
        None => None,
    };
    Ok(schema
        .filter(|name| !name.is_empty())
        .unwrap_or("dbo")
        .to_owned())
}

async fn tables(
    connection: &mut MssqlConnection,
    with_internal: bool,
) -> AuthResult<Vec<MssqlTable>> {
    let mut query = Query::new(TABLES);
    query.bind(with_internal);
    let rows = query
        .query(connection)
        .await
        .map_err(query_error)?
        .into_first_result()
        .await
        .map_err(query_error)?;
    let mut tables: Vec<MssqlTable> = Vec::new();
    for row in rows {
        let name: &str = required(&row, "table_name")?;
        let schema = row
            .try_get::<&str, _>("table_schema")
            .map_err(query_error)?;
        if tables
            .last()
            .is_none_or(|table| table.name != name || table.schema.as_deref() != schema)
        {
            tables.push(MssqlTable {
                name: name.to_owned(),
                schema: schema.map(str::to_owned),
                is_view: required(&row, "is_view")?,
                is_foreign: false,
                columns: Vec::new(),
            });
        }
        if let Some(table) = tables.last_mut() {
            table.columns.push(MssqlColumn {
                name: required::<&str>(&row, "column_name")?.to_owned(),
                data_type: required::<&str>(&row, "data_type")?.to_owned(),
                data_type_schema: row
                    .try_get::<&str, _>("type_schema")
                    .map_err(query_error)?
                    .map(str::to_owned),
                is_nullable: required(&row, "is_nullable")?,
                is_auto_incrementing: required(&row, "is_identity")?,
                has_default_value: required(&row, "has_default")?,
                comment: row
                    .try_get::<&str, _>("comment")
                    .map_err(query_error)?
                    .map(str::to_owned),
            });
        }
    }
    Ok(tables)
}

fn required<'r, T: FromSql<'r>>(row: &'r Row, column: &str) -> AuthResult<T> {
    row.try_get(column)
        .map_err(query_error)?
        .ok_or_else(|| DatabaseError::Query(format!("SQL Server metadata omitted {column}")).into())
}

const TABLES: &str = r#"
    SELECT objects.name AS table_name,
        table_schemas.name AS table_schema,
        CONVERT(bit, CASE WHEN objects.type = 'V' THEN 1 ELSE 0 END) AS is_view,
        columns.name AS column_name,
        types.name AS data_type,
        type_schemas.name AS type_schema,
        columns.is_identity AS is_identity,
        CONVERT(bit, CASE WHEN columns.is_nullable = 1 AND types.is_nullable = 1
            THEN 1 ELSE 0 END) AS is_nullable,
        CONVERT(bit, CASE WHEN columns.default_object_id > 0
            OR columns.generated_always_type_desc <> 'NOT_APPLICABLE'
            OR columns.is_identity = 1 OR columns.is_computed = 1 OR columns.is_rowguidcol = 1
            THEN 1 ELSE 0 END) AS has_default,
        CONVERT(nvarchar(4000), comments.value) AS comment
    FROM sys.objects AS objects
    LEFT JOIN sys.schemas AS table_schemas ON table_schemas.schema_id = objects.schema_id
    INNER JOIN sys.columns AS columns ON columns.object_id = objects.object_id
    INNER JOIN sys.types AS types ON types.user_type_id = columns.user_type_id
    LEFT JOIN sys.schemas AS type_schemas ON type_schemas.schema_id = types.schema_id
    LEFT JOIN sys.extended_properties AS comments ON comments.major_id = objects.object_id
        AND comments.minor_id = columns.column_id AND comments.name = 'MS_Description'
    WHERE objects.type IN ('U', 'V') AND (objects.type = 'V' OR @P1 = 1
        OR objects.name NOT IN ('kysely_migration', 'kysely_migration_lock'))
    ORDER BY table_schemas.name, objects.name, columns.name
"#;

const INDEXES: &str = r#"
    SELECT tables.name AS table_name,
        indexes.name AS index_name,
        columns.name AS column_name,
        CONVERT(int, index_columns.key_ordinal) AS column_position,
        indexes.is_unique AS is_unique,
        indexes.has_filter AS is_partial,
        CONVERT(bit, CASE WHEN indexes.is_disabled = 0 AND indexes.is_hypothetical = 0
            THEN 1 ELSE 0 END) AS is_valid
    FROM sys.indexes AS indexes
    INNER JOIN sys.tables AS tables ON indexes.object_id = tables.object_id
    INNER JOIN sys.schemas AS table_schemas ON table_schemas.schema_id = tables.schema_id
    INNER JOIN sys.index_columns AS index_columns ON index_columns.object_id = indexes.object_id
        AND index_columns.index_id = indexes.index_id
    INNER JOIN sys.columns AS columns ON columns.object_id = index_columns.object_id
        AND columns.column_id = index_columns.column_id
    WHERE table_schemas.name = @P1 AND indexes.name IS NOT NULL AND index_columns.key_ordinal > 0
    ORDER BY tables.name, indexes.name, index_columns.key_ordinal
"#;

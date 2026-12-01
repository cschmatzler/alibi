use super::{SeaOrmStore, map_db_err};
use crate::schema::{
    SeaOrmAccountModel, SeaOrmSessionModel, SeaOrmUserModel, SeaOrmVerificationModel,
};
use alibi_core::{
    AuthResult, AuthSchema,
    store::{
        SchemaFinding,
        schema_validation::{
            self, ExpectedTable, SchemaColumn, SchemaValidation, compare_schema_table,
            merge_expected_tables,
        },
    },
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseConnectionType, DbBackend, EntityTrait,
    IdenStatic, Iterable, Statement,
};

pub(super) fn validation(database: &DatabaseConnection) -> SchemaValidation {
    // Avoid the SQLx pool accessors for other SeaORM connection types.
    match &database.inner {
        DatabaseConnectionType::SqlxSqlitePoolConnection(_) => {
            SchemaValidation::with_database_identity(
                database.get_sqlite_connection_pool().options(),
            )
        }
        DatabaseConnectionType::SqlxPostgresPoolConnection(_) => {
            SchemaValidation::with_database_identity(
                database.get_postgres_connection_pool().options(),
            )
        }
        #[cfg(feature = "mysql")]
        DatabaseConnectionType::SqlxMySqlPoolConnection(_) => {
            SchemaValidation::with_database_identity(database.get_mysql_connection_pool().options())
        }
        _ => SchemaValidation::default(),
    }
}

pub(super) async fn inspect<S>(
    store: &SeaOrmStore<S>,
    extra_tables: &[ExpectedTable],
) -> AuthResult<Vec<SchemaFinding>>
where
    S: AuthSchema,
    S::User: SeaOrmUserModel,
    S::Session: SeaOrmSessionModel,
    S::Account: SeaOrmAccountModel,
    S::Verification: SeaOrmVerificationModel,
{
    let mut tables = vec![model::<<S::User as SeaOrmUserModel>::Entity>()];
    if store.config.session.secondary_storage.is_none() || store.config.session.store_in_database {
        tables.push(model::<<S::Session as SeaOrmSessionModel>::Entity>());
    }
    tables.push(model::<<S::Account as SeaOrmAccountModel>::Entity>());
    if store.config.verification.secondary_storage.is_none()
        || store.config.verification.store_in_database
    {
        tables.push(model::<<S::Verification as SeaOrmVerificationModel>::Entity>());
    }

    tables.extend_from_slice(extra_tables);

    if matches!(store.db.inner.inner, DatabaseConnectionType::Disconnected) {
        return Err(map_db_err(sea_orm::DbErr::ConnectionAcquire(
            sea_orm::ConnAcquireErr::ConnectionClosed,
        )));
    }
    let backend = store.db.inner.get_database_backend();
    let mut findings = Vec::new();
    for table in merge_expected_tables(tables) {
        let table_value = table.name.clone().into();
        let (sql, values) = match backend {
            DbBackend::Sqlite => (schema_validation::SQLITE_SCHEMA_COLUMNS, vec![table_value]),
            DbBackend::Postgres => (
                schema_validation::POSTGRES_SCHEMA_COLUMNS,
                vec![
                    table_value,
                    store.config.advanced.database.schema_name.clone().into(),
                ],
            ),
            DbBackend::MySql => (MYSQL_SCHEMA_COLUMNS, vec![table_value]),
            _ => {
                return Err(alibi_core::AuthError::not_implemented(
                    "Schema check is unavailable for this database backend",
                ));
            }
        };
        let rows = store
            .db
            .inner
            .query_all_raw(Statement::from_sql_and_values(backend, sql, values))
            .await
            .map_err(map_db_err)?;
        let columns = rows
            .into_iter()
            .map(|row| {
                Ok(SchemaColumn {
                    name: row.try_get_by_index(0)?,
                    nullable: row.try_get_by_index(1)?,
                    has_default: row.try_get_by_index(2)?,
                })
            })
            .collect::<Result<Vec<_>, sea_orm::DbErr>>()
            .map_err(map_db_err)?;
        compare_schema_table(&table, &columns, &mut findings);
    }
    Ok(findings)
}

fn model<T: EntityTrait>() -> ExpectedTable {
    ExpectedTable {
        name: T::default().table_name().to_owned(),
        columns: T::Column::iter()
            .map(|column| column.as_str().to_owned())
            .collect(),
    }
}

const MYSQL_SCHEMA_COLUMNS: &str = "
    SELECT COLUMN_NAME, IS_NULLABLE = 'YES', COLUMN_DEFAULT IS NOT NULL OR EXTRA LIKE '%auto_increment%'
    FROM information_schema.columns
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?
    ORDER BY ORDINAL_POSITION
";

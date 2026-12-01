use super::SqlxStore;
use crate::{model::SqlxModel, pool::SqlxPool};
use alibi_core::{
    AuthResult, AuthSchema,
    store::{
        SchemaFinding,
        schema_validation::{
            ExpectedTable, SchemaColumn, SchemaValidation, compare_schema_table,
            merge_expected_tables,
        },
    },
};

pub(super) fn validation(pool: &SqlxPool) -> SchemaValidation {
    // SQLx keeps PoolOptions in the shared pool allocation for its lifetime.
    match pool {
        #[cfg(feature = "sqlite")]
        SqlxPool::Sqlite(pool) => SchemaValidation::with_database_identity(pool.options()),
        #[cfg(feature = "postgres")]
        SqlxPool::Postgres(pool) => SchemaValidation::with_database_identity(pool.options()),
        #[cfg(feature = "d1")]
        SqlxPool::D1(pool) => SchemaValidation::with_database_identity(pool.binding()),
    }
}

pub(super) async fn inspect<S>(
    store: &SqlxStore<S>,
    extra_tables: &[ExpectedTable],
) -> AuthResult<Vec<SchemaFinding>>
where
    S: AuthSchema,
    S::User: SqlxModel,
    S::Session: SqlxModel,
    S::Account: SqlxModel,
    S::Verification: SqlxModel,
{
    let mut tables = vec![model::<S::User>()];
    if store.config.session.secondary_storage.is_none() || store.config.session.store_in_database {
        tables.push(model::<S::Session>());
    }
    tables.push(model::<S::Account>());
    if store.config.verification.secondary_storage.is_none()
        || store.config.verification.store_in_database
    {
        tables.push(model::<S::Verification>());
    }

    tables.extend_from_slice(extra_tables);
    inspect_expected(
        &store.pool,
        store.config.advanced.database.schema_name.as_deref(),
        tables,
    )
    .await
}

pub(crate) async fn inspect_expected(
    pool: &SqlxPool,
    namespace: Option<&str>,
    tables: Vec<ExpectedTable>,
) -> AuthResult<Vec<SchemaFinding>> {
    let mut findings = Vec::new();
    for table in merge_expected_tables(tables) {
        let actual = inspect_table(pool, &table.name, namespace).await?;
        compare_schema_table(&table, &actual, &mut findings);
    }
    Ok(findings)
}

fn model<T: SqlxModel>() -> ExpectedTable {
    ExpectedTable {
        name: T::TABLE.to_owned(),
        columns: T::COLUMN_NAMES
            .iter()
            .map(|column| (*column).to_owned())
            .collect(),
    }
}

async fn inspect_table(
    pool: &SqlxPool,
    table: &str,
    namespace: Option<&str>,
) -> AuthResult<Vec<SchemaColumn>> {
    #[cfg(not(feature = "postgres"))]
    let _ = namespace;
    let rows = match pool {
        #[cfg(feature = "sqlite")]
        SqlxPool::Sqlite(pool) => {
            sqlx::query_as::<_, (String, bool, bool)>(
                alibi_core::store::schema_validation::SQLITE_SCHEMA_COLUMNS,
            )
            .bind(table)
            .fetch_all(pool)
            .await
        }
        #[cfg(feature = "postgres")]
        SqlxPool::Postgres(pool) => {
            sqlx::query_as::<_, (String, bool, bool)>(
                alibi_core::store::schema_validation::POSTGRES_SCHEMA_COLUMNS,
            )
            .bind(table)
            .bind(namespace)
            .fetch_all(pool)
            .await
        }
        #[cfg(feature = "d1")]
        SqlxPool::D1(pool) => {
            let rows = pool.all::<(String, bool, bool)>(
                alibi_core::store::schema_validation::SQLITE_SCHEMA_COLUMNS.to_owned(),
                vec![table.into()],
            ).await?;
            return Ok(rows.into_iter().map(|(name, nullable, has_default)| SchemaColumn {
                name, nullable, has_default,
            }).collect());
        }
    }
    .map_err(crate::error::map_sqlx_err)?;
    Ok(rows
        .into_iter()
        .map(|(name, nullable, has_default)| SchemaColumn {
            name,
            nullable,
            has_default,
        })
        .collect())
}

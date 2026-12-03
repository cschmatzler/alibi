//! Bundled migrations compiled from the pinned Better Auth TypeScript schema.
use alibi_schema_registry::{
    AUTH_MIGRATION_LEDGER, AUTH_MIGRATIONS, BundledMigration, MYSQL_AUTH_SCHEMA,
    POSTGRES_AUTH_SCHEMA, SQLITE_AUTH_SCHEMA, is_api_key_statement, is_verification_statement,
};
use sea_orm::sea_query::IntoIden;
use sea_orm::{ConnectionTrait, SqliteTransactionMode, TransactionOptions, TransactionTrait};
use sea_orm_migration::prelude::*;
#[derive(Debug)]
pub struct SelectedAuthMigrator<const INCLUDE_VERIFICATION: bool, const INCLUDE_API_KEY: bool = true>;

pub type AuthMigrator = SelectedAuthMigrator<true>;

#[async_trait::async_trait]
impl<const INCLUDE_VERIFICATION: bool, const INCLUDE_API_KEY: bool> MigratorTrait
    for SelectedAuthMigrator<INCLUDE_VERIFICATION, INCLUDE_API_KEY>
{
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        AUTH_MIGRATIONS
            .iter()
            .map(|migration| {
                Box::new(AuthMigration::<INCLUDE_VERIFICATION, INCLUDE_API_KEY>(migration))
                    as Box<dyn MigrationTrait>
            })
            .collect()
    }
    fn migration_table_name() -> DynIden {
        AUTH_MIGRATION_LEDGER.into_iden()
    }
}

/// # Errors
/// Returns database or migration failures.
pub async fn run_migrations(db: &sea_orm::DatabaseConnection) -> Result<(), DbErr> {
    AuthMigrator::up(db, None).await?;
    if SchemaManager::new(db).has_table("verification").await? {
        return Ok(());
    }
    let transaction = db
        .begin_with_options(TransactionOptions {
            sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
            ..Default::default()
        })
        .await?;
    ensure_verification(&transaction).await?;
    transaction.commit().await
}

pub(crate) async fn run_selected<'a>(
    db: impl sea_orm_migration::IntoSchemaManagerConnection<'a> + Send,
    physical: bool,
    api_key: bool,
) -> Result<(), DbErr> {
    match (physical, api_key) {
        (true, true) => AuthMigrator::up(db, None).await,
        (true, false) => SelectedAuthMigrator::<true, false>::up(db, None).await,
        (false, true) => SelectedAuthMigrator::<false>::up(db, None).await,
        (false, false) => SelectedAuthMigrator::<false, false>::up(db, None).await,
    }
}

pub(crate) async fn ensure_verification(
    transaction: &sea_orm::DatabaseTransaction,
) -> Result<(), DbErr> {
    let manager = SchemaManager::new(transaction);
    if manager.has_table("verification").await? {
        return Ok(());
    }
    let backend = manager.get_database_backend();
    let schema = match backend {
        sea_orm::DbBackend::Sqlite => SQLITE_AUTH_SCHEMA,
        sea_orm::DbBackend::Postgres => {
            _ = transaction.execute_unprepared(
                "SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || '.verification', 0))",
            ).await?;
            if manager.has_table("verification").await? {
                return Ok(());
            }
            POSTGRES_AUTH_SCHEMA
        }
        sea_orm::DbBackend::MySql => MYSQL_AUTH_SCHEMA,
        _ => {
            return Err(DbErr::Custom(
                "Bundled verification migrations support SQLite, PostgreSQL and MySQL".into(),
            ));
        }
    };
    let mut statements = schema
        .split(';')
        .map(str::trim)
        .filter(|sql| is_verification_statement(sql));
    if backend == sea_orm::DbBackend::MySql {
        // MySQL DDL commits implicitly. Install both objects in one statement.
        let invalid = || DbErr::Custom("Unexpected verification migration artifact".into());
        let table = statements
            .next()
            .and_then(|sql| sql.strip_suffix(')'))
            .ok_or_else(invalid)?;
        let index = statements
            .next()
            .and_then(|sql| {
                sql.strip_prefix("create index `verification_identifier_idx` on `verification` ")
            })
            .ok_or_else(invalid)?;
        let table = table.replacen("create table ", "create table if not exists ", 1);
        _ = transaction
            .execute_unprepared(&format!(
                "{table}, index `verification_identifier_idx` {index})"
            ))
            .await?;
        return Ok(());
    }
    for statement in statements {
        _ = transaction.execute_unprepared(statement).await?;
    }
    Ok(())
}

struct AuthMigration<const INCLUDE_VERIFICATION: bool, const INCLUDE_API_KEY: bool>(&'static BundledMigration);

impl<const INCLUDE_VERIFICATION: bool, const INCLUDE_API_KEY: bool> MigrationName
    for AuthMigration<INCLUDE_VERIFICATION, INCLUDE_API_KEY> {
    fn name(&self) -> &'static str {
        self.0.name
    }
}

impl<const INCLUDE_VERIFICATION: bool, const INCLUDE_API_KEY: bool>
    AuthMigration<INCLUDE_VERIFICATION, INCLUDE_API_KEY> {
    fn sql(&self, manager: &SchemaManager<'_>) -> Result<&'static str, DbErr> {
        Ok(match manager.get_database_backend() {
            sea_orm::DbBackend::Sqlite => self.0.sqlite,
            sea_orm::DbBackend::Postgres => self.0.postgres,
            sea_orm::DbBackend::MySql => self.0.mysql,
            _ => {
                return Err(DbErr::Custom(
                    "Bundled migrations support SQLite, PostgreSQL and MySQL".into(),
                ));
            }
        })
    }
}
async fn apply(
    manager: &SchemaManager<'_>,
    sql: &str,
    include_verification: bool,
    include_api_key: bool,
) -> Result<(), DbErr> {
    for statement in sql
        .split(';')
        .filter(|statement| !statement.trim().is_empty())
        .filter(|statement| include_verification || !is_verification_statement(statement))
        .filter(|statement| include_api_key || !is_api_key_statement(statement))
    {
        _ = manager
            .get_connection()
            .execute_unprepared(statement)
            .await?;
    }
    Ok(())
}
#[async_trait::async_trait]
impl<const INCLUDE_VERIFICATION: bool, const INCLUDE_API_KEY: bool> MigrationTrait
    for AuthMigration<INCLUDE_VERIFICATION, INCLUDE_API_KEY> {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }

    #[expect(
        elided_lifetimes_in_paths,
        reason = "MigrationTrait requires a late-bound manager lifetime"
    )]
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        apply(manager, self.sql(manager)?, INCLUDE_VERIFICATION, INCLUDE_API_KEY).await
    }

    #[expect(
        elided_lifetimes_in_paths,
        reason = "MigrationTrait requires a late-bound manager lifetime"
    )]
    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for statement in self
            .sql(manager)?
            .split(';')
            .rev()
            .filter(|statement| INCLUDE_VERIFICATION || !is_verification_statement(statement))
            .filter(|statement| INCLUDE_API_KEY || !is_api_key_statement(statement))
        {
            if let Some(create) = statement.split("create table ").nth(1) {
                let name = create
                    .split_whitespace()
                    .next()
                    .ok_or_else(|| DbErr::Custom("Missing migration table name".into()))?;
                _ = manager
                    .get_connection()
                    .execute_unprepared(&format!("DROP TABLE IF EXISTS {name}"))
                    .await?;
            }
        }
        Ok(())
    }
}

// LCOV_EXCL_START
#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::entities::user;
    use sea_orm::{Database, EntityName};
    use sea_orm_migration::prelude::{DeriveIden, DeriveMigrationName};

    #[derive(DeriveIden)]
    enum Todo {
        Table,
        Id,
        Title,
    }

    #[derive(DeriveMigrationName)]
    struct CreateTodoTable;

    #[async_trait::async_trait]
    impl MigrationTrait for CreateTodoTable {
        #[expect(
            elided_lifetimes_in_paths,
            reason = "SeaORM MigrationTrait requires its implicit manager lifetime to remain late-bound"
        )]
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .create_table(
                    Table::create()
                        .table(Todo::Table)
                        .if_not_exists()
                        .col(ColumnDef::new(Todo::Id).integer().not_null().primary_key())
                        .col(ColumnDef::new(Todo::Title).string().not_null())
                        .to_owned(),
                )
                .await
        }

        #[expect(
            elided_lifetimes_in_paths,
            reason = "SeaORM MigrationTrait requires its implicit manager lifetime to remain late-bound"
        )]
        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .drop_table(Table::drop().table(Todo::Table).if_exists().to_owned())
                .await
        }
    }

    struct AppMigrator;

    #[async_trait::async_trait]
    impl MigratorTrait for AppMigrator {
        fn migrations() -> Vec<Box<dyn MigrationTrait>> {
            vec![Box::new(CreateTodoTable)]
        }
    }

    // Rust-specific surface: Better Auth owns a separate SeaORM migration table so app migrators can keep the default `seaql_migrations`.
    #[tokio::test]
    async fn auth_migrator_uses_namespaced_history_table() {
        let database = Database::connect("sqlite::memory:").await.unwrap();
        run_migrations(&database).await.unwrap();

        let manager = SchemaManager::new(&database);
        assert!(manager.has_table("better_auth_migrations").await.unwrap());
        assert!(!manager.has_table("seaql_migrations").await.unwrap());
    }

    // Rust-specific surface: Better Auth migration composition with app-owned SeaORM migrations is a Rust integration concern with no direct TS analogue.
    #[tokio::test]
    async fn auth_and_app_migrators_can_run_against_the_same_database() {
        let database = Database::connect("sqlite::memory:").await.unwrap();

        AppMigrator::up(&database, None).await.unwrap();
        AuthMigrator::up(&database, None).await.unwrap();

        let manager = SchemaManager::new(&database);
        assert!(manager.has_table("seaql_migrations").await.unwrap());
        assert!(manager.has_table("better_auth_migrations").await.unwrap());
        assert!(manager.has_table("todo").await.unwrap());
        assert!(manager.has_table(user::Entity.table_name()).await.unwrap());
    }
}
// LCOV_EXCL_STOP

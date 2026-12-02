#![cfg(feature = "sqlx-sqlite")]
#![expect(
    unused_crate_dependencies,
    reason = "Cargo shares dependencies across integration tests"
)]

#[path = "support/auth_interop.rs"]
mod shared;

use alibi::AuthConfig;
use alibi::store::SchemaMigrator as _;
use shared::{Database, ORIGIN, SECRET, Target, TestResult, entities, interoperate};
use std::sync::Arc;

const PROBE: &str = "tests/compat/reference-server/probes/drizzle-sqlite-interop.mjs";

#[tokio::test]
#[ignore = "requires the pinned reference server Node dependencies"]
async fn drizzle_sqlite_interoperates_with_sqlx() -> TestResult {
    use alibi::sqlx::{
        SqlxPool, SqlxStore, store::__private_test_support::bundled_schema::BundledSchema,
    };
    let config = Arc::new(AuthConfig::new(SECRET).base_url(ORIGIN));
    let text = Database::new()?;
    let pool = SqlxPool::connect(&text.url()).await?;
    let store = SqlxStore::<BundledSchema>::new(Arc::clone(&config), pool.clone());
    store.migrate().await?;
    interoperate(
        PROBE,
        Target::Sqlite {
            file: &text.file(),
            timestamp: "text",
        },
        Arc::clone(&config),
        store,
    )
    .await?;
    pool.close().await;

    let integer = Database::new()?;
    let pool = SqlxPool::connect(&integer.url()).await?;
    let store = SqlxStore::<entities::sqlx::Schema>::new(Arc::clone(&config), pool.clone());
    interoperate(
        PROBE,
        Target::Sqlite {
            file: &integer.file(),
            timestamp: "integer",
        },
        config,
        store,
    )
    .await?;
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the pinned reference server Node dependencies"]
async fn drizzle_sqlite_interoperates_with_seaorm() -> TestResult {
    use alibi::seaorm::{
        SeaOrmStore, sea_orm, store::__private_test_support::bundled_schema::BundledSchema,
    };
    let config = Arc::new(AuthConfig::new(SECRET).base_url(ORIGIN));
    let text = Database::new()?;
    let pool = sea_orm::Database::connect(text.url()).await?;
    let store = SeaOrmStore::<BundledSchema>::new(Arc::clone(&config), pool.clone());
    store.migrate().await?;
    interoperate(
        PROBE,
        Target::Sqlite {
            file: &text.file(),
            timestamp: "text",
        },
        Arc::clone(&config),
        store,
    )
    .await?;
    pool.close().await?;

    let integer = Database::new()?;
    let pool = sea_orm::Database::connect(integer.url()).await?;
    let store = SeaOrmStore::<entities::seaorm::Schema>::new(Arc::clone(&config), pool.clone());
    interoperate(
        PROBE,
        Target::Sqlite {
            file: &integer.file(),
            timestamp: "integer",
        },
        config,
        store,
    )
    .await?;
    Ok(pool.close().await?)
}

#[cfg(feature = "sqlx-postgres")]
mod postgres {
    use super::shared::PostgresDatabase;
    use super::{TestResult, entities, interoperate};
    use std::sync::Arc;

    const PROBE: &str = "tests/compat/fixtures/drizzle-host/postgres-probe.mjs";

    #[tokio::test]
    #[ignore = "requires BETTER_AUTH_TEST_POSTGRES_URL and the fixture's Node dependencies"]
    async fn drizzle_postgres_interoperates_with_sqlx() -> TestResult {
        use alibi::sqlx::{SqlxPool, SqlxStore};

        let database = PostgresDatabase::new()?;
        let config = database.config();
        let pool = SqlxPool::connect(database.url()).await?;
        let store =
            SqlxStore::<entities::sqlx::postgres::Schema>::new(Arc::clone(&config), pool.clone());
        let result = interoperate(PROBE, database.target(), config, store).await;
        pool.close().await;
        let cleanup = database.cleanup().await;
        result.and(cleanup)
    }

    #[tokio::test]
    #[ignore = "requires BETTER_AUTH_TEST_POSTGRES_URL and the fixture's Node dependencies"]
    async fn drizzle_postgres_interoperates_with_seaorm() -> TestResult {
        use alibi::seaorm::{SeaOrmStore, sea_orm};

        let database = PostgresDatabase::new()?;
        let config = database.config();
        let pool = sea_orm::Database::connect(database.url()).await?;
        let store =
            SeaOrmStore::<entities::seaorm::naive::Schema>::new(Arc::clone(&config), pool.clone());
        let result = interoperate(PROBE, database.target(), config, store).await;
        let close = pool.close().await;
        let cleanup = database.cleanup().await;
        result.and(close.map_err(Into::into)).and(cleanup)
    }
}

#[cfg(feature = "seaorm-mysql")]
#[tokio::test]
#[ignore = "requires BETTER_AUTH_TEST_MYSQL_URL and the fixture's Node dependencies"]
async fn drizzle_mysql_interoperates_with_seaorm() -> TestResult {
    use alibi::seaorm::{SeaOrmStore, sea_orm};
    use shared::MysqlDatabase;

    const PROBE: &str = "tests/compat/fixtures/drizzle-host/mysql-probe.mjs";
    let database = MysqlDatabase::new().await?;
    let config = Arc::new(AuthConfig::new(SECRET).base_url(ORIGIN));
    let pool = sea_orm::Database::connect(database.url()).await?;
    let store =
        SeaOrmStore::<entities::seaorm::mysql::Schema>::new(Arc::clone(&config), pool.clone());
    let result = interoperate(PROBE, database.target("timestamp(3)"), config, store).await;
    let close = pool.close().await;
    let cleanup = database.cleanup().await;
    result.and(close.map_err(Into::into)).and(cleanup)
}

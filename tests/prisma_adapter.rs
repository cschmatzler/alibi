#![cfg(feature = "sqlx-sqlite")]
#![expect(
    unused_crate_dependencies,
    reason = "Cargo shares dependencies across integration tests"
)]

#[path = "support/auth_interop.rs"]
mod shared;

use alibi::AuthConfig;
use shared::{Database, ORIGIN, SECRET, Target, TestResult, entities, interoperate};
use std::sync::Arc;

const PROBE: &str = "tests/compat/fixtures/prisma-host/probe.mjs";

#[tokio::test]
#[ignore = "requires the pinned reference server and generated Prisma client"]
async fn prisma_sqlite_interoperates_with_sqlx() -> TestResult {
    use alibi::sqlx::{SqlxPool, SqlxStore};

    let config = Arc::new(AuthConfig::new(SECRET).base_url(ORIGIN));
    let text = Database::new()?;
    let pool = SqlxPool::connect(&text.url()).await?;
    let store =
        SqlxStore::<entities::prisma_sqlx::text::Schema>::new(Arc::clone(&config), pool.clone());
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
    let store =
        SqlxStore::<entities::prisma_sqlx::integer::Schema>::new(Arc::clone(&config), pool.clone());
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
#[ignore = "requires the pinned reference server and generated Prisma client"]
async fn prisma_sqlite_interoperates_with_seaorm() -> TestResult {
    use alibi::seaorm::{SeaOrmStore, sea_orm};

    let config = Arc::new(AuthConfig::new(SECRET).base_url(ORIGIN));
    let text = Database::new()?;
    let pool = sea_orm::Database::connect(text.url()).await?;
    let store = SeaOrmStore::<entities::prisma_seaorm::text::Schema>::new(
        Arc::clone(&config),
        pool.clone(),
    );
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
    let store = SeaOrmStore::<entities::prisma_seaorm::integer::Schema>::new(
        Arc::clone(&config),
        pool.clone(),
    );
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
    use super::{AuthConfig, ORIGIN, SECRET, Target, TestResult, entities, interoperate};
    use std::sync::Arc;

    const PROBE: &str = "tests/compat/fixtures/prisma-host/postgres-probe.mjs";

    fn target() -> TestResult<(String, String, Arc<AuthConfig>)> {
        let database = std::env::var("BETTER_AUTH_TEST_POSTGRES_URL")
            .map_err(|_| "BETTER_AUTH_TEST_POSTGRES_URL must name a disposable database")?;
        let schema = format!("prisma_{}", uuid::Uuid::new_v4().simple());
        let mut config = AuthConfig::new(SECRET).base_url(ORIGIN);
        config.advanced.database.schema_name = Some(schema.clone());
        Ok((database, schema, Arc::new(config)))
    }

    async fn drop_schema(database: &str, schema: &str) -> TestResult {
        let connection = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(database)
            .await?;
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE"
        )))
        .execute(&connection)
        .await;
        connection.close().await;
        _ = result?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires BETTER_AUTH_TEST_POSTGRES_URL and the generated Prisma PostgreSQL client"]
    async fn prisma_postgres_interoperates_with_sqlx() -> TestResult {
        use alibi::sqlx::{SqlxPool, SqlxStore};

        let (database, schema, config) = target()?;
        let pool = SqlxPool::connect(&database).await?;
        let store = SqlxStore::<entities::prisma_sqlx::postgres::Schema>::new(
            Arc::clone(&config),
            pool.clone(),
        );
        let result = interoperate(
            PROBE,
            Target::Postgres {
                url: &database,
                schema: &schema,
            },
            config,
            store,
        )
        .await;
        pool.close().await;
        let cleanup = drop_schema(&database, &schema).await;
        result.and(cleanup)
    }

    #[tokio::test]
    #[ignore = "requires BETTER_AUTH_TEST_POSTGRES_URL and the generated Prisma PostgreSQL client"]
    async fn prisma_postgres_interoperates_with_seaorm() -> TestResult {
        use alibi::seaorm::{SeaOrmStore, sea_orm};

        let (database, schema, config) = target()?;
        let pool = sea_orm::Database::connect(&database).await?;
        let store = SeaOrmStore::<entities::prisma_seaorm::postgres::Schema>::new(
            Arc::clone(&config),
            pool.clone(),
        );
        let result = interoperate(
            PROBE,
            Target::Postgres {
                url: &database,
                schema: &schema,
            },
            config,
            store,
        )
        .await;
        let close = pool.close().await;
        let cleanup = drop_schema(&database, &schema).await;
        result.and(close.map_err(Into::into)).and(cleanup)
    }
}

#![cfg(feature = "sqlx-sqlite")]
#![expect(
    unused_crate_dependencies,
    reason = "Cargo shares dependencies across integration tests"
)]

#[path = "support/sqlite_interop.rs"]
mod shared;

use alibi::AuthConfig;
use shared::{Database, ORIGIN, SECRET, TestResult, entities, interoperate};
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
    interoperate(PROBE, &text.file(), Arc::clone(&config), store, "text").await?;
    pool.close().await;

    let integer = Database::new()?;
    let pool = SqlxPool::connect(&integer.url()).await?;
    let store =
        SqlxStore::<entities::prisma_sqlx::integer::Schema>::new(Arc::clone(&config), pool.clone());
    interoperate(PROBE, &integer.file(), config, store, "integer").await?;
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
    interoperate(PROBE, &text.file(), Arc::clone(&config), store, "text").await?;
    pool.close().await?;

    let integer = Database::new()?;
    let pool = sea_orm::Database::connect(integer.url()).await?;
    let store = SeaOrmStore::<entities::prisma_seaorm::integer::Schema>::new(
        Arc::clone(&config),
        pool.clone(),
    );
    interoperate(PROBE, &integer.file(), config, store, "integer").await?;
    Ok(pool.close().await?)
}

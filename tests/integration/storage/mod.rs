//! Store contract tests, run against both bundled stores.
//!
//! Each test is generic over [`Backend`] and runs once for `SeaOrmStore` and
//! once for `SqlxStore` over a file-backed SQLite database. Tests that do not
//! depend on SQLite-only SQL (triggers, `typeof`, `rowid`) also have ignored
//! PostgreSQL variants: set `BETTER_AUTH_TEST_POSTGRES_URL` to a disposable
//! database and run them with `--run-ignored only`. Each test gets a fresh
//! schema there.
//!
//! Tests inspect and perturb physical state through an independent side pool,
//! so the assertions do not depend on either store's own query layer. Raw SQL
//! uses `$n` placeholders, which both engines accept.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::type_complexity,
    reason = "storage contract tests fail fast on setup and assert persisted invariants directly"
)]

mod access_control;
mod accounts;
mod adapter_callbacks;
mod api_keys;
#[cfg(all(feature = "sqlx", feature = "seaorm"))]
mod character_ids;
mod database_callbacks;
mod decorated_store;
mod drizzle_sqlite;
mod hook_connection;
mod http_composition;
mod id_strategies;
mod invitations;
mod jwks;
mod lifecycle_errors;
mod members;
mod migrations;
#[cfg(feature = "seaorm-mysql")]
mod mysql;
#[cfg(feature = "seaorm-mysql")]
mod mysql_migrations;
#[cfg(feature = "seaorm-mysql")]
mod mysql_user_readback;
#[cfg(feature = "seaorm-mysql")]
mod mysql_verification_updates;
#[cfg(feature = "seaorm-mysql")]
mod mysql_verification_claims;
mod postgres_oauth_json;
mod postgres_oauth_resource_json;
mod postgres_oauth_token_json;
mod postgres_oauth_consent_json;
mod postgres_user_json_text;
mod postgres_seaorm_user_json_text;
mod postgres_user_json_text_hooks;
mod postgres_user_jsonb_values;
mod postgres_user_jsonb_signup;
mod user_clock;
mod user_update_clock;
mod session_creation_clock;
mod account_clock;
mod session_update_clock;
mod user_timestamp_hooks;
mod user_update_missing_phases;
mod account_timestamp_hooks;
mod account_update_missing_phases;
mod session_timestamp_hooks;
mod session_secondary_clock;
mod native_api_keys;
mod native_device_codes;
mod native_jwks;
mod native_organizations;
mod oauth_clients;
mod optional_records;
mod organizations;
mod plugin_flows;
mod rate_limit;
mod schema_parity;
mod sessions;
mod stateless;
mod teams;
#[cfg(all(feature = "sqlx", feature = "seaorm"))]
mod timestamps;
mod two_factor;
pub(crate) mod users;
mod verifications;
mod wallets;

use alibi::RateLimitStorage;
use alibi::sqlx::sqlx::{
    self, PgPool, Row, SqlitePool, postgres::PgPoolOptions, sqlite::SqlitePoolOptions,
};
use alibi::store::{AuthStore, DatabaseHooks, HookBackend, SchemaMigrator};
use alibi::{AuthConfig, AuthSchema};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One bundled store implementation under test.
#[async_trait]
pub(crate) trait Backend: Send + Sync + Sized + 'static {
    type Schema: AuthSchema;
    type Hooks: HookBackend;
    type Connection: Clone + Send + Sync + 'static;
    type Store: AuthStore<Self::Schema> + SchemaMigrator + Send + Sync + 'static;
    type RateLimit: RateLimitStorage + SchemaMigrator + Clone + 'static;
    type UuidSchema: AuthSchema;
    type UuidStore: AuthStore<Self::UuidSchema> + Send + Sync + 'static;

    /// Open a pool, optionally capped at `connections`.
    async fn connect(url: &str, connections: Option<u32>) -> TestResult<Self::Connection>;
    fn store(config: Arc<AuthConfig>, connection: &Self::Connection) -> Self::Store;
    fn hook<H: DatabaseHooks<Self::Schema, Self::Hooks> + 'static>(
        store: Self::Store,
        hook: H,
    ) -> Self::Store;
    fn rate_limit(connection: &Self::Connection) -> Self::RateLimit;
    /// A store over the application-owned `uuid_verifications` table.
    fn uuid_store(config: Arc<AuthConfig>, connection: &Self::Connection) -> Self::UuidStore;
    async fn close(connection: Self::Connection) -> TestResult;
}

/// The side pool over the database under test.
#[derive(Clone)]
pub(crate) enum Raw {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

macro_rules! on_raw {
    ($raw:expr, |$pool:ident| $body:expr) => {
        match $raw {
            Raw::Sqlite($pool) => $body,
            Raw::Postgres($pool) => $body,
        }
    };
}
pub(crate) use on_raw;

impl Raw {
    pub(crate) const fn is_postgres(&self) -> bool {
        matches!(self, Self::Postgres(_))
    }

    pub(crate) async fn execute(&self, sql: &str, args: &[&str]) -> TestResult<u64> {
        on_raw!(self, |pool| {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()));
            for arg in args {
                query = query.bind(*arg);
            }
            Ok(query.execute(pool).await?.rows_affected())
        })
    }

    /// Set one timestamp column of the rows matching a text key column,
    /// encoded by SQLx's chrono codec as both stores write it.
    pub(crate) async fn set_timestamp(
        &self,
        table: &str,
        column: &str,
        key: (&str, &str),
        value: DateTime<Utc>,
    ) -> TestResult {
        let (key_column, id) = key;
        let sql = format!(
            "UPDATE \"{}\" SET \"{column}\" = $1 WHERE \"{key_column}\" = $2",
            table.trim_matches('"')
        );
        on_raw!(self, |pool| {
            _ = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .bind(value)
                .bind(id)
                .execute(pool)
                .await?;
        });
        Ok(())
    }

    pub(crate) async fn count(&self, table: &str) -> TestResult<i64> {
        self.count_where(
            &format!("SELECT COUNT(*) FROM \"{}\"", table.trim_matches('"')),
            &[],
        )
        .await
    }

    pub(crate) async fn count_where(&self, sql: &str, args: &[&str]) -> TestResult<i64> {
        on_raw!(self, |pool| {
            let mut query = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()));
            for arg in args {
                query = query.bind(*arg);
            }
            Ok(query.fetch_one(pool).await?)
        })
    }

    /// One text column of the first row, if any.
    pub(crate) async fn text(&self, sql: &str, args: &[&str]) -> TestResult<Option<String>> {
        on_raw!(self, |pool| {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()));
            for arg in args {
                query = query.bind(*arg);
            }
            Ok(match query.fetch_optional(pool).await? {
                Some(row) => row.try_get::<Option<String>, _>(0)?,
                None => None,
            })
        })
    }

    /// Every physical column of every row as deterministically ordered JSON text.
    pub(crate) async fn table(&self, table: &str) -> TestResult<String> {
        let Self::Sqlite(pool) = self else {
            return Ok(self.text(
                &format!("SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text), '[]'::jsonb)::text FROM \"{table}\" t"),
                &[],
            ).await?.unwrap_or_default());
        };
        let columns: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT \"name\" FROM pragma_table_xinfo('{table}')"
        )))
        .fetch_all(pool)
        .await?;
        let object = columns
            .iter()
            .map(|name| format!("'{name}',\"{name}\""))
            .collect::<Vec<_>>()
            .join(",");
        Ok(self
            .text(
                &format!(
                    "SELECT json_group_array(json_object({object})) FROM (SELECT * FROM \"{table}\" ORDER BY rowid)"
                ),
                &[],
            )
            .await?
            .unwrap_or_default())
    }

    pub(crate) async fn tables(&self, tables: &[&str]) -> TestResult<Vec<String>> {
        let mut snapshots = Vec::new();
        for table in tables {
            snapshots.push(self.table(table).await?);
        }
        Ok(snapshots)
    }
}

/// A fresh database under test and an independent side pool over it.
pub(crate) struct Db {
    directory: Option<PathBuf>,
    pub(crate) url: String,
    pub(crate) raw: Raw,
}

impl std::ops::Deref for Db {
    type Target = Raw;
    fn deref(&self) -> &Raw {
        &self.raw
    }
}

impl Db {
    /// A file-backed SQLite database.
    pub(crate) async fn sqlite() -> TestResult<Self> {
        let directory =
            std::env::temp_dir().join(format!("better-auth-storage-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory)?;
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.join("auth.sqlite").display()
        );
        let raw = SqlitePoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await?;
        Ok(Self {
            directory: Some(directory),
            url,
            raw: Raw::Sqlite(raw),
        })
    }

    /// A fresh schema in `BETTER_AUTH_TEST_POSTGRES_URL`, selected through
    /// the connection's search path.
    pub(crate) async fn postgres() -> TestResult<Self> {
        let base = std::env::var("BETTER_AUTH_TEST_POSTGRES_URL")
            .map_err(|_error| "BETTER_AUTH_TEST_POSTGRES_URL must name a disposable database")?;
        let schema = format!("better_auth_{}", uuid::Uuid::new_v4().simple());
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(&base)
            .await?;
        let encoding: String = sqlx::query_scalar(sqlx::AssertSqlSafe("SHOW server_encoding"))
            .fetch_one(&admin)
            .await?;
        if encoding != "UTF8" {
            return Err("BETTER_AUTH_TEST_POSTGRES_URL must use a UTF8 database".into());
        }
        _ = sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await?;
        admin.close().await;
        let separator = if base.contains('?') { '&' } else { '?' };
        let url = format!("{base}{separator}options=-csearch_path%3D{schema}");
        let raw = PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await?;
        Ok(Self {
            directory: None,
            url,
            raw: Raw::Postgres(raw),
        })
    }

    /// Another fresh database of the same engine.
    pub(crate) async fn fresh(&self) -> TestResult<Self> {
        if self.is_postgres() {
            Self::postgres().await
        } else {
            Self::sqlite().await
        }
    }

    /// A store connection over this database with the bundled schema installed.
    pub(crate) async fn migrated<B: Backend>(
        &self,
        secret: &str,
    ) -> TestResult<(B::Connection, B::Store)> {
        let connection = B::connect(&self.url, None).await?;
        let store = B::store(Arc::new(AuthConfig::new(secret)), &connection);
        store.migrate().await?;
        Ok((connection, store))
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        if let Some(directory) = &self.directory {
            _ = std::fs::remove_dir_all(directory);
        }
    }
}

pub(crate) struct SeaOrm;

#[async_trait]
impl Backend for SeaOrm {
    type Schema = alibi::seaorm::store::__private_test_support::bundled_schema::BundledSchema;
    type Hooks = alibi::seaorm::SeaOrmBackend;
    type Connection = alibi::seaorm::DatabaseConnection;
    type Store = alibi::seaorm::SeaOrmStore<Self::Schema>;
    type RateLimit = alibi::seaorm::SeaOrmRateLimitStorage;
    type UuidSchema = verifications::seaorm_uuid::Schema;
    type UuidStore = alibi::seaorm::SeaOrmStore<Self::UuidSchema>;

    async fn connect(url: &str, connections: Option<u32>) -> TestResult<Self::Connection> {
        let mut options = alibi::seaorm::sea_orm::ConnectOptions::new(url.to_owned());
        if let Some(connections) = connections {
            _ = options
                .max_connections(connections)
                .min_connections(connections);
        }
        Ok(alibi::seaorm::Database::connect(options).await?)
    }

    fn store(config: Arc<AuthConfig>, connection: &Self::Connection) -> Self::Store {
        alibi::seaorm::SeaOrmStore::new(config, connection.clone())
    }

    fn hook<H: DatabaseHooks<Self::Schema, Self::Hooks> + 'static>(
        store: Self::Store,
        hook: H,
    ) -> Self::Store {
        store.hook(hook)
    }

    fn rate_limit(connection: &Self::Connection) -> Self::RateLimit {
        alibi::seaorm::SeaOrmRateLimitStorage::new(connection.clone())
    }

    fn uuid_store(config: Arc<AuthConfig>, connection: &Self::Connection) -> Self::UuidStore {
        alibi::seaorm::SeaOrmStore::new(config, connection.clone())
    }

    async fn close(connection: Self::Connection) -> TestResult {
        Ok(connection.close().await?)
    }
}

pub(crate) struct Sqlx;

#[async_trait]
impl Backend for Sqlx {
    type Schema = alibi::sqlx::store::__private_test_support::bundled_schema::BundledSchema;
    type Hooks = alibi::sqlx::SqlxBackend;
    type Connection = alibi::sqlx::SqlxPool;
    type Store = alibi::sqlx::SqlxStore<Self::Schema>;
    type RateLimit = alibi::sqlx::SqlxRateLimitStorage;
    type UuidSchema = verifications::sqlx_uuid::Schema;
    type UuidStore = alibi::sqlx::SqlxStore<Self::UuidSchema>;

    async fn connect(url: &str, connections: Option<u32>) -> TestResult<Self::Connection> {
        if url.starts_with("postgres") {
            let mut options = PgPoolOptions::new();
            if let Some(connections) = connections {
                options = options
                    .max_connections(connections)
                    .min_connections(connections);
            }
            return Ok(options.connect(url).await?.into());
        }
        let mut options = SqlitePoolOptions::new();
        if let Some(connections) = connections {
            options = options
                .max_connections(connections)
                .min_connections(connections);
        }
        Ok(options.connect(url).await?.into())
    }

    fn store(config: Arc<AuthConfig>, connection: &Self::Connection) -> Self::Store {
        alibi::sqlx::SqlxStore::new(config, connection.clone())
    }

    fn hook<H: DatabaseHooks<Self::Schema, Self::Hooks> + 'static>(
        store: Self::Store,
        hook: H,
    ) -> Self::Store {
        store.hook(hook)
    }

    fn rate_limit(connection: &Self::Connection) -> Self::RateLimit {
        alibi::sqlx::SqlxRateLimitStorage::new(connection.clone())
    }

    fn uuid_store(config: Arc<AuthConfig>, connection: &Self::Connection) -> Self::UuidStore {
        alibi::sqlx::SqlxStore::new(config, connection.clone())
    }

    async fn close(connection: Self::Connection) -> TestResult {
        connection.close().await;
        Ok(())
    }
}

/// Run each named generic test once per backend on SQLite.
macro_rules! backend_tests {
    ($($name:ident),* $(,)?) => {
        mod on_seaorm {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() -> $crate::storage::TestResult {
                    Box::pin(super::$name::<$crate::storage::SeaOrm>($crate::storage::Db::sqlite().await?)).await
                }
            )*
        }
        mod on_sqlx {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() -> $crate::storage::TestResult {
                    Box::pin(super::$name::<$crate::storage::Sqlx>($crate::storage::Db::sqlite().await?)).await
                }
            )*
        }
    };
}
pub(crate) use backend_tests;

/// Run each named generic test once per backend on PostgreSQL.
macro_rules! postgres_tests {
    ($($name:ident),* $(,)?) => {
        mod on_seaorm_postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                #[ignore = "requires BETTER_AUTH_TEST_POSTGRES_URL"]
                async fn $name() -> $crate::storage::TestResult {
                    Box::pin(super::$name::<$crate::storage::SeaOrm>($crate::storage::Db::postgres().await?)).await
                }
            )*
        }
        mod on_sqlx_postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                #[ignore = "requires BETTER_AUTH_TEST_POSTGRES_URL"]
                async fn $name() -> $crate::storage::TestResult {
                    Box::pin(super::$name::<$crate::storage::Sqlx>($crate::storage::Db::postgres().await?)).await
                }
            )*
        }
    };
}
pub(crate) use postgres_tests;

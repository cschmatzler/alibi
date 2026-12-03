//! Engine-tagged `SQLx` pools and transactions, and statement execution.

use crate::error::map_sqlx_err;
use crate::sql::Sql;
use alibi_core::config::AuthConfig;
use alibi_core::error::{AuthError, AuthResult};
#[cfg(feature = "postgres")]
use sqlx::postgres::{PgPool, PgRow, Postgres};
#[cfg(feature = "sqlite")]
use sqlx::sqlite::{Sqlite, SqlitePool, SqliteRow};
use sqlx::{AssertSqlSafe, Decode, Type};

#[cfg(not(any(feature = "sqlite", feature = "postgres")))]
compile_error!("alibi-sqlx needs the `sqlite` or `postgres` feature");

/// The database engine behind a pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Sqlite,
    Postgres,
}

/// An application's `SQLx` pool. Better Auth shares it with the application.
#[derive(Clone, Debug)]
pub enum SqlxPool {
    #[cfg(feature = "sqlite")]
    Sqlite(SqlitePool),
    #[cfg(feature = "postgres")]
    Postgres(PgPool),
    #[cfg(feature = "d1")]
    D1(std::sync::Arc<crate::d1::D1Pool>),
}

#[cfg(feature = "sqlite")]
impl From<SqlitePool> for SqlxPool {
    fn from(pool: SqlitePool) -> Self {
        Self::Sqlite(pool)
    }
}

#[cfg(feature = "postgres")]
impl From<PgPool> for SqlxPool {
    fn from(pool: PgPool) -> Self {
        Self::Postgres(pool)
    }
}

impl SqlxPool {
    /// Share a Cloudflare D1 binding with the SQLx model store.
    #[cfg(feature = "d1")]
    pub async fn from_d1(
        binding: std::sync::Arc<dyn alibi_core::store::d1::D1Binding>,
    ) -> AuthResult<Self> {
        Ok(Self::D1(std::sync::Arc::new(crate::d1::D1Pool::new(binding).await?)))
    }

    #[must_use]
    pub const fn supports_native_transactions(&self) -> bool {
        match self {
            #[cfg(feature = "d1")]
            Self::D1(_) => false,
            _ => true,
        }
    }

    /// Check a list of expected auth tables against the current database.
    ///
    /// # Errors
    /// Returns schema findings or a database access error.
    pub async fn check_schema_tables(
        &self,
        tables: Vec<alibi_core::store::schema_validation::ExpectedTable>,
    ) -> AuthResult<()> {
        let findings = crate::store::schema_check::inspect_expected(self, None, tables).await?;
        if findings.is_empty() {
            Ok(())
        } else {
            Err(alibi_core::store::SchemaMismatch { findings }.into())
        }
    }

    /// Connect a SQLite (`sqlite:`) or PostgreSQL (`postgres:`/`postgresql:`) URL.
    ///
    /// # Errors
    ///
    /// Returns the driver error, or a configuration error for a scheme whose
    /// engine feature is not enabled.
    pub async fn connect(url: &str) -> Result<Self, sqlx::Error> {
        #[cfg(feature = "sqlite")]
        if url.starts_with("sqlite:") {
            return SqlitePool::connect(url).await.map(Self::Sqlite);
        }
        #[cfg(feature = "postgres")]
        if url.starts_with("postgres:") || url.starts_with("postgresql:") {
            return PgPool::connect(url).await.map(Self::Postgres);
        }
        Err(sqlx::Error::Configuration(
            "the database URL scheme is not an enabled Better Auth SQLx engine".into(),
        ))
    }

    #[must_use]
    pub const fn engine(&self) -> Engine {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite(_) => Engine::Sqlite,
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => Engine::Postgres,
            #[cfg(feature = "d1")]
            Self::D1(_) => Engine::Sqlite,
        }
    }

    #[cfg(feature = "sqlite")]
    #[must_use]
    pub const fn as_sqlite(&self) -> Option<&SqlitePool> {
        match self {
            Self::Sqlite(pool) => Some(pool),
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => None,
            #[cfg(feature = "d1")]
            Self::D1(_) => None,
        }
    }

    #[cfg(feature = "postgres")]
    #[must_use]
    pub const fn as_postgres(&self) -> Option<&PgPool> {
        match self {
            Self::Postgres(pool) => Some(pool),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(_) => None,
            #[cfg(feature = "d1")]
            Self::D1(_) => None,
        }
    }

    /// Close every pooled connection.
    pub async fn close(&self) {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite(pool) => pool.close().await,
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => pool.close().await,
            #[cfg(feature = "d1")]
            Self::D1(pool) => pool.close().await,
        }
    }

    /// Run `statements` in order, without bound arguments. Generated
    /// application migrations install their tables this way.
    ///
    /// # Errors
    ///
    /// Returns the first driver error.
    pub async fn execute_batch(&self, statements: &[&str]) -> Result<(), sqlx::Error> {
        #[cfg(feature = "d1")]
        if let Self::D1(pool) = self {
            if !statements.is_empty() {
                let statements = statements.iter().map(|sql| {
                    alibi_core::store::d1::D1Statement::new(*sql)
                }).collect();
                _ = pool.batch(statements).await.map_err(|error| {
                    sqlx::Error::Protocol(error.to_string())
                })?;
            }
            return Ok(());
        }
        for statement in statements {
            let statement = AssertSqlSafe((*statement).to_owned());
            match self {
                #[cfg(feature = "sqlite")]
                Self::Sqlite(pool) => _ = sqlx::raw_sql(statement).execute(pool).await?,
                #[cfg(feature = "postgres")]
                Self::Postgres(pool) => _ = sqlx::raw_sql(statement).execute(pool).await?,
                #[cfg(feature = "d1")]
                Self::D1(_) => unreachable!("D1 batches are handled before the native loop"),
            }
        }
        Ok(())
    }

    /// Begin a transaction. SQLite uses `BEGIN IMMEDIATE` when `immediate` is set,
    /// acquiring its writer reservation before the first read.
    pub(crate) async fn begin(&self, immediate: bool) -> AuthResult<SqlxTransaction> {
        let inner = match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite(pool) if immediate => pool
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map(TransactionKind::Sqlite),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(pool) => pool.begin().await.map(TransactionKind::Sqlite),
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => {
                _ = immediate;
                pool.begin().await.map(TransactionKind::Postgres)
            }
            #[cfg(feature = "d1")]
            Self::D1(_) if immediate => {
                return Err(AuthError::not_implemented(
                    "Cloudflare D1 does not support interactive write transactions",
                ));
            }
            #[cfg(feature = "d1")]
            Self::D1(pool) => Ok(TransactionKind::D1(pool.clone())),
        }
        .map_err(map_sqlx_err)?;
        Ok(SqlxTransaction {
            engine: self.engine(),
            config: None,
            inner: tokio::sync::Mutex::new(Some(inner)),
        })
    }
}

/// An open driver transaction.
#[derive(Debug)]
pub(crate) enum TransactionKind {
    #[cfg(feature = "sqlite")]
    Sqlite(sqlx::Transaction<'static, Sqlite>),
    #[cfg(feature = "postgres")]
    Postgres(sqlx::Transaction<'static, Postgres>),
    #[cfg(feature = "d1")]
    D1(std::sync::Arc<crate::d1::D1Pool>),
}

/// An auth transaction shared with lifecycle hooks.
///
/// Statements serialize on an internal lock; hooks run between statements, so a
/// hook may [`lock`](Self::lock) the transaction to run its own queries in it.
#[derive(Debug)]
pub struct SqlxTransaction {
    engine: Engine,
    pub(crate) config: Option<std::sync::Arc<AuthConfig>>,
    inner: tokio::sync::Mutex<Option<TransactionKind>>,
}

/// Exclusive access to an open auth transaction.
#[derive(Debug)]
pub struct SqlxTransactionGuard<'a>(tokio::sync::MutexGuard<'a, Option<TransactionKind>>);

impl SqlxTransactionGuard<'_> {
    /// The SQLite connection running this transaction.
    #[cfg(feature = "sqlite")]
    pub fn sqlite(&mut self) -> Option<&mut sqlx::SqliteConnection> {
        match self.0.as_mut()? {
            TransactionKind::Sqlite(transaction) => Some(&mut **transaction),
            #[cfg(feature = "postgres")]
            TransactionKind::Postgres(_) => None,
            #[cfg(feature = "d1")]
            TransactionKind::D1(_) => None,
        }
    }

    /// The PostgreSQL connection running this transaction.
    #[cfg(feature = "postgres")]
    pub fn postgres(&mut self) -> Option<&mut sqlx::PgConnection> {
        match self.0.as_mut()? {
            TransactionKind::Postgres(transaction) => Some(&mut **transaction),
            #[cfg(feature = "sqlite")]
            TransactionKind::Sqlite(_) => None,
            #[cfg(feature = "d1")]
            TransactionKind::D1(_) => None,
        }
    }
}

impl SqlxTransaction {
    #[must_use]
    pub const fn engine(&self) -> Engine {
        self.engine
    }

    /// Wait for the current statement, then run statements on this transaction.
    pub async fn lock(&self) -> SqlxTransactionGuard<'_> {
        SqlxTransactionGuard(self.inner.lock().await)
    }

    pub(crate) async fn commit(self) -> AuthResult<()> {
        match self.inner.into_inner() {
            #[cfg(feature = "sqlite")]
            Some(TransactionKind::Sqlite(transaction)) => transaction.commit().await,
            #[cfg(feature = "postgres")]
            Some(TransactionKind::Postgres(transaction)) => transaction.commit().await,
            #[cfg(feature = "d1")]
            Some(TransactionKind::D1(_)) => Ok(()),
            None => return Err(AuthError::internal("Transaction already finished")),
        }
        .map_err(map_sqlx_err)
    }

    pub(crate) async fn rollback(self) -> AuthResult<()> {
        match self.inner.into_inner() {
            #[cfg(feature = "sqlite")]
            Some(TransactionKind::Sqlite(transaction)) => transaction.rollback().await,
            #[cfg(feature = "postgres")]
            Some(TransactionKind::Postgres(transaction)) => transaction.rollback().await,
            #[cfg(feature = "d1")]
            Some(TransactionKind::D1(_)) => Ok(()),
            None => return Err(AuthError::internal("Transaction already finished")),
        }
        .map_err(map_sqlx_err)
    }
}

macro_rules! decodable {
    ($($row:tt)*) => {
        /// A model decodable from the rows of every enabled engine.
        pub trait SqlxRow: $($row)* + Send + Unpin {}

        impl<T> SqlxRow for T where T: $($row)* + Send + Unpin {}
    };
}

#[cfg(all(feature = "sqlite", feature = "postgres"))]
decodable!(for<'r> sqlx::FromRow<'r, SqliteRow> + for<'r> sqlx::FromRow<'r, PgRow>);
#[cfg(all(feature = "sqlite", not(feature = "postgres")))]
decodable!(for<'r> sqlx::FromRow<'r, SqliteRow>);
#[cfg(all(feature = "postgres", not(feature = "sqlite")))]
decodable!(for<'r> sqlx::FromRow<'r, PgRow>);

macro_rules! scalar {
    ($($bound:tt)*) => {
        /// A single-column value decodable from every enabled engine.
        pub(crate) trait SqlxScalar: $($bound)* + Send + Unpin {}

        impl<T> SqlxScalar for T where T: $($bound)* + Send + Unpin {}
    };
}

#[cfg(all(feature = "sqlite", feature = "postgres"))]
scalar!(for<'r> Decode<'r, Sqlite> + Type<Sqlite> + for<'r> Decode<'r, Postgres> + Type<Postgres>);
#[cfg(all(feature = "sqlite", not(feature = "postgres")))]
scalar!(for<'r> Decode<'r, Sqlite> + Type<Sqlite>);
#[cfg(all(feature = "postgres", not(feature = "sqlite")))]
scalar!(for<'r> Decode<'r, Postgres> + Type<Postgres>);

/// Where a statement runs: the shared pool or an open transaction.
#[derive(Clone, Copy, Debug)]
enum ExecConnection<'a> {
    Pool(&'a SqlxPool),
    Tx(&'a SqlxTransaction),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Exec<'a> {
    connection: ExecConnection<'a>,
    config: Option<&'a AuthConfig>,
}
impl<'a> Exec<'a> {
    pub(crate) const fn pool(pool: &'a SqlxPool) -> Self {
        Self {
            connection: ExecConnection::Pool(pool),
            config: None,
        }
    }
    pub(crate) fn tx(tx: &'a SqlxTransaction) -> Self {
        Self {
            connection: ExecConnection::Tx(tx),
            config: tx.config.as_deref(),
        }
    }
    pub(crate) const fn with_config(mut self, config: &'a AuthConfig) -> Self {
        self.config = Some(config);
        self
    }
    pub(crate) fn sso_fields(self) -> Option<&'a alibi_core::field_policy::SessionFields> {
        self.config
            .map(|config| &config.advanced.database.sso_provider_fields)
    }
    pub(crate) fn schema_name(self) -> Option<&'a str> {
        self.config
            .and_then(|config| config.advanced.database.schema_name.as_deref())
    }
    pub(crate) fn qualify(self, mut sql: String) -> AuthResult<String> {
        if let Some(mapping) = self
            .config
            .and_then(|config| config.advanced.database.api_key.as_ref())
        {
            sql = alibi_core::database_sql::map_api_key(&sql, mapping)?;
        }
        if let Some(mapping) = self
            .config
            .and_then(|config| config.advanced.database.two_factor.as_ref())
        {
            sql = alibi_core::database_sql::map_two_factor(&sql, mapping)?;
        }
        if let Some(mapping) = self
            .config
            .and_then(|config| config.advanced.database.sso_provider.as_ref())
        {
            sql = alibi_core::database_sql::map_sso_provider(&sql, mapping)?;
        }
        if self.engine() == Engine::Postgres
            && let Some(schema) = self.schema_name()
        {
            return alibi_core::database_sql::qualify_schema(&sql, schema);
        }
        Ok(sql)
    }
}

/// Bind `$sql` for the engine behind `$exec` and run `$body` with `$query`
/// (text and arguments) on `$executor`.
macro_rules! dispatch {
    ($exec:expr, $sql:expr, |$query:ident, $executor:ident| $body:expr,
        |$d1:ident, $d1_text:ident, $d1_args:ident| $remote:expr) => {{
        let exec = $exec;
        let (text, args) = $sql.into_parts();
        let text = exec.qualify(text)?;
        match exec.connection {
            #[cfg(feature = "sqlite")]
            ExecConnection::Pool(SqlxPool::Sqlite(pool)) => {
                match crate::sql::sqlite_arguments(args) {
                    Ok(arguments) => {
                        let $executor = pool;
                        let $query = (AssertSqlSafe(text), arguments);
                        $body
                    }
                    Err(error) => Err(sqlx::Error::Encode(error)),
                }
            }
            #[cfg(feature = "postgres")]
            ExecConnection::Pool(SqlxPool::Postgres(pool)) => {
                match crate::sql::postgres_arguments(args) {
                    Ok(arguments) => {
                        let $executor = pool;
                        let $query = (AssertSqlSafe(text), arguments);
                        $body
                    }
                    Err(error) => Err(sqlx::Error::Encode(error)),
                }
            }
            #[cfg(feature = "d1")]
            ExecConnection::Pool(SqlxPool::D1($d1)) => {
                let ($d1_text, $d1_args) = (text, args);
                return $remote;
            }
            ExecConnection::Tx(transaction) => {
                let mut guard = transaction.inner.lock().await;
                match guard.as_mut() {
                    #[cfg(feature = "sqlite")]
                    Some(TransactionKind::Sqlite(open)) => match crate::sql::sqlite_arguments(args)
                    {
                        Ok(arguments) => {
                            let $executor = &mut **open;
                            let $query = (AssertSqlSafe(text), arguments);
                            $body
                        }
                        Err(error) => Err(sqlx::Error::Encode(error)),
                    },
                    #[cfg(feature = "postgres")]
                    Some(TransactionKind::Postgres(open)) => {
                        match crate::sql::postgres_arguments(args) {
                            Ok(arguments) => {
                                let $executor = &mut **open;
                                let $query = (AssertSqlSafe(text), arguments);
                                $body
                            }
                            Err(error) => Err(sqlx::Error::Encode(error)),
                        }
                    }
                    #[cfg(feature = "d1")]
                    Some(TransactionKind::D1($d1)) => {
                        let ($d1_text, $d1_args) = (text, args);
                        return $remote;
                    }
                    None => Err(sqlx::Error::PoolClosed),
                }
            }
        }
        .map_err(map_sqlx_err)
    }};
}

impl Exec<'_> {
    #[cfg(feature = "d1")]
    pub(crate) async fn execute_d1_batch(
        self, pool: &crate::d1::D1Pool, statements: Vec<Sql>,
    ) -> AuthResult<Vec<alibi_core::store::d1::D1Result>> {
        let mut prepared = Vec::with_capacity(statements.len());
        for statement in statements {
            let (text, args) = statement.into_parts();
            prepared.push(crate::d1::statement(self.qualify(text)?, args)?);
        }
        pool.batch(prepared).await
    }

    pub(crate) const fn engine(self) -> Engine {
        match self.connection {
            ExecConnection::Pool(pool) => pool.engine(),
            ExecConnection::Tx(transaction) => transaction.engine,
        }
    }

    pub(crate) async fn fetch_all<M: SqlxRow>(self, sql: Sql) -> AuthResult<Vec<M>> {
        dispatch!(self, sql, |query, executor| {
            sqlx::query_as_with(query.0, query.1)
                .fetch_all(executor)
                .await
        }, |d1, text, args| d1.all::<M>(text, args).await)
    }

    pub(crate) async fn fetch_optional<M: SqlxRow>(self, sql: Sql) -> AuthResult<Option<M>> {
        dispatch!(self, sql, |query, executor| {
            sqlx::query_as_with(query.0, query.1)
                .fetch_optional(executor)
                .await
        }, |d1, text, args| d1.first::<M>(text, args).await)
    }

    /// Run a statement, returning its affected row count.
    pub(crate) async fn execute(self, sql: Sql) -> AuthResult<u64> {
        dispatch!(self, sql, |query, executor| {
            sqlx::query_with(query.0, query.1)
                .execute(executor)
                .await
                .map(|result| result.rows_affected())
        }, |d1, text, args| d1.execute(text, args).await)
    }

    pub(crate) async fn fetch_all_scalar<T: SqlxScalar>(self, sql: Sql) -> AuthResult<Vec<T>> {
        dispatch!(self, sql, |query, executor| {
            sqlx::query_scalar_with(query.0, query.1)
                .fetch_all(executor)
                .await
        }, |d1, text, args| Ok(d1.all::<(T,)>(text, args).await?.into_iter().map(|(value,)| value).collect()))
    }

    pub(crate) async fn fetch_scalar<T: SqlxScalar>(self, sql: Sql) -> AuthResult<Option<T>> {
        dispatch!(self, sql, |query, executor| {
            sqlx::query_scalar_with(query.0, query.1)
                .fetch_optional(executor)
                .await
        }, |d1, text, args| Ok(d1.first::<(T,)>(text, args).await?.map(|(value,)| value)))
    }

    /// Run a fixed multi-statement script without bound arguments.
    pub(crate) async fn execute_script(self, script: String) -> AuthResult<()> {
        let script = self.qualify(script)?;
        let result = match self.connection {
            #[cfg(feature = "sqlite")]
            ExecConnection::Pool(SqlxPool::Sqlite(pool)) => sqlx::raw_sql(AssertSqlSafe(script))
                .execute(pool)
                .await
                .map(|_| ()),
            #[cfg(feature = "postgres")]
            ExecConnection::Pool(SqlxPool::Postgres(pool)) => sqlx::raw_sql(AssertSqlSafe(script))
                .execute(pool)
                .await
                .map(|_| ()),
            #[cfg(feature = "d1")]
            ExecConnection::Pool(SqlxPool::D1(_)) => return Err(AuthError::not_implemented(
                "Run D1 migration statements through a batch",
            )),
            ExecConnection::Tx(transaction) => {
                let mut guard = transaction.inner.lock().await;
                match guard.as_mut() {
                    #[cfg(feature = "sqlite")]
                    Some(TransactionKind::Sqlite(open)) => sqlx::raw_sql(AssertSqlSafe(script))
                        .execute(&mut **open)
                        .await
                        .map(|_| ()),
                    #[cfg(feature = "postgres")]
                    Some(TransactionKind::Postgres(open)) => sqlx::raw_sql(AssertSqlSafe(script))
                        .execute(&mut **open)
                        .await
                        .map(|_| ()),
                    #[cfg(feature = "d1")]
                    Some(TransactionKind::D1(_)) => return Err(AuthError::not_implemented(
                        "Run D1 migration statements through a batch",
                    )),
                    None => Err(sqlx::Error::PoolClosed),
                }
            }
        };
        result.map_err(map_sqlx_err)
    }
}

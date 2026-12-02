//! Atomic rolling rate limits persisted independently of an application's auth schema.

use crate::SqlxValue;
use crate::pool::{Exec, SqlxPool};
use crate::sql::Sql;
use crate::store::generated_model_id;
use crate::store::migrator::apply;
use alibi_core::config::AdvancedDatabaseConfig;
use alibi_core::middleware::rate_limit::bucket::{self, PruningWindow, Step};
use alibi_core::store::SchemaMigrator;
use alibi_core::{AuthResult, EndpointRateLimit, RateLimitDecision, RateLimitStorage};
use alibi_schema_registry::{RATE_LIMIT_MIGRATION, RATE_LIMIT_MIGRATION_LEDGER};
use async_trait::async_trait;

/// One stored quota bucket.
#[derive(Clone, Debug, PartialEq, sqlx::FromRow)]
pub struct RateLimitRow {
    pub key: String,
    pub count: crate::Number,
    #[sqlx(rename = "lastRequest")]
    pub last_request: i64,
}

/// Shared database storage. Run [`SchemaMigrator::migrate`] before serving
/// requests; ordinary auth migrations do not create or claim its table.
/// Compare-and-swap predicates preserve quotas across independent application instances.
#[derive(Clone, Debug)]
pub struct SqlxRateLimitStorage {
    pool: SqlxPool,
    pruning: PruningWindow,
}

impl SqlxRateLimitStorage {
    #[must_use]
    pub fn new(pool: impl Into<SqlxPool>) -> Self {
        Self {
            pool: pool.into(),
            pruning: PruningWindow::default(),
        }
    }

    const fn exec(&self) -> Exec<'_> {
        Exec::pool(&self.pool)
    }

    async fn prune(&self, now: i64, window: f64) {
        if let Some(cutoff) = self.pruning.cutoff(now, window) {
            let mut query = Sql::with(self.exec().engine(), "DELETE FROM \"rateLimit\" WHERE ");
            query.compare("rateLimit", "lastRequest", " < ", cutoff);
            if let Err(error) = self.exec().execute(query).await {
                tracing::error!(%error, "Error pruning rate limit rows");
            }
        }
    }
}

/// Installs the opt-in rate-limit table using its own migration ledger.
/// Migration errors are returned without serving requests on missing storage.
#[async_trait]
impl SchemaMigrator for SqlxRateLimitStorage {
    async fn migrate(&self) -> AuthResult<()> {
        apply(
            &self.pool,
            RATE_LIMIT_MIGRATION_LEDGER,
            std::slice::from_ref(&RATE_LIMIT_MIGRATION),
        )
        .await
    }
}

#[async_trait]
impl RateLimitStorage for SqlxRateLimitStorage {
    fn observe_window(&self, window_seconds: f64) {
        self.pruning.observe(window_seconds);
    }

    async fn consume(&self, key: &str, rule: &EndpointRateLimit) -> AuthResult<RateLimitDecision> {
        self.consume_with_database_ids(key, rule, &AdvancedDatabaseConfig::default())
            .await
    }

    async fn consume_with_database_ids(
        &self,
        key: &str,
        rule: &EndpointRateLimit,
        database: &AdvancedDatabaseConfig,
    ) -> AuthResult<RateLimitDecision> {
        let backend = self.exec().engine();
        loop {
            let mut select = Sql::with(
                backend,
                "SELECT \"rateLimit\".\"key\", \"rateLimit\".\"count\", \"rateLimit\".\"lastRequest\" FROM \"rateLimit\" WHERE ",
            );
            select.compare("rateLimit", "key", " = ", key);
            select.push(" LIMIT 1");
            let observed = self.exec().fetch_optional::<RateLimitRow>(select).await?;
            let now = chrono::Utc::now().timestamp_millis();
            let Some(observed) = observed else {
                let mut insert = Sql::with(
                    backend,
                    "INSERT INTO \"rateLimit\" (\"id\", \"key\", \"count\", \"lastRequest\") VALUES (",
                );
                let id = generated_model_id(database, self.exec(), "rateLimit", "rateLimit", "id")
                    .await?
                    .unwrap_or_else(|| alibi_core::utils::id::generate_id(32));
                insert.bind(id);
                insert.push(", ");
                insert.bind(key);
                insert.push(", ");
                insert.bind(1_i32);
                insert.push(", ");
                insert.bind(now);
                insert.push(") ON CONFLICT (\"key\") DO NOTHING");
                if self.exec().execute(insert).await? == 1 {
                    return Ok(RateLimitDecision::Allowed);
                }
                continue;
            };
            let (count, reset) =
                match bucket::step(observed.count.0, observed.last_request, now, rule) {
                    Step::Blocked { retry_after } => {
                        return Ok(RateLimitDecision::Blocked { retry_after });
                    }
                    Step::Allowed { count, reset } => (count, reset),
                };
            let mut update = Sql::with(backend, "UPDATE \"rateLimit\" SET \"count\" = ");
            update.bind(crate::Number(count).into_sql_value());
            update.push(", \"lastRequest\" = ");
            update.bind(now);
            update.push(" WHERE ");
            update.compare("rateLimit", "key", " = ", key);
            update.push(" AND ");
            update.compare("rateLimit", "lastRequest", " = ", observed.last_request);
            update.push(" AND ");
            update.compare("rateLimit", "count", " = ", observed.count.into_sql_value());
            if self.exec().execute(update).await? == 1 {
                if reset {
                    self.prune(now, rule.window_seconds).await;
                }
                return Ok(RateLimitDecision::Allowed);
            }
        }
    }
}

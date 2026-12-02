//! Atomic rolling rate limits persisted independently of an application's auth schema.

use crate::store::{MYSQL_ID_SEQUENCES_DDL, generated_model_id, map_db_err};
use alibi_core::config::AdvancedDatabaseConfig;
use alibi_core::middleware::rate_limit::bucket::{self, PruningWindow, Step};
use alibi_core::store::SchemaMigrator;
use alibi_core::{AuthResult, EndpointRateLimit, RateLimitDecision, RateLimitStorage};
use alibi_schema_registry::{RATE_LIMIT_MIGRATION, RATE_LIMIT_MIGRATION_LEDGER};
use async_trait::async_trait;
use sea_orm::ConnectionTrait;
use sea_orm::sea_query::{Alias, DynIden, IntoIden};
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use sea_orm_migration::prelude::{
    DbErr, MigrationName, MigrationTrait, MigratorTrait, SchemaManager,
};

pub mod entity {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "rateLimit")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: String,
        pub key: String,
        pub count: crate::Number,
        #[sea_orm(column_name = "lastRequest")]
        pub last_request: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// Shared database storage. Call `migrate` before serving requests; ordinary
/// auth migrations do not create or claim its table.
/// Compare-and-swap predicates preserve quotas across independent application instances.
#[derive(Clone, Debug)]
pub struct SeaOrmRateLimitStorage {
    database: DatabaseConnection,
    pruning: PruningWindow,
}

impl SeaOrmRateLimitStorage {
    #[must_use]
    pub fn new(database: DatabaseConnection) -> Self {
        Self {
            database,
            pruning: PruningWindow::default(),
        }
    }

    async fn prune(&self, now: i64, window: f64) {
        if let Some(cutoff) = self.pruning.cutoff(now, window)
            && let Err(error) = entity::Entity::delete_many()
                .filter(entity::Column::LastRequest.lt(cutoff))
                .exec(&self.database)
                .await
        {
            tracing::error!(%error, "Error pruning rate limit rows");
        }
    }
}

/// Installs the opt-in rate-limit table using its own migration ledger.
/// Migration errors are returned without serving requests on missing storage.
#[async_trait]
impl SchemaMigrator for SeaOrmRateLimitStorage {
    async fn migrate(&self) -> AuthResult<()> {
        RateLimitMigrator::up(&self.database, None)
            .await
            .map_err(crate::store::map_db_err)
    }
}

#[async_trait]
impl RateLimitStorage for SeaOrmRateLimitStorage {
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
        loop {
            let observed = entity::Entity::find()
                .filter(entity::Column::Key.eq(key))
                .one(&self.database)
                .await
                .map_err(crate::store::map_db_err)?;
            let now = chrono::Utc::now().timestamp_millis();
            let Some(observed) = observed else {
                if database.serial_ids()
                    && self.database.get_database_backend() == sea_orm::DbBackend::MySql
                {
                    _ = self.database.execute_unprepared(MYSQL_ID_SEQUENCES_DDL)
                        .await
                        .map_err(map_db_err)?;
                }
                let id = generated_model_id(database, &self.database, "rateLimit", "rateLimit", "id")
                    .await?
                    .unwrap_or_else(|| alibi_core::utils::id::generate_id(32));
                let inserted = entity::Entity::insert(entity::ActiveModel {
                    id: Set(id),
                    key: Set(key.to_owned()),
                    count: Set(crate::Number(1.0)),
                    last_request: Set(now),
                })
                .on_conflict(
                    OnConflict::column(entity::Column::Key)
                        .do_nothing()
                        .to_owned(),
                )
                .try_insert()
                .exec(&self.database)
                .await
                .map_err(crate::store::map_db_err)?;
                if matches!(inserted, sea_orm::TryInsertResult::Inserted(_)) {
                    return Ok(RateLimitDecision::Allowed);
                }
                continue;
            };
            let (next_count, reset) =
                match bucket::step(observed.count.0, observed.last_request, now, rule) {
                    Step::Blocked { retry_after } => {
                        return Ok(RateLimitDecision::Blocked { retry_after });
                    }
                    Step::Allowed { count, reset } => (count, reset),
                };
            let next_count = crate::Number(next_count);
            let updated = entity::Entity::update_many()
                .col_expr(entity::Column::Count, Expr::value(next_count))
                .col_expr(entity::Column::LastRequest, Expr::value(now))
                .filter(entity::Column::Key.eq(key))
                .filter(entity::Column::LastRequest.eq(observed.last_request))
                .filter(entity::Column::Count.eq(observed.count))
                .exec(&self.database)
                .await
                .map_err(crate::store::map_db_err)?;
            if updated.rows_affected == 1 {
                if reset {
                    self.prune(now, rule.window_seconds).await;
                }
                return Ok(RateLimitDecision::Allowed);
            }
        }
    }
}

/// Opt-in migrations, recorded separately from application authentication tables.
#[derive(Debug)]
pub struct RateLimitMigrator;

#[async_trait]
impl MigratorTrait for RateLimitMigrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![Box::new(RateLimitSchema)]
    }
    fn migration_table_name() -> DynIden {
        Alias::new(RATE_LIMIT_MIGRATION_LEDGER).into_iden()
    }
}

struct RateLimitSchema;
impl MigrationName for RateLimitSchema {
    fn name(&self) -> &'static str {
        RATE_LIMIT_MIGRATION.name
    }
}

impl MigrationTrait for RateLimitSchema {
    fn up<'a, 'b, 'future>(
        &'a self,
        manager: &'b SchemaManager<'_>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), DbErr>> + Send + 'future>>
    where
        'a: 'future,
        'b: 'future,
        Self: 'future,
    {
        Box::pin(async move {
            let sql = match manager.get_database_backend() {
                sea_orm::DbBackend::Postgres => RATE_LIMIT_MIGRATION.postgres,
                sea_orm::DbBackend::Sqlite => RATE_LIMIT_MIGRATION.sqlite,
                sea_orm::DbBackend::MySql => RATE_LIMIT_MIGRATION.mysql,
                _ => {
                    return Err(DbErr::Custom(
                        "Rate-limit migrations support SQLite, PostgreSQL and MySQL".into(),
                    ));
                }
            };
            for statement in sql
                .split(';')
                .filter(|statement| !statement.trim().is_empty())
            {
                _ = manager
                    .get_connection()
                    .execute_unprepared(statement)
                    .await?;
            }
            Ok(())
        })
    }

    fn down<'a, 'b, 'future>(
        &'a self,
        manager: &'b SchemaManager<'_>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), DbErr>> + Send + 'future>>
    where
        'a: 'future,
        'b: 'future,
        Self: 'future,
    {
        Box::pin(async move {
            manager
                .drop_table(
                    sea_orm::sea_query::Table::drop()
                        .if_exists()
                        .table(Alias::new("rateLimit"))
                        .to_owned(),
                )
                .await
        })
    }
}

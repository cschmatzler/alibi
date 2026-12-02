use super::entities::api_key::Model;
use super::entities::api_key_start::ApiKeyStart;
use super::{SqlxStore, lock_exclusive};
use crate::error::{record_not_inserted, record_not_updated};
use crate::model::{self, ActiveRow, SqlxModel};
use crate::pool::Exec;
use crate::schema::AuthSchema;
use crate::sql::Sql;
use crate::value::SqlxValue;
use alibi_core::error::{AuthError, AuthResult};
use alibi_core::store::adapter::parse_optional_rfc3339;
use alibi_core::store::{ApiKeyStore, ConsumeApiKeyResult};
use alibi_core::types::{ApiKey, CreateApiKey, UpdateApiKey};
use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

#[async_trait]
impl<S> ApiKeyStore for SqlxStore<S>
where
    S: AuthSchema + Send + Sync,
{
    async fn consume_api_key_usage_from_snapshot(
        &self,
        observed: &ApiKey,
        global_rate_limit_enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        self.consume_usage_phases(observed, global_rate_limit_enabled)
            .await
    }

    async fn create_api_key(&self, input: CreateApiKey) -> AuthResult<ApiKey> {
        let now = Utc::now();
        let start = input
            .start
            .map(|start| ApiKeyStart::prepare(&start, self.exec().engine()))
            .transpose()?;
        let sqlite_cast = start
            .as_ref()
            .is_some_and(ApiKeyStart::requires_sqlite_cast);
        let mut active = ActiveRow::new();
        active.set(
            "id",
            self.generated_id(self.exec(), "apikey", "apikey", "id")
                .await?
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
        );
        active.set("name", input.name);
        active.set("start", start.into_sql_value());
        active.set("prefix", input.prefix);
        active.set("key", input.key_hash);
        active.set("referenceId", input.reference_id);
        active.set("configId", input.config_id);
        active.set("refillInterval", input.refill_interval);
        active.set("refillAmount", input.refill_amount);
        active.set("lastRefillAt", None::<chrono::DateTime<Utc>>);
        active.set("enabled", input.enabled);
        active.set("rateLimitEnabled", input.rate_limit_enabled);
        active.set("rateLimitTimeWindow", input.rate_limit_time_window);
        active.set("rateLimitMax", input.rate_limit_max);
        active.set("requestCount", Some(0.0_f64));
        active.set("remaining", input.remaining);
        active.set("lastRequest", None::<chrono::DateTime<Utc>>);
        active.set(
            "expiresAt",
            parse_optional_rfc3339(input.expires_at.as_deref(), "expiresAt")?,
        );
        active.set("createdAt", now);
        active.set("updatedAt", now);
        active.set("permissions", input.permissions);
        active.set("metadata", input.metadata);
        let inserted = if sqlite_cast {
            // Only an invalid-surrogate SQLite start needs a bytes-to-TEXT expression.
            let mut sql = Sql::with(self.exec().engine(), "INSERT INTO ");
            sql.ident(Model::TABLE);
            sql.push(" (");
            let present = active.present().collect::<Vec<_>>();
            sql.column_list(&present.iter().map(|(name, _)| *name).collect::<Vec<_>>());
            sql.push(") SELECT ");
            for (index, (name, value)) in present.into_iter().enumerate() {
                if index > 0 {
                    sql.push(", ");
                }
                if name == "start" {
                    sql.push("CAST(");
                    sql.bind(value.clone());
                    sql.push(" AS text)");
                } else {
                    sql.bind(value.clone());
                }
            }
            model::returning::<Model>(&mut sql);
            self.exec()
                .fetch_optional::<Model>(sql)
                .await?
                .ok_or_else(record_not_inserted)?
        } else {
            model::insert::<Model>(self.exec(), &active).await?
        };
        Ok(ApiKey::from(&inserted))
    }

    async fn get_api_key_by_id(&self, id: &str) -> AuthResult<Option<ApiKey>> {
        let mut sql = model::by_id::<Model>(self.exec(), id);
        model::limit_one(&mut sql);
        Ok(self
            .exec()
            .fetch_optional::<Model>(sql)
            .await?
            .map(|model| ApiKey::from(&model)))
    }

    async fn get_api_key_by_hash(&self, hash: &str) -> AuthResult<Option<ApiKey>> {
        let mut sql = model::select_model::<Model>(self.exec());
        sql.push(" WHERE ");
        sql.compare(Model::TABLE, "key", " = ", hash);
        model::limit_one(&mut sql);
        Ok(self
            .exec()
            .fetch_optional::<Model>(sql)
            .await?
            .map(|model| ApiKey::from(&model)))
    }

    async fn list_api_keys_by_reference(&self, reference_id: &str) -> AuthResult<Vec<ApiKey>> {
        // Explicit ASC order matches TS insertion order on every backend.
        let mut sql = model::select_model::<Model>(self.exec());
        sql.push(" WHERE ");
        sql.compare(Model::TABLE, "referenceId", " = ", reference_id);
        sql.push(" ORDER BY ");
        sql.column(Model::TABLE, "createdAt");
        sql.push(" ASC");
        Ok(self
            .exec()
            .fetch_all::<Model>(sql)
            .await?
            .iter()
            .map(ApiKey::from)
            .collect())
    }

    async fn list_api_keys_page(
        &self,
        reference_id: &str,
        sort_by: Option<&str>,
        descending: bool,
        limit: alibi_core::config::FindManyLimit,
    ) -> AuthResult<Option<Vec<ApiKey>>> {
        let mut sql = model::select_model::<Model>(self.exec());
        sql.push(" WHERE ");
        sql.compare(Model::TABLE, "referenceId", " = ", reference_id);
        if let Some(column) = sort_by {
            sql.push(" ORDER BY ");
            sql.ident(column);
            sql.push(if descending { " DESC" } else { " ASC" });
        }
        super::bind_limit(&mut sql, limit);
        let rows = self.exec().fetch_all::<Model>(sql).await?;
        Ok(Some(rows.iter().map(ApiKey::from).collect()))
    }

    async fn update_api_key(&self, id: &str, update: UpdateApiKey) -> AuthResult<ApiKey> {
        let mut sql = model::by_id::<Model>(self.exec(), id);
        model::limit_one(&mut sql);
        let Some(model) = self.exec().fetch_optional::<Model>(sql).await? else {
            return Err(AuthError::not_found("API Key not found"));
        };

        let active = apply_update_fields(model.into_active(), update)?;
        model::update::<Model>(self.exec(), &active)
            .await?
            .map(|model| ApiKey::from(&model))
            .ok_or_else(record_not_updated)
    }

    async fn consume_api_key_usage(
        &self,
        id: &str,
        global_rate_limit_enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        #[cfg(feature = "d1")]
        if let crate::SqlxPool::D1(pool) = self.pool() {
            return self
                .consume_d1_usage(pool, id, global_rate_limit_enabled)
                .await;
        }

        // SQLite must acquire its write reservation before reading usage counters.
        let transaction = self.begin(true).await?;
        let exec = Exec::tx(&transaction);
        let result = async {
            let mut select = model::by_id::<Model>(exec, id);
            model::limit_one(&mut select);
            lock_exclusive(&mut select);
            let Some(model) = exec.fetch_optional::<Model>(select).await? else {
                return Err(AuthError::not_found("API Key not found"));
            };
            match usage_decision(&model, global_rate_limit_enabled, Utc::now()) {
                UsageDecision::ReadOnly(result) => Ok(result),
                UsageDecision::Write(patch, retry_after) => {
                    let updated_at = model.updated_at;
                    let mut active = apply_update_fields(model.into_active(), patch)?;
                    if retry_after.is_some() {
                        active.set("updatedAt", updated_at);
                    }
                    let updated = model::update::<Model>(exec, &active)
                        .await?
                        .ok_or_else(record_not_updated)?;
                    Ok(usage_result(&updated, retry_after))
                }
            }
        }
        .await;
        if result.is_ok() {
            transaction.commit().await?;
        } else {
            transaction.rollback().await?;
        }
        result
    }

    async fn repair_api_key_metadata(
        &self,
        id: &str,
        encoded: &str,
        normalized: &str,
    ) -> AuthResult<()> {
        let exec = self.exec();
        let mut sql = crate::sql::Sql::with(exec.engine(), "UPDATE ");
        sql.ident(Model::TABLE);
        sql.push(" SET ");
        sql.assign("metadata", normalized);
        sql.push(" WHERE ");
        sql.compare(Model::TABLE, "id", " = ", id);
        sql.push(" AND ");
        sql.compare(Model::TABLE, "metadata", " = ", encoded);
        _ = exec.execute(sql).await?;
        Ok(())
    }

    async fn delete_api_key(&self, id: &str) -> AuthResult<()> {
        self.exec()
            .execute(model::delete_by_id::<Model>(self.exec(), id))
            .await
            .map(|_| ())
    }

    async fn delete_expired_api_keys(&self) -> AuthResult<usize> {
        let mut sql = Sql::with(self.exec().engine(), "DELETE FROM ");
        sql.ident(Model::TABLE);
        sql.push(" WHERE ");
        sql.column(Model::TABLE, "expiresAt");
        sql.push(" IS NOT NULL AND ");
        sql.compare(Model::TABLE, "expiresAt", " < ", Utc::now());
        let deleted = self.exec().execute(sql).await?;
        usize::try_from(deleted)
            .map_err(|_error| AuthError::internal("Affected row count exceeds usize"))
    }
}

#[cfg(feature = "d1")]
impl<S: AuthSchema> SqlxStore<S> {
    async fn consume_d1_usage(
        &self,
        pool: &crate::d1::D1Pool,
        id: &str,
        global_rate_limit_enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        const PREIMAGE: &[&str] = &[
            "remaining",
            "refillInterval",
            "refillAmount",
            "lastRefillAt",
            "createdAt",
            "rateLimitEnabled",
            "rateLimitTimeWindow",
            "rateLimitMax",
            "lastRequest",
            "requestCount",
        ];

        let exec = self.exec();
        loop {
            let mut select = model::by_id::<Model>(exec, id);
            model::limit_one(&mut select);
            let (sql, args) = select.into_parts();
            let Some(row) = pool
                .query(exec.qualify(sql)?, args)
                .await?
                .results
                .into_iter()
                .next()
            else {
                return Err(AuthError::not_found("API Key not found"));
            };

            // Use the physical preimage so old ISO date spellings and NULLs match exactly.
            let guards = PREIMAGE
                .iter()
                .map(|column| {
                    let value = row.get(*column).cloned().ok_or_else(|| {
                        AuthError::internal(format!("D1 API key row omitted {column}"))
                    })?;
                    Ok((*column, crate::d1::row_value(value)?))
                })
                .collect::<AuthResult<Vec<_>>>()?;
            let model = pool
                .decode::<Model>([row])
                .await?
                .pop()
                .ok_or_else(record_not_updated)?;
            let (patch, retry_after) =
                match usage_decision(&model, global_rate_limit_enabled, Utc::now()) {
                    UsageDecision::ReadOnly(result) => return Ok(result),
                    UsageDecision::Write(patch, retry_after) => (patch, retry_after),
                };
            let mut active = apply_update_fields(model.into_active(), patch)?;
            if retry_after.is_some() {
                _ = active.take("updatedAt");
            }
            let mut update = model::update_statement::<Model>(exec, &active);
            update.push(" WHERE ");
            update.compare(Model::TABLE, "id", " = ", id);
            for (column, value) in guards {
                update.push(" AND ");
                update.compare(Model::TABLE, column, " IS ", value);
            }
            model::returning::<Model>(&mut update);
            if let Some(updated) = exec.fetch_optional::<Model>(update).await? {
                return Ok(usage_result(&updated, retry_after));
            }
        }
    }
}

enum UsageDecision {
    ReadOnly(ConsumeApiKeyResult),
    Write(UpdateApiKey, Option<f64>),
}

fn usage_result(model: &Model, retry_after: Option<f64>) -> ConsumeApiKeyResult {
    match retry_after {
        Some(try_again_in) => ConsumeApiKeyResult::RateLimited { try_again_in },
        None => ConsumeApiKeyResult::Allowed(Box::new(ApiKey::from(model))),
    }
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "JavaScript-compatible numbers deliberately retain IEEE754 rounding"
)]
fn usage_decision(
    model: &Model,
    global_rate_limit_enabled: bool,
    now: chrono::DateTime<Utc>,
) -> UsageDecision {
    let mut update = UpdateApiKey::default();
    if let Some(remaining) = model.remaining.map(|value| value.0) {
        if let (Some(interval), Some(amount)) = (
            model.refill_interval.map(|value| value.0),
            model.refill_amount.map(|value| value.0),
        ) && interval != 0.0
            && amount != 0.0
            && (now.timestamp_millis()
                - model
                    .last_refill_at
                    .unwrap_or(model.created_at)
                    .timestamp_millis()) as f64
                > interval
        {
            update.remaining = Some(amount - 1.0);
            update.last_refill_at = Some(Some(now.to_rfc3339()));
        } else if remaining > 0.0 {
            update.remaining = Some(remaining - 1.0);
        } else {
            return UsageDecision::ReadOnly(ConsumeApiKeyResult::UsageExhausted);
        }
    }

    if global_rate_limit_enabled && model.rate_limit_enabled.unwrap_or(false) {
        if let (Some(window), Some(max)) = (
            model.rate_limit_time_window.map(|value| value.0),
            model.rate_limit_max.map(|value| value.0),
        ) {
            let elapsed = model
                .last_request
                .map(|last| (now.timestamp_millis() - last.timestamp_millis()) as f64);
            let count = model.request_count.map_or(0.0, |value| value.0);
            if let Some(elapsed) = elapsed
                && elapsed <= window
                && count >= max
            {
                // A rate-limited request still consumes quota and preserves the window.
                let try_again_in = (window - elapsed).ceil();
                return if update.remaining.is_some() {
                    UsageDecision::Write(update, Some(try_again_in))
                } else {
                    UsageDecision::ReadOnly(ConsumeApiKeyResult::RateLimited { try_again_in })
                };
            }
            update.request_count = Some(if elapsed.is_none_or(|elapsed| elapsed > window) {
                1.0
            } else {
                count + 1.0
            });
            update.last_request = Some(Some(now.to_rfc3339()));
        }
    } else {
        update.last_request = Some(Some(now.to_rfc3339()));
    }
    UsageDecision::Write(update, None)
}

/// Apply `UpdateApiKey` fields to an API key row.
fn apply_update_fields(mut active: ActiveRow, update: UpdateApiKey) -> AuthResult<ActiveRow> {
    if let Some(name) = update.name {
        active.set("name", Some(name));
    }
    if let Some(enabled) = update.enabled {
        active.set("enabled", enabled);
    }
    if let Some(remaining) = update.remaining {
        active.set("remaining", Some(remaining));
    }
    if let Some(rate_limit_enabled) = update.rate_limit_enabled {
        active.set("rateLimitEnabled", rate_limit_enabled);
    }
    if let Some(rate_limit_time_window) = update.rate_limit_time_window {
        active.set("rateLimitTimeWindow", Some(rate_limit_time_window));
    }
    if let Some(rate_limit_max) = update.rate_limit_max {
        active.set("rateLimitMax", Some(rate_limit_max));
    }
    if let Some(refill_interval) = update.refill_interval {
        active.set("refillInterval", Some(refill_interval));
    }
    if let Some(refill_amount) = update.refill_amount {
        active.set("refillAmount", Some(refill_amount));
    }
    if let Some(permissions) = update.permissions {
        active.set("permissions", Some(permissions));
    }
    if let Some(metadata) = update.metadata {
        active.set("metadata", Some(metadata));
    }
    if let Some(expires_at) = update.expires_at {
        active.set(
            "expiresAt",
            parse_optional_rfc3339(expires_at.as_deref(), "expiresAt")?,
        );
    }
    if let Some(last_request) = update.last_request {
        active.set(
            "lastRequest",
            parse_optional_rfc3339(last_request.as_deref(), "lastRequest")?,
        );
    }
    if let Some(request_count) = update.request_count {
        active.set("requestCount", Some(request_count));
    }
    if let Some(last_refill_at) = update.last_refill_at {
        active.set(
            "lastRefillAt",
            parse_optional_rfc3339(last_refill_at.as_deref(), "lastRefillAt")?,
        );
    }
    active.set("updatedAt", Utc::now());
    Ok(active)
}

use super::{
    MssqlStore, filter, first, relation,
    values::{
        Bindings, Value, id, iso, optional_boolean, optional_integer, optional_text,
        optional_timestamp, required, timestamp,
    },
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlOrder, MssqlRelation, Row, ToSql,
};
use alibi_core::{
    ApiKey, AuthError, AuthResult, CreateApiKey, UpdateApiKey,
    config::FindManyLimit,
    store::{ApiKeyStore, ConsumeApiKeyResult, adapter::parse_optional_rfc3339},
};
use alibi_schema_registry::{MSSQL_API_KEY_SCHEMA, MSSQL_API_KEY_SERIAL_SCHEMA};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

const MODEL: MssqlRelation<'_> = relation("apikey");

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "The database adapter returns JavaScript numeric fields"
)]
fn number(row: &Row, field: &str) -> AuthResult<Option<f64>> {
    Ok(optional_integer(row, field)?.map(|value| value as f64))
}

fn decode(row: Row) -> AuthResult<ApiKey> {
    let optional_date = |field| optional_timestamp(&row, field).map(|value| value.map(iso));
    let metadata = optional_text(&row, "metadata")?.filter(|value| value != "null");
    Ok(ApiKey {
        id: id(&row, "id")?,
        key_hash: required::<&str>(&row, "key")?.to_owned(),
        reference_id: required::<&str>(&row, "referenceId")?.to_owned(),
        config_id: required::<&str>(&row, "configId")?.to_owned(),
        name: optional_text(&row, "name")?,
        start: optional_text(&row, "start")?.map(Into::into),
        prefix: optional_text(&row, "prefix")?,
        refill_interval: number(&row, "refillInterval")?,
        refill_amount: number(&row, "refillAmount")?,
        last_refill_at: optional_date("lastRefillAt")?,
        enabled: optional_boolean(&row, "enabled")?.unwrap_or_default(),
        rate_limit_enabled: optional_boolean(&row, "rateLimitEnabled")?.unwrap_or_default(),
        rate_limit_time_window: number(&row, "rateLimitTimeWindow")?,
        rate_limit_max: number(&row, "rateLimitMax")?,
        request_count: number(&row, "requestCount")?,
        remaining: number(&row, "remaining")?,
        last_request: optional_date("lastRequest")?,
        expires_at: optional_date("expiresAt")?,
        created_at: iso(timestamp(&row, "createdAt")?),
        updated_at: iso(timestamp(&row, "updatedAt")?),
        permissions: optional_text(&row, "permissions")?,
        metadata,
    })
}

fn missing_key() -> AuthError {
    AuthError::not_found("API Key not found")
}

const fn invalid_key() -> AuthError {
    AuthError::Upstream {
        status: 401,
        code: "INVALID_API_KEY",
        message: "Invalid API key.",
    }
}

fn stored_date(value: &str) -> AuthResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| AuthError::internal(format!("Invalid stored API key date: {error}")))
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "Use JavaScript millisecond differences"
)]
fn elapsed_millis(now: DateTime<Utc>, from: DateTime<Utc>) -> f64 {
    (now.timestamp_millis() - from.timestamp_millis()) as f64
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    reason = "The signed Date value is range checked and time-clipped"
)]
fn window_start(now: DateTime<Utc>, window: f64) -> AuthResult<String> {
    let millis = (now.timestamp_millis() as f64 - window).trunc();
    if !millis.is_finite() || millis.abs() > 8_640_000_000_000_000.0 {
        return Err(AuthError::internal(
            "Invalid API key rate-limit window date",
        ));
    }
    DateTime::from_timestamp_millis(millis as i64)
        .map(iso)
        .ok_or_else(|| AuthError::internal("Unsupported API key rate-limit window date"))
}

async fn read(
    connection: &mut MssqlConnection,
    field: &str,
    value: &str,
) -> AuthResult<Option<ApiKey>> {
    first(MODEL, connection, &[(field, Compare::Equal(&value))])
        .await?
        .map(decode)
        .transpose()
}

async fn claim_quota(
    connection: &mut MssqlConnection,
    observed: &ApiKey,
) -> AuthResult<Option<ApiKey>> {
    let now = Utc::now();
    if let (Some(interval), Some(amount)) = (observed.refill_interval, observed.refill_amount)
        && interval != 0.0
        && amount != 0.0
        && elapsed_millis(
            now,
            stored_date(
                observed
                    .last_refill_at
                    .as_deref()
                    .unwrap_or(&observed.created_at),
            )?,
        ) > interval
    {
        let old = observed
            .last_refill_at
            .as_deref()
            .map(stored_date)
            .transpose()?
            .map(iso);
        let last = old
            .as_ref()
            .map_or(Compare::IsNull, |value| Compare::Equal(value));
        let key = [("id", Compare::Equal(&observed.id)), ("lastRefillAt", last)];
        let remaining = Value::number(amount - 1.0)?;
        let now = iso(now);
        if let Some(refilled) = MODEL
            .increment_one(
                connection,
                filter(&key),
                &[("remaining", &remaining), ("lastRefillAt", &now)],
                &[],
            )
            .await?
        {
            return decode(refilled).map(Some);
        }
    }
    let key = [
        ("id", Compare::Equal(&observed.id)),
        ("remaining", Compare::Greater(&0_i32)),
    ];
    MODEL
        .increment_one(connection, filter(&key), &[], &[("remaining", &-1_i32)])
        .await?
        .map(decode)
        .transpose()
}

enum RateClaim {
    Written,
    Retry,
    Denied(f64),
}

async fn claim_rate(
    connection: &mut MssqlConnection,
    row: &ApiKey,
    enabled: bool,
) -> AuthResult<RateClaim> {
    let now = Utc::now();
    let wire_now = iso(now);
    let id = ("id", Compare::Equal(&row.id));
    if !enabled || !row.rate_limit_enabled {
        _ = MODEL
            .update(connection, filter(&[id]), &[("lastRequest", &wire_now)])
            .await?;
        return Ok(RateClaim::Written);
    }
    let (Some(window), Some(maximum)) = (row.rate_limit_time_window, row.rate_limit_max) else {
        return Ok(RateClaim::Written);
    };
    let mut scoped = vec![id];
    let mut set: Vec<(&str, &dyn ToSql)> = vec![("lastRequest", &wire_now)];
    let since;
    let maximum_param;
    let mut increment: &[(&str, &dyn ToSql)] = &[];
    match row.last_request.as_deref() {
        Some(last) => {
            let elapsed = elapsed_millis(now, stored_date(last)?);
            if elapsed <= window && row.request_count.unwrap_or(0.0) >= maximum {
                return Ok(RateClaim::Denied((window - elapsed).ceil()));
            }
            since = window_start(now, window)?;
            if elapsed > window {
                scoped.push(("lastRequest", Compare::LessOrEqual(&since)));
                set.push(("requestCount", &1_i32));
            } else {
                maximum_param = Value::number(maximum)?;
                scoped.push(("lastRequest", Compare::Greater(&since)));
                scoped.push(("requestCount", Compare::Less(&maximum_param)));
                increment = &[("requestCount", &1_i32)];
            }
        }
        None => {
            scoped.push(("lastRequest", Compare::IsNull));
            set.push(("requestCount", &1_i32));
        }
    }
    Ok(
        if MODEL
            .increment_one(connection, filter(&scoped), &set, increment)
            .await?
            .is_some()
        {
            RateClaim::Written
        } else {
            RateClaim::Retry
        },
    )
}

async fn consume(
    connection: &mut MssqlConnection,
    observed: &ApiKey,
    enabled: bool,
) -> AuthResult<ConsumeApiKeyResult> {
    let mut current = if observed.remaining.is_some() {
        let Some(row) = claim_quota(connection, observed).await? else {
            return Ok(ConsumeApiKeyResult::UsageExhausted);
        };
        row
    } else {
        observed.clone()
    };
    loop {
        match claim_rate(connection, &current, enabled).await? {
            RateClaim::Written => break,
            RateClaim::Denied(try_again_in) => {
                return Ok(ConsumeApiKeyResult::RateLimited { try_again_in });
            }
            RateClaim::Retry => {
                current = read(connection, "id", &observed.id)
                    .await?
                    .ok_or_else(invalid_key)?
            }
        }
    }
    let key = [("id", Compare::Equal(&observed.id))];
    let updated = iso(Utc::now());
    let row = MODEL
        .update(connection, filter(&key), &[("updatedAt", &updated)])
        .await?
        .ok_or_else(invalid_key)?;
    Ok(ConsumeApiKeyResult::Allowed(Box::new(decode(row)?)))
}

fn api_keys(rows: Vec<Row>) -> AuthResult<Vec<ApiKey>> {
    rows.into_iter().map(decode).collect()
}

impl MssqlStore {
    /// Install the default Better Auth API-key table on SQL Server.
    pub async fn migrate_api_key(&self) -> AuthResult<()> {
        let artifact = if self.config.advanced.database.serial_ids() {
            MSSQL_API_KEY_SERIAL_SCHEMA
        } else {
            MSSQL_API_KEY_SCHEMA
        };
        self.database.apply_schema_asset(artifact).await
    }
}

#[async_trait]
impl ApiKeyStore for MssqlStore {
    async fn create_api_key(&self, input: CreateApiKey) -> AuthResult<ApiKey> {
        let mut row = Bindings::default();
        self.bind_id(&mut row, "apikey", None)?;
        let start = input
            .start
            .map(|value| String::from_utf16_lossy(value.as_utf16()));
        for (field, value) in [
            ("name", input.name),
            ("prefix", input.prefix),
            ("start", start),
            ("key", Some(input.key_hash)),
            ("referenceId", Some(input.reference_id)),
            ("configId", Some(input.config_id)),
            ("permissions", input.permissions),
            ("metadata", input.metadata),
        ] {
            row.text(field, value);
        }
        for (field, value) in [
            ("remaining", input.remaining),
            ("requestCount", Some(0.0)),
            ("rateLimitTimeWindow", input.rate_limit_time_window),
            ("rateLimitMax", input.rate_limit_max),
            ("refillInterval", input.refill_interval),
            ("refillAmount", input.refill_amount),
        ] {
            row.push(
                field,
                value
                    .map(Value::number)
                    .transpose()?
                    .unwrap_or(Value::Text(None)),
            );
        }
        row.boolean("enabled", input.enabled);
        row.boolean("rateLimitEnabled", input.rate_limit_enabled);
        let expiry = parse_optional_rfc3339(input.expires_at.as_deref(), "expiresAt")?;
        row.text("expiresAt", expiry.map(iso));
        let now = Utc::now();
        row.date("createdAt", now);
        row.date("updatedAt", now);
        decode(
            MODEL
                .insert(&mut self.database.connect().await?, &row.parameters())
                .await?,
        )
    }

    async fn get_api_key_by_id(&self, id: &str) -> AuthResult<Option<ApiKey>> {
        read(&mut self.database.connect().await?, "id", id).await
    }

    async fn get_api_key_by_hash(&self, key: &str) -> AuthResult<Option<ApiKey>> {
        read(&mut self.database.connect().await?, "key", key).await
    }

    async fn list_api_keys_by_reference(&self, reference: &str) -> AuthResult<Vec<ApiKey>> {
        let scope = [("referenceId", Compare::Equal(&reference))];
        let order = Some(MssqlOrder {
            column: "createdAt",
            descending: false,
        });
        api_keys(
            MODEL
                .find_many(
                    &mut self.database.connect().await?,
                    &[],
                    filter(&scope),
                    order,
                    None,
                    None,
                )
                .await?,
        )
    }

    async fn list_api_keys_page(
        &self,
        reference: &str,
        sort: Option<&str>,
        descending: bool,
        limit: FindManyLimit,
    ) -> AuthResult<Option<Vec<ApiKey>>> {
        let filter = [("referenceId", Compare::Equal(&reference))];
        let mut connection = self.database.connect().await?;
        let order = sort.map(|column| MssqlOrder { column, descending });
        let rows = match limit {
            FindManyLimit::Integer(limit) => {
                MODEL
                    .find_many(
                        &mut connection,
                        &[],
                        super::filter(&filter),
                        order,
                        Some(i64::try_from(limit).unwrap_or(i64::MAX)),
                        None,
                    )
                    .await?
            }
            FindManyLimit::Number(limit) => {
                MODEL
                    .find_many_source(
                        &mut connection,
                        &[],
                        super::filter(&filter),
                        order,
                        Some(limit),
                        None,
                    )
                    .await?
            }
        };
        api_keys(rows).map(Some)
    }

    async fn update_api_key(&self, id: &str, data: UpdateApiKey) -> AuthResult<ApiKey> {
        let mut patch = Bindings::default();
        for (field, value) in [
            ("name", data.name),
            ("permissions", data.permissions),
            ("metadata", data.metadata),
        ] {
            if let Some(value) = value {
                patch.text(field, Some(value));
            }
        }
        for (field, value) in [
            ("remaining", data.remaining),
            ("requestCount", data.request_count),
            ("rateLimitTimeWindow", data.rate_limit_time_window),
            ("rateLimitMax", data.rate_limit_max),
            ("refillInterval", data.refill_interval),
            ("refillAmount", data.refill_amount),
        ] {
            if let Some(value) = value {
                patch.push(field, Value::number(value)?);
            }
        }
        for (field, value) in [
            ("enabled", data.enabled),
            ("rateLimitEnabled", data.rate_limit_enabled),
        ] {
            if let Some(value) = value {
                patch.boolean(field, value);
            }
        }
        for (field, value) in [
            ("expiresAt", data.expires_at),
            ("lastRequest", data.last_request),
            ("lastRefillAt", data.last_refill_at),
        ] {
            if let Some(value) = value {
                patch.text(
                    field,
                    parse_optional_rfc3339(value.as_deref(), field)?.map(iso),
                );
            }
        }
        patch.date("updatedAt", Utc::now());
        let scope = [("id", Compare::Equal(&id))];
        MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &patch.parameters(),
            )
            .await?
            .map(decode)
            .transpose()?
            .ok_or_else(missing_key)
    }

    async fn repair_api_key_metadata(
        &self,
        id: &str,
        encoded: &str,
        normalized: &str,
    ) -> AuthResult<()> {
        _ = self.database.connect().await?.execute(
            "UPDATE [apikey] SET [metadata] = @P1 WHERE [id] = @P2 AND CONVERT(varbinary(max), [metadata]) = CONVERT(varbinary(max), CONVERT(varchar(max), @P3))",
            &[&normalized, &id, &encoded],
        ).await.map_err(crate::mssql::query_error)?;
        Ok(())
    }

    async fn delete_api_key(&self, id: &str) -> AuthResult<()> {
        _ = MODEL
            .delete_many(
                &mut self.database.connect().await?,
                filter(&[("id", Compare::Equal(&id))]),
            )
            .await?;
        Ok(())
    }

    async fn delete_expired_api_keys(&self) -> AuthResult<usize> {
        let now = iso(Utc::now());
        let scope = [("expiresAt", Compare::Less(&now))];
        let total = MODEL
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        usize::try_from(total).map_err(|_| AuthError::internal("Affected row count exceeds usize"))
    }

    async fn consume_api_key_usage(
        &self,
        id: &str,
        enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        self.database
            .transaction(async |connection| {
                let scoped = [("id", Compare::Equal(&id))];
                let key = MODEL
                    .first_for_update(connection, filter(&scoped))
                    .await?
                    .map(decode)
                    .transpose()?
                    .ok_or_else(missing_key)?;
                consume(connection, &key, enabled).await
            })
            .await
    }

    async fn consume_api_key_usage_from_snapshot(
        &self,
        observed: &ApiKey,
        enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        // With no encompassing transaction, successful quota writes survive a later rate or touch failure.
        consume(&mut self.database.connect().await?, observed, enabled).await
    }
}

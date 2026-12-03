use super::{
    MssqlStore, filter, first, relation,
    values::{
        Bindings, Value, id, iso, optional_boolean, optional_integer, optional_text,
        optional_timestamp, required, timestamp,
    },
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlOrder, MssqlRelation, Row, ToSql,
    migrations::{
        create_table_statement,
        mapping::{MigrationTable, ensure_column_index, valid_identifier},
        quote_identifier, schema_asset_statements,
    },
    query_error,
};
use alibi_core::{
    ApiKey, AuthError, AuthResult, CreateApiKey, UpdateApiKey,
    config::{ApiKeyDatabaseConfig, FindManyLimit},
    store::{ApiKeyStore, ConsumeApiKeyResult, adapter::parse_optional_rfc3339},
};
use alibi_schema_registry::{MSSQL_API_KEY_SCHEMA, MSSQL_API_KEY_SERIAL_SCHEMA};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

const TABLE: &str = "apikey";

#[derive(Clone, Copy)]
struct ApiKeyLayout<'a>(Option<&'a ApiKeyDatabaseConfig>);

impl<'a> ApiKeyLayout<'a> {
    fn column(self, field: &'a str) -> &'a str {
        self.0.map_or(field, |mapping| mapping.column(field))
    }

    fn relation(self) -> MssqlRelation<'a> {
        relation(self.0.map_or(TABLE, |mapping| mapping.table_name.as_str()))
    }

    fn validate(self) -> AuthResult<()> {
        if let Some(mapping) = self.0 {
            mapping.validate()?;
            if !valid_identifier(&mapping.table_name)
                || mapping.table_name.starts_with('#')
                || mapping.columns.values().any(|name| !valid_identifier(name))
            {
                return Err(AuthError::config(
                    "Invalid SQL Server API key storage mapping",
                ));
            }
        }
        Ok(())
    }
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "The database adapter returns JavaScript numeric fields"
)]
fn number(row: &Row, field: &str) -> AuthResult<Option<f64>> {
    Ok(optional_integer(row, field)?.map(|value| value as f64))
}

fn decode(layout: ApiKeyLayout<'_>, row: Row) -> AuthResult<ApiKey> {
    let text = |field| optional_text(&row, layout.column(field));
    let numeric = |field| number(&row, layout.column(field));
    let flag = |field| optional_boolean(&row, layout.column(field)).map(Option::unwrap_or_default);
    let optional_date =
        |field| optional_timestamp(&row, layout.column(field)).map(|value| value.map(iso));
    let metadata = text("metadata")?.filter(|value| value != "null");
    Ok(ApiKey {
        id: id(&row, "id")?,
        key_hash: required::<&str>(&row, layout.column("key"))?.to_owned(),
        reference_id: required::<&str>(&row, layout.column("referenceId"))?.to_owned(),
        config_id: required::<&str>(&row, layout.column("configId"))?.to_owned(),
        name: text("name")?,
        start: text("start")?.map(Into::into),
        prefix: text("prefix")?,
        refill_interval: numeric("refillInterval")?,
        refill_amount: numeric("refillAmount")?,
        last_refill_at: optional_date("lastRefillAt")?,
        enabled: flag("enabled")?,
        rate_limit_enabled: flag("rateLimitEnabled")?,
        rate_limit_time_window: numeric("rateLimitTimeWindow")?,
        rate_limit_max: numeric("rateLimitMax")?,
        request_count: numeric("requestCount")?,
        remaining: numeric("remaining")?,
        last_request: optional_date("lastRequest")?,
        expires_at: optional_date("expiresAt")?,
        created_at: iso(timestamp(&row, layout.column("createdAt"))?),
        updated_at: iso(timestamp(&row, layout.column("updatedAt"))?),
        permissions: text("permissions")?,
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
    layout: ApiKeyLayout<'_>,
    connection: &mut MssqlConnection,
    field: &str,
    value: &str,
) -> AuthResult<Option<ApiKey>> {
    first(
        layout.relation(),
        connection,
        &[(layout.column(field), Compare::Equal(&value))],
    )
    .await?
    .map(|row| decode(layout, row))
    .transpose()
}

async fn claim_quota(
    layout: ApiKeyLayout<'_>,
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
        let key = [
            ("id", Compare::Equal(&observed.id)),
            (layout.column("lastRefillAt"), last),
        ];
        let remaining = Value::number(amount - 1.0)?;
        let now = iso(now);
        if let Some(refilled) = layout
            .relation()
            .increment_one(
                connection,
                filter(&key),
                &[
                    (layout.column("remaining"), &remaining),
                    (layout.column("lastRefillAt"), &now),
                ],
                &[],
            )
            .await?
        {
            return decode(layout, refilled).map(Some);
        }
    }
    let key = [
        ("id", Compare::Equal(&observed.id)),
        (layout.column("remaining"), Compare::Greater(&0_i32)),
    ];
    layout
        .relation()
        .increment_one(
            connection,
            filter(&key),
            &[],
            &[(layout.column("remaining"), &-1_i32)],
        )
        .await?
        .map(|row| decode(layout, row))
        .transpose()
}

enum RateClaim {
    Written,
    Retry,
    Denied(f64),
}

async fn claim_rate(
    layout: ApiKeyLayout<'_>,
    connection: &mut MssqlConnection,
    row: &ApiKey,
    enabled: bool,
) -> AuthResult<RateClaim> {
    let now = Utc::now();
    let wire_now = iso(now);
    let id = ("id", Compare::Equal(&row.id));
    let last_request = layout.column("lastRequest");
    if !enabled || !row.rate_limit_enabled {
        _ = layout
            .relation()
            .update(connection, filter(&[id]), &[(last_request, &wire_now)])
            .await?;
        return Ok(RateClaim::Written);
    }
    let (Some(window), Some(maximum)) = (row.rate_limit_time_window, row.rate_limit_max) else {
        return Ok(RateClaim::Written);
    };
    let request_count = layout.column("requestCount");
    let increments: [(&str, &dyn ToSql); 1] = [(request_count, &1_i32)];
    let mut scoped = vec![id];
    let mut set: Vec<(&str, &dyn ToSql)> = vec![(last_request, &wire_now)];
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
                scoped.push((last_request, Compare::LessOrEqual(&since)));
                set.push((request_count, &1_i32));
            } else {
                maximum_param = Value::number(maximum)?;
                scoped.push((last_request, Compare::Greater(&since)));
                scoped.push((request_count, Compare::Less(&maximum_param)));
                increment = &increments;
            }
        }
        None => {
            scoped.push((last_request, Compare::IsNull));
            set.push((request_count, &1_i32));
        }
    }
    Ok(
        if layout
            .relation()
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
    layout: ApiKeyLayout<'_>,
    connection: &mut MssqlConnection,
    observed: &ApiKey,
    enabled: bool,
) -> AuthResult<ConsumeApiKeyResult> {
    let mut current = if observed.remaining.is_some() {
        let Some(row) = claim_quota(layout, connection, observed).await? else {
            return Ok(ConsumeApiKeyResult::UsageExhausted);
        };
        row
    } else {
        observed.clone()
    };
    loop {
        match claim_rate(layout, connection, &current, enabled).await? {
            RateClaim::Written => break,
            RateClaim::Denied(try_again_in) => {
                return Ok(ConsumeApiKeyResult::RateLimited { try_again_in });
            }
            RateClaim::Retry => {
                current = read(layout, connection, "id", &observed.id)
                    .await?
                    .ok_or_else(invalid_key)?
            }
        }
    }
    let key = [("id", Compare::Equal(&observed.id))];
    let updated = iso(Utc::now());
    let row = layout
        .relation()
        .update(
            connection,
            filter(&key),
            &[(layout.column("updatedAt"), &updated)],
        )
        .await?
        .ok_or_else(invalid_key)?;
    Ok(ConsumeApiKeyResult::Allowed(Box::new(decode(layout, row)?)))
}

fn api_keys(layout: ApiKeyLayout<'_>, rows: Vec<Row>) -> AuthResult<Vec<ApiKey>> {
    rows.into_iter().map(|row| decode(layout, row)).collect()
}

impl MssqlStore {
    fn api_key_layout(&self) -> AuthResult<ApiKeyLayout<'_>> {
        let layout = ApiKeyLayout(self.config.advanced.database.api_key.as_ref());
        layout.validate()?;
        Ok(layout)
    }

    /// Install the configured Better Auth API-key table and its indexes on SQL Server.
    pub async fn migrate_api_key(&self) -> AuthResult<()> {
        let layout = self.api_key_layout()?;
        let artifact = if self.config.advanced.database.serial_ids() {
            MSSQL_API_KEY_SERIAL_SCHEMA
        } else {
            MSSQL_API_KEY_SCHEMA
        };
        let Some(mapping) = layout.0 else {
            return self.database.apply_schema_asset(artifact).await;
        };
        let table = mapping.table_name.as_str();
        let definition = schema_asset_statements(artifact)?
            .next()
            .and_then(|statement| statement.strip_prefix("create table \"apikey\" "))
            .ok_or_else(|| AuthError::internal("Missing SQL Server API key table definition"))?;
        let mut columns = String::new();
        let mut names = std::collections::HashSet::new();
        // The bundled table definition quotes only column names.
        for (index, part) in definition.split('"').enumerate() {
            if index % 2 == 0 {
                columns.push_str(part);
            } else {
                let column = layout.column(part);
                if !names.insert(column.to_lowercase()) {
                    return Err(AuthError::config(format!(
                        "Duplicate SQL Server API key column \"{column}\""
                    )));
                }
                columns.push_str(&quote_identifier(column));
            }
        }
        self.database
            .with_schema_migration(async |connection, schema| {
                let table = MigrationTable {
                    name: table.into(),
                    schema: schema.into(),
                };
                let sql = format!("CREATE TABLE {} {columns}", table.sql());
                _ = create_table_statement(&sql, schema, &table.name)
                    .execute(connection)
                    .await
                    .map_err(query_error)?;
                for field in ["configId", "referenceId", "key"] {
                    ensure_column_index(connection, &table, layout.column(field)).await?;
                }
                Ok(())
            })
            .await
    }
}

#[async_trait]
impl ApiKeyStore for MssqlStore {
    async fn create_api_key(&self, input: CreateApiKey) -> AuthResult<ApiKey> {
        let layout = self.api_key_layout()?;
        let mut row = Bindings::default();
        self.bind_id(&mut row, TABLE, None)?;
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
            row.text(layout.column(field), value);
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
                layout.column(field),
                value
                    .map(Value::number)
                    .transpose()?
                    .unwrap_or(Value::Text(None)),
            );
        }
        row.boolean(layout.column("enabled"), input.enabled);
        row.boolean(layout.column("rateLimitEnabled"), input.rate_limit_enabled);
        let expiry = parse_optional_rfc3339(input.expires_at.as_deref(), "expiresAt")?;
        row.text(layout.column("expiresAt"), expiry.map(iso));
        let now = Utc::now();
        row.date(layout.column("createdAt"), now);
        row.date(layout.column("updatedAt"), now);
        decode(
            layout,
            layout
                .relation()
                .insert(&mut self.database.connect().await?, &row.parameters())
                .await?,
        )
    }

    async fn get_api_key_by_id(&self, id: &str) -> AuthResult<Option<ApiKey>> {
        read(
            self.api_key_layout()?,
            &mut self.database.connect().await?,
            "id",
            id,
        )
        .await
    }

    async fn get_api_key_by_hash(&self, key: &str) -> AuthResult<Option<ApiKey>> {
        read(
            self.api_key_layout()?,
            &mut self.database.connect().await?,
            "key",
            key,
        )
        .await
    }

    async fn list_api_keys_by_reference(&self, reference: &str) -> AuthResult<Vec<ApiKey>> {
        let layout = self.api_key_layout()?;
        let scope = [(layout.column("referenceId"), Compare::Equal(&reference))];
        let order = Some(MssqlOrder {
            column: layout.column("createdAt"),
            descending: false,
        });
        api_keys(
            layout,
            layout
                .relation()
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
        let layout = self.api_key_layout()?;
        let filter = [(layout.column("referenceId"), Compare::Equal(&reference))];
        let mut connection = self.database.connect().await?;
        let order = sort.map(|column| MssqlOrder {
            column: layout.column(column),
            descending,
        });
        let rows = match limit {
            FindManyLimit::Integer(limit) => {
                layout
                    .relation()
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
                layout
                    .relation()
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
        api_keys(layout, rows).map(Some)
    }

    async fn update_api_key(&self, id: &str, data: UpdateApiKey) -> AuthResult<ApiKey> {
        let layout = self.api_key_layout()?;
        let mut patch = Bindings::default();
        for (field, value) in [
            ("name", data.name),
            ("permissions", data.permissions),
            ("metadata", data.metadata),
        ] {
            if let Some(value) = value {
                patch.text(layout.column(field), Some(value));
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
                patch.push(layout.column(field), Value::number(value)?);
            }
        }
        for (field, value) in [
            ("enabled", data.enabled),
            ("rateLimitEnabled", data.rate_limit_enabled),
        ] {
            if let Some(value) = value {
                patch.boolean(layout.column(field), value);
            }
        }
        for (field, value) in [
            ("expiresAt", data.expires_at),
            ("lastRequest", data.last_request),
            ("lastRefillAt", data.last_refill_at),
        ] {
            if let Some(value) = value {
                patch.text(
                    layout.column(field),
                    parse_optional_rfc3339(value.as_deref(), field)?.map(iso),
                );
            }
        }
        patch.date(layout.column("updatedAt"), Utc::now());
        let scope = [("id", Compare::Equal(&id))];
        layout
            .relation()
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &patch.parameters(),
            )
            .await?
            .map(|row| decode(layout, row))
            .transpose()?
            .ok_or_else(missing_key)
    }

    async fn repair_api_key_metadata(
        &self,
        id: &str,
        encoded: &str,
        normalized: &str,
    ) -> AuthResult<()> {
        let layout = self.api_key_layout()?;
        let table = quote_identifier(layout.relation().table);
        let column = quote_identifier(layout.column("metadata"));
        _ = self.database.connect().await?.execute(
            format!("UPDATE {table} SET {column} = @P1 WHERE [id] = @P2 AND CONVERT(varbinary(max), {column}) = CONVERT(varbinary(max), CONVERT(varchar(max), @P3))"),
            &[&normalized, &id, &encoded],
        ).await.map_err(query_error)?;
        Ok(())
    }

    async fn delete_api_key(&self, id: &str) -> AuthResult<()> {
        let layout = self.api_key_layout()?;
        _ = layout
            .relation()
            .delete_many(
                &mut self.database.connect().await?,
                filter(&[("id", Compare::Equal(&id))]),
            )
            .await?;
        Ok(())
    }

    async fn delete_expired_api_keys(&self) -> AuthResult<usize> {
        let now = iso(Utc::now());
        let layout = self.api_key_layout()?;
        let scope = [(layout.column("expiresAt"), Compare::Less(&now))];
        let total = layout
            .relation()
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        usize::try_from(total).map_err(|_| AuthError::internal("Affected row count exceeds usize"))
    }

    async fn consume_api_key_usage(
        &self,
        id: &str,
        enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        let layout = self.api_key_layout()?;
        self.database
            .transaction(async |connection| {
                let scoped = [("id", Compare::Equal(&id))];
                let key = layout
                    .relation()
                    .first_for_update(connection, filter(&scoped))
                    .await?
                    .map(|row| decode(layout, row))
                    .transpose()?
                    .ok_or_else(missing_key)?;
                consume(layout, connection, &key, enabled).await
            })
            .await
    }

    async fn consume_api_key_usage_from_snapshot(
        &self,
        observed: &ApiKey,
        enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        // With no encompassing transaction, successful quota writes survive a later rate or touch failure.
        consume(
            self.api_key_layout()?,
            &mut self.database.connect().await?,
            observed,
            enabled,
        )
        .await
    }
}

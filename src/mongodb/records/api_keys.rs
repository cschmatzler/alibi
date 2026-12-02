use super::{bson_date, compare, decode_record};
use crate::mongodb::{
    MongoAdapter, MongoOperations, MongoOperator, MongoPredicate, MongoQuery, MongoSort,
};
use ::mongodb::bson::{Bson, DateTime, Document, doc};
use alibi_core::config::FindManyLimit;
use alibi_core::store::{ApiKeyStore, ConsumeApiKeyResult};
use alibi_core::utils::datetime::{json_date_millis, parse_date_millis};
use alibi_core::{ApiKey, AuthError, AuthResult, CreateApiKey, UpdateApiKey};
use async_trait::async_trait;
use chrono::Utc;

const MODEL: &str = "apikey";
const DATE_FIELDS: &[&str] = &[
    "createdAt",
    "updatedAt",
    "expiresAt",
    "lastRefillAt",
    "lastRequest",
];

/// Store timestamps as BSON dates and retain the complete JavaScript date range.
fn decode(mut row: Document) -> AuthResult<ApiKey> {
    for field in DATE_FIELDS {
        if let Some(Bson::DateTime(value)) = row.get_mut(*field) {
            let date = json_date_millis(value.timestamp_millis());
            _ = row.insert(*field, date);
        }
    }
    if row.get_str("metadata").is_ok_and(|value| value == "null") {
        _ = row.insert("metadata", Bson::Null);
    }
    decode_record(row)
}

fn millis(value: &str) -> AuthResult<i64> {
    parse_date_millis(value).ok_or_else(|| AuthError::internal("Invalid stored API key date"))
}

fn optional_bson_date(value: Option<&str>) -> AuthResult<Bson> {
    Ok(value.map(millis).transpose()?.map_or(Bson::Null, |value| {
        Bson::DateTime(DateTime::from_millis(value))
    }))
}

fn invalid_key() -> AuthError {
    AuthError::Upstream {
        status: 401,
        code: "INVALID_API_KEY",
        message: "Invalid API key.",
    }
}

fn missing_key() -> AuthError {
    AuthError::not_found("API Key not found")
}

fn id_filter(id: &str) -> MongoPredicate {
    MongoPredicate::equal("id", id)
}

fn patch(update: UpdateApiKey) -> AuthResult<Document> {
    let mut row = doc! { "updatedAt": bson_date(Utc::now()) };
    for (field, value) in [
        ("name", update.name),
        ("metadata", update.metadata),
        ("permissions", update.permissions),
    ] {
        if let Some(value) = value {
            _ = row.insert(field, value);
        }
    }
    for (field, value) in [
        ("remaining", update.remaining),
        ("requestCount", update.request_count),
        ("rateLimitTimeWindow", update.rate_limit_time_window),
        ("rateLimitMax", update.rate_limit_max),
        ("refillInterval", update.refill_interval),
        ("refillAmount", update.refill_amount),
    ] {
        if let Some(value) = value {
            _ = row.insert(field, value);
        }
    }
    for (field, value) in [
        ("enabled", update.enabled),
        ("rateLimitEnabled", update.rate_limit_enabled),
    ] {
        if let Some(value) = value {
            _ = row.insert(field, value);
        }
    }
    for (field, value) in [
        ("expiresAt", update.expires_at),
        ("lastRequest", update.last_request),
        ("lastRefillAt", update.last_refill_at),
    ] {
        if let Some(value) = value {
            _ = row.insert(field, optional_bson_date(value.as_deref())?);
        }
    }
    Ok(row)
}

#[expect(
    clippy::cast_precision_loss,
    reason = "JavaScript dates use IEEE754 millisecond arithmetic"
)]
fn due_refill(key: &ApiKey, now: DateTime) -> AuthResult<Option<f64>> {
    let (Some(interval), Some(amount)) = (key.refill_interval, key.refill_amount) else {
        return Ok(None);
    };
    if interval == 0.0 || amount == 0.0 || amount.is_nan() || interval.is_nan() {
        return Ok(None);
    }
    let previous = millis(key.last_refill_at.as_deref().unwrap_or(&key.created_at))?;
    Ok(((now.timestamp_millis() - previous) as f64 > interval).then_some(amount))
}

enum RateAction {
    Skip,
    Touch,
    Start,
    Reset(DateTime),
    Increment { since: DateTime, max: f64 },
    Deny(f64),
}

#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "Match the JavaScript Date time-clip operation"
)]
fn rate_action(key: &ApiKey, enabled: bool, now: DateTime) -> AuthResult<RateAction> {
    if !enabled || !key.rate_limit_enabled {
        return Ok(RateAction::Touch);
    }
    let (Some(window), Some(max)) = (key.rate_limit_time_window, key.rate_limit_max) else {
        return Ok(RateAction::Skip);
    };
    let Some(last) = key.last_request.as_deref() else {
        return Ok(RateAction::Start);
    };
    let elapsed = (now.timestamp_millis() - millis(last)?) as f64;
    if elapsed <= window && key.request_count.unwrap_or(0.0) >= max {
        return Ok(RateAction::Deny((window - elapsed).ceil()));
    }
    let start = (now.timestamp_millis() as f64 - window).trunc();
    if !start.is_finite() || start.abs() > 8_640_000_000_000_000.0 {
        return Err(AuthError::internal(
            "Invalid API key rate-limit window date",
        ));
    }
    let since = DateTime::from_millis(start as i64);
    Ok(if elapsed > window {
        RateAction::Reset(since)
    } else {
        RateAction::Increment { since, max }
    })
}

impl MongoOperations<'_> {
    async fn read_api_key(&mut self, field: &str, value: &str) -> AuthResult<Option<ApiKey>> {
        self.find_one(
            MODEL,
            MongoQuery {
                filter: &[MongoPredicate::equal(field, value)],
                ..MongoQuery::default()
            },
        )
        .await?
        .map(decode)
        .transpose()
    }

    async fn write_api_key(
        &mut self,
        filter: &[MongoPredicate],
        increments: Document,
        set: Document,
    ) -> AuthResult<Option<ApiKey>> {
        self.increment_one(MODEL, filter, increments, set)
            .await?
            .map(decode)
            .transpose()
    }

    async fn claim_quota(&mut self, key: &ApiKey) -> AuthResult<Option<ApiKey>> {
        let now = bson_date(Utc::now());
        if let Some(amount) = due_refill(key, now)?
            && let Some(refilled) = self
                .write_api_key(
                    &[
                        id_filter(&key.id),
                        MongoPredicate::equal(
                            "lastRefillAt",
                            optional_bson_date(key.last_refill_at.as_deref())?,
                        ),
                    ],
                    Document::new(),
                    doc! { "remaining": amount - 1.0, "lastRefillAt": now },
                )
                .await?
        {
            return Ok(Some(refilled));
        }
        self.write_api_key(
            &[
                id_filter(&key.id),
                compare("remaining", MongoOperator::GreaterThan, 0),
            ],
            doc! { "remaining": -1 },
            Document::new(),
        )
        .await
    }

    /// Each published database write has its own guard and its own commit.
    async fn claim_api_key_from_snapshot(
        &mut self,
        observed: &ApiKey,
        enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        let mut key = if observed.remaining.is_some() {
            let Some(consumed) = self.claim_quota(observed).await? else {
                return Ok(ConsumeApiKeyResult::UsageExhausted);
            };
            consumed
        } else {
            observed.clone()
        };
        loop {
            let now = bson_date(Utc::now());
            let mut guards = vec![id_filter(&key.id)];
            let mut increment = Document::new();
            let mut set = doc! { "lastRequest": now };
            match rate_action(&key, enabled, now)? {
                RateAction::Skip => break,
                RateAction::Touch => {
                    _ = self.write_api_key(&guards, increment, set).await?;
                    break;
                }
                RateAction::Start => {
                    guards.push(MongoPredicate::equal("lastRequest", Bson::Null));
                    _ = set.insert("requestCount", 1);
                }
                RateAction::Reset(since) => {
                    guards.push(compare(
                        "lastRequest",
                        MongoOperator::LessThanOrEqual,
                        since,
                    ));
                    _ = set.insert("requestCount", 1);
                }
                RateAction::Increment { since, max } => {
                    guards.push(compare("lastRequest", MongoOperator::GreaterThan, since));
                    guards.push(compare("requestCount", MongoOperator::LessThan, max));
                    _ = increment.insert("requestCount", 1);
                }
                RateAction::Deny(try_again_in) => {
                    return Ok(ConsumeApiKeyResult::RateLimited { try_again_in });
                }
            }
            if self.write_api_key(&guards, increment, set).await?.is_some() {
                break;
            }
            key = self
                .read_api_key("id", &key.id)
                .await?
                .ok_or_else(invalid_key)?;
        }
        let row = self
            .write_api_key(
                &[id_filter(&key.id)],
                Document::new(),
                doc! { "updatedAt": bson_date(Utc::now()) },
            )
            .await?
            .ok_or_else(invalid_key)?;
        Ok(ConsumeApiKeyResult::Allowed(Box::new(row)))
    }

    /// The combined store operation matches its complete decision preimage in
    /// a single write. It remains atomic with standalone MongoDB deployments.
    async fn claim_api_key_combined(
        &mut self,
        id: &str,
        enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        loop {
            let raw = self
                .find_one(
                    MODEL,
                    MongoQuery {
                        filter: &[id_filter(id)],
                        ..MongoQuery::default()
                    },
                )
                .await?
                .ok_or_else(missing_key)?;
            let key = decode(raw.clone())?;
            let now = bson_date(Utc::now());
            let mut change = Document::new();
            if let Some(remaining) = key.remaining {
                if let Some(amount) = due_refill(&key, now)? {
                    _ = change.insert("remaining", amount - 1.0);
                    _ = change.insert("lastRefillAt", now);
                } else if remaining > 0.0 {
                    _ = change.insert("remaining", remaining - 1.0);
                } else {
                    return Ok(ConsumeApiKeyResult::UsageExhausted);
                }
            }
            let rate = rate_action(&key, enabled, now)?;
            match rate {
                RateAction::Skip => {}
                RateAction::Touch => {
                    _ = change.insert("lastRequest", now);
                }
                RateAction::Start | RateAction::Reset(_) => {
                    _ = change.insert("requestCount", 1);
                    _ = change.insert("lastRequest", now);
                }
                RateAction::Increment { .. } => {
                    _ = change.insert("requestCount", key.request_count.unwrap_or(0.0) + 1.0);
                    _ = change.insert("lastRequest", now);
                }
                RateAction::Deny(try_again_in) if change.is_empty() => {
                    return Ok(ConsumeApiKeyResult::RateLimited { try_again_in });
                }
                RateAction::Deny(_) => {}
            }
            let denied = if let RateAction::Deny(delay) = rate {
                Some(delay)
            } else {
                None
            };
            if denied.is_none() {
                _ = change.insert("updatedAt", now);
            }
            let guards: Vec<_> = std::iter::once(id_filter(id))
                .chain(
                    [
                        "remaining",
                        "lastRefillAt",
                        "refillInterval",
                        "refillAmount",
                        "createdAt",
                        "rateLimitEnabled",
                        "lastRequest",
                        "requestCount",
                        "rateLimitTimeWindow",
                        "rateLimitMax",
                    ]
                    .into_iter()
                    .map(|name| {
                        MongoPredicate::equal(name, raw.get(name).cloned().unwrap_or(Bson::Null))
                    }),
                )
                .collect();
            if let Some(updated) = self.write_api_key(&guards, Document::new(), change).await? {
                return Ok(denied.map_or_else(
                    || ConsumeApiKeyResult::Allowed(Box::new(updated)),
                    |try_again_in| ConsumeApiKeyResult::RateLimited { try_again_in },
                ));
            }
        }
    }

    async fn api_keys_for_reference(
        &mut self,
        id: &str,
        sort: Option<MongoSort<'_>>,
        limit: f64,
    ) -> AuthResult<Vec<ApiKey>> {
        self.find_many(
            MODEL,
            MongoQuery {
                filter: &[MongoPredicate::equal("referenceId", id)],
                sort,
                limit: Some(limit),
                ..MongoQuery::default()
            },
        )
        .await?
        .into_iter()
        .map(decode)
        .collect()
    }
}

#[async_trait]
impl ApiKeyStore for MongoAdapter {
    async fn create_api_key(&self, input: CreateApiKey) -> AuthResult<ApiKey> {
        let now = bson_date(Utc::now());
        let start = input
            .start
            .map(|value| String::from_utf16_lossy(value.as_utf16()));
        let row = doc! {
            "referenceId": input.reference_id, "configId": input.config_id, "key": input.key_hash,
            "name": nullable_text(input.name), "start": nullable_text(start), "prefix": nullable_text(input.prefix),
            "createdAt": now, "updatedAt": now, "expiresAt": optional_bson_date(input.expires_at.as_deref())?,
            "remaining": number(input.remaining), "enabled": input.enabled, "requestCount": 0,
            "rateLimitEnabled": input.rate_limit_enabled, "rateLimitTimeWindow": number(input.rate_limit_time_window),
            "rateLimitMax": number(input.rate_limit_max), "refillInterval": number(input.refill_interval),
            "refillAmount": number(input.refill_amount), "lastRefillAt": Bson::Null, "lastRequest": Bson::Null,
            "permissions": nullable_text(input.permissions), "metadata": input.metadata.unwrap_or_else(|| "null".into()),
        };
        decode(self.operations().create(MODEL, row).await?)
    }

    async fn get_api_key_by_id(&self, id: &str) -> AuthResult<Option<ApiKey>> {
        self.operations().read_api_key("id", id).await
    }

    async fn get_api_key_by_hash(&self, hash: &str) -> AuthResult<Option<ApiKey>> {
        self.operations().read_api_key("key", hash).await
    }

    async fn list_api_keys_by_reference(&self, id: &str) -> AuthResult<Vec<ApiKey>> {
        self.operations()
            .api_keys_for_reference(id, None, 0.0)
            .await
    }

    async fn list_api_keys_page(
        &self,
        id: &str,
        sort_by: Option<&str>,
        descending: bool,
        limit: FindManyLimit,
    ) -> AuthResult<Option<Vec<ApiKey>>> {
        let sort = sort_by.map(|field| MongoSort { field, descending });
        self.operations()
            .api_keys_for_reference(id, sort, limit.as_number())
            .await
            .map(Some)
    }

    async fn update_api_key(&self, id: &str, update: UpdateApiKey) -> AuthResult<ApiKey> {
        self.operations()
            .write_api_key(&[id_filter(id)], Document::new(), patch(update)?)
            .await?
            .ok_or_else(missing_key)
    }

    async fn repair_api_key_metadata(
        &self,
        id: &str,
        encoded: &str,
        normalized: &str,
    ) -> AuthResult<()> {
        let scope = [id_filter(id), MongoPredicate::equal("metadata", encoded)];
        _ = self
            .operations()
            .write_api_key(&scope, Document::new(), doc! { "metadata": normalized })
            .await?;
        Ok(())
    }

    async fn delete_api_key(&self, id: &str) -> AuthResult<()> {
        Ok(self.operations().delete(MODEL, &[id_filter(id)]).await?)
    }

    async fn delete_expired_api_keys(&self) -> AuthResult<usize> {
        let count = self
            .operations()
            .delete_many(
                MODEL,
                &[compare(
                    "expiresAt",
                    MongoOperator::LessThan,
                    bson_date(Utc::now()),
                )],
            )
            .await?;
        usize::try_from(count).map_err(|_| AuthError::internal("Affected row count exceeds usize"))
    }

    async fn consume_api_key_usage(
        &self,
        id: &str,
        enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        self.operations().claim_api_key_combined(id, enabled).await
    }

    async fn consume_api_key_usage_from_snapshot(
        &self,
        key: &ApiKey,
        enabled: bool,
    ) -> AuthResult<ConsumeApiKeyResult> {
        self.operations()
            .claim_api_key_from_snapshot(key, enabled)
            .await
    }
}

fn nullable_text(value: Option<String>) -> Bson {
    value.map_or(Bson::Null, Bson::String)
}

fn number(value: Option<f64>) -> Bson {
    value.map_or(Bson::Null, Bson::Double)
}

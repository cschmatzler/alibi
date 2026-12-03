use crate::TestSchema;
use alibi::{
    Alibi, AuthError, AuthResult,
    store::{CacheAdapter, RedisAdapter, redact_storage_result},
};
use axum::{Json, Router, extract::Query, routing::get};
use chrono::Duration;
use redis::{Client, Commands, RedisError};
use serde::Deserialize;
use serde_json::{Value, json};
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration as StdDuration;

#[derive(Deserialize)]
struct StorageQuery {
    scope: String,
    legacy: Option<String>,
}

pub(crate) fn router() -> Router<Arc<Alibi<TestSchema>>> {
    Router::new()
        .route("/api/auth/__test/redis-storage", get(probe))
        .route("/api/auth/__test/redis-storage/scan", get(scan_probe))
        .route(
            "/api/auth/__test/redis-storage/diagnostics",
            get(diagnostics_probe),
        )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum DiagnosticOperation {
    Get,
    GetAndDelete,
    Increment,
    Set,
    Delete,
}

#[derive(Deserialize)]
struct DiagnosticCase {
    name: String,
    operation: DiagnosticOperation,
    key: String,
    value: Option<String>,
    diagnostic: String,
}

async fn diagnostics_probe() -> AuthResult<Json<Value>> {
    let cases: Vec<DiagnosticCase> = serde_json::from_str(include_str!(
        "../../../fixtures/secondary-storage-diagnostics.json"
    ))?;
    let mut observations = serde_json::Map::new();
    for case in cases {
        let operation = match case.operation {
            DiagnosticOperation::Get => "get",
            DiagnosticOperation::GetAndDelete => "get_and_delete",
            DiagnosticOperation::Increment => "increment",
            DiagnosticOperation::Set => "set",
            DiagnosticOperation::Delete => "delete",
        };
        let mut arguments = vec![case.key.as_str()];
        if let Some(value) = case.value.as_deref() {
            arguments.push(value);
        }
        let error = redact_storage_result::<()>(
            Err(AuthError::internal(case.diagnostic)),
            operation,
            &arguments,
        );
        let error = match error {
            Err(AuthError::CallbackFailure(cause)) => *cause,
            Err(error) => error,
            Ok(()) => {
                return Err(AuthError::internal(
                    "Secondary storage fixture unexpectedly succeeded",
                ));
            }
        };
        let AuthError::Internal(diagnostic) = error else {
            return Err(AuthError::internal(
                "Unexpected secondary storage fixture error",
            ));
        };
        _ = observations.insert(case.name, Value::String(diagnostic));
    }
    Ok(Json(Value::Object(observations)))
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ScanOperation {
    List,
    Clear,
}

#[derive(Deserialize)]
struct ScanQuery {
    operation: ScanOperation,
}

async fn scan_probe(
    Query(query): Query<ScanQuery>,
    headers: axum::http::HeaderMap,
) -> AuthResult<Json<Value>> {
    let port = headers
        .get("x-compat-redis-port")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<NonZeroU16>().ok())
        .ok_or_else(|| AuthError::bad_request("Missing Redis fixture port"))?;
    let client = Client::open(format!("redis://127.0.0.1:{port}")).map_err(redis_error)?;
    let storage = RedisAdapter::from_better_auth_client(client).with_key_prefix("scan-proof:");
    match query.operation {
        ScanOperation::List => {
            let mut keys = storage.list_keys()?;
            keys.sort();
            Ok(Json(json!({ "keys": keys })))
        }
        ScanOperation::Clear => {
            let read_only = storage
                .clear()
                .await
                .is_err_and(|error| error.to_string().to_ascii_uppercase().contains("READONLY"));
            Ok(Json(json!({ "readOnly": read_only })))
        }
    }
}

fn redis_error(error: RedisError) -> AuthError {
    AuthError::internal(format!("Redis fixture failed: {error}"))
}

fn counter(connection: &mut redis::Connection, section: &str, label: &str) -> AuthResult<u64> {
    let info: String = redis::cmd("INFO")
        .arg(section)
        .query(connection)
        .map_err(redis_error)?;
    let Some(field) = info.lines().find_map(|line| line.strip_prefix(label)) else {
        return Ok(0);
    };
    field
        .split(',')
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| AuthError::internal("Unexpected Redis INFO counter"))
}

async fn probe(Query(query): Query<StorageQuery>) -> AuthResult<Json<Value>> {
    let legacy = query.legacy.is_some();
    let source = if legacy {
        "BETTER_AUTH_TEST_LEGACY_REDIS_URL"
    } else {
        "BETTER_AUTH_TEST_REDIS_URL"
    };
    let connection = std::env::var(source)
        .ok()
        .filter(|_| {
            !query.scope.is_empty()
                && query
                    .scope
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        .ok_or_else(|| AuthError::Api {
            status: 400,
            code: Some("REDIS_FIXTURE_UNAVAILABLE".into()),
            message: "Redis fixture unavailable".into(),
        })?;
    let client = Client::open(connection).map_err(redis_error)?;
    let mut raw = client.get_connection().map_err(redis_error)?;
    let storage = Arc::new(RedisAdapter::from_better_auth_client(client.clone()));
    let prefix = format!("tenant-{}*[a]?:", query.scope);
    let custom = RedisAdapter::from_better_auth_client(client).with_key_prefix(prefix.clone());
    let foreign = format!("tenant-{}XXaY:foreign", query.scope);
    let key = |name| format!("{}-{name}", query.scope);
    let raw_key = |name| format!("better-auth:{}", key(name));
    let keys = [
        "zero",
        "negative",
        "positive",
        "one-use",
        "counter",
        "list",
        "concurrent",
        "invalid",
        "oversized",
        "numeric-set",
        "malformed-utf8",
    ];
    let result: AuthResult<Json<Value>> = async {
        storage.set(&key("zero"), "zero", Duration::zero()).await?;
        storage
            .set(&key("negative"), "negative", Duration::seconds(-1))
            .await?;
        storage
            .set(&key("positive"), "positive", Duration::seconds(60))
            .await?;
        let mut values = Vec::new();
        let mut expirations = Vec::new();
        for name in &keys[..3] {
            values.push(storage.get(&key(name)).await?);
            expirations.push(raw.ttl::<_, i64>(raw_key(name)).map_err(redis_error)?);
        }
        let raw_value: Option<String> = raw.get(raw_key("zero")).map_err(redis_error)?;
        storage
            .set_without_expiry(&key("one-use"), "consume")
            .await?;
        let getdel_calls =
            |connection: &mut _| counter(connection, "commandstats", "cmdstat_getdel:calls=");
        let del_calls =
            |connection: &mut _| counter(connection, "commandstats", "cmdstat_del:calls=");
        let command_errors =
            |connection: &mut _| counter(connection, "errorstats", "errorstat_ERR:count=");
        let getdel_before = getdel_calls(&mut raw)?;
        let errors_before = command_errors(&mut raw)?;
        let consumed = storage.get_and_delete(&key("one-use")).await?;
        let deletes_before_miss = del_calls(&mut raw)?;
        let missing = storage.get_and_delete(&key("one-use")).await?;
        let uses_expected_getdel =
            getdel_calls(&mut raw)? == getdel_before + if legacy { 0 } else { 2 };
        let misses_skip_delete = del_calls(&mut raw)? == deletes_before_miss;
        let caches_fallback = command_errors(&mut raw)? == errors_before + u64::from(legacy);
        raw.rpush::<_, _, usize>(raw_key("list"), "entry")
            .map_err(redis_error)?;
        let rejects_wrong_type = storage
            .get_and_delete(&key("list"))
            .await
            .is_err_and(|error| error.to_string().contains("WRONGTYPE"));
        let increments = [
            storage
                .increment(&key("counter"), StdDuration::from_secs(60))
                .await?,
            storage
                .increment(&key("counter"), StdDuration::from_secs(120))
                .await?,
        ];
        let counter_ttl: i64 = raw.ttl(raw_key("counter")).map_err(redis_error)?;
        let mut concurrent = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let storage = Arc::clone(&storage);
            let name = key("concurrent");
            _ = concurrent.spawn_blocking(move || storage.increment_seconds(&name, 60.0));
        }
        let mut concurrent_increments = Vec::new();
        while let Some(increment) = concurrent.join_next().await {
            concurrent_increments.push(increment.map_err(|error| AuthError::internal(error.to_string()))??);
        }
        concurrent_increments.sort_by(f64::total_cmp);
        let mut invalid_ttls = Vec::new();
        for ttl in [0.0, -1.0, 1.5, f64::NAN, f64::INFINITY] {
            invalid_ttls.push(storage.increment_seconds(&key("invalid"), ttl).is_err_and(
                |error| error.to_string().ends_with("Redis storage increment ttl must be a positive integer"),
            ));
        }
        let invalid_counter = storage.get(&key("invalid")).await?;
        let oversized_rejected = storage.increment_seconds(&key("oversized"), 1e21).is_err();
        let oversized_counter = storage.get(&key("oversized")).await?;
        let oversized_ttl: i64 = raw.ttl(raw_key("oversized")).map_err(redis_error)?;
        let numeric_set = key("numeric-set");
        let mut numeric_set_persistent = Vec::new();
        for ttl in [None, Some(f64::NAN), Some(f64::NEG_INFINITY)] {
            storage.set_seconds(&numeric_set, "persistent", ttl)?;
            let ttl: i64 = raw.ttl(raw_key("numeric-set")).map_err(redis_error)?;
            numeric_set_persistent.push(ttl == -1);
        }
        storage.set_seconds(&numeric_set, "expiring", Some(60.0))?;
        let numeric_set_rejected = [1.5, f64::INFINITY].map(|ttl| {
            storage.set_seconds(&numeric_set, "replacement", Some(ttl)).is_err_and(
                |error| error.to_string().contains("out of range"),
            )
        });
        let numeric_set_ttl: i64 = raw.ttl(raw_key("numeric-set")).map_err(redis_error)?;
        let numeric_set_value = storage.get(&numeric_set).await?;
        let binary = key("malformed-utf8");
        raw.set::<_, _, ()>(raw_key("malformed-utf8"), &[0x41_u8, 0xe2, 0x28, 0xa1, 0x5a][..])
            .map_err(redis_error)?;
        let binary_reads = [
            storage.get(&binary).await?,
            storage.get_and_delete(&binary).await?,
            storage.get(&binary).await?,
        ];
        storage.delete(&key("positive")).await?;
        let deleted = storage.get(&key("positive")).await?;
        raw.set::<_, _, ()>(&foreign, "keep").map_err(redis_error)?;
        for index in 0..160 {
            custom
                .set_without_expiry(&format!("row-{index}"), &index.to_string())
                .await?;
        }
        let mut listed = custom.list_keys()?;
        listed.sort();
        custom.clear().await?;
        let deletes_before_empty_clear = del_calls(&mut raw)?;
        custom.clear().await?;
        let empty_clear_skips_delete = del_calls(&mut raw)? == deletes_before_empty_clear;
        let foreign_value: Option<String> = raw.get(&foreign).map_err(redis_error)?;
        Ok(Json(json!({
            "values": values,
            "rawValue": raw_value,
            "persistent": [expirations[0] == -1, expirations[1] == -1],
            "expiring": (1..=60).contains(&expirations[2]),
            "taken": [consumed, missing],
            "usesExpectedGetDel": uses_expected_getdel,
            "missesSkipDelete": misses_skip_delete,
            "cachesFallback": caches_fallback,
            "rejectsWrongType": rejects_wrong_type,
            "increments": increments,
            "concurrentIncrements": concurrent_increments,
            "keepsDeadline": (1..=60).contains(&counter_ttl),
            "invalidTtls": invalid_ttls,
            "invalidCounter": invalid_counter,
            "oversized": { "rejected": oversized_rejected, "counter": oversized_counter, "ttl": oversized_ttl },
            "numericSet": {
                "persistent": numeric_set_persistent,
                "rejected": numeric_set_rejected,
                "keptDeadline": (1..=60).contains(&numeric_set_ttl),
                "value": numeric_set_value,
            },
            "binaryReads": binary_reads,
            "deleted": deleted,
            "listed": listed,
            "cleared": custom.list_keys()?.is_empty(),
            "emptyClearSkipsDelete": empty_clear_skips_delete,
            "foreign": foreign_value,
        })))
    }
    .await;
    let cleanup = keys
        .into_iter()
        .map(raw_key)
        .chain(std::iter::once(foreign))
        .chain((0..160).map(|index| format!("{prefix}row-{index}")))
        .collect::<Vec<_>>();
    let cleaned = raw.del::<_, ()>(cleanup).map_err(redis_error);
    let response = result?;
    cleaned?;
    Ok(response)
}

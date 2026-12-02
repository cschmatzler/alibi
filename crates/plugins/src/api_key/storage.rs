use super::{ApiKeyConfig, ApiKeyPlugin};
use alibi_core::store::{ApiKeyStore, CacheAdapter};
use alibi_core::utils::json::{JsString, JsValue, parse_value};
use alibi_core::wire::ApiKeyView;
use alibi_core::{
    ApiKey, AuthContext, AuthError, AuthResult, AuthSchema, CreateApiKey, UpdateApiKey,
};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

fn legacy_metadata(key: &ApiKey, view: &ApiKeyView) -> Option<(String, String)> {
    let encoded = key.metadata.as_ref()?;
    if !encoded.trim_start().starts_with('"')
        || !matches!(parse_value(encoded), Ok(JsValue::String(_)))
    {
        return None;
    }
    let normalized = view
        .metadata
        .as_ref()
        .map_or_else(|| "null".into(), ToString::to_string);
    Some((encoded.clone(), normalized))
}

async fn repair_metadata(
    database: &(impl ApiKeyStore + ?Sized),
    id: &str,
    encoded: &str,
    normalized: &str,
) {
    if let Err(error) = database
        .repair_api_key_metadata(id, encoded, normalized)
        .await
    {
        tracing::warn!(%error, id, "Failed to migrate double-stringified API key metadata");
    }
}

pub(super) async fn key_view(
    ctx: &AuthContext<impl AuthSchema>,
    config: &ApiKeyConfig,
    key: &ApiKey,
) -> ApiKeyView {
    let view = ApiKeyView::from(key);
    if config.uses_database()
        && let Some((encoded, normalized)) = legacy_metadata(key, &view)
    {
        repair_metadata(ctx.database.as_ref(), &key.id, &encoded, &normalized).await;
    }
    view
}

pub(super) async fn key_list_views(
    ctx: &AuthContext<impl AuthSchema>,
    keys: Vec<&ApiKey>,
    repair: bool,
) -> Vec<ApiKeyView> {
    let views: Vec<_> = keys.iter().copied().map(ApiKeyView::from).collect();
    if repair {
        let repairs: Vec<_> = keys
            .into_iter()
            .zip(&views)
            .filter_map(|(key, view)| {
                let (encoded, normalized) = legacy_metadata(key, view)?;
                Some((key.id.clone(), encoded, normalized))
            })
            .collect();
        let db = Arc::clone(&ctx.database);
        let work = async move {
            _ = futures_util::future::join_all(repairs.iter().map(|(id, encoded, normalized)| {
                repair_metadata(db.as_ref(), id, encoded, normalized)
            }))
            .await;
            Ok(())
        };
        let result = if let Some(handler) = &ctx.config.background_tasks {
            match alibi_core::start_background_task(work).await {
                Ok(completion) => handler.handle(completion),
                Err(error) => Err(error),
            }
        } else {
            work.await
        };
        if let Err(error) = result {
            tracing::error!(%error, "Failed to run background API key metadata repair");
        }
    }
    views
}

/// API-key persistence policy. Secondary-only admission is a non-atomic merge;
/// use database fallback for durable, guarded quota and rate-limit admission.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ApiKeyStorageMode {
    #[default]
    Database,
    SecondaryStorage,
}

/// Application-owned serialized API-key storage. `None` TTL means permanent.
/// Implementations must propagate failures; these operations are not atomic admission.
#[async_trait]
pub trait ApiKeyStorage: Send + Sync {
    async fn get(&self, key: &str) -> AuthResult<Option<String>>;
    async fn set(&self, key: &str, value: &str, ttl: Option<Duration>) -> AuthResult<()>;
    async fn delete(&self, key: &str) -> AuthResult<()>;
}

struct CacheStorage(Arc<dyn CacheAdapter>);
#[async_trait]
impl ApiKeyStorage for CacheStorage {
    async fn get(&self, key: &str) -> AuthResult<Option<String>> {
        self.0.get(key).await
    }
    async fn set(&self, key: &str, value: &str, ttl: Option<Duration>) -> AuthResult<()> {
        match ttl {
            Some(ttl) => self.0.set(key, value, ttl).await,
            None => self.0.set_without_expiry(key, value).await,
        }
    }
    async fn delete(&self, key: &str) -> AuthResult<()> {
        self.0.delete(key).await
    }
}

struct RedactedStorage(Arc<dyn ApiKeyStorage>);

#[async_trait]
impl ApiKeyStorage for RedactedStorage {
    async fn get(&self, key: &str) -> AuthResult<Option<String>> {
        alibi_core::store::redact_storage_result(self.0.get(key).await, "get", &[key])
    }
    async fn set(&self, key: &str, value: &str, ttl: Option<Duration>) -> AuthResult<()> {
        alibi_core::store::redact_storage_result(
            self.0.set(key, value, ttl).await,
            "set",
            &[key, value],
        )
    }
    async fn delete(&self, key: &str) -> AuthResult<()> {
        alibi_core::store::redact_storage_result(self.0.delete(key).await, "delete", &[key])
    }
}

impl ApiKeyConfig {
    pub(super) fn secondary(&self) -> Option<Arc<dyn ApiKeyStorage>> {
        self.custom_storage
            .as_ref()
            .map(|storage| Arc::new(RedactedStorage(Arc::clone(storage))) as Arc<dyn ApiKeyStorage>)
            .or_else(|| {
                self.secondary_storage.as_ref().map(|cache| {
                    Arc::new(CacheStorage(Arc::clone(cache))) as Arc<dyn ApiKeyStorage>
                })
            })
    }
    pub(super) fn uses_database(&self) -> bool {
        self.storage == ApiKeyStorageMode::Database || self.fallback_to_database
    }
    pub(crate) async fn read_key(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        value: &str,
        by_hash: bool,
    ) -> AuthResult<Option<ApiKey>> {
        if self.storage == ApiKeyStorageMode::SecondaryStorage
            && let Some(storage) = self.secondary()
            && let Some(key) = read_storage(storage.as_ref(), value, by_hash).await?
        {
            return Ok(Some(key));
        }
        if !self.uses_database() {
            return Ok(None);
        }
        let key = if by_hash {
            ctx.database.get_api_key_by_hash(value).await?
        } else {
            ctx.database.get_api_key_by_id(value).await?
        };
        if let Some(key) = &key
            && self.secondary().is_some()
        {
            self.cache_key(key).await?;
        }
        Ok(key)
    }
    pub(super) async fn cache_key(&self, key: &ApiKey) -> AuthResult<()> {
        if self.storage == ApiKeyStorageMode::Database {
            return Ok(());
        }
        let storage = self
            .secondary()
            .ok_or_else(|| AuthError::internal("Secondary storage is required"))?;
        write_storage(storage, key, self.fallback_to_database).await
    }
    pub(super) async fn remove_key(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        key: &ApiKey,
    ) -> AuthResult<()> {
        if self.storage == ApiKeyStorageMode::SecondaryStorage {
            let storage = self
                .secondary()
                .ok_or_else(|| AuthError::internal("Secondary storage is required"))?;
            remove_storage(storage, key, self.fallback_to_database).await?;
        }
        if self.uses_database() {
            ctx.database.delete_api_key(&key.id).await?;
        }
        Ok(())
    }
    pub(super) async fn create_stored_key(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        input: CreateApiKey,
    ) -> AuthResult<ApiKey> {
        let key = if self.uses_database() {
            ctx.database.create_api_key(input).await?
        } else {
            let now = timestamp();
            let id = ctx
                .config
                .advanced
                .database
                .optional_generated_id("apikey")?
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| alibi_core::utils::id::generate_id(32));
            ApiKey {
                id,
                name: input.name,
                start: input
                    .start
                    .map(|start| String::from_utf16(start.as_utf16()))
                    .transpose()
                    .map_err(|_| AuthError::internal("Invalid UTF-16 starting characters"))?,
                prefix: input.prefix,
                key_hash: input.key_hash,
                reference_id: input.reference_id,
                config_id: input.config_id,
                refill_interval: input.refill_interval,
                refill_amount: input.refill_amount,
                last_refill_at: None,
                enabled: input.enabled,
                rate_limit_enabled: input.rate_limit_enabled,
                rate_limit_time_window: input.rate_limit_time_window,
                rate_limit_max: input.rate_limit_max,
                request_count: Some(0.0),
                remaining: input.remaining,
                last_request: None,
                expires_at: input.expires_at,
                created_at: now.clone(),
                updated_at: now,
                permissions: input.permissions,
                metadata: input.metadata,
            }
        };
        self.cache_key(&key).await?;
        Ok(key)
    }
    pub(super) async fn update_stored_key(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        id: &str,
        update: UpdateApiKey,
    ) -> AuthResult<ApiKey> {
        let key = if self.uses_database() {
            ctx.database.update_api_key(id, update).await?
        } else {
            let mut key = self
                .read_key(ctx, id, false)
                .await?
                .ok_or_else(|| AuthError::not_found("API Key not found"))?;
            macro_rules! assign { ($($field:ident),*) => { $(if let Some(value) = update.$field { key.$field = Some(value); })* }; }
            assign!(
                name,
                remaining,
                rate_limit_time_window,
                rate_limit_max,
                refill_interval,
                refill_amount,
                permissions,
                metadata,
                request_count
            );
            if let Some(value) = update.enabled {
                key.enabled = value;
            }
            if let Some(value) = update.rate_limit_enabled {
                key.rate_limit_enabled = value;
            }
            if let Some(value) = update.expires_at {
                key.expires_at = value;
            }
            if let Some(value) = update.last_request {
                key.last_request = value;
            }
            if let Some(value) = update.last_refill_at {
                key.last_refill_at = value;
            }
            key.updated_at = timestamp();
            key
        };
        self.cache_key(&key).await?;
        Ok(key)
    }
    pub(super) async fn list_stored_keys(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        reference: &str,
        sort_by: Option<&str>,
        sort_direction: Option<&str>,
    ) -> AuthResult<Vec<ApiKey>> {
        let sorted = |mut keys: Vec<ApiKey>, from_database| {
            if let Some(sort_by) = sort_by {
                super::handlers::sort_keys(&mut keys, sort_by, sort_direction, from_database)?;
            }
            Ok(keys)
        };
        let read_database = async || {
            let limit = ctx.config.advanced.database.find_many_limit();
            if let Some(keys) = ctx
                .database
                .list_api_keys_page(
                    reference,
                    sort_by.filter(|field| !field.is_empty()),
                    sort_direction == Some("desc"),
                    limit,
                )
                .await?
            {
                return Ok(keys);
            }
            let mut keys = sorted(
                ctx.database.list_api_keys_by_reference(reference).await?,
                true,
            )?;
            keys.truncate(limit.slice_end(keys.len()));
            Ok(keys)
        };
        if self.storage == ApiKeyStorageMode::Database {
            return read_database().await;
        }
        let storage = self.secondary();
        if let Some(storage) = &storage {
            let raw = reference_value(storage.as_ref(), reference).await?;
            if let Some(ids) = reference_slots(raw, self.fallback_to_database)? {
                let storage = Arc::clone(storage);
                let keys = storage_map(ids, move |id| {
                    let storage = Arc::clone(&storage);
                    async move {
                        let id = id.coerce_js_string().map_err(reference_shape_error)?;
                        read_storage(storage.as_ref(), &id.to_utf8_binding(), false).await
                    }
                })
                .await?;
                return sorted(keys.into_iter().flatten().collect(), false);
            }
        }
        if !self.fallback_to_database {
            return Ok(Vec::new());
        }
        let keys = read_database().await?;
        if let Some(storage) = storage
            && !keys.is_empty()
        {
            let cache = Arc::clone(&storage);
            _ = storage_map(keys.clone().into_iter(), move |key| {
                let storage = Arc::clone(&cache);
                async move { write_storage(storage, &key, true).await }
            })
            .await?;
            let ids: Vec<_> = keys.iter().map(|key| &key.id).collect();
            storage
                .set(&ref_index(reference), &serde_json::to_string(&ids)?, None)
                .await?;
        }
        Ok(keys)
    }
}

impl ApiKeyPlugin {
    pub(super) async fn list_storage_keys(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        reference: &str,
        sort_by: Option<&str>,
        sort_direction: Option<&str>,
    ) -> AuthResult<Vec<ApiKey>> {
        let mut operations = Vec::new();
        let mut stores = std::collections::HashSet::new();
        for config in &self.configurations {
            let identifier = if config.storage == ApiKeyStorageMode::Database {
                "database".to_owned()
            } else if config.custom_storage.is_some() {
                format!("custom:{}", config.config_id)
            } else {
                format!(
                    "secondary:{:p}:{}",
                    config
                        .secondary_storage
                        .as_ref()
                        .map_or(std::ptr::null::<()>(), |storage| Arc::as_ptr(storage)
                            .cast::<()>()),
                    config.fallback_to_database
                )
            };
            if stores.insert(identifier) {
                let config = config.clone();
                let reference = reference.to_owned();
                let context = AuthContext {
                    config: Arc::clone(&ctx.config),
                    database: Arc::clone(&ctx.database),
                    email_provider: ctx.email_provider.clone(),
                    metadata: ctx.metadata.clone(),
                    extensions: ctx.extensions.clone(),
                };
                let sort_by = sort_by.map(str::to_owned);
                let sort_direction = sort_direction.map(str::to_owned);
                operations.push(start_storage_task(async move {
                    config
                        .list_stored_keys(
                            &context,
                            &reference,
                            sort_by.as_deref(),
                            sort_direction.as_deref(),
                        )
                        .await
                }));
            }
        }
        let groups = storage_results(operations).await?;
        let mut keys = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for group in groups {
            for key in group {
                if seen.insert(key.id.clone()) {
                    keys.push(key);
                }
            }
        }
        Ok(keys)
    }
}

pub(super) fn timestamp() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
fn hash_index(hash: &str) -> String {
    format!("api-key:{hash}")
}
fn id_index(id: &str) -> String {
    format!("api-key:by-id:{id}")
}
fn ref_index(reference: &str) -> String {
    format!("api-key:by-ref:{reference}")
}
pub(super) async fn read_storage(
    storage: &dyn ApiKeyStorage,
    value: &str,
    by_hash: bool,
) -> AuthResult<Option<ApiKey>> {
    let index = if by_hash {
        hash_index(value)
    } else {
        id_index(value)
    };
    let Some(data) = storage.get(&index).await? else {
        return Ok(None);
    };
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&data) else {
        return Ok(None);
    };
    if !value.is_object() {
        return Ok(None);
    }
    for name in [
        "createdAt",
        "updatedAt",
        "expiresAt",
        "lastRefillAt",
        "lastRequest",
    ] {
        let optional = name != "createdAt" && name != "updatedAt";
        let date = value.get(name).cloned();
        let revived = match date {
            Some(date) => {
                let date: alibi_core::utils::json::JsValue = serde_json::from_value(date)?;
                if optional && !date.is_truthy() {
                    serde_json::Value::Null
                } else {
                    let millis = match &date {
                        alibi_core::utils::json::JsValue::Null => Some(0),
                        alibi_core::utils::json::JsValue::Bool(value) => Some(i64::from(*value)),
                        alibi_core::utils::json::JsValue::Number(value) => {
                            (value.abs() <= 8_640_000_000_000_000.0).then_some(value.trunc() as i64)
                        }
                        _ => {
                            let Ok(string) = date.coerce_string() else {
                                return Ok(None);
                            };
                            alibi_core::utils::datetime::parse_date_millis(&string)
                        }
                    };
                    serde_json::Value::String(millis.map_or_else(
                        || "Invalid Date".to_owned(),
                        alibi_core::utils::datetime::json_date_millis,
                    ))
                }
            }
            None if optional => serde_json::Value::Null,
            None => serde_json::Value::String("Invalid Date".to_owned()),
        };
        value[name] = revived;
    }
    if let Some(metadata) = value.get_mut("metadata")
        && !metadata.is_null()
    {
        *metadata = serde_json::Value::String(serde_json::to_string(metadata)?);
    }
    Ok(serde_json::from_value(value).ok())
}
pub(super) async fn write_storage(
    storage: Arc<dyn ApiKeyStorage>,
    key: &ApiKey,
    fallback: bool,
) -> AuthResult<()> {
    let ttl = key
        .expires_at
        .as_deref()
        .and_then(alibi_core::utils::datetime::parse_date_millis)
        .map(|date| (date - Utc::now().timestamp_millis()).div_euclid(1000))
        .filter(|seconds| *seconds > 0)
        .map(Duration::seconds);
    let mut value = serde_json::to_value(key)?;
    let fields = value
        .as_object_mut()
        .ok_or_else(|| AuthError::internal("Invalid API key"))?;
    for name in [
        "createdAt",
        "updatedAt",
        "expiresAt",
        "lastRefillAt",
        "lastRequest",
    ] {
        if let Some(serde_json::Value::String(date)) = fields.get_mut(name) {
            let millis = alibi_core::utils::datetime::parse_date_millis(date)
                .ok_or_else(|| AuthError::internal("Invalid time value"))?;
            *date = alibi_core::utils::datetime::json_date_millis(millis);
        }
    }
    _ = fields.insert(
        "metadata".to_owned(),
        key.metadata
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or(serde_json::Value::Null),
    );
    if !fallback && key.permissions.is_none() {
        _ = fields.remove("permissions");
    }
    let data = serde_json::to_string(&value)?;
    let hash = hash_index(&key.key_hash);
    let id = id_index(&key.id);
    let mut operations = vec![
        spawn_set(Arc::clone(&storage), hash, data.clone(), ttl),
        spawn_set(Arc::clone(&storage), id, data, ttl),
    ];
    if fallback {
        operations.push(spawn_delete(
            Arc::clone(&storage),
            ref_index(&key.reference_id),
        ));
    }
    _ = storage_results(operations).await?;
    if fallback {
        Ok(())
    } else {
        modify_reference(storage.as_ref(), &key.reference_id, &key.id, true).await
    }
}

type StorageTask<T> = (
    tokio::sync::oneshot::Receiver<()>,
    tokio::task::JoinHandle<AuthResult<T>>,
);
fn start_storage_task<T: Send + 'static>(
    operation: impl std::future::Future<Output = AuthResult<T>> + Send + 'static,
) -> StorageTask<T> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let mut operation = Box::pin(operation);
        let mut sender = Some(sender);
        std::future::poll_fn(|context| {
            let result = operation.as_mut().poll(context);
            if let Some(sender) = sender.take() {
                let _ = sender.send(());
            }
            result
        })
        .await
    });
    (receiver, handle)
}
fn spawn_set(
    storage: Arc<dyn ApiKeyStorage>,
    index: String,
    value: String,
    ttl: Option<Duration>,
) -> StorageTask<()> {
    start_storage_task(async move { storage.set(&index, &value, ttl).await })
}
fn spawn_delete(storage: Arc<dyn ApiKeyStorage>, index: String) -> StorageTask<()> {
    start_storage_task(async move { storage.delete(&index).await })
}
async fn storage_results<T: Send + 'static>(operations: Vec<StorageTask<T>>) -> AuthResult<Vec<T>> {
    use futures_util::StreamExt as _;
    // Source Promise.all starts every IO, then rejects on the first failure;
    // the other initiated operations continue. First-poll acknowledgements
    // preserve initiation, and dropped JoinHandles detach instead of cancel.
    let mut results: Vec<Option<T>> = std::iter::repeat_with(|| None)
        .take(operations.len())
        .collect();
    let pending = futures_util::stream::FuturesUnordered::new();
    for (index, (started, handle)) in operations.into_iter().enumerate() {
        started
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        pending.push(async move {
            handle
                .await
                .map_err(|error| AuthError::internal(error.to_string()))?
                .map(|value| (index, value))
        });
    }
    let mut pending = pending;
    while let Some(result) = pending.next().await {
        let (index, value) = result?;
        *results
            .get_mut(index)
            .ok_or_else(|| AuthError::internal("Invalid storage result index"))? = Some(value);
    }
    Ok(results.into_iter().flatten().collect())
}
async fn storage_map<T, R, F, Fut>(
    items: impl Iterator<Item = T> + Send,
    mapper: F,
) -> AuthResult<Vec<R>>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = AuthResult<R>> + Send + 'static,
{
    use futures_util::StreamExt as _;
    let mut items = items.enumerate();
    let mapper = Arc::new(mapper);
    let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let launch = |(index, item)| {
        let mapper = Arc::clone(&mapper);
        let failed = Arc::clone(&failed);
        start_storage_task(async move {
            match mapper(item).await {
                Ok(value) => Ok((index, value)),
                Err(error) => {
                    failed.store(true, std::sync::atomic::Ordering::SeqCst);
                    Err(error)
                }
            }
        })
    };
    let mut pending = futures_util::stream::FuturesUnordered::new();
    let initial: Vec<_> = items.by_ref().take(10).map(&launch).collect();
    let mut results: Vec<Option<R>> = std::iter::repeat_with(|| None)
        .take(initial.len())
        .collect();
    for (started, handle) in initial {
        started
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        pending.push(handle);
    }
    while let Some(result) = pending.next().await {
        let (index, value) = result.map_err(|error| AuthError::internal(error.to_string()))??;
        *results
            .get_mut(index)
            .ok_or_else(|| AuthError::internal("Invalid storage result index"))? = Some(value);
        if !failed.load(std::sync::atomic::Ordering::SeqCst)
            && let Some(item) = items.next()
        {
            let (started, handle) = launch(item);
            results.push(None);
            started
                .await
                .map_err(|error| AuthError::internal(error.to_string()))?;
            pending.push(handle);
        }
    }
    Ok(results.into_iter().flatten().collect())
}
async fn reference_value(storage: &dyn ApiKeyStorage, reference: &str) -> AuthResult<JsValue> {
    Ok(storage
        .get(&ref_index(reference))
        .await?
        .and_then(|data| parse_value(&data).ok())
        .unwrap_or_else(|| JsValue::Array(Vec::new())))
}

type ReferenceSlots = Box<dyn Iterator<Item = JsValue> + Send>;

fn reference_shape_error(message: impl Into<String>) -> AuthError {
    AuthError::CallbackFailure(Box::new(AuthError::plugin("api-key", message)))
}

pub(super) fn reference_mutation_response(error: AuthError) -> AuthError {
    if let AuthError::CallbackFailure(cause) = &error
        && let AuthError::Plugin { plugin, message } = cause.as_ref()
        && plugin == "api-key"
    {
        return AuthError::Api {
            status: 500,
            code: None,
            message: message.clone(),
        };
    }
    error
}

fn reference_slots(raw: JsValue, fallback: bool) -> AuthResult<Option<ReferenceSlots>> {
    if let JsValue::Array(ids) = raw {
        return Ok((!ids.is_empty()).then(|| Box::new(ids.into_iter()) as ReferenceSlots));
    }
    let length = raw
        .property("length")
        .map_err(|_| reference_shape_error("Cannot read properties of null (reading 'length')"))?;
    let count = match &length {
        JsValue::Null | JsValue::Bool(false) => 0.0,
        JsValue::Bool(true) => 1.0,
        JsValue::Number(count) => *count,
        _ => alibi_core::utils::javascript::string_to_number(
            &length.coerce_string().map_err(reference_shape_error)?,
        )
        .unwrap_or(f64::NAN),
    };
    if fallback && count.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) {
        return Ok(None);
    }
    // mapConcurrent creates an array from the original length, then compares
    // worker indices with its numeric coercion.
    if length.as_f64().is_some()
        && (!(0.0..=f64::from(u32::MAX)).contains(&count) || count.fract() != 0.0)
    {
        return Err(reference_shape_error("Invalid array length"));
    }
    let count = if count >= 1.0 { count.ceil() } else { 0.0 };
    if count > f64::from(u32::MAX) {
        return Err(reference_shape_error("Invalid array length"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "The rounded count is bounded by the JavaScript array length"
    )]
    let count = count as u32;
    let indices = (0..count).map(move |index| {
        raw.property(&index.to_string())
            .unwrap_or(JsValue::Undefined)
    });
    Ok(Some(Box::new(indices)))
}

fn update_reference(raw: JsValue, id: &str, add: bool) -> AuthResult<JsValue> {
    match raw {
        JsValue::Array(mut values) => {
            if add {
                if !values.iter().any(|entry| entry.as_str() == Some(id)) {
                    values.push(JsValue::String(id.into()));
                }
            } else {
                values.retain(|entry| entry.as_str() != Some(id));
            }
            Ok(JsValue::Array(values))
        }
        JsValue::String(value) if add => {
            if value.contains(&JsString::from(id)) {
                return Ok(JsValue::String(value));
            }
            let mut values: Vec<_> = char::decode_utf16(value.code_units().iter().copied())
                .map(|codepoint| {
                    JsValue::String(match codepoint {
                        Ok(character) => character.to_string().into(),
                        Err(error) => JsString::from_code_units(vec![error.unpaired_surrogate()]),
                    })
                })
                .collect();
            values.push(JsValue::String(id.into()));
            Ok(JsValue::Array(values))
        }
        _ => {
            let operation = if add { "includes" } else { "filter" };
            Err(reference_shape_error(if raw.is_null() {
                format!("Cannot read properties of null (reading '{operation}')")
            } else {
                format!("ids.{operation} is not a function")
            }))
        }
    }
}
async fn modify_reference(
    storage: &dyn ApiKeyStorage,
    reference: &str,
    id: &str,
    add: bool,
) -> AuthResult<()> {
    static LOCKS: OnceLock<
        tokio::sync::Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    > = OnceLock::new();
    let index = ref_index(reference);
    let lock = {
        let mut locks = LOCKS.get_or_init(Default::default).lock().await;
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(&index).and_then(std::sync::Weak::upgrade) {
            lock
        } else {
            let lock = Arc::new(tokio::sync::Mutex::new(()));
            _ = locks.insert(index.clone(), Arc::downgrade(&lock));
            lock
        }
    };
    let _guard = lock.lock().await;
    let raw = reference_value(storage, reference).await?;
    let updated = update_reference(raw, id, add)?;
    if updated.as_array().is_some_and(<[_]>::is_empty)
        || updated.as_js_string().is_some_and(JsString::is_empty)
    {
        storage.delete(&index).await
    } else {
        storage
            .set(&index, &alibi_core::utils::json::to_string(&updated)?, None)
            .await
    }
}

pub(super) async fn remove_storage(
    storage: Arc<dyn ApiKeyStorage>,
    key: &ApiKey,
    fallback: bool,
) -> AuthResult<()> {
    let hash = hash_index(&key.key_hash);
    let id = id_index(&key.id);
    let reference = ref_index(&key.reference_id);
    let mut operations = vec![
        spawn_delete(Arc::clone(&storage), hash),
        spawn_delete(Arc::clone(&storage), id),
    ];
    if fallback {
        operations.push(spawn_delete(storage, reference));
    } else {
        let reference = key.reference_id.clone();
        let id = key.id.clone();
        operations.push(start_storage_task(async move {
            modify_reference(storage.as_ref(), &reference, &id, false).await
        }));
    }
    storage_results(operations).await.map(|_| ())
}

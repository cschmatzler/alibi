use super::fetch::{CacheHeaders, DocumentReply, FailureKind, FetchFailure, fetch_document};
use super::{CimdClientEvent, CimdOptions, is_cimd_client_id_url_candidate};
use crate::oauth_provider::{
    OAuthClientDiscovery, OAuthClientMetadata, OAuthClientMetadataResourceFetch,
    OAuthProviderPlugin, RegisterClientMetadataDocumentInput,
};
use alibi_core::store::OAuthClient;
use alibi_core::{AuthError, AuthResult, AuthSchema, CallbackContext};
use chrono::{DateTime, Utc};
use futures_util::future::{AbortHandle, Abortable, BoxFuture, FutureExt as _, Shared};
use indexmap::IndexMap;
use std::{
    collections::VecDeque,
    fmt,
    marker::PhantomData,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const DISCOVERY_ID: &str = "cimd";
const BUDGET_WINDOW: Duration = Duration::from_secs(60);
const REFRESH_COOLDOWN: Duration = Duration::from_secs(60);
const REFUSAL_WINDOW: Duration = Duration::from_secs(300);
const FETCH_LEASE: Duration = Duration::from_secs(10);

type FetchResult = Result<Option<Arc<Metadata>>, FetchFailure>;
type FetchTask = Shared<BoxFuture<'static, FetchResult>>;

#[derive(Debug)]
struct Metadata {
    document: OAuthClientMetadata,
    headers: CacheHeaders,
    fresh_until: Option<Instant>,
    saved: AtomicBool,
}

impl Metadata {
    fn fresh(&self, now: Instant) -> bool {
        self.fresh_until.is_none_or(|expires| expires > now)
    }
}

struct InFlight {
    origin: String,
    permit: Arc<FetchPermit>,
    task: FetchTask,
}

struct FetchPermit {
    started_at: Instant,
    abort: AbortHandle,
    state: AtomicU8,
}

impl FetchPermit {
    const DISCARDED: u8 = 1;
    const STARTER_CLOSED: u8 = 2;

    fn update(&self, flag: u8) {
        // A live request still observes its own callback finish before resolving again.
        // Once it ends, an abandoned fetch no longer needs a background task.
        let state = self.state.fetch_or(flag, Ordering::AcqRel) | flag;
        if state == Self::DISCARDED | Self::STARTER_CLOSED {
            self.abort.abort();
        }
    }
}

struct StartedFetch {
    permit: Arc<FetchPermit>,
    task: FetchTask,
}

impl StartedFetch {
    async fn wait(self) -> FetchResult {
        self.task.clone().await
    }
}

impl Drop for StartedFetch {
    fn drop(&mut self) {
        self.permit.update(FetchPermit::STARTER_CLOSED);
    }
}

#[derive(Default)]
struct Cache {
    documents: IndexMap<String, Arc<Metadata>>,
    pending: IndexMap<String, InFlight>,
    retired: IndexMap<String, Arc<FetchPermit>>,
    attempted: IndexMap<String, Instant>,
    origins: IndexMap<String, VecDeque<Instant>>,
    starts: VecDeque<Instant>,
    transient: IndexMap<String, (Instant, String)>,
    terminal: IndexMap<String, DateTime<Utc>>,
    last_terminal_eviction: Option<DateTime<Utc>>,
}

struct Resolver<S: AuthSchema> {
    options: Arc<CimdOptions>,
    cache: Arc<Mutex<Cache>>,
    schema: PhantomData<fn() -> S>,
}

impl<S: AuthSchema> fmt::Debug for Resolver<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CimdClientDiscovery")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// Create a discovery source for `OAuthProviderConfig::client_discoveries`.
pub fn create_cimd_client_discovery<S: AuthSchema>(
    options: CimdOptions,
) -> AuthResult<Arc<dyn OAuthClientDiscovery>> {
    if options.max_cache_entries == 0 {
        return Err(AuthError::config(
            "cimd maxCacheEntries must be a positive integer",
        ));
    }
    let limits = &options.fetch_policy;
    for (name, limit) in [
        (
            "maximumConcurrentFetches",
            limits.maximum_concurrent_fetches,
        ),
        (
            "maximumConcurrentFetchesPerOrigin",
            limits.maximum_concurrent_fetches_per_origin,
        ),
        ("maximumFetchesPerMinute", limits.maximum_fetches_per_minute),
        (
            "maximumFetchesPerOriginPerMinute",
            limits.maximum_fetches_per_origin_per_minute,
        ),
    ] {
        if limit == 0 {
            return Err(AuthError::config(format!(
                "cimd metadataFetchPolicy.{name} must be a positive integer"
            )));
        }
    }
    if options
        .metadata_stale_if_error
        .is_some_and(|age| age > Duration::from_secs(86400))
    {
        return Err(AuthError::config(
            "cimd metadataStaleIfError must be a non-negative number of seconds or duration string of at most 24 hours",
        ));
    }
    Ok(Arc::new(Resolver::<S> {
        options: Arc::new(options),
        cache: Arc::default(),
        schema: PhantomData,
    }))
}

#[async_trait::async_trait]
impl<S: AuthSchema> OAuthClientDiscovery for Resolver<S> {
    fn id(&self) -> &str {
        DISCOVERY_ID
    }

    fn matches(&self, client_id: &str) -> bool {
        is_cimd_client_id_url_candidate(client_id)
    }

    fn discovery_metadata(&self) -> serde_json::Map<String, serde_json::Value> {
        serde_json::Map::from_iter([("client_id_metadata_document_supported".into(), true.into())])
    }

    fn metadata_resource_fetch(&self) -> Option<Arc<dyn OAuthClientMetadataResourceFetch>> {
        Some(self.options.fetch_client_metadata_resource.clone())
    }

    fn jwks_stale_if_error(&self) -> Option<f64> {
        self.options
            .metadata_stale_if_error
            .map(|age| age.as_secs_f64())
    }

    async fn is_cross_origin_jwks_uri_allowed(
        &self,
        context: &CallbackContext,
        client_id: &str,
        url: &str,
    ) -> AuthResult<bool> {
        match &self.options.hooks {
            Some(hooks) => {
                hooks
                    .cross_origin_jwks_allowed(client_id, url, context)
                    .await
            }
            None => Ok(false),
        }
    }

    async fn resolve(
        &self,
        context: &CallbackContext,
        client_id: &str,
        existing: Option<OAuthClient>,
    ) -> AuthResult<Option<OAuthClient>> {
        if !self.matches(client_id) {
            return Ok(None);
        }
        let ctx = context.context::<S>().ok_or_else(|| {
            AuthError::config("CIMD discovery was configured for a different authentication schema")
        })?;
        let provider = ctx.extensions.get::<OAuthProviderPlugin>().ok_or_else(|| {
            AuthError::config("cimd discovery invoked without the oauth-provider plugin installed")
        })?;
        let origin = url::Url::parse(client_id)
            .map_err(|_| FetchFailure::rejected("client_id is not a valid URL").into_auth_error())?
            .origin()
            .ascii_serialization();
        let mut resolving_again = false;
        let metadata = loop {
            let prepared = {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = Instant::now();
                let cached = cache.documents.shift_remove(client_id);
                if let Some(entry) = &cached {
                    _ = cache.documents.insert(client_id.into(), entry.clone());
                }
                if let Some(entry) = cached.as_ref().filter(|entry| entry.fresh(now)) {
                    if !resolving_again && existing.is_some() && entry.saved.load(Ordering::Acquire)
                    {
                        return Ok(existing);
                    }
                    Lookup::Document(entry.clone())
                } else if self.permit_stale(&cache, client_id, existing.as_ref())
                    && let Some((failed_at, reason)) = cache.transient.get(client_id)
                    && now.saturating_duration_since(*failed_at) < REFRESH_COOLDOWN
                {
                    log_stale(client_id, reason);
                    return Ok(existing);
                } else if let Some(pending) = cache.pending.get(client_id) {
                    Lookup::Join(pending.permit.clone(), pending.task.clone())
                } else {
                    Lookup::Start(
                        self.start_fetch(&mut cache, context, client_id, &origin, cached, now),
                    )
                }
            };
            let outcome = match prepared {
                Lookup::Document(entry) => break entry,
                Lookup::Start(Ok(task)) => task.wait().await,
                Lookup::Start(Err(error)) => Err(error),
                Lookup::Join(permit, task) => self.join_fetch(client_id, &permit, task).await,
            };
            match outcome {
                Ok(Some(entry)) => break entry,
                Ok(None) => resolving_again = true,
                Err(error) => {
                    if self.handle_fetch_failure(client_id, existing.as_ref(), &error) {
                        return Ok(existing);
                    }
                    return Err(error.into_auth_error());
                }
            }
        };
        let mut registration = metadata.document.clone();
        _ = registration
            .metadata
            .redirect_uris
            .get_or_insert_with(Vec::new);
        let result = provider
            .register_client_metadata_document(
                RegisterClientMetadataDocumentInput {
                    client_id: client_id.into(),
                    client_discovery_id: self.id().into(),
                    metadata: registration,
                    existing_client: existing.clone(),
                },
                ctx,
            )
            .await;
        let registration = match result {
            Ok(registration) => {
                metadata.saved.store(true, Ordering::Release);
                let cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(current) = cache.documents.get(client_id)
                    && !Arc::ptr_eq(current, &metadata)
                {
                    current.saved.store(false, Ordering::Release);
                }
                registration
            }
            Err(failure) => {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if cache
                    .documents
                    .get(client_id)
                    .is_some_and(|entry| Arc::ptr_eq(entry, &metadata))
                {
                    _ = cache.documents.shift_remove(client_id);
                }
                cache.record_attempt(client_id, Instant::now(), self.options.max_cache_entries);
                if failure.error.status_code() == 400
                    && self.permit_stale(&cache, client_id, existing.as_ref())
                {
                    cache.record_terminal(client_id, Utc::now(), &self.options);
                }
                return Err(failure.error);
            }
        };
        if let Some(hooks) = &self.options.hooks {
            let event = CimdClientEvent {
                client: &registration.client,
                previous_client: existing.as_ref(),
                client_metadata_document: &metadata.document,
                context,
            };
            let notified = if registration.created {
                hooks.on_client_created(event).await
            } else if existing.is_some() {
                hooks.on_client_refreshed(event).await
            } else {
                Ok(())
            };
            if let Err(error) = notified {
                tracing::warn!(%error, "CIMD client notification failed");
            }
        }
        Ok(Some(registration.client))
    }
}

enum Lookup {
    Document(Arc<Metadata>),
    Start(Result<StartedFetch, FetchFailure>),
    Join(Arc<FetchPermit>, FetchTask),
}

impl<S: AuthSchema> Resolver<S> {
    async fn join_fetch(
        &self,
        id: &str,
        permit: &Arc<FetchPermit>,
        task: FetchTask,
    ) -> FetchResult {
        match tokio::time::timeout(FETCH_LEASE, task).await {
            Ok(result) => result,
            Err(_) => {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if cache.take_pending(id, permit).is_some() {
                    _ = cache.attempted.shift_remove(id);
                    permit.update(FetchPermit::DISCARDED);
                }
                Ok(None)
            }
        }
    }

    fn start_fetch(
        &self,
        cache: &mut Cache,
        context: &CallbackContext,
        client_id: &str,
        origin: &str,
        cached: Option<Arc<Metadata>>,
        now: Instant,
    ) -> Result<StartedFetch, FetchFailure> {
        cache.retire_expired(now, self.options.max_cache_entries);
        cache.reserve(client_id, origin, now, &self.options)?;
        if let Some(old) = cache.retired.shift_remove(client_id) {
            old.update(FetchPermit::DISCARDED);
        }
        let options = self.options.clone();
        let state = Arc::downgrade(&self.cache);
        let context = context.clone();
        let id = client_id.to_owned();
        let (abort, registration) = AbortHandle::new_pair();
        let permit = Arc::new(FetchPermit {
            started_at: now,
            abort,
            state: AtomicU8::new(0),
        });
        let owner = permit.clone();
        let fetch = async move {
            let result =
                fetch_document(
                    &options,
                    &context,
                    &id,
                    cached.as_ref().map(|entry| &entry.headers),
                )
                .await
                .and_then(|reply| match reply {
                    DocumentReply::Modified(document, headers) => Ok((document, headers)),
                    DocumentReply::NotModified(headers) => {
                        let cached = cached.as_ref().ok_or_else(|| FetchFailure::rejected(
                            "Metadata document returned 304 without a validated cached document",
                        ))?;
                        Ok((
                            cached.document.clone(),
                            cached.headers.clone().merge(headers),
                        ))
                    }
                });
            let result = if let Some(state) = state.upgrade() {
                state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .complete_fetch(&id, &owner, cached.as_deref(), &options, result)
            } else {
                Err(FetchFailure::capacity(
                    "metadata discovery state was discarded",
                ))
            };
            result
        };
        let task = Abortable::new(fetch, registration)
            .map(|result| result.unwrap_or(Ok(None)))
            .boxed()
            .shared();
        _ = cache.pending.insert(
            client_id.into(),
            InFlight {
                origin: origin.into(),
                permit: permit.clone(),
                task: task.clone(),
            },
        );
        // The fetch belongs to the discovery instance from this point. Dropping
        // any waiting request does not strand the shared budget permit.
        _ = tokio::spawn(task.clone());
        Ok(StartedFetch { permit, task })
    }

    fn permit_stale(&self, cache: &Cache, client_id: &str, existing: Option<&OAuthClient>) -> bool {
        let Some(validated_at) = existing.and_then(|client| client.updated_at) else {
            return false;
        };
        !cache.terminal.contains_key(client_id)
            && cache
                .last_terminal_eviction
                .is_none_or(|timestamp| validated_at > timestamp)
            && self.options.metadata_stale_if_error.is_some_and(|bound| {
                (Utc::now() - validated_at).to_std().unwrap_or_default() <= bound
            })
    }

    fn handle_fetch_failure(
        &self,
        client_id: &str,
        existing: Option<&OAuthClient>,
        error: &FetchFailure,
    ) -> bool {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.permit_stale(&cache, client_id, existing) {
            return false;
        }
        match error.kind {
            FailureKind::Transient => {
                insert_bounded(
                    &mut cache.transient,
                    client_id,
                    (Instant::now(), error.reason.clone()),
                    self.options.max_cache_entries,
                );
                log_stale(client_id, &error.reason);
                true
            }
            FailureKind::Capacity => {
                if let Some((failed_at, reason)) = cache.transient.get(client_id)
                    && failed_at.elapsed() <= REFUSAL_WINDOW
                {
                    log_stale(client_id, reason);
                    return true;
                }
                false
            }
            FailureKind::Rejected => {
                cache.record_terminal(client_id, Utc::now(), &self.options);
                false
            }
            FailureKind::Transport => false,
        }
    }
}

impl Cache {
    fn take_pending(&mut self, id: &str, permit: &Arc<FetchPermit>) -> Option<InFlight> {
        if self
            .pending
            .get(id)
            .is_some_and(|pending| Arc::ptr_eq(&pending.permit, permit))
        {
            self.pending.shift_remove(id)
        } else {
            None
        }
    }

    fn retire_expired(&mut self, now: Instant, limit: usize) {
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(id, pending)| {
                (now.saturating_duration_since(pending.permit.started_at) >= FETCH_LEASE)
                    .then(|| (id.clone(), pending.permit.clone()))
            })
            .collect();
        for (id, permit) in expired {
            _ = self.pending.shift_remove(&id);
            _ = self.attempted.shift_remove(&id);
            if self.retired.len() >= limit
                && let Some((_, oldest)) = self.retired.shift_remove_index(0)
            {
                oldest.update(FetchPermit::DISCARDED);
            }
            _ = self.retired.insert(id, permit);
        }
    }

    fn reserve(
        &mut self,
        id: &str,
        origin: &str,
        now: Instant,
        options: &CimdOptions,
    ) -> Result<(), FetchFailure> {
        let policy = &options.fetch_policy;
        if self.attempted.get(id).is_some_and(|start| {
            now.saturating_duration_since(*start) < policy.minimum_fetch_interval
        }) {
            return Err(FetchFailure::capacity(
                "metadata document fetch is within the per-client minimum interval",
            ));
        }
        self.attempted.retain(|client, start| {
            self.pending.contains_key(client)
                || now.saturating_duration_since(*start) < policy.minimum_fetch_interval
        });
        if self.attempted.len() >= options.max_cache_entries && !self.attempted.contains_key(id) {
            return Err(FetchFailure::capacity(
                "metadata fetch client state is at capacity",
            ));
        }
        self.origins.retain(|origin, starts| {
            prune(starts, now);
            !starts.is_empty() || self.pending.values().any(|flight| &flight.origin == origin)
        });
        if self.origins.len() >= options.max_cache_entries && !self.origins.contains_key(origin) {
            return Err(FetchFailure::capacity(
                "metadata fetch origin state is at capacity",
            ));
        }
        if self.pending.len() >= policy.maximum_concurrent_fetches {
            return Err(FetchFailure::capacity(
                "global metadata fetch concurrency limit exceeded",
            ));
        }
        if self
            .pending
            .values()
            .filter(|pending| pending.origin == origin)
            .count()
            >= policy.maximum_concurrent_fetches_per_origin
        {
            return Err(FetchFailure::capacity(
                "metadata fetch concurrency limit exceeded for client origin",
            ));
        }
        prune(&mut self.starts, now);
        if self.starts.len() >= policy.maximum_fetches_per_minute {
            return Err(FetchFailure::capacity(
                "global metadata fetch rate limit exceeded",
            ));
        }
        let origin_starts = self.origins.entry(origin.into()).or_default();
        if origin_starts.len() >= policy.maximum_fetches_per_origin_per_minute {
            return Err(FetchFailure::capacity(
                "metadata fetch rate limit exceeded for client origin",
            ));
        }
        self.starts.push_back(now);
        origin_starts.push_back(now);
        self.record_attempt(id, now, options.max_cache_entries);
        Ok(())
    }

    fn complete_fetch(
        &mut self,
        id: &str,
        permit: &Arc<FetchPermit>,
        cached: Option<&Metadata>,
        options: &CimdOptions,
        fetched: Result<(OAuthClientMetadata, CacheHeaders), FetchFailure>,
    ) -> FetchResult {
        if self.take_pending(id, permit).is_none() {
            if !self
                .retired
                .get(id)
                .is_some_and(|retired| Arc::ptr_eq(retired, permit))
            {
                return Ok(None);
            }
            _ = self.retired.shift_remove(id);
            let current = self.documents.get(id).map(Arc::as_ptr);
            if fetched.is_err()
                || self.pending.contains_key(id)
                || current != cached.map(std::ptr::from_ref)
            {
                return Ok(None);
            }
        }
        let (document, headers) = match fetched {
            Ok(value) => value,
            Err(error) => {
                if error.kind == FailureKind::Capacity {
                    _ = self.attempted.shift_remove(id);
                } else {
                    self.record_attempt(id, Instant::now(), options.max_cache_entries);
                }
                if error.kind == FailureKind::Rejected || error.kind == FailureKind::Transport {
                    _ = self.transient.shift_remove(id);
                }
                return Err(error);
            }
        };
        _ = self.attempted.shift_remove(id);
        _ = self.transient.shift_remove(id);
        _ = self.terminal.shift_remove(id);
        _ = self.documents.shift_remove(id);
        let freshness = headers.freshness(options.metadata_revalidation_interval, Utc::now());
        let entry = Arc::new(Metadata {
            document,
            headers,
            fresh_until: freshness.and_then(|lifetime| Instant::now().checked_add(lifetime)),
            saved: AtomicBool::new(false),
        });
        if freshness.is_some() {
            insert_bounded(
                &mut self.documents,
                id,
                entry.clone(),
                options.max_cache_entries,
            );
        }
        Ok(Some(entry))
    }

    fn record_attempt(&mut self, client: &str, when: Instant, limit: usize) {
        if self.attempted.len() < limit || self.attempted.contains_key(client) {
            _ = self.attempted.shift_remove(client);
            _ = self.attempted.insert(client.into(), when);
        }
    }

    fn record_terminal(&mut self, client: &str, now: DateTime<Utc>, options: &CimdOptions) {
        let Some(stale_bound) = options.metadata_stale_if_error else {
            return;
        };
        if self.terminal.contains_key(client) {
            return;
        }
        let limit = options.max_cache_entries;
        if self.terminal.len() >= limit {
            let expired = self
                .terminal
                .values()
                .take_while(|failed_at| {
                    (now - **failed_at)
                        .to_std()
                        .is_ok_and(|age| age > stale_bound)
                })
                .count();
            drop(self.terminal.drain(..expired));
        }
        if self.terminal.len() >= limit {
            _ = self.terminal.shift_remove_index(0);
            self.last_terminal_eviction = Some(now);
        }
        _ = self.terminal.insert(client.into(), now);
    }
}

fn insert_bounded<T>(map: &mut IndexMap<String, T>, key: &str, value: T, limit: usize) {
    _ = map.shift_remove(key);
    if map.len() >= limit {
        _ = map.shift_remove_index(0);
    }
    _ = map.insert(key.into(), value);
}

fn prune(starts: &mut VecDeque<Instant>, now: Instant) {
    while starts
        .front()
        .is_some_and(|start| now.saturating_duration_since(*start) >= BUDGET_WINDOW)
    {
        _ = starts.pop_front();
    }
}

fn log_stale(client_id: &str, reason: &str) {
    tracing::warn!(
        client_id,
        reason,
        "CIMD is serving a previously validated stored client"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_provider::cimd::DnsPinnedCimdTransport;
    use chrono::TimeDelta;

    #[test]
    fn terminal_eviction_advances_the_watermark_only_for_live_records() {
        let mut cache = Cache::default();
        let mut options = CimdOptions::new(Arc::new(DnsPinnedCimdTransport));
        options.max_cache_entries = 1;
        options.metadata_stale_if_error = Some(Duration::from_secs(300));
        let original = DateTime::from_timestamp(1_750_000_000, 0).unwrap();
        let expired = original + TimeDelta::seconds(301);
        cache.record_terminal("expired", original, &options);
        cache.record_terminal("live", expired, &options);
        assert_eq!(cache.last_terminal_eviction, None);
        assert!(!cache.terminal.contains_key("expired"));

        let boundary = expired + TimeDelta::seconds(300);
        cache.record_terminal("replacement", boundary, &options);
        assert_eq!(cache.last_terminal_eviction, Some(boundary));
        assert_eq!(cache.terminal.keys().collect::<Vec<_>>(), ["replacement"]);
    }
}

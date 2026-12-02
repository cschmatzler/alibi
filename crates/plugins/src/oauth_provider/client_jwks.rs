//! Bounded remote client metadata transport and provider-scoped public-key caching.
use alibi_core::store::OAuthClient;
use alibi_core::{AuthContext, AuthError, AuthRequest, AuthResult, AuthSchema, Headers};
use async_trait::async_trait;
use futures_util::future::{BoxFuture, FutureExt, Shared};
use indexmap::IndexMap;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// Cancellation exposed to an application-owned client metadata transport.
#[derive(Clone, Debug)]
pub struct OAuthClientMetadataAbortSignal {
    receiver: watch::Receiver<bool>,
    _keepalive: watch::Sender<bool>,
}
pub(super) fn metadata_fetch_abort_signal() -> (OAuthClientMetadataAbortSignal, watch::Sender<bool>)
{
    let (sender, receiver) = watch::channel(false);
    let signal = OAuthClientMetadataAbortSignal {
        receiver,
        _keepalive: sender.clone(),
    };
    (signal, sender)
}

impl OAuthClientMetadataAbortSignal {
    #[must_use]
    pub fn aborted(&self) -> bool {
        *self.receiver.borrow()
    }
    /// Wait until the resource request's abort signal fires.
    pub async fn cancelled(&self) {
        let mut receiver = self.receiver.clone();
        loop {
            let aborted = *receiver.borrow_and_update();
            if aborted || receiver.changed().await.is_err() {
                return;
            }
        }
    }
}
/// Actual options supplied to a configured metadata resource fetch callback.
#[derive(Clone, Debug)]
pub struct OAuthClientMetadataFetchOptions {
    pub headers: Headers,
    pub redirect: &'static str,
    pub signal: OAuthClientMetadataAbortSignal,
}
impl Default for OAuthClientMetadataFetchOptions {
    fn default() -> Self {
        Self {
            headers: Headers::new(),
            redirect: "manual",
            signal: metadata_fetch_abort_signal().0,
        }
    }
}
/// A streaming HTTP response and its redirect history, matching a fetch Response.
#[derive(Debug)]
pub struct OAuthClientMetadataFetchResponse {
    pub response: reqwest::Response,
    pub redirected: bool,
}
/// Application-owned network boundary for a discovered client's referenced resources.
#[async_trait]
pub trait OAuthClientMetadataResourceFetch: Send + Sync + std::fmt::Debug {
    async fn fetch(
        &self,
        url: &str,
        options: OAuthClientMetadataFetchOptions,
    ) -> AuthResult<OAuthClientMetadataFetchResponse>;
}

const FETCH_ERROR: &str = "failed to fetch client JWKS";
const MAX_BYTES: usize = 64 * 1024;
const FRESH_MS: i64 = 300_000;
const DEFAULT_STALE_MS: i64 = 600_000;

#[derive(Clone, Debug)]
struct Entry {
    jwks: Value,
    fetched_at: i64,
    sequence: u64,
}
#[derive(Clone, Copy, Debug)]
pub(super) enum FetchFailure {
    Invalid,
    Rejected,
    Transient,
    Transport,
    Capacity,
}
type FetchResult = Result<Value, FetchFailure>;
type PendingFetch = Shared<BoxFuture<'static, FetchResult>>;

#[derive(Clone, Debug)]
struct Pending {
    started_at: Instant,
    sequence: u64,
    future: PendingFetch,
}

#[derive(Clone, Copy, Debug)]
struct CachedFailure {
    transient_at: Option<i64>,
    sequence: u64,
}

const MAX_CACHE_ENTRIES: usize = 500;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const SETTLE_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Debug, Default)]
struct CacheState {
    entries: IndexMap<String, Entry>,
    failures: IndexMap<String, CachedFailure>,
    pending: HashMap<String, Pending>,
    sequence: u64,
}

impl CacheState {
    fn set_keys(&mut self, key: String, entry: Entry) -> Value {
        if self
            .failures
            .get(&key)
            .is_some_and(|failure| failure.sequence < entry.sequence)
        {
            _ = self.failures.shift_remove(&key);
        }
        if let Some(current) = self.entries.get(&key)
            && current.sequence > entry.sequence
        {
            return current.jwks.clone();
        }
        let jwks = entry.jwks.clone();
        _ = self.entries.shift_remove(&key);
        _ = self.entries.insert(key, entry);
        if self.entries.len() > MAX_CACHE_ENTRIES {
            _ = self.entries.shift_remove_index(0);
        }
        jwks
    }

    fn record_failure(&mut self, key: &str, sequence: u64, failure: FetchFailure) {
        if matches!(failure, FetchFailure::Capacity)
            || self
                .entries
                .get(key)
                .is_some_and(|entry| entry.sequence > sequence)
        {
            return;
        }
        let terminal = matches!(failure, FetchFailure::Invalid | FetchFailure::Rejected);
        if !terminal
            && self
                .failures
                .get(key)
                .is_some_and(|failure| failure.transient_at.is_none())
        {
            return;
        }
        _ = self.failures.shift_remove(key);
        if matches!(failure, FetchFailure::Transport) {
            return;
        }
        _ = self.failures.insert(
            key.to_owned(),
            CachedFailure {
                transient_at: (!terminal).then(|| chrono::Utc::now().timestamp_millis()),
                sequence,
            },
        );
        if self.failures.len() > MAX_CACHE_ENTRIES
            && let Some((oldest, record)) = self.failures.shift_remove_index(0)
            && record.transient_at.is_none()
        {
            _ = self.entries.shift_remove(&oldest);
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Cache(Mutex<CacheState>);
impl Cache {
    fn state(&self) -> AuthResult<std::sync::MutexGuard<'_, CacheState>> {
        self.0
            .lock()
            .map_err(|_| AuthError::internal("JWKS cache unavailable"))
    }

    pub(super) fn sequence(&self) -> AuthResult<u64> {
        Ok(self.state()?.sequence)
    }

    fn get(&self, key: &str) -> AuthResult<(Option<Entry>, Option<CachedFailure>)> {
        let mut state = self.state()?;
        let failure = state.failures.get(key).copied();
        let Some((key, entry)) = state.entries.shift_remove_entry(key) else {
            return Ok((None, failure));
        };
        _ = state.entries.insert(key, entry.clone());
        Ok((Some(entry), failure))
    }

    fn start(
        self: &Arc<Self>,
        key: &str,
        uri: &str,
        fetcher: Option<Arc<dyn OAuthClientMetadataResourceFetch>>,
        min_sequence: u64,
    ) -> AuthResult<(Pending, bool)> {
        let mut state = self.state()?;
        let started_at = Instant::now();
        // Existing callers can still settle an expired fetch, but a new caller must not join it.
        state
            .pending
            .retain(|_, pending| started_at - pending.started_at < REQUEST_TIMEOUT);
        if let Some(pending) = state.pending.get(key)
            && pending.sequence >= min_sequence
        {
            return Ok((pending.clone(), true));
        }

        let sequence = state.sequence;
        state.sequence += 1;
        let fetched_at = chrono::Utc::now().timestamp_millis();
        let key = key.to_owned();
        let result_key = key.clone();
        let uri = uri.to_owned();
        // Publish success once per shared fetch without keeping the provider alive.
        let cache = Arc::downgrade(self);
        let future = async move {
            let result = tokio::time::timeout_at(started_at + SETTLE_TIMEOUT, fetch(&uri, fetcher))
                .await
                .unwrap_or(Err(FetchFailure::Transport));
            let Some(cache) = cache.upgrade() else {
                return result;
            };
            let Ok(mut state) = cache.state() else {
                return Err(FetchFailure::Transport);
            };
            if state
                .pending
                .get(&result_key)
                .is_some_and(|pending| pending.sequence == sequence)
            {
                _ = state.pending.remove(&result_key);
            }
            result.map(|jwks| {
                state.set_keys(
                    result_key,
                    Entry {
                        jwks,
                        fetched_at,
                        sequence,
                    },
                )
            })
        }
        .boxed()
        .shared();
        let pending = Pending {
            started_at,
            sequence,
            future,
        };
        _ = state.pending.insert(key, pending.clone());
        Ok((pending, false))
    }

    async fn load(
        self: &Arc<Self>,
        key: &str,
        uri: &str,
        fetcher: Option<Arc<dyn OAuthClientMetadataResourceFetch>>,
        min_sequence: u64,
        record_failures: bool,
    ) -> AuthResult<FetchResult> {
        let (first, joined) = self.start(key, uri, fetcher.clone(), min_sequence)?;
        let first_result = first.future.await;
        let (sequence, result) = if joined && first_result.is_err() {
            let next_sequence = min_sequence.max(first.sequence.saturating_add(1));
            let (retry, _) = self.start(key, uri, fetcher, next_sequence)?;
            (retry.sequence, retry.future.await)
        } else {
            (first.sequence, first_result)
        };
        if record_failures && let Err(failure) = result {
            self.state()?.record_failure(key, sequence, failure);
        }
        Ok(result)
    }
}
fn stale_if_error_ms(discovery: Option<&dyn super::OAuthClientDiscovery>) -> f64 {
    discovery
        .and_then(super::OAuthClientDiscovery::jwks_stale_if_error)
        .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)
        .map_or(0.0, |seconds| seconds.min(86_400.0) * 1000.0)
}

fn owner(client: &OAuthClient) -> Option<&str> {
    client
        .metadata
        .get("client_discovery_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
}
fn uri(client: &OAuthClient) -> Option<&str> {
    client
        .metadata
        .get("jwks_uri")
        .and_then(Value::as_str)
        .filter(|uri| !uri.is_empty())
}
fn cache_key(client: &OAuthClient, uri: &str) -> String {
    format!(
        "{}:{uri}",
        client
            .metadata
            .get("client_discovery_id")
            .and_then(Value::as_str)
            .unwrap_or("managed")
    )
}
pub(super) async fn get<S: AuthSchema>(
    ctx: &AuthContext<S>,
    provider: &super::OAuthProviderPlugin,
    client: &OAuthClient,
    request: Option<&AuthRequest>,
) -> AuthResult<Result<Value, &'static str>> {
    if let Some(inline) = client
        .metadata
        .get("jwks")
        .filter(|value| !value.is_null() && *value != "")
    {
        return Ok(Ok(if let Some(raw) = inline.as_str() {
            alibi_core::utils::json::parse_value(raw)
                .map_err(|_| AuthError::internal("Invalid stored client JWKS"))?
                .to_json_value()?
        } else {
            inline.clone()
        }));
    }
    let Some(uri) = uri(client) else {
        return Ok(Err("client has no JWKS configured"));
    };
    let discovery = owner(client).and_then(|id| provider.client_discovery(id));
    let fetcher = discovery.and_then(super::OAuthClientDiscovery::metadata_resource_fetch);
    if owner(client).is_some() && fetcher.is_none() {
        return Ok(Err(
            "client discovery does not provide a metadata resource transport",
        ));
    }
    if let Some(error) = super::clients::remote_key_uri_error(uri) {
        return Ok(Err(error));
    }
    if !ctx.config.is_redirect_target_trusted(uri) {
        let trusted = match owner(client) {
            Some(id) => {
                provider
                    .allows_discovered_jwks_origin(ctx, request, id, &client.client_id, uri)
                    .await
            }
            None => false,
        };
        if !trusted {
            return Ok(Err("client jwks_uri is not trusted"));
        }
    }

    let now = chrono::Utc::now().timestamp_millis();
    let key = cache_key(client, uri);
    let cache = &provider.client_jwks;
    let (cached, failure) = cache.get(&key)?;
    let stale_ms = stale_if_error_ms(discovery);
    if let Some(entry) = cached {
        let age = now.saturating_sub(entry.fetched_at);
        if age < FRESH_MS
            || (age >= DEFAULT_STALE_MS
                && age as f64 <= stale_ms
                && failure
                    .and_then(|failure| failure.transient_at)
                    .is_some_and(|failed_at| now.saturating_sub(failed_at) < 60_000))
        {
            return Ok(Ok(entry.jwks));
        }
    }
    match cache.load(&key, uri, fetcher, 0, stale_ms > 0.0).await? {
        Ok(jwks) => Ok(Ok(jwks)),
        Err(FetchFailure::Invalid) => Ok(Err(FETCH_ERROR)),
        Err(failure) => {
            let (cached, previous) = cache.get(&key)?;
            let failed_at = chrono::Utc::now().timestamp_millis();
            Ok(cached
                .filter(|entry| {
                    let age = failed_at.saturating_sub(entry.fetched_at);
                    let extended = match failure {
                        FetchFailure::Transient => {
                            previous.is_none_or(|record| record.transient_at.is_some())
                        }
                        FetchFailure::Capacity => previous
                            .and_then(|record| record.transient_at)
                            .is_some_and(|at| failed_at.saturating_sub(at) <= FRESH_MS),
                        _ => false,
                    };
                    age < DEFAULT_STALE_MS || (extended && age as f64 <= stale_ms)
                })
                .map(|entry| entry.jwks)
                .ok_or(FETCH_ERROR))
        }
    }
}
pub(super) async fn refetch(
    provider: &super::OAuthProviderPlugin,
    client: &OAuthClient,
    min_sequence: u64,
) -> AuthResult<Option<Value>> {
    let Some(uri) = uri(client) else {
        return Ok(None);
    };
    let discovery = owner(client).and_then(|id| provider.client_discovery(id));
    let fetcher = discovery.and_then(super::OAuthClientDiscovery::metadata_resource_fetch);
    if owner(client).is_some() && fetcher.is_none() {
        return Ok(None);
    }
    Ok(provider
        .client_jwks
        .load(
            &cache_key(client, uri),
            uri,
            fetcher,
            min_sequence,
            stale_if_error_ms(discovery) > 0.0,
        )
        .await?
        .ok())
}
struct AbortTimer {
    task: tokio::task::JoinHandle<()>,
    sender: watch::Sender<bool>,
}
impl Drop for AbortTimer {
    fn drop(&mut self) {
        _ = self.sender.send(true);
        self.task.abort();
    }
}
async fn fetch(
    uri: &str,
    transport: Option<Arc<dyn OAuthClientMetadataResourceFetch>>,
) -> FetchResult {
    let (signal, sender) = metadata_fetch_abort_signal();
    let deadline = sender.clone();
    let task = tokio::spawn(async move {
        tokio::time::sleep(REQUEST_TIMEOUT).await;
        _ = deadline.send(true);
    });
    let _timer = AbortTimer { task, sender };
    let mut response = if let Some(transport) = transport {
        let mut headers = Headers::new();
        _ = headers.insert("accept", "application/json");
        transport
            .fetch(
                uri,
                OAuthClientMetadataFetchOptions {
                    headers,
                    redirect: "manual",
                    signal: signal.clone(),
                },
            )
            .await
            .map_err(|error| transport_failure(&error, signal.aborted()))?
    } else {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| transport_failure(&error, signal.aborted()))?;
        OAuthClientMetadataFetchResponse {
            response: client
                .get(uri)
                .header("accept", "application/json")
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
                .map_err(|error| transport_failure(&error, signal.aborted()))?,
            redirected: false,
        }
    };
    let status = response.response.status().as_u16();
    if response.redirected {
        return Err(FetchFailure::Rejected);
    }
    if matches!(status, 500 | 502 | 503 | 504) {
        return Err(FetchFailure::Transient);
    }
    if status != 200 {
        return Err(FetchFailure::Rejected);
    }
    let Some(content_type) = response_header(response.response.headers(), "content-type") else {
        return Err(FetchFailure::Rejected);
    };
    if !json_content_type(&content_type) {
        return Err(FetchFailure::Rejected);
    }
    if response_header(response.response.headers(), "content-length")
        .as_deref()
        .and_then(alibi_core::utils::javascript::string_to_number)
        .is_some_and(|length| length.is_finite() && length > 65_536.0)
    {
        return Err(FetchFailure::Rejected);
    }
    let mut bytes = Vec::new();
    loop {
        let chunk = tokio::select! {
            biased;
            () = signal.cancelled() => return Err(FetchFailure::Transient),
            chunk = response.response.chunk() => chunk,
        };
        let Some(chunk) = chunk.map_err(|error| transport_failure(&error, signal.aborted()))?
        else {
            break;
        };
        if bytes.len().saturating_add(chunk.len()) > MAX_BYTES {
            return Err(FetchFailure::Rejected);
        }
        bytes.extend_from_slice(&chunk);
    }
    let Ok(parsed) = parse_json_response(&bytes) else {
        return Err(FetchFailure::Invalid);
    };
    let valid = parsed
        .get("keys")
        .and_then(Value::as_array)
        .is_some_and(|keys| !keys.is_empty() && keys.iter().all(Value::is_object))
        && super::clients::public_jwks_error(&parsed).is_none();
    valid.then_some(parsed).ok_or(FetchFailure::Invalid)
}
pub(super) fn transport_failure(
    error: &(dyn std::error::Error + 'static),
    aborted: bool,
) -> FetchFailure {
    let mut current = Some(error);
    while let Some(error) = current {
        if error
            .downcast_ref::<reqwest::Error>()
            .is_some_and(reqwest::Error::is_timeout)
            || error
                .downcast_ref::<hyper::Error>()
                .is_some_and(hyper::Error::is_incomplete_message)
            || error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                use std::io::ErrorKind;
                matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionRefused
                        | ErrorKind::TimedOut
                        | ErrorKind::HostUnreachable
                        | ErrorKind::NetworkUnreachable
                        | ErrorKind::BrokenPipe
                )
            })
        {
            return FetchFailure::Transient;
        }
        if let Some(AuthError::Api {
            code: Some(code), ..
        }) = error.downcast_ref::<AuthError>()
            && (matches!(
                code.as_str(),
                "EAI_AGAIN"
                    | "ECONNRESET"
                    | "ECONNREFUSED"
                    | "ETIMEDOUT"
                    | "EHOSTUNREACH"
                    | "ENETUNREACH"
                    | "EPIPE"
                    | "UND_ERR_CONNECT_TIMEOUT"
                    | "UND_ERR_HEADERS_TIMEOUT"
                    | "UND_ERR_BODY_TIMEOUT"
                    | "UND_ERR_SOCKET"
            ) || (aborted && code == "ERR_CIMD_REQUEST_ABORTED"))
        {
            return FetchFailure::Transient;
        }
        if matches!(error.downcast_ref::<AuthError>(),
            Some(AuthError::Api { code: Some(code), .. }) if code == "ERR_CIMD_DNS_LOOKUP_LIMIT")
        {
            return FetchFailure::Capacity;
        }
        current = error.source();
    }
    FetchFailure::Transport
}
pub(super) fn response_header(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    let values = headers
        .get_all(name)
        .iter()
        .map(|value| {
            let value: String = value
                .as_bytes()
                .iter()
                .map(|&byte| char::from(byte))
                .collect();
            value.trim_matches([' ', '\t', '\r', '\n']).to_owned()
        })
        .collect::<Vec<_>>();
    (!values.is_empty()).then(|| values.join(", "))
}
pub(super) fn json_content_type(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    let Some(subtype) = value.strip_prefix("application/") else {
        return false;
    };
    let subtype = subtype
        .split(';')
        .next()
        .unwrap_or_default()
        .trim_end_matches(alibi_core::utils::javascript::is_whitespace);
    subtype == "json"
        || subtype.strip_suffix("+json").is_some_and(|prefix| {
            !prefix.is_empty()
                && prefix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
}

pub(super) fn parse_json_response(body: &[u8]) -> Result<Value, serde_json::Error> {
    let text = String::from_utf8_lossy(body);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    alibi_core::utils::json::parse_value(text)?.to_json_value()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    #[test]
    fn expired_pending_fetch_is_retired_before_joining() {
        let cache = Arc::new(Cache::default());
        let key = "registry:client";
        let uri = "https://example.test/keys";
        let (original, joined) = cache.start(key, uri, None, 0).unwrap();
        assert!(!joined);
        let (shared, joined) = cache.start(key, uri, None, 0).unwrap();
        assert!(joined);
        assert_eq!(shared.sequence, original.sequence);
        cache
            .state()
            .unwrap()
            .pending
            .get_mut(key)
            .unwrap()
            .started_at = Instant::now() - REQUEST_TIMEOUT;
        let (replacement, joined) = cache.start(key, uri, None, 0).unwrap();
        assert!(!joined);
        assert!(replacement.sequence > original.sequence);
    }

    #[test]
    fn failure_order_is_independent_of_cached_key_access() {
        let key = "registry:client";
        let record_keys = |state: &mut CacheState, sequence| {
            state.set_keys(
                key.into(),
                Entry {
                    jwks: serde_json::json!({"sequence": sequence}),
                    fetched_at: 0,
                    sequence,
                },
            )
        };
        let mut state = CacheState::default();
        _ = record_keys(&mut state, 1);
        state.record_failure(key, 2, FetchFailure::Transient);
        assert!(state.failures[key].transient_at.is_some());
        state.record_failure(key, 3, FetchFailure::Transport);
        assert!(!state.failures.contains_key(key));
        state.record_failure(key, 5, FetchFailure::Rejected);
        state.record_failure(key, 6, FetchFailure::Transient);
        state.record_failure(key, 7, FetchFailure::Capacity);
        _ = record_keys(&mut state, 4);
        assert_eq!(state.failures[key].sequence, 5);
        assert!(state.failures[key].transient_at.is_none());
        for index in 0..MAX_CACHE_ENTRIES {
            state.record_failure(&format!("other:{index}"), 8, FetchFailure::Transient);
        }
        assert_eq!(state.failures.len(), MAX_CACHE_ENTRIES);
        assert!(!state.failures.contains_key(key));
        assert!(!state.entries.contains_key(key));
        state.record_failure(key, 9, FetchFailure::Invalid);
        _ = record_keys(&mut state, 10);
        assert!(!state.failures.contains_key(key));
        assert_eq!(
            record_keys(&mut state, 9),
            serde_json::json!({"sequence": 10})
        );
    }

    #[derive(Debug, Default)]
    struct RecoveringTransport {
        requests: AtomicUsize,
        started: Notify,
        release: Notify,
    }

    #[async_trait]
    impl OAuthClientMetadataResourceFetch for RecoveringTransport {
        async fn fetch(
            &self,
            _uri: &str,
            _options: OAuthClientMetadataFetchOptions,
        ) -> AuthResult<OAuthClientMetadataFetchResponse> {
            if self.requests.fetch_add(1, Ordering::Relaxed) == 0 {
                self.started.notify_one();
                self.release.notified().await;
                return Err(AuthError::internal("key service unavailable"));
            }
            let response = http::Response::builder()
                .header("content-type", "application/json")
                .body(r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"HnE8ibL5CmLElUx9J5Uzf56nCgrjD4f_usPF59LbEsM"}]}"#)
                .unwrap()
                .into();
            Ok(OAuthClientMetadataFetchResponse {
                response,
                redirected: false,
            })
        }
    }

    #[tokio::test]
    async fn a_waiter_retries_after_its_joined_fetch_fails() {
        let cache = Arc::new(Cache::default());
        let transport = Arc::new(RecoveringTransport::default());
        let key = "registry:client";
        let uri = "https://example.test/keys";
        let first = tokio::spawn({
            let cache = cache.clone();
            let transport = transport.clone();
            async move {
                cache
                    .load(key, uri, Some(transport), 0, true)
                    .await
                    .unwrap()
            }
        });
        transport.started.notified().await;
        let waiter = cache.load(key, uri, Some(transport.clone()), 0, true);
        tokio::pin!(waiter);
        assert!(waiter.as_mut().now_or_never().is_none());
        assert_eq!(transport.requests.load(Ordering::Relaxed), 1);
        transport.release.notify_one();
        assert!(waiter.await.unwrap().is_ok());
        assert!(matches!(first.await.unwrap(), Err(FetchFailure::Transport)));
        assert_eq!(transport.requests.load(Ordering::Relaxed), 2);
        let (entry, failure) = cache.get(key).unwrap();
        assert_eq!(entry.unwrap().sequence, 1);
        assert!(failure.is_none());
    }

    #[derive(Debug)]
    struct LocalTransport;

    #[async_trait]
    impl OAuthClientMetadataResourceFetch for LocalTransport {
        async fn fetch(
            &self,
            uri: &str,
            _options: OAuthClientMetadataFetchOptions,
        ) -> AuthResult<OAuthClientMetadataFetchResponse> {
            let response = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(uri)
                .send()
                .await
                .unwrap();
            Ok(OAuthClientMetadataFetchResponse {
                response,
                redirected: false,
            })
        }
    }

    #[tokio::test]
    async fn a_stalled_response_body_is_a_transient_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(client.read_u8().await.unwrap());
            }
            client
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 128\r\n\r\n{")
                .await
                .unwrap();
            assert_eq!(client.read(&mut [0_u8; 1]).await.unwrap(), 0);
        });
        let uri = format!("http://{address}/jwks");
        let result = tokio::time::timeout(
            Duration::from_secs(8),
            fetch(&uri, Some(Arc::new(LocalTransport))),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(FetchFailure::Transient)));
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_connection_closed_before_headers_is_transient() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(client.read_u8().await.unwrap());
            }
        });
        let error = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{address}/jwks"))
            .send()
            .await
            .unwrap_err();
        assert!(matches!(
            transport_failure(&error, false),
            FetchFailure::Transient
        ));
        server.await.unwrap();
    }
}

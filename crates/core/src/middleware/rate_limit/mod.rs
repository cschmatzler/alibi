pub mod bucket;

use super::Middleware;
use crate::config::AdvancedDatabaseConfig;
use crate::error::{AuthError, AuthResult};
use crate::types::{AuthRequest, AuthResponse};
use async_trait::async_trait;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

/// A compiled `per_endpoint` key. Patterns without `*` match exactly.
#[derive(Debug)]
enum PathPattern {
    Exact,
    Glob(crate::utils::wildcard::Wildcard),
    Invalid,
}

impl PathPattern {
    fn new(pattern: &str) -> Self {
        if !pattern.contains('*') {
            return Self::Exact;
        }
        crate::utils::wildcard::compile_path_glob(pattern).map_or(Self::Invalid, Self::Glob)
    }

    fn matches(&self, pattern: &str, path: &str) -> AuthResult<bool> {
        match self {
            Self::Exact => Ok(pattern == path),
            Self::Glob(compiled) => Ok(compiled.is_match(path)),
            Self::Invalid => Err(AuthError::internal("Invalid rate-limit path pattern")),
        }
    }
}

/// A rate-limit backend must atomically decide and consume before returning.
#[async_trait]
pub trait RateLimitStorage: Send + Sync + std::fmt::Debug {
    /// Publish configured windows before serving requests, so persistent
    /// storage can prune without retiring a longer-lived configured quota.
    fn observe_window(&self, _window_seconds: f64) {}

    async fn consume(&self, key: &str, rule: &EndpointRateLimit) -> AuthResult<RateLimitDecision>;

    /// Apply the auth instance's database ID policy when a bucket needs a row.
    async fn consume_with_database_ids(
        &self,
        key: &str,
        rule: &EndpointRateLimit,
        _database: &AdvancedDatabaseConfig,
    ) -> AuthResult<RateLimitDecision> {
        self.consume(key, rule).await
    }
}

#[derive(Debug, Clone, Copy)]
pub enum RateLimitDecision {
    Allowed,
    Blocked { retry_after: f64 },
}

/// Bounded rolling in-memory storage. Share an `Arc` between auth instances
/// when they must consume the same client/path quotas.
#[derive(Debug)]
pub struct MemoryRateLimitStorage {
    state: Arc<Mutex<RateLimitState>>,
    max_buckets: usize,
}

impl MemoryRateLimitStorage {
    /// Use the same process-wide counters as the default in-memory middleware.
    #[must_use]
    pub fn process_wide(max_buckets: usize) -> Self {
        Self {
            state: Arc::clone(&MEMORY_RATE_LIMIT_STATE),
            max_buckets,
        }
    }

    #[must_use]
    pub fn new(max_buckets: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(RateLimitState::default())),
            max_buckets,
        }
    }
    fn consume_memory(
        &self,
        key: String,
        limit: &EndpointRateLimit,
        now: f64,
    ) -> AuthResult<RateLimitDecision> {
        let window_in_ms = limit.window_seconds * 1000.0;
        let deadline = now + window_in_ms;
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthError::internal("Rate-limit lock poisoned"))?;
        while state
            .expirations
            .first()
            .is_some_and(|(expiry, _)| expiry.0 <= now)
        {
            if let Some((_, expired_key)) = state.expirations.pop_first() {
                _ = state.buckets.shift_remove(&expired_key);
            }
        }
        while state.buckets.len() > self.max_buckets {
            if let Some((expired_key, bucket)) = state.buckets.shift_remove_index(0) {
                _ = state
                    .expirations
                    .remove(&(MemoryExpiration(bucket.deadline), expired_key));
            }
        }
        let count = if let Some(previous) = state
            .buckets
            .get(&key)
            .copied()
            .filter(|bucket| now < bucket.deadline)
        {
            let elapsed = now - previous.last_request;
            let expired = elapsed >= window_in_ms;
            if !expired && previous.count >= limit.max_requests {
                return Ok(RateLimitDecision::Blocked {
                    retry_after: ((previous.last_request + window_in_ms - now) / 1000.0).ceil(),
                });
            }
            _ = state
                .expirations
                .remove(&(MemoryExpiration(previous.deadline), key.clone()));
            if expired { 1.0 } else { previous.count + 1.0 }
        } else {
            1.0
        };
        _ = state.buckets.insert(
            key.clone(),
            Bucket {
                deadline,
                last_request: now,
                count,
            },
        );
        if !deadline.is_nan() {
            _ = state.expirations.insert((MemoryExpiration(deadline), key));
        }
        Ok(RateLimitDecision::Allowed)
    }
}

#[async_trait]
impl RateLimitStorage for MemoryRateLimitStorage {
    async fn consume(&self, key: &str, rule: &EndpointRateLimit) -> AuthResult<RateLimitDecision> {
        self.consume_memory(
            key.to_owned(),
            rule,
            crate::utils::javascript::number_from_i64(chrono::Utc::now().timestamp_millis()),
        )
    }
}

/// Shared fixed-window counter backed by the application's existing cache.
/// Every attempt increments, including blocked attempts; retries report the full window.
pub struct CacheRateLimitStorage {
    cache: Arc<dyn crate::store::secondary_storage::CacheAdapter>,
}

impl std::fmt::Debug for CacheRateLimitStorage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CacheRateLimitStorage")
            .finish_non_exhaustive()
    }
}

impl CacheRateLimitStorage {
    #[must_use]
    pub fn new(cache: Arc<dyn crate::store::secondary_storage::CacheAdapter>) -> Self {
        Self { cache }
    }
}

#[async_trait]
impl RateLimitStorage for CacheRateLimitStorage {
    async fn consume(&self, key: &str, rule: &EndpointRateLimit) -> AuthResult<RateLimitDecision> {
        let ttl = Duration::try_from_secs_f64(rule.window_seconds)
            .map_err(|_| AuthError::internal("Invalid shared rate-limit window"))?;
        let count = self
            .cache
            .increment(key, ttl)
            .await
            .map_err(AuthError::into_callback_failure)?;
        Ok(if count <= rule.max_requests {
            RateLimitDecision::Allowed
        } else {
            RateLimitDecision::Blocked {
                retry_after: rule.window_seconds,
            }
        })
    }
}

/// Application-owned request policy; returning `None` disables this request's limit.
#[async_trait]
pub trait RateLimitResolver: Send + Sync + std::fmt::Debug {
    async fn resolve(
        &self,
        request: &AuthRequest,
        inherited: &EndpointRateLimit,
    ) -> AuthResult<Option<EndpointRateLimit>>;
}

#[derive(Debug, Clone)]
pub enum RateLimitRule {
    Limit(EndpointRateLimit),
    Disabled,
    Dynamic(Arc<dyn RateLimitResolver>),
}

/// Plugin rules are evaluated in installation order, before application overrides.
#[derive(Debug, Clone)]
pub struct PluginRateLimit {
    pub matches: fn(&str) -> bool,
    pub limit: EndpointRateLimit,
}

/// Configuration for the rate limiting middleware.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Default limit for endpoints without a built-in special rule or custom override.
    pub default: EndpointRateLimit,

    /// Ordered path overrides. The first matching rule wins.
    pub per_endpoint: IndexMap<String, RateLimitRule>,

    /// Explicit storage. The auth builder defaults to secondary storage when
    /// configured and to bounded, process-wide memory otherwise.
    pub storage: Option<Arc<dyn RateLimitStorage>>,

    /// Retained client/path buckets after pruning, in insertion order.
    pub max_buckets: usize,

    /// Whether rate limiting is enabled.
    pub enabled: bool,
}

/// Rate limit parameters for a single endpoint.
#[derive(Debug, Clone)]
pub struct EndpointRateLimit {
    /// Rolling inactivity window, extended by each allowed request.
    pub window_seconds: f64,

    /// Maximum number of requests allowed within the window.
    pub max_requests: f64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            default: EndpointRateLimit {
                window_seconds: 10.0,
                max_requests: 100.0,
            },
            per_endpoint: IndexMap::new(),
            storage: None,
            max_buckets: 100_000,
            enabled: true,
        }
    }
}

impl RateLimitConfig {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn default_limit(mut self, window: Duration, max_requests: u32) -> Self {
        self.default = EndpointRateLimit {
            window_seconds: window.as_secs_f64(),
            max_requests: f64::from(max_requests),
        };
        self
    }

    #[must_use]
    pub fn endpoint(
        mut self,
        path: impl Into<String>,
        window: Duration,
        max_requests: u32,
    ) -> Self {
        _ = self.per_endpoint.insert(
            path.into(),
            RateLimitRule::Limit(EndpointRateLimit {
                window_seconds: window.as_secs_f64(),
                max_requests: f64::from(max_requests),
            }),
        );
        self
    }

    #[must_use]
    pub fn rule(mut self, path: impl Into<String>, rule: RateLimitRule) -> Self {
        _ = self.per_endpoint.insert(path.into(), rule);
        self
    }

    #[must_use]
    pub fn storage(mut self, storage: Arc<dyn RateLimitStorage>) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Evict the oldest inserted buckets when pruning exceeds this limit.
    #[must_use]
    pub const fn max_buckets(mut self, maximum: usize) -> Self {
        self.max_buckets = maximum;
        self
    }

    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Request policies with atomic rolling or fixed-window storage.
///
/// Each allowed request extends the current window until its quota is exhausted.
/// Expired buckets are removed through an ordered expiry index. Both indexes
/// retain at most `max_buckets + 1` entries between requests, like upstream.
/// Independent processes can install shared database/cache storage.
#[derive(Debug)]
pub struct RateLimitMiddleware {
    config: RateLimitConfig,
    endpoint_patterns: Vec<PathPattern>,
    base_path: String,
    memory: MemoryRateLimitStorage,
    plugin_rules: Vec<PluginRateLimit>,
    database_ids: AdvancedDatabaseConfig,
}

static MEMORY_RATE_LIMIT_STATE: LazyLock<Arc<Mutex<RateLimitState>>> =
    LazyLock::new(|| Arc::new(Mutex::new(RateLimitState::default())));
static IP_WARNING_LOGGED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Default)]
struct RateLimitState {
    buckets: IndexMap<String, Bucket>,
    expirations: BTreeSet<(MemoryExpiration, String)>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    deadline: f64,
    last_request: f64,
    count: f64,
}

#[derive(Debug, Clone, Copy)]
struct MemoryExpiration(f64);

impl PartialEq for MemoryExpiration {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for MemoryExpiration {}

impl PartialOrd for MemoryExpiration {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MemoryExpiration {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&other.0)
    }
}

const AUTH_LIMIT: EndpointRateLimit = EndpointRateLimit {
    window_seconds: 10.0,
    max_requests: 3.0,
};
const EMAIL_LIMIT: EndpointRateLimit = EndpointRateLimit {
    window_seconds: 60.0,
    max_requests: 3.0,
};

impl RateLimitMiddleware {
    #[must_use]
    pub fn new(mut config: RateLimitConfig) -> Self {
        if config.default.window_seconds == 0.0 || config.default.window_seconds.is_nan() {
            config.default.window_seconds = 10.0;
        }
        if config.default.max_requests == 0.0 || config.default.max_requests.is_nan() {
            config.default.max_requests = 100.0;
        }
        let memory = MemoryRateLimitStorage::process_wide(config.max_buckets);
        if let Some(storage) = &config.storage {
            storage.observe_window(config.default.window_seconds);
            storage.observe_window(AUTH_LIMIT.window_seconds);
            storage.observe_window(EMAIL_LIMIT.window_seconds);
            for rule in config.per_endpoint.values() {
                if let RateLimitRule::Limit(limit) = rule {
                    storage.observe_window(limit.window_seconds);
                }
            }
        }
        let endpoint_patterns = config
            .per_endpoint
            .keys()
            .map(|pattern| PathPattern::new(pattern))
            .collect();
        Self {
            config,
            endpoint_patterns,
            base_path: String::new(),
            memory,
            plugin_rules: Vec::new(),
            database_ids: AdvancedDatabaseConfig::default(),
        }
    }

    /// Match and key routes relative to the application's auth mount path.
    #[must_use]
    pub fn with_base_path(mut self, path: impl Into<String>) -> Self {
        path.into()
            .trim_end_matches('/')
            .clone_into(&mut self.base_path);
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_database_ids(mut self, database: AdvancedDatabaseConfig) -> Self {
        self.database_ids = database;
        self
    }

    /// Use the same trusted, normalized IP policy as persisted session metadata.
    /// Requests without a resolved IP share one per-path bucket.
    fn client_key(req: &AuthRequest) -> String {
        let policy = req.extensions().get::<crate::config::IpAddressConfig>();
        policy
            .as_ref()
            .map_or_else(
                || crate::config::IpAddressConfig::default().resolve_ip(&req.headers),
                |policy| policy.resolve_ip(&req.headers),
            )
            .unwrap_or_else(|| {
                if !IP_WARNING_LOGGED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "Rate limiting could not determine a client IP and is falling back to a single shared per-path bucket. Ensure your runtime forwards a trusted client IP header, then set `advanced.ipAddress.ipAddressHeaders` or `advanced.ipAddress.trustedProxies` so the address can be resolved."
                    );
                }
                "no-trusted-ip".to_owned()
            })
    }

    #[must_use]
    pub fn with_plugin_rules(mut self, rules: Vec<PluginRateLimit>) -> Self {
        if let Some(storage) = &self.config.storage {
            for rule in &rules {
                storage.observe_window(rule.limit.window_seconds);
            }
        }
        self.plugin_rules = rules;
        self
    }

    async fn limit_for_request(
        &self,
        req: &AuthRequest,
        path: &str,
    ) -> AuthResult<Option<EndpointRateLimit>> {
        let limit = self
            .plugin_rules
            .iter()
            .find(|rule| (rule.matches)(path))
            .map_or_else(
                || self.default_limit_for_path(path).clone(),
                |rule| rule.limit.clone(),
            );
        for ((pattern, rule), compiled) in
            self.config.per_endpoint.iter().zip(&self.endpoint_patterns)
        {
            if compiled.matches(pattern, path)? {
                return match rule {
                    RateLimitRule::Limit(limit) => Ok(Some(limit.clone())),
                    RateLimitRule::Disabled => Ok(None),
                    RateLimitRule::Dynamic(resolver) => resolver.resolve(req, &limit).await,
                };
            }
        }
        Ok(Some(limit))
    }

    fn default_limit_for_path(&self, path: &str) -> &EndpointRateLimit {
        if ["/sign-in", "/sign-up", "/change-password", "/change-email"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
        {
            return &AUTH_LIMIT;
        }
        if matches!(
            path,
            "/request-password-reset"
                | "/send-verification-email"
                | "/email-otp/send-verification-otp"
                | "/email-otp/request-password-reset"
        ) || path.starts_with("/forget-password")
        {
            return &EMAIL_LIMIT;
        }
        &self.config.default
    }

    fn blocked(retry_after: f64) -> AuthResponse {
        AuthResponse::text(
            429,
            r#"{"message":"Too many requests. Please try again later."}"#,
        )
        .with_header("content-type", "application/json")
        .with_header(
            "X-Retry-After",
            ryu_js::Buffer::new().format(retry_after).to_owned(),
        )
    }
}

#[async_trait]
impl Middleware for RateLimitMiddleware {
    fn name(&self) -> &'static str {
        "rate-limit"
    }

    async fn before_request(&self, req: &AuthRequest) -> AuthResult<Option<AuthResponse>> {
        if !self.config.enabled
            || req
                .extensions()
                .get::<crate::config::IpAddressConfig>()
                .is_some_and(|policy| policy.disable_ip_tracking)
        {
            return Ok(None);
        }

        let path = crate::utils::normalize_auth_path(req.path(), &self.base_path);
        let ip = Self::client_key(req);
        let Some(limit) = self.limit_for_request(req, path).await? else {
            return Ok(None);
        };
        let key = crate::utils::ip::create_rate_limit_key(&ip, path);
        let decision = if let Some(storage) = &self.config.storage {
            storage
                .consume_with_database_ids(&key, &limit, &self.database_ids)
                .await?
        } else {
            self.memory.consume(&key, &limit).await?
        };
        Ok(match decision {
            RateLimitDecision::Allowed => None,
            RateLimitDecision::Blocked { retry_after } => Some(Self::blocked(retry_after)),
        })
    }
}

// LCOV_EXCL_START
#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::HttpMethod;
    use std::collections::HashMap as StdHashMap;

    fn isolated_middleware(mut config: RateLimitConfig) -> RateLimitMiddleware {
        if config.storage.is_none() {
            config.storage = Some(Arc::new(MemoryRateLimitStorage::new(config.max_buckets)));
        }
        RateLimitMiddleware::new(config)
    }

    #[tokio::test]
    async fn default_memory_quota_is_shared_across_middleware_instances() {
        let config = RateLimitConfig::new().default_limit(Duration::from_secs(60), 1);
        let request = make_request("/process-wide-memory-regression", "192.0.2.251");
        {
            let first = RateLimitMiddleware::new(config.clone());
            let second = RateLimitMiddleware::new(config.clone());
            assert!(first.before_request(&request).await.unwrap().is_none());
            assert_eq!(
                second
                    .before_request(&request)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                429
            );
            assert!(
                second
                    .before_request(&make_request(
                        "/process-wide-memory-regression",
                        "192.0.2.252"
                    ))
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                second
                    .before_request(&make_request(
                        "/process-wide-memory-other-path",
                        "192.0.2.251"
                    ))
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        let replacement = RateLimitMiddleware::new(config.clone());
        assert_eq!(
            replacement
                .before_request(&request)
                .await
                .unwrap()
                .unwrap()
                .status,
            429
        );
        let isolated = isolated_middleware(config);
        assert!(isolated.before_request(&request).await.unwrap().is_none());
    }

    fn make_request(path: &str, ip: &str) -> AuthRequest {
        let mut headers = StdHashMap::new();
        headers.insert("x-forwarded-for".to_owned(), ip.to_owned());
        AuthRequest::from_parts(
            HttpMethod::Post,
            path.to_owned(),
            headers,
            None,
            StdHashMap::new(),
        )
    }

    // Rust-specific surface: Rust middleware implementations are library-specific behavior with no direct TS analogue.
    #[tokio::test]
    async fn test_rate_limit_allows_within_limit() {
        let config = RateLimitConfig::new().default_limit(Duration::from_secs(60), 5);
        let mw = isolated_middleware(config);
        let req = make_request("/get-session", "1.2.3.4");

        for _ in 0..5 {
            assert!(mw.before_request(&req).await.unwrap().is_none());
        }
    }

    // Rust-specific surface: Rust middleware implementations are library-specific behavior with no direct TS analogue.
    #[tokio::test]
    async fn test_rate_limit_blocks_over_limit() {
        let config = RateLimitConfig::new().default_limit(Duration::from_secs(60), 3);
        let mw = isolated_middleware(config);
        let req = make_request("/get-session", "1.2.3.4");

        for _ in 0..3 {
            assert!(mw.before_request(&req).await.unwrap().is_none());
        }

        let resp = mw.before_request(&req).await.unwrap();
        assert!(resp.is_some());
        assert_eq!(resp.unwrap().status, 429);
    }

    // Rust-specific surface: Rust middleware implementations are library-specific behavior with no direct TS analogue.
    #[tokio::test]
    async fn test_rate_limit_per_client() {
        let config = RateLimitConfig::new().default_limit(Duration::from_secs(60), 2);
        let mw = isolated_middleware(config);

        let req_a = make_request("/get-session", "1.1.1.1");
        let req_b = make_request("/get-session", "2.2.2.2");

        // Client A uses up its limit
        for _ in 0..2 {
            assert!(mw.before_request(&req_a).await.unwrap().is_none());
        }
        assert!(mw.before_request(&req_a).await.unwrap().is_some());

        // Client B should still be allowed
        assert!(mw.before_request(&req_b).await.unwrap().is_none());
    }

    // Rust-specific surface: Rust middleware implementations are library-specific behavior with no direct TS analogue.
    #[tokio::test]
    async fn test_rate_limit_per_endpoint_override() {
        for (pattern, path, matches) in [
            ("/sign-in/email", "/sign-in/email", true),
            ("/sign-in/*", "/sign-in/email", true),
            ("/email-otp/*", "/email-otp/send-verification-otp", true),
            ("/email-otp/*", "/email-otp/nested/send", true),
            ("/literal/?", "/literal/q", false),
        ] {
            let config = RateLimitConfig::new()
                .default_limit(Duration::from_secs(60), 100)
                .endpoint(pattern, Duration::from_secs(60), 2);
            let mw = isolated_middleware(config);
            let req = make_request(path, "1.2.3.4");
            for _ in 0..2 {
                assert!(mw.before_request(&req).await.unwrap().is_none());
            }
            let response = mw.before_request(&req).await.unwrap();
            assert_eq!(
                response.as_ref().map(|response| response.status),
                matches.then_some(429)
            );
        }
    }

    // Rust-specific surface: Rust middleware implementations are library-specific behavior with no direct TS analogue.
    #[tokio::test]
    async fn test_rate_limit_disabled() {
        let config = RateLimitConfig::new()
            .default_limit(Duration::from_secs(60), 1)
            .enabled(false);
        let mw = isolated_middleware(config);
        let req = make_request("/sign-in/email", "1.2.3.4");

        for _ in 0..10 {
            assert!(mw.before_request(&req).await.unwrap().is_none());
        }
    }

    // The real middleware must protect sensitive routes without application overrides.
    #[tokio::test]
    async fn default_sensitive_routes_are_limited_before_generic_routes() {
        for path in [
            "/sign-in/email",
            "/sign-up/email",
            "/change-password",
            "/change-email",
            "/request-password-reset",
            "/send-verification-email",
            "/forget-password/email",
            "/email-otp/send-verification-otp",
            "/email-otp/request-password-reset",
        ] {
            let mw = isolated_middleware(RateLimitConfig::new());
            let req = make_request(path, "192.0.2.1");
            for _ in 0..3 {
                assert!(mw.before_request(&req).await.unwrap().is_none());
            }
            assert_eq!(
                mw.before_request(&req).await.unwrap().unwrap().status,
                429,
                "{path}"
            );
        }
        let mw = isolated_middleware(RateLimitConfig::new());
        let req = make_request("/get-session", "192.0.2.1");
        for _ in 0..100 {
            assert!(mw.before_request(&req).await.unwrap().is_none());
        }
        let response = mw.before_request(&req).await.unwrap().unwrap();
        assert_eq!(response.status, 429);
        assert!(
            response
                .headers
                .get("x-retry-after")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                <= 10
        );
    }

    #[test]
    fn memory_quotas_use_signed_wall_clock_milliseconds() {
        let storage = MemoryRateLimitStorage::new(2);
        let rule = EndpointRateLimit {
            window_seconds: 10.0,
            max_requests: 1.0,
        };
        assert!(matches!(
            storage
                .consume_memory("rollback".into(), &rule, 3000.0)
                .unwrap(),
            RateLimitDecision::Allowed
        ));
        for (now, expected_retry) in [(1000.0, 12.0), (12999.0, 1.0)] {
            let RateLimitDecision::Blocked { retry_after } = storage
                .consume_memory("rollback".into(), &rule, now)
                .unwrap()
            else {
                panic!("rollback must retain the existing quota");
            };
            assert_eq!(retry_after, expected_retry);
        }
        assert!(matches!(
            storage
                .consume_memory("rollback".into(), &rule, 13000.0)
                .unwrap(),
            RateLimitDecision::Allowed
        ));

        let fractional = EndpointRateLimit {
            window_seconds: 0.0001,
            max_requests: 1.0,
        };
        assert!(matches!(
            storage
                .consume_memory("fractional".into(), &fractional, 1000.0)
                .unwrap(),
            RateLimitDecision::Allowed
        ));
        let RateLimitDecision::Blocked { retry_after } = storage
            .consume_memory("fractional".into(), &fractional, 1000.0)
            .unwrap()
        else {
            panic!("requests in the same millisecond share the quota");
        };
        assert_eq!(retry_after, 1.0);
        assert!(matches!(
            storage
                .consume_memory("fractional".into(), &fractional, 1001.0)
                .unwrap(),
            RateLimitDecision::Allowed
        ));
    }

    #[tokio::test]
    async fn memory_capacity_evicts_oldest_insertions_without_rejecting_new_clients() {
        let mw = isolated_middleware(
            RateLimitConfig::new()
                .default_limit(Duration::from_secs(60), 2)
                .max_buckets(2),
        );
        let first = make_request("/get-session", "192.0.2.1");
        let second = make_request("/get-session", "192.0.2.2");
        let third = make_request("/get-session", "192.0.2.3");
        assert!(mw.before_request(&first).await.unwrap().is_none());
        assert!(mw.before_request(&second).await.unwrap().is_none());
        assert!(mw.before_request(&first).await.unwrap().is_none());
        assert!(mw.before_request(&third).await.unwrap().is_none());
        assert!(mw.before_request(&third).await.unwrap().is_none());
        assert_eq!(
            mw.before_request(&third).await.unwrap().unwrap().status,
            429
        );
        assert!(mw.before_request(&first).await.unwrap().is_none());
        assert_eq!(
            mw.before_request(&third).await.unwrap().unwrap().status,
            429
        );
        assert!(mw.before_request(&second).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn memory_capacity_prunes_expired_buckets_before_insertion_order_eviction() {
        let mw = isolated_middleware(
            RateLimitConfig::new()
                .default_limit(Duration::from_millis(250), 1)
                .max_buckets(2),
        );
        let first = make_request("/get-session", "192.0.2.1");
        let second = make_request("/get-session", "192.0.2.2");
        let third = make_request("/get-session", "192.0.2.3");
        assert!(mw.before_request(&first).await.unwrap().is_none());
        assert_eq!(
            mw.before_request(&first).await.unwrap().unwrap().status,
            429
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(mw.before_request(&second).await.unwrap().is_none());
        assert!(mw.before_request(&third).await.unwrap().is_none());
        assert_eq!(
            mw.before_request(&second).await.unwrap().unwrap().status,
            429
        );
        assert!(mw.before_request(&first).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn mounted_and_internal_paths_share_sensitive_route_quotas() {
        let mw = isolated_middleware(RateLimitConfig::new()).with_base_path("/api/auth/");
        let mounted = make_request("/api/auth/sign-in/email", "192.0.2.1");
        let internal = make_request("/sign-in/email", "192.0.2.1");
        assert!(mw.before_request(&mounted).await.unwrap().is_none());
        assert!(mw.before_request(&internal).await.unwrap().is_none());
        assert!(mw.before_request(&mounted).await.unwrap().is_none());
        assert_eq!(
            mw.before_request(&internal).await.unwrap().unwrap().status,
            429
        );
        let trailing = make_request("/api/auth/sign-in/email///", "192.0.2.1");
        assert_eq!(
            mw.before_request(&trailing).await.unwrap().unwrap().status,
            429
        );
        let other_mount = make_request("/unrelated/sign-in/email", "192.0.2.1");
        for _ in 0..4 {
            assert!(mw.before_request(&other_mount).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn nan_windows_compare_existing_quotas_and_retain_insertion_order() {
        let valid = EndpointRateLimit {
            window_seconds: 60.0,
            max_requests: 1.0,
        };
        let invalid = EndpointRateLimit {
            window_seconds: f64::NAN,
            max_requests: 1.0,
        };
        let storage = MemoryRateLimitStorage::new(2);
        assert!(matches!(
            storage.consume("first", &valid).await.unwrap(),
            RateLimitDecision::Allowed
        ));
        let RateLimitDecision::Blocked { retry_after } =
            storage.consume("first", &invalid).await.unwrap()
        else {
            panic!("NaN does not reset an existing live quota");
        };
        assert!(retry_after.is_nan());
        for _ in 0..2 {
            assert!(matches!(
                storage.consume("invalid", &invalid).await.unwrap(),
                RateLimitDecision::Allowed
            ));
        }
        assert!(matches!(
            storage.consume("third", &valid).await.unwrap(),
            RateLimitDecision::Allowed
        ));
        assert!(matches!(
            storage.consume("first", &valid).await.unwrap(),
            RateLimitDecision::Allowed
        ));

        let storage = MemoryRateLimitStorage::new(2);
        assert!(matches!(
            storage.consume("invalid", &invalid).await.unwrap(),
            RateLimitDecision::Allowed
        ));
        assert!(matches!(
            storage.consume("invalid", &valid).await.unwrap(),
            RateLimitDecision::Allowed
        ));
        assert!(matches!(
            storage.consume("invalid", &valid).await.unwrap(),
            RateLimitDecision::Blocked { .. }
        ));
    }

    #[tokio::test]
    async fn raw_numeric_limits_preserve_admission_and_retry_headers() {
        for (window, max, expected) in [
            (60.0, 0.0, [200, 429, 429]),
            (60.0, -1.0, [200, 429, 429]),
            (60.0, 1.5, [200, 200, 429]),
            (0.0, 1.0, [200, 200, 200]),
            (-1.0, 1.0, [200, 200, 200]),
            (f64::NAN, 1.0, [200, 200, 200]),
            (60.0, f64::NAN, [200, 200, 200]),
            (f64::INFINITY, 1.0, [200, 429, 429]),
        ] {
            let middleware = isolated_middleware(RateLimitConfig::new().rule(
                "/get-session",
                RateLimitRule::Limit(EndpointRateLimit {
                    window_seconds: window,
                    max_requests: max,
                }),
            ));
            let request = make_request("/get-session", "198.51.100.10");
            for status in expected {
                let response = middleware.before_request(&request).await.unwrap();
                assert_eq!(
                    response.as_ref().map_or(200, |response| response.status),
                    status
                );
                if let Some(response) = response {
                    assert_eq!(
                        response.headers.get("x-retry-after").unwrap(),
                        if window.is_infinite() {
                            "Infinity"
                        } else {
                            "60"
                        }
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn independent_instances_share_atomic_memory_quota_and_expiry() {
        let storage = Arc::new(MemoryRateLimitStorage::new(100));
        let config = RateLimitConfig::new()
            .default_limit(Duration::from_millis(250), 3)
            .storage(storage);
        let instances = [
            Arc::new(isolated_middleware(config.clone())),
            Arc::new(isolated_middleware(config)),
        ];
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..32 {
            let middleware = instances.get(index % 2).unwrap().clone();
            _ = tasks.spawn(async move {
                middleware
                    .before_request(&make_request("/get-session", "198.51.100.11"))
                    .await
                    .unwrap()
            });
        }
        let mut admitted = 0;
        while let Some(result) = tasks.join_next().await {
            if result.unwrap().is_none() {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 3);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            instances
                .first()
                .unwrap()
                .before_request(&make_request("/get-session", "198.51.100.11"))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[cfg(feature = "redis-cache")]
    #[tokio::test]
    #[ignore = "requires an isolated Redis server"]
    async fn independent_redis_instances_share_fixed_ttl_and_backend_errors_fail_closed() {
        use crate::store::secondary_storage::{CacheAdapter, RedisAdapter};
        let url = std::env::var("TEST_RATE_LIMIT_REDIS_URL").unwrap();
        let first = Arc::new(RedisAdapter::new(&url).await.unwrap());
        let second = Arc::new(RedisAdapter::new(&url).await.unwrap());
        let storage = [
            CacheRateLimitStorage::new(first.clone()),
            CacheRateLimitStorage::new(second.clone()),
        ];
        let rule = EndpointRateLimit {
            window_seconds: 1.0,
            max_requests: 3.0,
        };
        let key = format!("198.51.100.12|/get-session-{}", uuid::Uuid::new_v4());
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..24 {
            let adapter = if index % 2 == 0 {
                first.clone()
            } else {
                second.clone()
            };
            let key = key.clone();
            _ = tasks.spawn(async move {
                CacheRateLimitStorage::new(adapter)
                    .consume(
                        &key,
                        &EndpointRateLimit {
                            window_seconds: 1.0,
                            max_requests: 3.0,
                        },
                    )
                    .await
                    .unwrap()
            });
        }
        let mut admitted = 0;
        while let Some(result) = tasks.join_next().await {
            if matches!(result.unwrap(), RateLimitDecision::Allowed) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 3);
        assert_eq!(first.get(&key).await.unwrap().unwrap(), "24");
        tokio::time::sleep(Duration::from_millis(650)).await;
        assert!(matches!(
            storage.first().unwrap().consume(&key, &rule).await.unwrap(),
            RateLimitDecision::Blocked { retry_after: 1.0 }
        ));
        tokio::time::sleep(Duration::from_millis(450)).await;
        assert!(matches!(
            storage.last().unwrap().consume(&key, &rule).await.unwrap(),
            RateLimitDecision::Allowed
        ));
        assert_eq!(second.get(&key).await.unwrap().unwrap(), "1");
        first.delete(&key).await.unwrap();
        let invalid_key = format!("invalid-{key}");
        assert!(
            first
                .increment(&invalid_key, Duration::from_millis(300))
                .await
                .is_err()
        );
        assert!(first.get(&invalid_key).await.unwrap().is_none());

        let unavailable = Arc::new(RedisAdapter::new("redis://127.0.0.1:9").await.unwrap());
        let middleware = isolated_middleware(
            RateLimitConfig::new().storage(Arc::new(CacheRateLimitStorage::new(unavailable))),
        );
        let error = middleware
            .before_request(&make_request("/get-session", "198.51.100.12"))
            .await
            .unwrap_err()
            .to_auth_response();
        assert_eq!(error.status, 500);
        assert!(!String::from_utf8_lossy(&error.body).contains("Redis"));
    }
}
// LCOV_EXCL_STOP

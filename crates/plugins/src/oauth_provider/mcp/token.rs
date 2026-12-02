use super::handler::McpHandlerError;
use alibi_core::{AuthError, AuthResult};
use futures_util::future::BoxFuture;
use num_traits::ToPrimitive as _;
use serde_json::{Map, Value};
use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    str::FromStr,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::{
    sync::{Mutex, watch},
    time::Instant,
};

pub(super) type LocalJwks<'a> = dyn Fn() -> BoxFuture<'a, AuthResult<Value>> + Sync + 'a;

const FRESH: Duration = Duration::from_secs(300);
const MAX_STALE: Duration = Duration::from_secs(600);
const COOLDOWN: Duration = Duration::from_secs(30);
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Local JWT claim requirements. Issuer and audience come from the protected
/// resource configuration. Introspection ignores the JWT type requirement.
#[derive(Clone, Debug, Default)]
pub struct McpJwtVerification {
    pub required_claims: Vec<String>,
    pub algorithms: Option<Vec<String>>,
    pub typ: Option<String>,
    pub subject: Option<String>,
    pub clock_tolerance_seconds: f64,
    pub maximum_token_age_seconds: Option<f64>,
    pub current_date: Option<chrono::DateTime<chrono::Utc>>,
}

/// RFC 7662 verification using configured client credentials.
#[derive(Clone)]
pub struct McpIntrospection {
    pub url: String,
    pub client_id: String,
    pub client_secret: String,
    pub force: bool,
    pub allow_missing_audience: bool,
}

impl fmt::Debug for McpIntrospection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpIntrospection")
            .field("url", &self.url)
            .field("client_id", &self.client_id)
            .field("force", &self.force)
            .field("allow_missing_audience", &self.allow_missing_audience)
            .finish_non_exhaustive()
    }
}

/// Application-provided JWKS source. It takes precedence over `jwks_url`.
#[async_trait::async_trait]
pub trait McpJwksFetch: Send + Sync + fmt::Debug {
    async fn fetch(&self) -> AuthResult<Value>;
}

/// Share a function-based JWKS cache across handlers by cloning the same key.
/// Cached entries are released when the key and its handlers are dropped.
#[derive(Clone, Default)]
pub struct McpJwksCacheKey(Arc<Mutex<JwksCache>>);

impl fmt::Debug for McpJwksCacheKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpJwksCacheKey")
            .finish_non_exhaustive()
    }
}

/// Configure token signature verification, remote introspection, or both.
#[derive(Clone, Debug)]
pub struct McpVerificationOptions {
    pub issuer: String,
    pub audience: String,
    pub jwt: McpJwtVerification,
    pub jwks_url: Option<String>,
    pub jwks_fetch: Option<Arc<dyn McpJwksFetch>>,
    pub jwks_cache_key: Option<McpJwksCacheKey>,
    /// Retain the function source's keys across requests to this handler.
    pub cache_jwks_fetch: bool,
    pub remote_verify: Option<McpIntrospection>,
}

impl McpVerificationOptions {
    #[must_use]
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            jwt: McpJwtVerification::default(),
            jwks_url: None,
            jwks_fetch: None,
            jwks_cache_key: None,
            cache_jwks_fetch: false,
            remote_verify: None,
        }
    }
}

#[derive(Default)]
struct JwksCache {
    current: Option<(Instant, Arc<Value>)>,
    pending: Option<PendingJwks>,
    last_refresh: Option<Instant>,
    last_failure: Option<(Instant, Instant)>,
}

#[derive(Clone)]
struct PendingJwks {
    started: Instant,
    keys: watch::Receiver<Option<Arc<Value>>>,
}

impl PendingJwks {
    async fn wait(mut self) -> AuthResult<Arc<Value>> {
        let deadline = self.started + FETCH_TIMEOUT;
        tokio::time::timeout_at(deadline, self.keys.changed())
            .await
            .map_err(|_| AuthError::internal("JWKS fetch timed out"))?
            .map_err(|_| AuthError::internal("JWKS fetch interrupted"))?;
        self.keys
            .borrow()
            .clone()
            .ok_or_else(|| AuthError::internal("JWKS fetch failed"))
    }
}

fn url_cache(url: &str) -> Arc<Mutex<JwksCache>> {
    type UrlCaches = std::sync::Mutex<HashMap<String, Arc<Mutex<JwksCache>>>>;
    static CACHE: LazyLock<UrlCaches> = LazyLock::new(UrlCaches::default);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.entry(url.to_owned()).or_default().clone()
}

pub(super) struct TokenVerifier {
    pub(super) critical_headers: BTreeSet<String>,
    options: McpVerificationOptions,
    http: reqwest::Client,
    jwks: Arc<Mutex<JwksCache>>,
    local_jwks: Mutex<JwksCache>,
}

#[derive(Debug)]
enum Signature {
    Valid,
    NoMatchingKey,
    Invalid,
    Ambiguous,
    UnsupportedKeyOperations,
    IgnoredKeyImportError,
}

enum ClaimValidation {
    Valid,
    InvalidOption(&'static str),
}

impl TokenVerifier {
    pub(super) fn new(mut options: McpVerificationOptions) -> AuthResult<Self> {
        if let Some(typ) = &mut options.jwt.typ {
            *typ = normalized_type(typ);
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .build()
            .map_err(|_| AuthError::internal("MCP verification transport unavailable"))?;
        let jwks = if options.jwks_fetch.is_some() {
            options.jwks_cache_key.as_ref().map(|key| key.0.clone())
        } else {
            options.jwks_url.as_deref().map(url_cache)
        }
        .unwrap_or_default();
        Ok(Self {
            critical_headers: BTreeSet::new(),
            options,
            http,
            jwks,
            local_jwks: Mutex::default(),
        })
    }

    pub(super) async fn verify(
        &self,
        token: &str,
        local: Option<&LocalJwks<'_>>,
    ) -> Result<Map<String, Value>, McpHandlerError> {
        let introspection = self.options.remote_verify.as_ref();
        let mut claims = None;
        if !introspection.is_some_and(|options| options.force)
            && (local.is_some()
                || self.options.jwks_url.is_some()
                || self.options.jwks_fetch.is_some())
        {
            claims = self.verify_local(token, local).await?;
        }
        if let Some(options) = introspection {
            let reply = self
                .http
                .post(&options.url)
                .header("Accept", "application/json")
                .form(&[
                    ("client_id", options.client_id.as_str()),
                    ("client_secret", options.client_secret.as_str()),
                    ("token", token),
                    ("token_type_hint", "access_token"),
                ])
                .send()
                .await
                .map_err(|_| AuthError::internal("introspection failed"))?;
            if !reply.status().is_success() {
                return Err(AuthError::internal("introspection failed").into());
            }
            let introspected = reply
                .json::<Map<String, Value>>()
                .await
                .map_err(|_| AuthError::internal("introspection failed"))?;
            if introspected.get("active").is_none_or(|active| {
                !alibi_core::utils::json::JsValue::from(active.clone()).is_truthy()
            }) {
                return Err(McpHandlerError::invalid_token("token inactive"));
            }
            let skip_audience = options.allow_missing_audience
                && introspected.get("aud").is_none_or(|aud| {
                    !alibi_core::utils::json::JsValue::from(aud.clone()).is_truthy()
                });
            if let ClaimValidation::InvalidOption(message) =
                self.validate_claims(&introspected, skip_audience)?
            {
                return Err(AuthError::internal(message).into());
            }
            claims = Some(introspected);
        }
        claims.ok_or_else(|| McpHandlerError::invalid_token("no token payload"))
    }

    async fn verify_local(
        &self,
        token: &str,
        local: Option<&LocalJwks<'_>>,
    ) -> Result<Option<Map<String, Value>>, McpHandlerError> {
        let Some((header, signed, raw_claims, signature)) = compact_parts(token) else {
            // Opaque tokens are eligible for introspection.
            return Ok(None);
        };
        let invalid = || McpHandlerError::invalid_token("invalid access token");
        match crate::jwt::validate_critical_header_with(&header, false, |name| {
            self.critical_headers.contains(name)
        }) {
            Ok(()) => {}
            Err(crate::jwt::CriticalHeaderError::Malformed(_)) => return Ok(None),
            Err(_) => return Err(invalid()),
        }
        let Some(algorithm) = header
            .get("alg")
            .and_then(Value::as_str)
            .filter(|alg| !alg.is_empty())
        else {
            return Ok(None);
        };
        if self
            .options
            .jwt
            .algorithms
            .as_ref()
            .is_some_and(|allowed| !allowed.iter().any(|value| value == algorithm))
        {
            return Err(invalid());
        }
        let kid = header.get("kid");
        let result = self
            .verify_signature(local, kid, algorithm, signed, signature)
            .await?;
        match result {
            Signature::Valid => {}
            Signature::Ambiguous => {
                return Err(AuthError::internal("multiple matching JWKS keys").into());
            }
            Signature::UnsupportedKeyOperations => {
                return Err(AuthError::internal("unsupported JWKS key operations").into());
            }
            Signature::IgnoredKeyImportError => return Ok(None),
            Signature::NoMatchingKey | Signature::Invalid => return Err(invalid()),
        }
        if self.options.jwt.typ.as_ref().is_some_and(|typ| {
            header
                .get("typ")
                .and_then(Value::as_str)
                .is_none_or(|present| normalized_type(present) != *typ)
        }) {
            return Err(invalid());
        }
        let mut claims = crate::jwt::decode_compact_part(raw_claims, true)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Map<String, Value>>(&bytes).ok())
            .ok_or_else(invalid)?;
        if let ClaimValidation::InvalidOption(_) = self.validate_claims(&claims, false)? {
            return Ok(None);
        }
        if let Some(azp) = claims
            .get("azp")
            .filter(|value| alibi_core::utils::json::JsValue::from((*value).clone()).is_truthy())
            .cloned()
        {
            _ = claims.insert("client_id".into(), azp);
        }
        Ok(Some(claims))
    }

    fn validate_claims(
        &self,
        claims: &Map<String, Value>,
        skip_audience: bool,
    ) -> Result<ClaimValidation, McpHandlerError> {
        let invalid = || McpHandlerError::invalid_token("invalid access token");
        let options = &self.options.jwt;
        let audience = &self.options.audience;
        let matches_audience = claims.get("aud").is_some_and(|value| match value {
            Value::String(value) => value == audience,
            Value::Array(values) => values.iter().any(|value| value.as_str() == Some(audience)),
            _ => false,
        });
        if claims.get("iss").and_then(Value::as_str) != Some(self.options.issuer.as_str())
            || (!skip_audience && !matches_audience)
            || options.maximum_token_age_seconds.is_some() && !claims.contains_key("iat")
            || options
                .required_claims
                .iter()
                .any(|claim| !claims.contains_key(claim))
            || options
                .subject
                .as_ref()
                .is_some_and(|subject| claims.get("sub").and_then(Value::as_str) != Some(subject))
        {
            return Err(invalid());
        }
        let tolerance = options.clock_tolerance_seconds;
        if !tolerance.is_finite() {
            return Ok(ClaimValidation::InvalidOption("Invalid clockTolerance option"));
        }
        for claim in ["iat", "nbf", "exp"] {
            if claims.get(claim).is_some_and(|value| !value.is_number()) {
                return Err(invalid());
            }
        }
        let now = options
            .current_date
            .unwrap_or_else(chrono::Utc::now)
            .timestamp()
            .to_f64()
            .ok_or_else(|| AuthError::internal("invalid token verification time"))?;
        if claims
            .get("nbf")
            .and_then(Value::as_f64)
            .is_some_and(|nbf| nbf > now + tolerance)
        {
            return Err(invalid());
        }
        let expired = || McpHandlerError::invalid_token("token expired");
        if claims
            .get("exp")
            .and_then(Value::as_f64)
            .is_some_and(|exp| exp <= now - tolerance)
        {
            return Err(expired());
        }
        if let Some(maximum_age) = options.maximum_token_age_seconds {
            if !maximum_age.is_finite() {
                return Ok(ClaimValidation::InvalidOption("Invalid maxTokenAge option"));
            }
            let age = now
                - claims
                    .get("iat")
                    .and_then(Value::as_f64)
                    .ok_or_else(invalid)?;
            if age - tolerance > maximum_age {
                return Err(expired());
            }
            if age < -tolerance {
                return Err(invalid());
            }
        }
        Ok(ClaimValidation::Valid)
    }

    async fn verify_signature(
        &self,
        local: Option<&LocalJwks<'_>>,
        kid: Option<&Value>,
        algorithm: &str,
        signed: &str,
        signature: &str,
    ) -> AuthResult<Signature> {
        if local.is_none()
            && self.options.jwks_fetch.is_some()
            && self.options.jwks_cache_key.is_none()
            && !self.options.cache_jwks_fetch
        {
            let keys = Self::fetch_jwks(&self.options, &self.http, local).await?;
            return Ok(check_signature(&keys, kid, algorithm, signed, signature));
        }
        let cache = if local.is_some() {
            &self.local_jwks
        } else {
            self.jwks.as_ref()
        };
        let mut state = cache.lock().await;
        let pending = state
            .pending
            .as_ref()
            .filter(|load| {
                load.started.elapsed() < FETCH_TIMEOUT && load.keys.has_changed().is_ok()
            })
            .cloned();
        let mut fresh = false;
        // The resolver uses JavaScript truthiness to decide whether to fetch
        // a key eagerly. The verifier still checks every presented kid.
        let lookup = kid.filter(|value| alibi_core::utils::json::JsValue::from(*value).is_truthy());
        if let Some((when, keys)) = state.current.as_ref()
            && when.elapsed() < FRESH
        {
            fresh = true;
            let result = check_signature(keys, kid, algorithm, signed, signature);
            let must_refresh = match lookup {
                Some(kid) => !contains_kid(keys, kid),
                None => matches!(result, Signature::NoMatchingKey | Signature::Invalid),
            };
            if !must_refresh || (pending.is_none() && state.in_cooldown()) {
                return Ok(result);
            }
            if pending.is_none() {
                state.last_refresh = Some(Instant::now());
            }
        } else if let Some((when, keys)) = state.current.as_ref()
            && when.elapsed() < MAX_STALE
            && state.in_cooldown()
        {
            if lookup.is_none_or(|kid| contains_kid(keys, kid)) {
                return Ok(check_signature(keys, kid, algorithm, signed, signature));
            }
            if pending.is_none() {
                return Err(AuthError::internal("JWKS fetch failed"));
            }
        }

        let result = if let Some(pending) = pending {
            drop(state);
            pending.wait().await
        } else {
            let (send, keys) = watch::channel(None);
            let load = PendingJwks {
                started: Instant::now(),
                keys,
            };
            state.pending = Some(load.clone());
            drop(state);
            if let Some(local) = local {
                let result = Self::fetch_jwks(&self.options, &self.http, Some(local))
                    .await
                    .map(Arc::new);
                complete_jwks_load(cache, load, send, fresh, result).await
            } else {
                let cache = Arc::clone(&self.jwks);
                let options = self.options.clone();
                let http = self.http.clone();
                // Once started, a shared remote fetch belongs to the cache.
                // Its first caller may disconnect while other callers still need the result.
                tokio::spawn(async move {
                    let result = Self::fetch_jwks(&options, &http, None).await.map(Arc::new);
                    complete_jwks_load(&cache, load, send, fresh, result).await
                })
                .await
                .map_err(|_| AuthError::internal("JWKS fetch interrupted"))?
            }
        };
        match result {
            Ok(keys) => Ok(check_signature(&keys, kid, algorithm, signed, signature)),
            Err(error) => {
                if !fresh {
                    let cache = cache.lock().await;
                    if let Some((when, keys)) = cache.current.as_ref()
                        && when.elapsed() < MAX_STALE
                        && lookup.is_none_or(|kid| contains_kid(keys, kid))
                    {
                        return Ok(check_signature(keys, kid, algorithm, signed, signature));
                    }
                }
                Err(error)
            }
        }
    }

    async fn fetch_jwks(
        options: &McpVerificationOptions,
        http: &reqwest::Client,
        local: Option<&LocalJwks<'_>>,
    ) -> AuthResult<Value> {
        let fetch = async {
            if let Some(local) = local {
                local().await
            } else if let Some(fetch) = &options.jwks_fetch {
                fetch.fetch().await
            } else if let Some(url) = &options.jwks_url {
                let reply = http
                    .get(url)
                    .header("Accept", "application/json")
                    .send()
                    .await
                    .map_err(|_| AuthError::internal("JWKS fetch failed"))?;
                if !reply.status().is_success() {
                    return Err(AuthError::internal("JWKS fetch failed"));
                }
                reply
                    .json()
                    .await
                    .map_err(|_| AuthError::internal("invalid JWKS"))
            } else {
                Err(AuthError::internal("JWKS source is unavailable"))
            }
        };
        let value = tokio::time::timeout(FETCH_TIMEOUT, fetch)
            .await
            .map_err(|_| AuthError::internal("JWKS fetch timed out"))??;
        if value
            .get("keys")
            .and_then(Value::as_array)
            .is_none_or(|keys| keys.iter().any(|key| !key.is_object()))
        {
            return Err(AuthError::internal("invalid JWKS"));
        }
        Ok(value)
    }
}

async fn complete_jwks_load(
    cache: &Mutex<JwksCache>,
    load: PendingJwks,
    send: watch::Sender<Option<Arc<Value>>>,
    fresh: bool,
    result: AuthResult<Arc<Value>>,
) -> AuthResult<Arc<Value>> {
    let mut state = cache.lock().await;
    let started = load.started;
    if state
        .current
        .as_ref()
        .is_none_or(|(when, _)| *when <= started)
    {
        match &result {
            Ok(value) => {
                state.current = Some((started, Arc::clone(value)));
                if state
                    .last_failure
                    .is_some_and(|(attempt, _)| attempt <= started)
                {
                    state.last_failure = None;
                }
            }
            Err(_)
                if !fresh
                    && state
                        .last_failure
                        .is_none_or(|(attempt, _)| attempt <= started) =>
            {
                state.last_failure = Some((started, Instant::now()));
            }
            Err(_) => {}
        }
    }
    if state
        .pending
        .as_ref()
        .is_some_and(|pending| pending.keys.same_channel(&load.keys))
    {
        state.pending = None;
    }
    _ = send.send_replace(result.as_ref().ok().cloned());
    result
}

impl JwksCache {
    fn in_cooldown(&self) -> bool {
        self.last_refresh
            .max(self.last_failure.map(|(_, failed)| failed))
            .is_some_and(|when| when.elapsed() < COOLDOWN)
    }
}

fn compact_parts(token: &str) -> Option<(Map<String, Value>, &str, &str, &str)> {
    let (signed, signature) = token.rsplit_once('.')?;
    let (raw_header, raw_claims) = signed.split_once('.')?;
    if raw_claims.contains('.') {
        return None;
    }
    let header =
        serde_json::from_slice(&crate::jwt::decode_compact_part(raw_header, true).ok()?).ok()?;
    Some((header, signed, raw_claims, signature))
}

fn normalized_type(value: &str) -> String {
    let value = value.to_lowercase();
    if value.contains('/') {
        value
    } else {
        format!("application/{value}")
    }
}

fn contains_kid(jwks: &Value, kid: &Value) -> bool {
    jwks.get("keys")
        .and_then(Value::as_array)
        .is_some_and(|keys| {
            keys.iter().any(|key| match (key.get("kid"), kid) {
                (Some(Value::String(found)), Value::String(wanted)) => found == wanted,
                (Some(Value::Bool(found)), Value::Bool(wanted)) => found == wanted,
                (Some(Value::Number(found)), Value::Number(wanted)) => {
                    found.as_f64() == wanted.as_f64()
                }
                _ => false,
            })
        })
}

fn check_signature(
    jwks: &Value,
    kid: Option<&Value>,
    algorithm: &str,
    signed: &str,
    signature: &str,
) -> Signature {
    let Some(keys) = jwks.get("keys").and_then(Value::as_array) else {
        return Signature::NoMatchingKey;
    };
    let mut candidates = keys.iter().filter(|key| key_matches(key, kid, algorithm));
    let Some(key) = candidates.next() else {
        return Signature::NoMatchingKey;
    };
    if candidates.next().is_some() {
        return Signature::Ambiguous;
    }
    if let Some(operations) = key
        .get("key_ops")
        .and_then(Value::as_array)
        .filter(|ops| ops.len() > 1)
    {
        // JOSE asks WebCrypto to import every advertised operation after a
        // candidate is selected. Unknown operations raise an ignored TypeError.
        if operations.iter().any(|operation| {
            !crate::oauth2::WEBCRYPTO_KEY_USAGES.contains(&operation.as_str().unwrap_or_default())
        }) {
            return Signature::IgnoredKeyImportError;
        }
        return Signature::UnsupportedKeyOperations;
    }
    if verify_key(key, algorithm, signed, signature) {
        Signature::Valid
    } else {
        Signature::Invalid
    }
}

fn key_matches(key: &Value, kid: Option<&Value>, algorithm: &str) -> bool {
    let (kty, curve) = match algorithm {
        "EdDSA" | "Ed25519" => ("OKP", Some("Ed25519")),
        "ES256" => ("EC", Some("P-256")),
        "ES384" => ("EC", Some("P-384")),
        "ES512" => ("EC", Some("P-521")),
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => ("RSA", None),
        "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => ("AKP", None),
        _ => return false,
    };
    key.get("kty").and_then(Value::as_str) == Some(kty)
        && curve.is_none_or(|curve| key.get("crv").and_then(Value::as_str) == Some(curve))
        && kid.is_none_or(|kid| {
            kid.as_str()
                .is_some_and(|id| key.get("kid").and_then(Value::as_str) == Some(id))
        })
        && key
            .get("alg")
            .map_or(kty != "AKP", |value| value.as_str() == Some(algorithm))
        && key.get("ext").is_none_or(Value::is_boolean)
        && key
            .get("use")
            .is_none_or(|value| value.as_str() == Some("sig"))
        && crate::oauth2::jwk_allows_verification(key)
        && key.get("d").is_none()
        && key.get("priv").is_none()
}

fn verify_key(key: &Value, algorithm: &str, signed: &str, signature: &str) -> bool {
    if crate::oauth2::check_rsa_key_size(algorithm, key).is_err() {
        return false;
    }
    if algorithm.starts_with("ML-DSA-") {
        use crate::oauth2::verify_mldsa_signature;
        let Ok(bytes) = crate::jwt::decode_compact_part(signature, true) else {
            return false;
        };
        let signed = signed.as_bytes();
        return match algorithm {
            "ML-DSA-44" => verify_mldsa_signature::<ml_dsa::MlDsa44>(key, signed, &bytes),
            "ML-DSA-65" => verify_mldsa_signature::<ml_dsa::MlDsa65>(key, signed, &bytes),
            "ML-DSA-87" => verify_mldsa_signature::<ml_dsa::MlDsa87>(key, signed, &bytes),
            _ => false,
        };
    }
    let native = if algorithm == "Ed25519" {
        Some(crate::jwt::JwtAlgorithm::EdDsa)
    } else {
        crate::jwt::JwtAlgorithm::from_str(algorithm).ok()
    };
    if let Some(native) = native {
        return crate::jwt::decode_compact_part(signature, true).is_ok_and(|bytes| {
            crate::jwt::crypto::verify(native, key, signed.as_bytes(), &bytes).unwrap_or(false)
        });
    }
    let Ok(algorithm) = jsonwebtoken::Algorithm::from_str(algorithm) else {
        return false;
    };
    let Ok(jwk) = serde_json::from_value(key.clone()) else {
        return false;
    };
    let Ok(decoding_key) = jsonwebtoken::DecodingKey::from_jwk(&jwk) else {
        return false;
    };
    jsonwebtoken::crypto::verify(signature, signed.as_bytes(), &decoding_key, algorithm)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[derive(Debug, Default)]
    struct GatedKeys {
        calls: AtomicUsize,
        started: Notify,
        release: Notify,
    }

    #[async_trait::async_trait]
    impl McpJwksFetch for GatedKeys {
        async fn fetch(&self) -> AuthResult<Value> {
            _ = self.calls.fetch_add(1, Ordering::Relaxed);
            self.started.notify_one();
            self.release.notified().await;
            Ok(serde_json::json!({"keys": []}))
        }
    }

    #[tokio::test]
    async fn shared_jwks_load_survives_the_first_verifier_being_cancelled() {
        let keys = Arc::new(GatedKeys::default());
        let mut options = McpVerificationOptions::new("issuer", "audience");
        options.jwks_fetch = Some(keys.clone());
        options.cache_jwks_fetch = true;
        let verifier = Arc::new(TokenVerifier::new(options).unwrap());
        let first = tokio::spawn({
            let verifier = verifier.clone();
            async move { verifier.verify_signature(None, None, "EdDSA", "", "").await }
        });
        tokio::time::timeout(Duration::from_secs(2), keys.started.notified())
            .await
            .unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        keys.release.notify_one();
        let accepted = verifier
            .verify_signature(None, None, "EdDSA", "", "")
            .await
            .unwrap();
        assert!(matches!(accepted, Signature::NoMatchingKey));
        assert_eq!(keys.calls.load(Ordering::Relaxed), 1);
    }
}

use super::super::client_jwks::{
    FetchFailure as TransportKind, json_content_type, parse_json_response, response_header,
    transport_failure,
};
use super::{CimdOptions, validate_cimd_metadata, validate_client_id_url};
use crate::oauth_provider::{OAuthClientMetadata, OAuthClientMetadataFetchOptions};
use alibi_core::utils::{datetime::parse_date_millis, javascript::trim};
use alibi_core::{AuthError, CallbackContext, Headers};
use chrono::{DateTime, Utc};
use futures_util::FutureExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BYTES: u16 = 5120;
const TRANSPORT_FAILURE: &str =
    "Failed to fetch metadata document (network error or redirect blocked)";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FailureKind {
    Rejected,
    Transient,
    Capacity,
    Transport,
}

#[derive(Clone, Debug)]
pub(super) struct FetchFailure {
    pub(super) kind: FailureKind,
    pub(super) reason: String,
}

impl FetchFailure {
    pub(super) fn new(kind: FailureKind, reason: impl Into<String>) -> Self {
        Self {
            kind,
            reason: reason.into(),
        }
    }

    pub(super) fn rejected(reason: impl Into<String>) -> Self {
        Self::new(FailureKind::Rejected, reason)
    }

    pub(super) fn capacity(reason: impl Into<String>) -> Self {
        Self::new(FailureKind::Capacity, reason)
    }

    pub(super) fn into_auth_error(self) -> AuthError {
        let capacity = self.kind == FailureKind::Capacity;
        let name = if capacity {
            "temporarily_unavailable"
        } else {
            "invalid_client"
        };
        AuthError::ApiDocument {
            status: if capacity { 429 } else { 400 },
            body: Box::new(
                serde_json::json!({
                    "error": name, "error_description": self.reason,
                })
                .into(),
            ),
            message: self.reason,
        }
    }
}

const CACHE_HEADERS: [&str; 7] = [
    "cache-control",
    "vary",
    "expires",
    "date",
    "age",
    "etag",
    "last-modified",
];

#[derive(Default, Clone, Debug)]
pub(super) struct CacheHeaders(Headers);

impl CacheHeaders {
    fn read(headers: &reqwest::header::HeaderMap) -> Self {
        let mut result = Headers::new();
        for name in CACHE_HEADERS {
            if let Some(value) = response_header(headers, name) {
                result.append(name, value);
            }
        }
        Self(result)
    }

    pub(super) fn merge(mut self, newer: Self) -> Self {
        self.0.merge(newer.0);
        self
    }

    fn value(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    pub(super) fn freshness(&self, cap: Duration, now: DateTime<Utc>) -> Option<Duration> {
        let mut directives = HashMap::new();
        let mut duplicates = HashSet::new();
        for directive in self.value("cache-control").unwrap_or_default().split(',') {
            let directive = trim(directive);
            let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
            if name.is_empty() {
                continue;
            }
            let name = name.to_ascii_lowercase();
            let value = trim(value);
            let value = value.strip_prefix('"').unwrap_or(value);
            let value = value.strip_suffix('"').unwrap_or(value);
            if directives.insert(name.clone(), value).is_some() {
                _ = duplicates.insert(name);
            }
        }
        if directives.contains_key("no-store")
            || directives.contains_key("private")
            || self
                .value("vary")
                .is_some_and(|value| value.split(',').any(|field| trim(field) == "*"))
        {
            return None;
        }
        if directives.contains_key("no-cache") {
            return Some(Duration::ZERO);
        }
        let age = self
            .value("age")
            .and_then(cache_seconds_millis)
            .unwrap_or_default();
        let now = now.timestamp_millis();
        let response_date = self.value("date").and_then(parse_date_millis);
        let apparent_age = response_date.map_or(0.0, |date| elapsed_ms(now, date));
        let current_age = age.max(apparent_age);
        let key = if directives.contains_key("s-maxage") {
            "s-maxage"
        } else {
            "max-age"
        };
        let lifetime_ms = if let Some(value) = directives.get(key) {
            if duplicates.contains(key) {
                0.0
            } else {
                cache_seconds_millis(value).map_or(0.0, |lifetime| lifetime - current_age)
            }
        } else if let Some(expires) = self.value("expires").and_then(parse_date_millis) {
            elapsed_ms(expires, response_date.unwrap_or(now)) - current_age
        } else {
            return Some(cap);
        };
        // Upstream rounds each operand to a JavaScript number before subtracting ages.
        Some(cap.min(Duration::from_secs_f64(lifetime_ms.max(0.0) / 1000.0)))
    }
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "JavaScript dates are milliseconds represented as binary64"
)]
fn elapsed_ms(later: i64, earlier: i64) -> f64 {
    (later as f64 - earlier as f64).max(0.0)
}

fn cache_seconds_millis(value: &str) -> Option<f64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<f64>()
        .ok()
        .filter(|seconds| *seconds <= 9_007_199_254_740_991.0)
        .map(|seconds| seconds * 1000.0)
}

fn declared_body_too_large(headers: &reqwest::header::HeaderMap) -> bool {
    let Some(value) = headers.get(reqwest::header::CONTENT_LENGTH) else {
        return false;
    };
    let bytes = value.as_bytes();
    let first = bytes
        .iter()
        .position(|byte| !alibi_core::utils::javascript::is_whitespace(char::from(*byte)))
        .unwrap_or(bytes.len());
    let prefix = &bytes[first..];
    let prefix = prefix.strip_prefix(b"+").unwrap_or(prefix);
    let digits = prefix
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    // The pinned fetcher parses a signed decimal prefix and ignores nonfinite lengths.
    std::str::from_utf8(&prefix[..digits])
        .ok()
        .and_then(|digits| digits.parse::<f64>().ok())
        .is_some_and(|length| length.is_finite() && length > f64::from(MAX_BYTES))
}

pub(super) enum DocumentReply {
    Modified(OAuthClientMetadata, CacheHeaders),
    NotModified(CacheHeaders),
}

pub(super) async fn fetch_document(
    options: &CimdOptions,
    context: &CallbackContext,
    client_id: &str,
    cache: Option<&CacheHeaders>,
) -> Result<DocumentReply, FetchFailure> {
    let _ = validate_client_id_url(client_id).map_err(FetchFailure::rejected)?;
    if let Some(hooks) = &options.hooks {
        let allowed = hooks
            .metadata_url_allowed(client_id, context)
            .await
            .map_err(|_| {
                FetchFailure::rejected(
                    "client_id URL is not permitted by the server's fetch policy",
                )
            })?;
        if !allowed {
            return Err(FetchFailure::rejected(
                "client_id URL is not permitted by the server's fetch policy",
            ));
        }
    }
    let mut headers = Headers::new();
    headers.append("Accept", "application/json");
    if let Some(cache) = cache {
        for (name, validator) in [
            ("If-None-Match", "etag"),
            ("If-Modified-Since", "last-modified"),
        ] {
            if let Some(value) = cache.value(validator).filter(|value| !value.is_empty()) {
                headers.append(name, value);
            }
        }
    }
    let conditional =
        headers.get("If-None-Match").is_some() || headers.get("If-Modified-Since").is_some();
    let (signal, abort) = super::super::client_jwks::metadata_fetch_abort_signal();
    let received_headers = AtomicBool::new(false);
    let fetch = async {
        let response = options
            .fetch_client_metadata_resource
            .fetch(
                client_id,
                OAuthClientMetadataFetchOptions {
                    headers,
                    redirect: "manual",
                    signal: signal.clone(),
                },
            )
            .await
            .map_err(|error| classify_transport(&error, signal.aborted()))?;
        received_headers.store(true, Ordering::Relaxed);
        read_response(response, conditional, options, client_id).await
    };
    tokio::pin!(fetch);
    let result = tokio::select! {
        result = &mut fetch => result,
        () = tokio::time::sleep(FETCH_TIMEOUT) => {
            _ = abort.send(true);
            // A native transport reports whether abort ended an established
            // request or abandoned a DNS lookup. Only the first can use stale data.
            let aborted = fetch.as_mut().now_or_never();
            if let Some(Err(failure)) = aborted.as_ref()
                && failure.kind == FailureKind::Capacity
            {
                return Err(failure.clone());
            }
            let kind = if received_headers.load(Ordering::Relaxed)
                || matches!(aborted, Some(Err(FetchFailure { kind: FailureKind::Transient, .. })))
            {
                FailureKind::Transient
            } else {
                FailureKind::Transport
            };
            Err(FetchFailure::new(kind, "Metadata document fetch timed out after 5000ms"))
        }
    };
    _ = abort.send(true);
    result
}

fn classify_transport(error: &(dyn std::error::Error + 'static), aborted: bool) -> FetchFailure {
    match transport_failure(error, aborted) {
        TransportKind::Capacity => FetchFailure::capacity("metadata DNS lookup capacity exceeded"),
        TransportKind::Transient => FetchFailure::new(FailureKind::Transient, TRANSPORT_FAILURE),
        _ => FetchFailure::new(FailureKind::Transport, TRANSPORT_FAILURE),
    }
}

async fn read_response(
    response: crate::oauth_provider::OAuthClientMetadataFetchResponse,
    conditional: bool,
    options: &CimdOptions,
    client_id: &str,
) -> Result<DocumentReply, FetchFailure> {
    if response.redirected {
        return Err(FetchFailure::rejected(
            "Metadata document fetch must not follow redirects",
        ));
    }
    let mut response = response.response;
    let headers = CacheHeaders::read(response.headers());
    match response.status().as_u16() {
        304 if conditional => return Ok(DocumentReply::NotModified(headers)),
        304 => {
            return Err(FetchFailure::rejected(
                "Metadata document returned 304 without a conditional validator",
            ));
        }
        200 => {}
        status => {
            let kind = if matches!(status, 500 | 502 | 503 | 504) {
                FailureKind::Transient
            } else {
                FailureKind::Rejected
            };
            return Err(FetchFailure::new(
                kind,
                format!("Metadata document fetch returned HTTP {status}"),
            ));
        }
    }
    let content_type = response_header(response.headers(), "content-type").unwrap_or_default();
    if !json_content_type(&content_type) {
        let label = if content_type.is_empty() {
            "(none)"
        } else {
            &content_type
        };
        return Err(FetchFailure::rejected(format!(
            "Metadata document must be JSON (got Content-Type \"{label}\")"
        )));
    }
    let too_large = || FetchFailure::rejected("Metadata document exceeds 5KB size limit");
    if declared_body_too_large(response.headers()) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| classify_transport(&error, false))?
    {
        if body.len().saturating_add(chunk.len()) > usize::from(MAX_BYTES) {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    let raw = parse_json_response(&body)
        .map_err(|_| FetchFailure::rejected("Metadata document is not valid JSON"))?;
    let verified = validate_cimd_metadata(client_id, &raw, &options.validation)
        .map_err(FetchFailure::rejected)?;
    for warning in verified.warnings {
        tracing::warn!(warning, "CIMD metadata document warning");
    }
    Ok(DocumentReply::Modified(verified.metadata, headers))
}

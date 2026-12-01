//! Better Auth's opt-in event envelope and delivery policy.

use super::{JavaScriptRuntime, TelemetryEvent, TelemetryFingerprint, project};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

static PROJECT_ID: Mutex<Option<Arc<str>>> = Mutex::new(None);

#[derive(Clone, Debug, Default)]
pub struct BetterAuthTelemetryOptions {
    pub enabled: bool,
    pub debug: bool,
    pub base_url: Option<String>,
    /// Override the name read from the application's package.json manifest.
    pub project_name: Option<String>,
    pub skip_test_check: bool,
}

/// The event envelope delivered to a Better Auth transport or custom tracker.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BetterAuthTelemetryEvent {
    #[serde(flatten)]
    pub event: TelemetryEvent,
    #[serde(rename = "anonymousId")]
    pub anonymous_id: String,
}

#[async_trait]
pub trait BetterAuthTelemetryTracker: Send + Sync {
    /// A failed delivery leaves later publications enabled.
    async fn track(&self, event: BetterAuthTelemetryEvent) -> crate::AuthResult<()>;
}

#[derive(Clone)]
enum Delivery {
    Custom(Arc<dyn BetterAuthTelemetryTracker>),
    Http {
        client: reqwest::Client,
        endpoint: String,
    },
    Debug,
}

#[derive(Clone, Default)]
pub struct BetterAuthTelemetry {
    tracker: Option<(Arc<str>, Delivery)>,
}

impl BetterAuthTelemetry {
    /// Construct telemetry using Better Auth's process environment settings.
    /// The caller can supply a custom tracker and the configuration fingerprint.
    /// Initialization starts in the background. Subsequent publication awaits delivery.
    #[must_use]
    pub async fn create(
        options: BetterAuthTelemetryOptions,
        tracker: Option<Arc<dyn BetterAuthTelemetryTracker>>,
        fingerprint: serde_json::Value,
    ) -> Self {
        Self::create_with_environment(options, tracker, fingerprint, |name| {
            std::env::var(name).ok()
        })
        .await
    }

    /// Detect project, runtime and host information for the initialization event.
    pub async fn create_detected(
        options: BetterAuthTelemetryOptions,
        tracker: Option<Arc<dyn BetterAuthTelemetryTracker>>,
        config: serde_json::Value,
        javascript: JavaScriptRuntime<'_>,
    ) -> Self {
        Self::create_inner(
            options,
            tracker,
            async move {
                serde_json::to_value(TelemetryFingerprint::discover(config, javascript).await)
                    .unwrap_or_default()
            },
            |name| std::env::var(name).ok(),
        )
        .await
    }

    /// Construct telemetry using an application-provided environment lookup.
    #[doc(hidden)]
    pub async fn create_with_environment(
        options: BetterAuthTelemetryOptions,
        tracker: Option<Arc<dyn BetterAuthTelemetryTracker>>,
        fingerprint: serde_json::Value,
        get: impl Fn(&str) -> Option<String>,
    ) -> Self {
        Self::create_inner(options, tracker, std::future::ready(fingerprint), get).await
    }

    async fn create_inner(
        options: BetterAuthTelemetryOptions,
        tracker: Option<Arc<dyn BetterAuthTelemetryTracker>>,
        fingerprint: impl Future<Output = serde_json::Value>,
        get: impl Fn(&str) -> Option<String>,
    ) -> Self {
        let endpoint = get("BETTER_AUTH_TELEMETRY_ENDPOINT").filter(|url| !url.is_empty());
        let is_test = project::is_test(&get);
        if !(options.enabled || get("BETTER_AUTH_TELEMETRY").is_some_and(enabled))
            || (is_test && !options.skip_test_check)
        {
            return Self::default();
        }
        let delivery = if let Some(tracker) = tracker {
            Delivery::Custom(tracker)
        } else if let Some(endpoint) = endpoint {
            if options.debug || get("BETTER_AUTH_TELEMETRY_DEBUG").is_some_and(enabled) {
                Delivery::Debug
            } else {
                let Ok(client) = reqwest::Client::builder().build() else {
                    tracing::warn!("Authentication telemetry transport could not be initialized");
                    return Self::default();
                };
                Delivery::Http { client, endpoint }
            }
        } else {
            return Self::default();
        };
        let id = cached_project_id(&PROJECT_ID, project_id(&options, Path::new("."))).await;
        let telemetry = Self {
            tracker: Some((id, delivery)),
        };
        let background = telemetry.clone();
        let fingerprint = fingerprint.await;
        let mut initialization = Box::pin(async move {
            background
                .publish(TelemetryEvent::new("init", fingerprint))
                .await;
        });
        let pending = tokio::select! {
            biased;
            () = &mut initialization => false,
            () = std::future::ready(()) => true,
        };
        if pending {
            drop(tokio::spawn(initialization));
        }
        telemetry
    }

    pub async fn publish(&self, event: TelemetryEvent) {
        let Some((id, delivery)) = &self.tracker else {
            return;
        };
        let event = BetterAuthTelemetryEvent {
            event,
            anonymous_id: id.to_string(),
        };
        let failed = match delivery {
            Delivery::Custom(tracker) => tracker.track(event).await.is_err(),
            Delivery::Http { client, endpoint } => {
                client.post(endpoint).json(&event).send().await.is_err()
            }
            Delivery::Debug => {
                tracing::info!(event = %serde_json::to_string_pretty(&event).unwrap_or_default(), "telemetry event");
                false
            }
        };
        if failed {
            tracing::warn!("Authentication telemetry delivery failed");
        }
    }
}

fn enabled(value: String) -> bool {
    !value.is_empty() && value != "0" && !value.eq_ignore_ascii_case("false")
}

async fn cached_project_id(
    cache: &Mutex<Option<Arc<str>>>,
    compute: impl Future<Output = Arc<str>>,
) -> Arc<str> {
    let cached = cache.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if let Some(id) = cached {
        return id;
    }
    // The pinned implementation checks the cache before awaiting discovery.
    // Concurrent first callers finish independently and share the last stored ID.
    tokio::task::yield_now().await;
    let id = compute.await;
    *cache.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&id));
    id
}

async fn project_id(options: &BetterAuthTelemetryOptions, directory: &Path) -> Arc<str> {
    let discovered = if options.project_name.is_none() {
        read_package_name(directory).await
    } else {
        None
    };
    let project_name = options.project_name.as_deref().or(discovered.as_deref());
    let input = format!(
        "{}{}",
        options.base_url.as_deref().unwrap_or_default(),
        project_name.unwrap_or_default(),
    );
    if input.is_empty() {
        return alibi_core::utils::id::generate_id(32).into();
    }
    STANDARD.encode(Sha256::digest(input)).into()
}

async fn read_package_name(directory: &Path) -> Option<String> {
    let manifest = project::read_manifest(directory).await?;
    manifest.get("name")?.as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_initial_project_ids_are_calculated_before_the_shared_cache_settles() {
        let cache = Mutex::new(None);
        let started = tokio::sync::Barrier::new(2);
        let first = cached_project_id(&cache, async {
            started.wait().await;
            "first".into()
        });
        let second = cached_project_id(&cache, async {
            started.wait().await;
            "second".into()
        });
        let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(first, second)
        })
        .await
        .unwrap();
        assert_eq!(&*first, "first");
        assert_eq!(&*second, "second");

        let later =
            cached_project_id(&cache, async { panic!("project ID was already cached") }).await;
        assert!(later == first || later == second);
    }

    #[tokio::test]
    async fn project_id_uses_the_local_package_name_when_no_override_is_supplied() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(read_package_name(root).await.as_deref(), Some("alibi"));
        let base_url = "https://identity.example.test";
        let discovered = project_id(
            &BetterAuthTelemetryOptions {
                base_url: Some(base_url.into()),
                ..Default::default()
            },
            root,
        )
        .await;
        let explicit = project_id(
            &BetterAuthTelemetryOptions {
                base_url: Some(base_url.into()),
                project_name: Some("explicit-project".into()),
                ..Default::default()
            },
            root,
        )
        .await;
        assert_eq!(
            &*discovered,
            STANDARD.encode(Sha256::digest(format!("{base_url}alibi")))
        );
        assert_eq!(
            &*explicit,
            STANDARD.encode(Sha256::digest(format!("{base_url}explicit-project")))
        );
    }
}

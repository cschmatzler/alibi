//! Configured resource persistence, separate from resource administration and caching.
use super::OAuthProviderPlugin;
use alibi_core::{AuthContext, AuthError, AuthResult, AuthSchema, AuthStore};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex, Weak};

const FIELDS: &[&str] = &[
    "name",
    "accessTokenTtl",
    "refreshTokenTtl",
    "signingAlgorithm",
    "signingKeyId",
    "allowedScopes",
    "customClaims",
    "dpopBoundAccessTokensRequired",
    "disabled",
    "metadata",
];

/// Completed sets of resource options for this initialized adapter.
#[derive(Default)]
pub(super) struct SeedState(Mutex<Vec<Weak<()>>>);

impl SeedState {
    fn completed(&self, options: &Arc<()>) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|entry| entry.as_ptr() == Arc::as_ptr(options))
    }

    fn record(&self, options: &Arc<()>) {
        let mut completed = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        completed.retain(|entry| entry.strong_count() > 0);
        if !completed
            .iter()
            .any(|entry| entry.as_ptr() == Arc::as_ptr(options))
        {
            completed.push(Arc::downgrade(options));
        }
    }
}

static SEEDED_ENTRIES: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

struct SeedProgress<'a> {
    adapter: Option<(&'a SeedState, &'a Arc<()>)>,
    process_key: Option<String>,
}

impl SeedProgress<'_> {
    fn complete(&self) -> bool {
        match &self.process_key {
            Some(key) => SEEDED_ENTRIES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(key),
            None => self
                .adapter
                .is_some_and(|(state, options)| state.completed(options)),
        }
    }

    fn record_entry(self) {
        if let Some(key) = self.process_key {
            _ = SEEDED_ENTRIES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key);
        }
    }
}

fn missing_table(error: &AuthError) -> bool {
    static PATTERN: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)no such table|relation.*does not exist|table.*does(?: not|n'?t) exist|model.*(?:does not exist|was not found in the schema)",
        )
        .ok()
    });
    PATTERN
        .as_ref()
        .is_some_and(|pattern| pattern.is_match(&error.to_string()))
}

/// Missing tables are expected before migrations and stay quiet; any other
/// startup seed failure is an error worth seeing.
pub(super) fn log_startup_seed_failure(error: &AuthError) {
    if missing_table(error) {
        tracing::debug!(
            "oauth-provider: oauthResource table not yet created; deferring resource seed to first access."
        );
    } else {
        tracing::error!(
            %error,
            "oauth-provider: could not seed `resources` at startup; retrying on first resource access."
        );
    }
}

fn seed_row(input: &serde_json::Map<String, Value>, identifier: &str) -> Value {
    let mut row = serde_json::Map::new();
    for &field in FIELDS {
        let default = match field {
            "name" => json!(identifier),
            "disabled" | "dpopBoundAccessTokensRequired" => json!(false),
            _ => Value::Null,
        };
        _ = row.insert(
            field.into(),
            input
                .get(field)
                .filter(|value| !value.is_null())
                .cloned()
                .unwrap_or(default),
        );
    }
    _ = row.insert("policyVersion".into(), json!(1));
    Value::Object(row)
}

impl OAuthProviderPlugin {
    pub(super) async fn seed_resources<S: AuthSchema>(
        &self,
        store: &dyn AuthStore<S>,
        state: Option<&SeedState>,
    ) -> AuthResult<()> {
        if self.config.resources.is_empty() {
            return Ok(());
        }
        let mode = self.config.resource_seed_mode;
        let process = self.config.resource_seed_scope == OAuthResourceSeedScope::Process;
        if !process && state.is_some_and(|state| state.completed(&self.seed_options)) {
            return Ok(());
        }
        for raw in &self.config.resources {
            let mut input = if let Some(identifier) = raw.as_str() {
                serde_json::Map::from_iter([("identifier".into(), json!(identifier))])
            } else {
                raw.as_object().cloned().ok_or_else(|| {
                    AuthError::config("Resource seed must be an identifier or policy object")
                })?
            };
            let progress = SeedProgress {
                adapter: state.map(|state| (state, &self.seed_options)),
                process_key: process
                    .then(|| alibi_core::utils::json::to_string(&("oauthResource", mode, &input)))
                    .transpose()?,
            };
            if progress.complete() {
                continue;
            }
            let identifier = input
                .get("identifier")
                .and_then(Value::as_str)
                .ok_or_else(|| AuthError::config("Resource seed requires an identifier"))?
                .to_owned();
            if self.identifier_error(&identifier).await?.is_some() {
                tracing::warn!(%identifier, "Skipping invalid configured OAuth resource");
                continue;
            }
            if input.get("signingAlgorithm").is_some_and(|value| {
                !value.is_null()
                    && !value
                        .as_str()
                        .is_some_and(|algorithm| super::resources::ALGORITHMS.contains(&algorithm))
            }) {
                tracing::warn!(%identifier, "Dropping unsupported configured resource signingAlgorithm");
                _ = input.remove("signingAlgorithm");
            }
            // Storage errors, including a missing table, propagate so the lazy
            // seed resets and the next resource access retries.
            let mut existing = store.get_oauth_resource(&identifier).await?;
            let now =
                chrono::DateTime::from_timestamp_millis(chrono::Utc::now().timestamp_millis())
                    .ok_or_else(|| AuthError::internal("Invalid resource seed timestamp"))?;
            if existing.is_none() {
                match store
                    .create_oauth_resource(alibi_core::store::CreateOAuthResource {
                        identifier: identifier.clone(),
                        metadata: seed_row(&input, &identifier),
                        created_at: now,
                    })
                    .await
                {
                    Ok(_) => {
                        progress.record_entry();
                        continue;
                    }
                    // A concurrent boot inserted the row between the lookup and
                    // the insert. Re-read it so merge and overwrite still apply;
                    // without a row, the insert error is the one to report.
                    Err(error) => {
                        existing = store.get_oauth_resource(&identifier).await.ok().flatten();
                        if existing.is_none() {
                            return Err(error);
                        }
                    }
                }
            }
            if let Some(existing) = existing {
                if mode == OAuthResourceSeedMode::InsertOnly {
                    progress.record_entry();
                    continue;
                }
                if progress.complete() {
                    continue;
                }
                let row = if mode == OAuthResourceSeedMode::Overwrite {
                    seed_row(&input, &identifier)
                } else {
                    let mut row =
                        existing.metadata.as_object().cloned().ok_or_else(|| {
                            AuthError::internal("Invalid persisted resource policy")
                        })?;
                    for &field in FIELDS {
                        if let Some(value) = input.get(field) {
                            _ = row.insert(field.into(), value.clone());
                        }
                    }
                    Value::Object(row)
                };
                _ = store.update_oauth_resource(&identifier, row, now).await?;
                progress.record_entry();
            }
        }
        if !process && let Some(state) = state {
            state.record(&self.seed_options);
        }
        Ok(())
    }

    pub(super) async fn get_resource<S: AuthSchema>(
        &self,
        ctx: &AuthContext<S>,
        identifier: &str,
    ) -> AuthResult<Option<alibi_core::store::OAuthResource>> {
        // Each request can finish its own seed even if a different request's
        // database operation is still pending.
        let state = ctx.extensions.get::<SeedState>();
        self.seed_resources(ctx.database.as_ref(), state.as_deref())
            .await?;
        super::resource_cache::get(
            ctx,
            identifier,
            self.config.cached_resources.contains(identifier),
        )
        .await
    }
}

/// Restart policy for configured resource rows. The pinned replacement mode is `overwrite`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OAuthResourceSeedMode {
    #[default]
    InsertOnly,
    Merge,
    Overwrite,
}

/// Decide whether completed resource seeds belong to the initialized adapter or the process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OAuthResourceSeedScope {
    #[default]
    Adapter,
    Process,
}

/// Application identifier validation replaces the default absolute-URI/fragment check.
#[async_trait::async_trait]
pub trait OAuthResourceIdentifierValidator: Send + Sync + std::fmt::Debug {
    async fn validate(&self, identifier: &str) -> AuthResult<bool>;
}

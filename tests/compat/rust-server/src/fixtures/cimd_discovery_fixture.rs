use crate::TestSchema;
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::jwt::JwtPlugin;
use alibi::plugins::oauth_provider::cimd::{
    CimdClientEvent, CimdFetchPolicy, CimdHooks, CimdOptions,
};
use alibi::plugins::{
    OAuthClientMetadataFetchOptions, OAuthClientMetadataFetchResponse,
    OAuthClientMetadataResourceFetch, OAuthProviderConfig, OAuthProviderPlugin,
};
use alibi::seaorm::DatabaseConnection;
use alibi::{Alibi, AuthBuilder, AuthConfig, AuthError, AuthResult};
use axum::{
    Json, Router,
    extract::Query,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Notify;

const GOVERNOR_PREFIX: &str = "/__test/profiles/cimd-governor/api/auth";
const BOUNDED_PREFIX: &str = "/__test/profiles/cimd-bounded/api/auth";
const LEASE_PREFIX: &str = "/__test/profiles/cimd-lease/api/auth";
const PREFIX: &str = "/__test/profiles/cimd/api/auth";
const REDIRECT: &str = "https://cimd-client.example/callback";

#[derive(Debug, Default)]
struct Fixture {
    requests: Mutex<HashMap<String, Vec<Value>>>,
    events: Mutex<HashMap<String, Vec<&'static str>>>,
    pending: Mutex<HashMap<String, Arc<Notify>>>,
    delayed_policies: Mutex<HashSet<String>>,
}

impl Fixture {
    fn record(&self, client: &str, event: &'static str) -> AuthResult<()> {
        self.events
            .lock()
            .map_err(|_| AuthError::internal("fixture events unavailable"))?
            .entry(client.to_owned())
            .or_default()
            .push(event);
        Ok(())
    }
}

#[async_trait::async_trait]
impl CimdHooks for Fixture {
    async fn metadata_url_allowed(
        &self,
        client_id: &str,
        _context: &alibi::CallbackContext,
    ) -> AuthResult<bool> {
        if client_id.contains("/lease-hold")
            && self
                .delayed_policies
                .lock()
                .unwrap()
                .insert(client_id.into())
        {
            let gate = Arc::new(Notify::new());
            _ = self
                .pending
                .lock()
                .unwrap()
                .insert(client_id.into(), gate.clone());
            gate.notified().await;
            _ = self.pending.lock().unwrap().remove(client_id);
        }
        Ok(!client_id.ends_with("/policy-denied"))
    }

    async fn on_client_created(&self, event: CimdClientEvent<'_>) -> AuthResult<()> {
        self.record(&event.client_metadata_document.client_id, "created")
    }

    async fn on_client_refreshed(&self, event: CimdClientEvent<'_>) -> AuthResult<()> {
        self.record(&event.client_metadata_document.client_id, "refreshed")
    }
}

#[async_trait::async_trait]
impl OAuthClientMetadataResourceFetch for Fixture {
    async fn fetch(
        &self,
        id: &str,
        options: OAuthClientMetadataFetchOptions,
    ) -> AuthResult<OAuthClientMetadataFetchResponse> {
        #[derive(Deserialize)]
        struct Reply {
            status: Option<u16>,
            headers: HashMap<String, String>,
        }

        let url = url::Url::parse(id).map_err(|error| AuthError::internal(error.to_string()))?;
        let lease_document = url.path().starts_with("/lease-");
        let parse_case = url.path().strip_prefix("/parse-");
        let plan = url
            .path()
            .strip_prefix("/freshness/")
            .map(|encoded| -> AuthResult<Vec<Reply>> {
                let bytes = URL_SAFE_NO_PAD
                    .decode(encoded)
                    .map_err(|error| AuthError::internal(error.to_string()))?;
                Ok(serde_json::from_slice(&bytes)?)
            })
            .transpose()?;
        let etag = options.headers.get("if-none-match");
        let fail = id.ends_with("/hold-failure");
        let hold = (id.ends_with("/hold") || fail).then(|| {
            let gate = Arc::new(Notify::new());
            self.pending
                .lock()
                .unwrap()
                .insert(id.to_owned(), gate.clone());
            gate
        });
        let count = {
            let mut requests = self
                .requests
                .lock()
                .map_err(|_| AuthError::internal("fixture requests unavailable"))?;
            let trail = requests.entry(id.to_owned()).or_default();
            let mut observed = json!({"etag":etag,"redirect":options.redirect});
            if plan.is_some() {
                observed["lastModified"] = json!(options.headers.get("if-modified-since"));
            }
            trail.push(observed);
            trail.len()
        };
        if id.ends_with("/cached") {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        if let Some(gate) = hold {
            gate.notified().await;
            self.pending.lock().unwrap().remove(id);
        }
        let terminal = id.ends_with("/terminal") && count == 2;
        let reply = plan
            .as_ref()
            .and_then(|plan| plan.get(count - 1).or(plan.last()));
        let status = if let Some(reply) = reply {
            reply.status.unwrap_or(200)
        } else if fail
            || id.ends_with("/transient") && count > 1
            || id.ends_with("/terminal") && count > 2
        {
            503
        } else if etag.is_some() && id.ends_with("/revalidated") {
            304
        } else {
            200
        };
        let mut body = if status == 200 {
            let client_name = if lease_document {
                format!("Lease revision {count}")
            } else {
                "CIMD App".into()
            };
            serde_json::to_vec(&json!({
                "client_id": if terminal || id.ends_with("/invalid") { "https://wrong.example/client" } else { id },
                "client_name":client_name,
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "scope": "openid",
            }))?
        } else {
            Vec::new()
        };
        let mut response = axum::http::Response::builder().status(status);
        let content_type: &[u8] = match parse_case {
            Some("suffix") => b"Application/x._-v+JsOn\xa0; charset=utf-8",
            Some("non-ascii-suffix") => b"application/caf\xe9+json",
            Some("non-whitespace") => b"application/json\x85",
            _ => b"application/json",
        };
        response = response.header("content-type", content_type);
        match parse_case {
            Some("bom") => drop(body.splice(..0, [0xef, 0xbb, 0xbf])),
            Some("invalid-utf8") => {
                _ = body.pop();
                body.extend_from_slice(b",\"client_name\":\"broken \xff\"}");
            }
            Some("nonfinite") => {
                _ = body.pop();
                body.extend_from_slice(b",\"ignored\":1e400}");
            }
            Some("malformed") => body.truncate(body.len().saturating_sub(1)),
            Some("duplicate-type") => {
                response = response.header("content-type", "application/json")
            }
            _ => {}
        }
        if let Some(reply) = reply {
            for (name, value) in &reply.headers {
                response = response.header(name.as_str(), value.as_str());
            }
        } else {
            response = response.header("etag", "\"cimd-revision\"").header(
                "cache-control",
                if id.ends_with("/cached") || lease_document {
                    "max-age=300"
                } else {
                    "no-cache"
                },
            );
        }
        let response = match url.path() {
            "/length-equal" => response.header("content-length", "5120"),
            "/length-large" => response.header("content-length", "+5121 bytes"),
            "/length-negative" => response.header("content-length", "-6000"),
            _ => response,
        };
        let response = response
            .body(body)
            .map_err(|_| AuthError::internal("invalid CIMD fixture reply"))?;
        Ok(OAuthClientMetadataFetchResponse {
            response: response.into(),
            redirected: false,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Selection {
    client_id: String,
}

async fn build(
    config: &AuthConfig,
    database: DatabaseConnection,
    prefix: &str,
    options: CimdOptions,
) -> AuthResult<Arc<Alibi<TestSchema>>> {
    let provider = OAuthProviderPlugin::with_config(OAuthProviderConfig {
        scopes: vec!["openid".into()],
        login_page: "/login".into(),
        consent_page: "/consent".into(),
        ..Default::default()
    })
    .with_cimd_client_discovery::<TestSchema>(options)?;
    let config = config.clone().base_path(prefix);
    AuthBuilder::<TestSchema>::new(config.clone())
        .store(crate::backend::store::<TestSchema>(config, database))
        .rate_limit(RateLimitConfig::new().enabled(false))
        .plugin(JwtPlugin::new())
        .plugin(provider)
        .build()
        .await
        .map(Arc::new)
}

pub(crate) async fn router(
    config: &AuthConfig,
    database: DatabaseConnection,
) -> AuthResult<Router> {
    let fixture = Arc::new(Fixture::default());
    let mut options = CimdOptions::new(fixture.clone());
    options.metadata_stale_if_error = Some(Duration::from_secs(300));
    options.fetch_policy.minimum_fetch_interval = Duration::ZERO;
    options.hooks = Some(fixture.clone());
    let auth = build(config, database.clone(), PREFIX, options).await?;
    let mut options = CimdOptions::new(fixture.clone());
    options.hooks = Some(fixture.clone());
    options.fetch_policy = CimdFetchPolicy {
        minimum_fetch_interval: Duration::from_secs(30),
        maximum_concurrent_fetches: 2,
        maximum_concurrent_fetches_per_origin: 1,
        maximum_fetches_per_minute: 4,
        maximum_fetches_per_origin_per_minute: 2,
    };
    let governor = build(config, database.clone(), GOVERNOR_PREFIX, options).await?;
    let mut options = CimdOptions::new(fixture.clone());
    options.metadata_stale_if_error = Some(Duration::from_secs(300));
    options.fetch_policy.minimum_fetch_interval = Duration::ZERO;
    options.max_cache_entries = 2;
    options.hooks = Some(fixture.clone());
    let bounded = build(config, database.clone(), BOUNDED_PREFIX, options).await?;
    let mut options = CimdOptions::new(fixture.clone());
    options.hooks = Some(fixture.clone());
    options.fetch_policy.minimum_fetch_interval = Duration::ZERO;
    options.fetch_policy.maximum_concurrent_fetches = 3;
    let lease = build(config, database, LEASE_PREFIX, options).await?;
    let release = fixture.clone();
    let state = auth.clone();
    Ok(Router::new()
        .route(
            "/__test/cimd/release",
            post(move |Query(selection): Query<Selection>| async move {
                let gate = release
                    .pending
                    .lock()
                    .unwrap()
                    .get(&selection.client_id)
                    .cloned();
                if let Some(gate) = &gate {
                    gate.notify_one();
                }
                Json(json!({"released":gate.is_some()}))
            }),
        )
        .route(
            "/__test/cimd/discovery-state",
            get(move |Query(selection): Query<Selection>| async move {
                let id = selection.client_id;
                let client = state
                    .context()
                    .database
                    .get_oauth_client(&id)
                    .await
                    .ok()
                    .flatten();
                let requests = fixture
                    .requests
                    .lock()
                    .unwrap()
                    .get(&id)
                    .cloned()
                    .unwrap_or_default();
                let events = fixture
                    .events
                    .lock()
                    .unwrap()
                    .get(&id)
                    .cloned()
                    .unwrap_or_default();
                let mut observation =
                    json!({"stored":client.is_some(),"requests":requests,"events":events});
                if id.contains("/lease-") {
                    observation["policyWaiting"] =
                        json!(fixture.pending.lock().unwrap().contains_key(&id));
                }
                if id.contains("/lease-") || id.contains("/parse-") {
                    observation["clientName"] = client
                        .and_then(|client| client.metadata.get("client_name").cloned())
                        .unwrap_or_default();
                }
                Json(observation)
            }),
        )
        .nest(PREFIX, auth.clone().axum_router().with_state(auth))
        .nest(LEASE_PREFIX, lease.clone().axum_router().with_state(lease))
        .nest(
            BOUNDED_PREFIX,
            bounded.clone().axum_router().with_state(bounded),
        )
        .nest(
            GOVERNOR_PREFIX,
            governor.clone().axum_router().with_state(governor),
        ))
}

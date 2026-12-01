use crate::TestSchema;
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::jwt::JwtPlugin;
use alibi::plugins::oauth_provider::cimd::{CimdClientEvent, CimdHooks, CimdOptions};
use alibi::plugins::{
    OAuthClientMetadataFetchOptions, OAuthClientMetadataFetchResponse,
    OAuthClientMetadataResourceFetch, OAuthProviderConfig, OAuthProviderPlugin,
};
use alibi::seaorm::DatabaseConnection;
use alibi::{AuthBuilder, AuthConfig, AuthError, AuthResult};
use axum::{Json, Router, extract::Query, routing::get};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

const PREFIX: &str = "/__test/profiles/cimd/api/auth";
const REDIRECT: &str = "https://cimd-client.example/callback";

#[derive(Debug, Default)]
struct Fixture {
    requests: Mutex<HashMap<String, Vec<Value>>>,
    events: Mutex<HashMap<String, Vec<&'static str>>>,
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
        let etag = options.headers.get("if-none-match");
        let count = {
            let mut requests = self
                .requests
                .lock()
                .map_err(|_| AuthError::internal("fixture requests unavailable"))?;
            let trail = requests.entry(id.to_owned()).or_default();
            trail.push(json!({"etag":etag,"redirect":options.redirect}));
            trail.len()
        };
        if id.ends_with("/cached") {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        let terminal = id.ends_with("/terminal") && count == 2;
        let status =
            if id.ends_with("/transient") && count > 1 || id.ends_with("/terminal") && count > 2 {
                503
            } else if etag.is_some() && id.ends_with("/revalidated") {
                304
            } else {
                200
            };
        let body = if status == 200 {
            serde_json::to_vec(&json!({
                "client_id": if terminal || id.ends_with("/invalid") { "https://wrong.example/client" } else { id },
                "client_name": "CIMD App",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "scope": "openid",
            }))?
        } else {
            Vec::new()
        };
        let response = axum::http::Response::builder()
            .status(status)
            .header("etag", "\"cimd-revision\"")
            .header(
                "cache-control",
                if id.ends_with("/cached") {
                    "max-age=300"
                } else {
                    "no-cache"
                },
            )
            .header("content-type", "application/json");
        let response = match url::Url::parse(id).ok().as_ref().map(url::Url::path) {
            Some("/length-equal") => response.header("content-length", "5120"),
            Some("/length-large") => response.header("content-length", "+5121 bytes"),
            Some("/length-negative") => response.header("content-length", "-6000"),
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

pub(crate) async fn router(
    config: &AuthConfig,
    database: DatabaseConnection,
) -> AuthResult<Router> {
    let fixture = Arc::new(Fixture::default());
    let mut options = CimdOptions::new(fixture.clone());
    options.metadata_stale_if_error = Some(Duration::from_secs(300));
    options.fetch_policy.minimum_fetch_interval = Duration::ZERO;
    options.hooks = Some(fixture.clone());
    let provider = OAuthProviderPlugin::with_config(OAuthProviderConfig {
        scopes: vec!["openid".into()],
        login_page: "/login".into(),
        consent_page: "/consent".into(),
        ..Default::default()
    })
    .with_cimd_client_discovery::<TestSchema>(options)?;
    let config = config.clone().base_path(PREFIX);
    let auth = Arc::new(
        AuthBuilder::<TestSchema>::new(config.clone())
            .store(crate::backend::store::<TestSchema>(config, database))
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(JwtPlugin::new())
            .plugin(provider)
            .build()
            .await?,
    );
    let state = auth.clone();
    Ok(Router::new()
        .route(
            "/__test/cimd/discovery-state",
            get(move |Query(selection): Query<Selection>| async move {
                let id = selection.client_id;
                let stored = state
                    .context()
                    .database
                    .get_oauth_client(&id)
                    .await
                    .ok()
                    .flatten()
                    .is_some();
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
                Json(json!({"stored":stored,"requests":requests,"events":events}))
            }),
        )
        .nest(PREFIX, auth.clone().axum_router().with_state(auth)))
}

//! Trusted logical dispatch for the Next.js framework fixture.
use alibi::endpoint::{EndpointOptions, ServerEndpoint};
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{EmailPasswordPlugin, SessionManagementPlugin};
use alibi::request_state::{RequestStateStore, run_with_request_state};
use alibi::store::StatelessSchema;
use alibi::utils::json::JsValue;
use alibi::{
    Alibi, AuthBuilder, AuthConfig, AuthError, AuthResult, AuthSession,
    get_should_skip_session_refresh, set_should_skip_session_refresh,
};
use axum::{Json, Router, routing::post};
use chrono::Duration;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

const PATH: &str = "/__test/profiles/framework-next/api/auth";

#[derive(Deserialize)]
struct Call {
    cookie: String,
    #[serde(rename = "suppressSessionRefresh")]
    suppress_session_refresh: bool,
}

#[derive(Deserialize)]
struct Lookup {
    token: String,
}

#[derive(Deserialize)]
struct RefreshState {
    cookie: String,
}

async fn needs_refresh(auth: &Alibi<StatelessSchema>, cookie: &str) -> AuthResult<Value> {
    let response = auth
        .dispatch_endpoint(
            ServerEndpoint::<Value>::new("session-management", "getSession"),
            EndpointOptions {
                headers: Some(HashMap::from([("cookie".into(), cookie.into())])),
                ..Default::default()
            },
        )
        .await
        .map_err(|error| error.error)?;
    Ok(response.decode()?["needsRefresh"].clone())
}

async fn refresh_state_probe(auth: &Alibi<StatelessSchema>, cookie: &str) -> AuthResult<Value> {
    let (initial, suppressed, nested, restored, resumed) =
        run_with_request_state(RequestStateStore::default(), async {
            let initial = get_should_skip_session_refresh().await?;
            set_should_skip_session_refresh(Some(true))?;
            let suppressed = needs_refresh(auth, cookie).await?;
            let nested = run_with_request_state(RequestStateStore::default(), async {
                set_should_skip_session_refresh(None)?;
                Ok::<_, AuthError>(json!({
                    "override": get_should_skip_session_refresh().await?,
                    "needsRefresh": needs_refresh(auth, cookie).await?,
                }))
            })
            .await?;
            let restored = get_should_skip_session_refresh().await?;
            set_should_skip_session_refresh(Some(false))?;
            let resumed = needs_refresh(auth, cookie).await?;
            Ok::<_, AuthError>((initial, suppressed, nested, restored, resumed))
        })
        .await?;
    Ok(json!({
        "initial": initial,
        "suppressed": suppressed,
        "nested": nested,
        "restored": restored,
        "resumed": resumed,
        "outside": needs_refresh(auth, cookie).await?,
    }))
}

pub(crate) async fn router(base: &AuthConfig) -> AuthResult<Router> {
    let mut config = base
        .clone()
        .base_path(PATH)
        .session_expires_in(Duration::hours(1))
        .session_update_age(Duration::zero());
    config.session.defer_session_refresh = true;
    config.session.cookie_cache = None;
    let auth = Arc::new(
        AuthBuilder::in_memory(config)
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new().enable_username(false))
            .plugin(SessionManagementPlugin::new())
            .build()
            .await?,
    );
    let calls = auth.clone();
    let state = auth.clone();
    let refresh = auth.clone();
    Ok(Router::new()
        .nest(PATH, auth.clone().axum_router().with_state(auth))
        .route(
            "/__test/framework-next/dispatch",
            post(move |Json(input): Json<Call>| {
                let auth = calls.clone();
                async move {
                    let mut endpoint =
                        ServerEndpoint::<JsValue>::new("session-management", "getSession");
                    if input.suppress_session_refresh {
                        endpoint = endpoint.without_session_refresh();
                    }
                    let response = auth
                        .dispatch_endpoint(
                            endpoint,
                            EndpointOptions {
                                headers: Some(HashMap::from([("cookie".to_owned(), input.cookie)])),
                                ..Default::default()
                            },
                        )
                        .await
                        .map_err(|error| error.error)?;
                    let cookies: Vec<_> = response.headers().get_all("set-cookie").collect();
                    Ok::<_, alibi::AuthError>(Json(json!({
                        "body": response.value(),
                        "cookies": cookies,
                    })))
                }
            }),
        )
        .route(
            "/__test/framework-next/refresh-state",
            post(move |Json(input): Json<RefreshState>| {
                let auth = refresh.clone();
                async move { refresh_state_probe(&auth, &input.cookie).await.map(Json) }
            }),
        )
        .route(
            "/__test/framework-next/state",
            post(move |Json(input): Json<Lookup>| {
                let auth = state.clone();
                async move {
                    let found = auth.store().get_session(&input.token).await?;
                    Ok::<_, alibi::AuthError>(Json(found.map_or(Value::Null, |row| {
                        json!(row.expires_at().timestamp_millis())
                    })))
                }
            }),
        ))
}

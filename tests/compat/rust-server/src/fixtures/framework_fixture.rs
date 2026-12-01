//! Trusted logical dispatch for the Next.js framework fixture.
use alibi::endpoint::{EndpointOptions, ServerEndpoint};
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{EmailPasswordPlugin, SessionManagementPlugin};
use alibi::utils::json::JsValue;
use alibi::{AuthBuilder, AuthConfig, AuthResult, AuthSession};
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

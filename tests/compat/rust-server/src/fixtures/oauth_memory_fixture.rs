use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{EmailPasswordPlugin, OAuthProviderConfig, OAuthProviderPlugin};
use alibi::store::{CreateOAuthToken, OAuthClientStore, OAuthTokenKind};
use alibi::{AuthBuilder, AuthConfig, AuthResult};
use axum::{Json, Router, routing::get};
use chrono::{DateTime, Utc};
use serde_json::json;
use std::sync::Arc;

pub(crate) async fn router(base: &AuthConfig) -> AuthResult<Router> {
    let path = "/__test/profiles/oauth-memory/api/auth";
    let auth = Arc::new(
        AuthBuilder::in_memory(base.clone().base_path(path))
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new().enable_username(false))
            .plugin(OAuthProviderPlugin::with_config(OAuthProviderConfig {
                scopes: vec!["email".into(), "offline_access".into()],
                allow_dynamic_client_registration: true,
                disable_jwt_plugin: true,
                ..Default::default()
            }))
            .build()
            .await?,
    );
    let rows = auth.clone();
    Ok(Router::new()
        .nest(path, auth.clone().axum_router().with_state(auth))
        .route("/__test/oauth-memory/access-rows", get(move || {
            let auth = rows.clone();
            async move {
                let at = |value: &str| value.parse::<DateTime<Utc>>().unwrap();
                let store = auth.store();
                let kind = OAuthTokenKind::Access;
                let token = "memory-fixture-access-row";
                let created = store.create_oauth_token(kind, CreateOAuthToken {
                    token: token.into(),
                    client_id: "fixture-client".into(),
                    user_id: None,
                    session_id: None,
                    authorization_code_id: None,
                    metadata: json!({ "refreshId": "removed-parent", "scopes": [] }),
                    created_at: at("2025-01-01T00:00:00Z"),
                    expires_at: at("2099-01-01T00:00:00Z"),
                }).await?;
                let parent = store.get_oauth_token(OAuthTokenKind::Refresh, "removed-parent").await?;
                let before = store.get_oauth_token(kind, token).await?;
                store.delete_oauth_token(kind, token).await?;
                Ok::<_, alibi::AuthError>(Json(json!({
                    "parentAbsent": parent.is_none(),
                    "childRefreshId": before.as_ref().and_then(|row| row.metadata.get("refreshId")),
                    "beforeCleanup": before.is_some_and(|row| row.id == created.id),
                    "afterCleanup": store.get_oauth_token(kind, token).await?.is_some(),
                })))
            }
        })))
}

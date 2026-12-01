use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{EmailPasswordPlugin, SsoPlugin};
use alibi::{AuthBuilder, AuthConfig, AuthResult};
use axum::Router;
use std::sync::Arc;

pub(crate) async fn router(base: &AuthConfig) -> AuthResult<Router> {
    let path = "/__test/profiles/sso-memory/api/auth";
    let auth = Arc::new(
        AuthBuilder::in_memory(base.clone().base_path(path))
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new().enable_username(false))
            .plugin(SsoPlugin::new())
            .build()
            .await?,
    );
    Ok(Router::new().nest(path, auth.clone().axum_router().with_state(auth)))
}

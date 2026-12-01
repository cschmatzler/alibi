use crate::TestSchema;
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::oauth::OAuthProvider;
use alibi::plugins::{ElectronPlugin, EmailPasswordPlugin, OAuthPlugin, SessionManagementPlugin};
use alibi::seaorm::DatabaseConnection;
use alibi::{AuthBuilder, AuthConfig, AuthResult};
use axum::Router;
use std::sync::Arc;

const PATH: &str = "/__test/profiles/electron/api/auth";

pub(crate) async fn router(
    config: &AuthConfig,
    database: DatabaseConnection,
) -> AuthResult<Router> {
    let mut config = config.clone().base_path(PATH);
    config.advanced.database.default_find_many_limit = 1;
    let auth = Arc::new(
        AuthBuilder::<TestSchema>::new(config.clone())
            .store(crate::backend::store::<TestSchema>(config, database))
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new().enable_username(false))
            .plugin(SessionManagementPlugin::new())
            .plugin(OAuthPlugin::new().add_provider(
                "github",
                OAuthProvider::github("electron-client", "electron-secret"),
            ))
            .plugin(ElectronPlugin::new())
            .build()
            .await?,
    );
    Ok(Router::new().nest(PATH, auth.clone().axum_router().with_state(auth)))
}

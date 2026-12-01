use crate::TestSchema;
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::oauth::OAuthProvider;
use alibi::plugins::{EmailPasswordPlugin, ExpoPlugin, OAuthPlugin, SessionManagementPlugin};
use alibi::seaorm::DatabaseConnection;
use alibi::{
    AuthBuilder, AuthConfig, AuthContext, AuthError, AuthPlugin, AuthRequest, AuthResponse,
    AuthResult, AuthRoute, HttpMethod,
};
use axum::Router;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

const PATH: &str = "/__test/profiles/expo/api/auth";
const DISABLED: &str = "/__test/profiles/expo-disabled/api/auth";

struct ExpoFixture;

#[derive(Deserialize)]
struct SsoSignIn {
    url: String,
}

#[async_trait::async_trait]
impl AuthPlugin<TestSchema> for ExpoFixture {
    fn name(&self) -> &'static str {
        "expo-fixture"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        vec![
            AuthRoute::get("/expo-origin-probe", "expoFixtureOrigin"),
            AuthRoute::post("/sign-in/sso", "expoFixtureSignIn"),
            AuthRoute::get("/callback-expo-fixture", "expoFixtureCallback"),
        ]
    }

    async fn on_request(
        &self,
        request: &AuthRequest,
        _ctx: &AuthContext<TestSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        let response = match (request.method(), request.path()) {
            (HttpMethod::Get, "/expo-origin-probe") => {
                AuthResponse::json(200, &json!({"origin": request.header("origin")}))?
            }
            (HttpMethod::Post, "/sign-in/sso") => {
                let input: SsoSignIn = request.body_as_json()?;
                AuthResponse::json(200, &json!({"url": input.url, "redirect": true}))?
            }
            (HttpMethod::Get, "/callback-expo-fixture") => {
                let target = request
                    .query
                    .get("target")
                    .ok_or_else(|| AuthError::bad_request("Missing target"))?;
                AuthResponse::new(302)
                    .with_header("content-type", "application/json")
                    .with_header("location", target)
                    .with_header(
                        "set-cookie",
                        "fixture-session=cookie-value; Path=/; HttpOnly",
                    )
            }
            _ => return Ok(None),
        };
        Ok(Some(response))
    }
}

pub(crate) async fn router(
    config: &AuthConfig,
    database: DatabaseConnection,
) -> AuthResult<Router> {
    let mut router = Router::new();
    for (path, disabled) in [(PATH, false), (DISABLED, true)] {
        let config = config
            .clone()
            .base_path(path)
            .trusted_origins(vec!["https://expo-idp.test".into(), "nativeapp://".into()]);
        let auth = Arc::new(
            AuthBuilder::<TestSchema>::new(config.clone())
                .store(crate::backend::store::<TestSchema>(
                    config,
                    database.clone(),
                ))
                .rate_limit(RateLimitConfig::new().enabled(false))
                .plugin(EmailPasswordPlugin::new().enable_username(false))
                .plugin(SessionManagementPlugin::new())
                .plugin(OAuthPlugin::new().add_provider(
                    "github",
                    OAuthProvider::github("expo-client", "expo-secret"),
                ))
                .plugin(ExpoPlugin {
                    disable_origin_override: disabled,
                })
                .plugin(ExpoFixture)
                .build()
                .await?,
        );
        router = router.nest(path, auth.clone().axum_router().with_state(auth));
    }
    Ok(router)
}

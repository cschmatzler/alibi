//! Real discovery and provider HTTP authority for the generic SDK owner.
use crate::TestSchema;
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::oauth::{
    GenericOAuthConfig, OAuthProfileMapper, OAuthUserInfo, OAuthUserInfoHandler,
    OAuthUserInfoRequest, OAuthUserInfoResponse,
};
use alibi::plugins::{EmailPasswordPlugin, OAuthPlugin, SessionManagementPlugin};
use alibi::seaorm::DatabaseConnection;
use alibi::{AuthBuilder, AuthConfig, AuthResult};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::Mutex;
#[derive(Clone, Default)]
pub(crate) struct Fixture {
    control: Arc<Mutex<Value>>,
    receipts: Arc<Mutex<Vec<Value>>>,
    base: String,
}
impl Fixture {
    pub(crate) async fn reset(&self) {
        *self.control.lock().await = json!({});
        self.receipts
            .lock()
            .await
            .retain(|row| row["path"] == "/metadata");
    }
}
struct Mapper;
#[async_trait::async_trait]
impl OAuthProfileMapper for Mapper {
    async fn map_profile(
        &self,
        _: alibi::utils::json::JsValue,
    ) -> Result<alibi::utils::json::JsObject, String> {
        Ok([
            ("id".into(), json!("mapped-id").into()),
            ("name".into(), json!("Mapped Name").into()),
        ]
        .into_iter()
        .collect())
    }
}
struct Custom(Fixture);
#[async_trait::async_trait]
impl OAuthUserInfoHandler for Custom {
    async fn get_user_info(
        &self,
        _: OAuthUserInfoRequest,
    ) -> Result<OAuthUserInfoResponse, String> {
        self.0.receipts.lock().await.push(json!({"path":"/custom"}));
        let raw = self.0.control.lock().await["profile"].clone();
        Ok(OAuthUserInfoResponse {
            account_subject: None,
            user: OAuthUserInfo {
                additional_fields: Default::default(),
                id: raw["id"].as_str().unwrap_or_default().into(),
                email: raw["email"].as_str().unwrap_or_default().into(),
                name: raw["name"].as_str().map(str::to_owned).map(Into::into),
                image: None,
                email_verified: raw["emailVerified"].as_bool().unwrap_or(false),
            }
            .public_profile(true),
            data: raw.into(),
        })
    }
}
pub(crate) async fn router(
    config: &AuthConfig,
    database: DatabaseConnection,
) -> AuthResult<(Router, Fixture)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| alibi::AuthError::internal("Fixture listener failed"))?;
    let fixture = Fixture {
        base: format!(
            "http://{}",
            listener
                .local_addr()
                .map_err(|_| alibi::AuthError::internal("Fixture address failed"))?
        ),
        ..Default::default()
    };
    let transport = Router::new()
        .route(
            "/metadata/keys",
            get(|| async {
                Json(
                    serde_json::from_str::<Value>(include_str!(
                        "../../../../fixtures/one-tap/jwks.json"
                    ))
                    .unwrap(),
                )
            }),
        )
        .route("/metadata/{mode}", get(metadata))
        .route("/token/{kind}", post(token))
        .route("/user/{kind}", get(user))
        .with_state(fixture.clone());
    tokio::spawn(async move {
        let _result = axum::serve(listener, transport).await;
    });
    let mut router = Router::new();
    for mode in [
        "success",
        "static-params",
        "response-type",
        "expiry-positive",
        "expiry-zero",
        "expiry-negative",
        "custom-token",
        "custom-token-error",
        "override",
        "failed",
        "fallback",
        "invalid-issuer",
        "numeric-issuer",
        "object-issuer",
        "zero-issuer",
        "empty-discovery",
        "invalid-jwks",
        "required",
        "oidc",
        "nonce-unbound",
        "mapped",
        "logout",
        "logout-configured",
        "logout-disabled",
        "logout-invalid",
        "logout-no-return",
        "flaky",
    ] {
        let path = format!("/__test/profiles/generic-discovery-{mode}/api/auth");
        let settings = config.clone().base_path(&path);
        let mut generic = GenericOAuthConfig::new("discovery-client", "discovery-secret");
        generic.discovery_url = Some(if mode == "empty-discovery" {
            String::new()
        } else {
            format!("{}/metadata/{mode}", fixture.base)
        });
        generic.discovery_headers = vec![("x-discovery".into(), "configured-header".into())];
        generic.authorization_headers = vec![("x-grant".into(), "configured-grant".into())];
        if ["override", "fallback", "invalid-issuer"].contains(&mode) {
            generic.authorization_url = Some("https://configured.example.invalid/authorize".into());
            generic.token_url = Some(format!("{}/token/configured", fixture.base));
            generic.user_info_url = Some(format!("{}/user/configured", fixture.base));
        }
        generic.disable_provider_logout = !mode.starts_with("logout") || mode == "logout-disabled";
        if mode.starts_with("logout") && mode != "logout-no-return" {
            generic.post_logout_redirect_uri = Some("/signed-out".into());
        }
        if mode == "logout-configured" {
            generic.end_session_endpoint = Some("https://configured.example.invalid/logout?keep=1&id_token_hint=old&id_token_hint=duplicate".into());
        }
        if mode == "logout-invalid" {
            generic.end_session_endpoint = Some("http://[bad".into());
        }
        generic.require_id_token_verification = mode == "required";
        generic.disable_id_token_nonce_binding = mode == "nonce-unbound";
        generic.provider.scopes = vec!["profile".into()];
        if mode == "static-params" {
            generic.provider.authorization_params = vec![
                ("audience".into(), "static-audience".into()),
                ("scope".into(), "configured-scope".into()),
                ("prompt".into(), "consent".into()),
            ];
        }
        let policy = generic.provider.authorization.as_mut().unwrap();
        if mode == "response-type" {
            policy.response_type = "token".into();
        }
        policy
            .authorization_code_params
            .insert("resource".into(), "discovery-resource".into());
        policy
            .refresh_token_params
            .insert("resource".into(), "refresh-resource".into());
        if mode == "oidc" || mode == "nonce-unbound" {
            generic.provider.get_user_info = Some(Arc::new(Custom(fixture.clone())));
        }
        if mode == "mapped" {
            generic.map_profile = Some(Arc::new(Mapper));
        }
        if mode.starts_with("expiry-") || mode.starts_with("custom-token") {
            generic.access_token_expires_in = Some(if mode == "expiry-zero" {
                0.0
            } else if mode == "expiry-negative" {
                -60.0
            } else {
                17.0
            });
            if mode.starts_with("custom-token") {
                generic
                    .provider
                    .authorization
                    .as_mut()
                    .expect("generic authorization policy")
                    .authorization_code = Some(
                    alibi::plugins::oauth::OAuthAuthorizationCodeCallback(Arc::new(CustomCode {
                        fixture: fixture.clone(),
                        denied: mode == "custom-token-error",
                    })),
                );
            }
        }
        let mut plugin = OAuthPlugin::new();
        if mode != "logout" {
            plugin = plugin
                .add_generic_provider("discovery", generic)
                .await
                .map_err(|e| alibi::AuthError::config(e.to_string()))?;
        } else if let Some(resolved) = generic
            .resolve()
            .await
            .map_err(|e| alibi::AuthError::config(e.to_string()))?
        {
            if mode == "logout" {
                for (id, endpoint) in [
                    ("invalid", "http://[bad"),
                    ("backup", "https://backup.example.invalid/logout"),
                ] {
                    let mut provider = resolved.provider.clone();
                    provider
                        .authorization
                        .as_mut()
                        .unwrap()
                        .end_session
                        .as_mut()
                        .unwrap()
                        .endpoint = endpoint.into();
                    plugin = plugin.add_provider(id, provider);
                }
            }
            plugin = plugin.add_provider("discovery", resolved.provider);
        }
        let auth = Arc::new(
            AuthBuilder::<TestSchema>::new(settings.clone())
                .store(crate::backend::store::<TestSchema>(
                    settings,
                    database.clone(),
                ))
                .rate_limit(RateLimitConfig::new().enabled(false))
                .plugin(EmailPasswordPlugin::new().enable_username(false))
                .plugin(SessionManagementPlugin::new())
                .plugin(plugin)
                .build()
                .await?,
        );
        router = router.nest(&path, auth.clone().axum_router().with_state(auth));
    }
    let path = "/__test/profiles/generic-oauth-presets/api/auth";
    let settings = config.clone().base_path(path);
    let presets = preset_plugin(&fixture.base).await?;
    let auth = Arc::new(
        AuthBuilder::<TestSchema>::new(settings.clone())
            .store(crate::backend::store::<TestSchema>(settings, database))
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(SessionManagementPlugin::new())
            .plugin(presets)
            .build()
            .await?,
    );
    router = router.nest(path, auth.clone().axum_router().with_state(auth));
    let controls = Router::new()
        .route("/__test/generic-discovery/entra-tenants", post(entra_tenants))
        .route(
            "/__test/generic-discovery/control",
            post(
                |State(f): State<Fixture>, Json(v): Json<Value>| async move {
                    *f.control.lock().await = v;
                    Json(json!({"status":true}))
                },
            ),
        )
        .route(
            "/__test/generic-discovery/receipts",
            get(
                |State(f): State<Fixture>,
                 Query(query): Query<std::collections::HashMap<String, String>>| async move {
                    let rows = f.receipts.lock().await;
                    let receipts = rows.iter().filter(|row| match query.get("metadata") {
                        Some(mode) => row["mode"].as_str() == Some(mode.as_str()),
                        None => row["path"] != "/metadata",
                    });
                    Json(receipts.cloned().collect::<Vec<_>>())
                },
            ),
        )
        .with_state(fixture.clone());
    Ok((router.merge(controls), fixture))
}
async fn entra_tenants(Json(tenants): Json<Vec<Option<String>>>) -> Json<Vec<Value>> {
    Json(
        tenants
            .into_iter()
            .map(|tenant| {
                match GenericOAuthConfig::microsoft_entra_id(
                    "entra-client",
                    "entra-fixture-secret",
                    tenant.as_deref().unwrap_or_default(),
                ) {
                    Ok(preset) => json!({
                        "authorizationUrl": preset.authorization_url,
                        "tokenUrl": preset.token_url,
                        "discoveryUrl": preset.discovery_url,
                        "requireIdTokenVerification": preset.require_id_token_verification,
                    }),
                    Err(alibi::AuthError::Config(error)) => json!({ "error": error }),
                    Err(error) => json!({ "error": error.to_string() }),
                }
            })
            .collect(),
    )
}

async fn metadata(
    State(f): State<Fixture>,
    Path(mode): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    f.receipts.lock().await.push(json!({"path":"/metadata","mode":mode,"header":headers.get("x-discovery").and_then(|v|v.to_str().ok())}));
    if ["failed", "fallback", "required"].contains(&mode.as_str())
        || mode == "flaky" && f.control.lock().await["discoveryUp"] != json!(true)
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"metadata failed"})),
        );
    }
    let mut document = json!({"authorization_endpoint":"https://discovered.example.invalid/authorize","token_endpoint":format!("{}/token/discovered",f.base),"userinfo_endpoint":format!("{}/user/discovered",f.base),"end_session_endpoint":"https://discovered.example.invalid/logout"});
    let issuer = match mode.as_str() {
        "invalid-issuer" => Some(json!("not a url")),
        "numeric-issuer" => Some(json!(123)),
        "object-issuer" => Some(json!({"value":"https://issuer.example.invalid"})),
        "zero-issuer" => Some(json!(0)),
        _ => None,
    };
    if let Some(issuer) = issuer {
        document["issuer"] = issuer;
    }
    if mode == "invalid-jwks" {
        document["issuer"] = json!("https://issuer.example.invalid");
        document["jwks_uri"] = json!("http://[bad");
    }
    if matches!(mode.as_str(), "oidc" | "nonce-unbound" | "preset") {
        document["issuer"] = json!("https://issuer.example.invalid");
        document["jwks_uri"] = json!("keys");
        document["id_token_signing_alg_values_supported"] = json!(["RS256"]);
    }
    (StatusCode::OK, Json(document))
}
async fn preset_plugin(origin: &str) -> AuthResult<OAuthPlugin> {
    let client = "preset-client";
    let secret = "preset-secret";
    let mut unbound = GenericOAuthConfig::line(client, secret);
    unbound.provider.authorization.as_mut().unwrap().pkce = false;
    let presets = [
        (
            "auth0",
            GenericOAuthConfig::auth0(client, secret, "tenant.example.invalid")?,
        ),
        ("gumroad", GenericOAuthConfig::gumroad(client, secret)),
        ("hubspot", GenericOAuthConfig::hubspot(client, secret)),
        (
            "keycloak",
            GenericOAuthConfig::keycloak(client, secret, "https://issuer.example.invalid/realm"),
        ),
        ("line", GenericOAuthConfig::line(client, secret)),
        ("line-no-pkce", unbound),
        (
            "microsoft-entra-id",
            GenericOAuthConfig::microsoft_entra_id(
                client,
                secret,
                "abcdef00-0123-4567-8901-abcdef012345",
            )?,
        ),
        (
            "okta",
            GenericOAuthConfig::okta(
                client,
                secret,
                "https://issuer.example.invalid/oauth2/default",
            ),
        ),
        ("patreon", GenericOAuthConfig::patreon(client, secret)),
        ("slack", GenericOAuthConfig::slack(client, secret)),
        ("yandex", GenericOAuthConfig::yandex(client, secret)),
    ];
    let mut plugin = OAuthPlugin::new();
    for (name, mut preset) in presets {
        if preset.discovery_url.is_some() {
            preset.discovery_url = Some(format!("{origin}/metadata/preset"));
        }
        if matches!(
            name,
            "gumroad" | "hubspot" | "line" | "line-no-pkce" | "microsoft-entra-id" | "patreon" | "slack" | "yandex"
        ) {
            preset.token_url = Some(format!("{origin}/token/{name}"));
        }
        plugin = plugin
            .add_generic_provider(name, preset)
            .await
            .map_err(|error| alibi::AuthError::config(error.to_string()))?;
    }
    Ok(plugin)
}
async fn token(
    State(f): State<Fixture>,
    Path(kind): Path<String>,
    headers: HeaderMap,
    raw: String,
) -> (StatusCode, Json<Value>) {
    let body: Vec<_> = url::form_urlencoded::parse(raw.as_bytes())
        .into_owned()
        .collect();
    f.receipts.lock().await.push(json!({"path":format!("/token/{kind}"),"authorization":headers.get("authorization").and_then(|v|v.to_str().ok()),"grantHeader":headers.get("x-grant").and_then(|v|v.to_str().ok()),"body":body,"raw":raw}));
    let control = f.control.lock().await;
    (status(&control,"tokenStatus"),Json(control.get("tokenResponse").cloned().unwrap_or_else(||json!({"access_token":"discovery-access","refresh_token":"discovery-refresh","token_type":"Bearer","expires_in":3600,"scope":"profile"}))))
}
async fn user(
    State(f): State<Fixture>,
    Path(kind): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    f.receipts.lock().await.push(json!({"path":format!("/user/{kind}"),"authorization":headers.get("authorization").and_then(|v|v.to_str().ok())}));
    let control = f.control.lock().await;
    (status(&control,"userStatus"),Json(control.get("profile").cloned().unwrap_or_else(||json!({"id":"discovery-subject","sub":"oidc-subject","email":"discovery@example.invalid","email_verified":true,"name":"Discovery Name"}))))
}
fn status(value: &Value, key: &str) -> StatusCode {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .and_then(|v| StatusCode::from_u16(v).ok())
        .unwrap_or(StatusCode::OK)
}

struct CustomCode {
    fixture: Fixture,
    denied: bool,
}
#[async_trait::async_trait]
impl alibi::plugins::oauth::OAuthAuthorizationCodeHandler for CustomCode {
    async fn validate_authorization_code(
        &self,
        data: alibi::plugins::oauth::OAuthAuthorizationCodeContext,
    ) -> Result<alibi::plugins::oauth::OAuthTokenSet, String> {
        tokio::task::yield_now().await;
        self.fixture.receipts.lock().await.push(json!({"kind":"custom-token","code":data.code,"redirectURI":data.redirect_uri,"codeVerifier":data.code_verifier}));
        if self.denied {
            return Err("custom token callback denied".into());
        }
        Ok(alibi::plugins::oauth::OAuthTokenSet {
            access_token: Some("custom-access".into()),
            refresh_token: Some("custom-refresh".into()),
            scopes: vec!["custom-scope".into()],
            ..Default::default()
        })
    }
}

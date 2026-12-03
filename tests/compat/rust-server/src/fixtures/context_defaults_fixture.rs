//! Observe the initialized auth options through the ordinary builder.
use alibi::utils::cookie_utils::{related_cookie_name, session_token_cookie_attributes};
use alibi::{
    AuthBuilder, AuthConfig, AuthContext, AuthPlugin, AuthRequest, AuthResponse, AuthResult,
    AuthRoute, CookieCacheConfig, CookieCacheStrategy, CookieRefreshCache, HttpMethod,
    MemoryCacheAdapter, OAuthStateStrategy,
};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Options {
    #[serde(rename = "baseURL")]
    base_url: Option<String>,
    base_path: Option<String>,
    app_name: Option<String>,
    secret_setup: Option<SecretSetup>,
    resolved_trusted_providers: Option<Vec<String>>,
    resolved_trusted_origins: Option<FixtureTrustedOrigins>,
    request: Option<Request>,
    api_key_configuration_ids: Option<Vec<Option<String>>>,
    report_base_url_error: bool,
    trusted_origins: Vec<String>,
    database: bool,
    secondary_storage: bool,
    session: Session,
    account: Account,
    advanced: Advanced,
}

#[derive(Deserialize)]
struct Request {
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default, rename = "checkOrigins")]
    check_origins: Vec<String>,
}

#[derive(Deserialize)]
struct FixtureTrustedOrigins {
    initial: Vec<String>,
    request: Vec<String>,
}

#[async_trait::async_trait]
impl alibi::config::TrustedOriginsResolver for FixtureTrustedOrigins {
    async fn resolve_initial(&self) -> AuthResult<Vec<String>> {
        Ok(self.initial.clone())
    }

    async fn resolve(&self, _: &AuthRequest) -> AuthResult<Vec<String>> {
        Ok(self.request.clone())
    }
}

struct ContextOrigin(Vec<String>);

#[async_trait::async_trait]
impl AuthPlugin<alibi::store::StatelessSchema> for ContextOrigin {
    fn name(&self) -> &'static str {
        "context-origin"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        vec![AuthRoute::get("/observed-origin", "contextOrigin")]
    }

    async fn on_request(
        &self,
        request: &AuthRequest,
        ctx: &AuthContext<alibi::store::StatelessSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        if request.path() != "/observed-origin" {
            return Ok(None);
        }
        let transport = request
            .url()
            .expect("fixture transport has an absolute URL");
        let config = &ctx.config;
        let mut observation = json!({
            "baseURL": format!("{}{}", config.base_url, config.base_path),
            "cookieName": related_cookie_name(config, "session_token"),
            "transportTrusted": config.is_origin_trusted(&transport.origin().ascii_serialization()),
            "configuredTrusted": config.is_origin_trusted("https://app.example.test"),
        });
        if !self.0.is_empty() {
            observation["originVerdicts"] = json!(
                self.0
                    .iter()
                    .map(|value| config.is_origin_trusted(value))
                    .collect::<Vec<_>>()
            );
        }
        Ok(Some(AuthResponse::json(200, &observation)?))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SecretSetup {
    Ambient,
    Empty,
    Explicit,
    Managed,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Session {
    update_age: Option<i64>,
    expires_in: Option<i64>,
    fresh_age: Option<i64>,
    cookie_cache: Option<Cache>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Cache {
    max_age: Option<f64>,
    refresh_cache: Option<Refresh>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Refresh {
    Enabled(bool),
    Age {
        #[serde(rename = "updateAge")]
        update_age: f64,
    },
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Account {
    store_state_strategy: Option<Strategy>,
    skip_state_cookie_check: bool,
    store_account_cookie: Option<bool>,
    account_linking: AccountLinking,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct AccountLinking {
    trusted_providers: Vec<String>,
}

struct FixtureTrustedProviders(Vec<String>);

#[async_trait::async_trait]
impl alibi::config::TrustedProvidersResolver for FixtureTrustedProviders {
    async fn resolve(&self, _: Option<&AuthRequest>) -> AuthResult<Vec<String>> {
        Ok(self.0.clone())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Strategy {
    Cookie,
    Database,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Advanced {
    disable_origin_check: Option<bool>,
    cross_sub_domain_cookies: Option<CrossSubDomainCookies>,
    #[serde(rename = "trustedProxyHeaders")]
    trusted_proxy_headers: bool,
    #[serde(rename = "disableCSRFCheck")]
    disable_csrf_check: Option<bool>,
}

#[derive(Deserialize)]
struct CrossSubDomainCookies {
    enabled: bool,
    domain: Option<String>,
}

async fn observe(secret: &'static str, options: Options) -> AuthResult<Value> {
    use chrono::Duration;

    if let Some(ids) = options.api_key_configuration_ids {
        return observe_api_key_configurations(secret, ids).await;
    }

    let fixture_keys = options.secret_setup.as_ref().map(|_| {
        serde_json::from_str::<BTreeMap<String, String>>(include_str!(
            "../../../fixtures/context-secrets.json"
        ))
        .expect("static fixture key configuration")
    });
    let mut config = match (&options.secret_setup, &fixture_keys) {
        (Some(SecretSetup::Ambient | SecretSetup::Empty), _) => AuthConfig::default(),
        (Some(SecretSetup::Explicit), Some(keys)) => AuthConfig::new(&keys["explicit"]),
        (Some(SecretSetup::Managed), Some(keys)) => AuthConfig::new(&keys["explicit"])
            .managed_secrets(
                alibi::ManagedSecrets::new(8, &keys["configured"])
                    .with_legacy_secret(&keys["explicit"]),
            ),
        _ => AuthConfig::new(secret),
    };
    if let Some(base_url) = options.base_url {
        config = config.base_url(base_url);
    }
    if let Some(path) = options.base_path {
        config = config.base_path(path);
    }
    if let Some(name) = options.app_name {
        config = config.app_name(name);
    }
    config.trusted_origins = options.trusted_origins;
    if let Some(resolver) = options.resolved_trusted_origins {
        config = config.trusted_origins_resolver(resolver);
    }
    config.advanced.trust_forwarded_host = options.advanced.trusted_proxy_headers;
    if let Some(disabled) = options.advanced.disable_origin_check {
        config = config.disable_origin_check(disabled);
    }
    if let Some(cross) = options
        .advanced
        .cross_sub_domain_cookies
        .filter(|cross| cross.enabled)
    {
        config = config.cross_sub_domain_cookies(cross.domain.unwrap_or_default());
    }
    if let Some(disabled) = options.advanced.disable_csrf_check {
        config = config.disable_csrf_check(disabled);
    }
    if let Some(age) = options.session.update_age {
        config.session.update_age = Some(Duration::seconds(age));
    }
    if let Some(age) = options.session.fresh_age {
        config.session.fresh_age = Some(Duration::seconds(age));
    }
    if let Some(expires) = options.session.expires_in {
        config.session.expires_in = Duration::seconds(expires);
    }
    if options.secondary_storage {
        config.session.secondary_storage = Some(Arc::new(MemoryCacheAdapter::new()));
    }
    let stateful = options.database || options.secondary_storage;
    if let Some(cache) = options.session.cookie_cache {
        if let Some(max_age) = cache.max_age {
            config.session.cookie_cache = Some(CookieCacheConfig {
                enabled: !stateful,
                strategy: if stateful {
                    CookieCacheStrategy::Compact
                } else {
                    CookieCacheStrategy::Jwe
                },
                max_age,
                ..Default::default()
            });
        }
        if let Some(refresh) = cache.refresh_cache {
            config.session.cookie_refresh_cache = match refresh {
                Refresh::Enabled(true) => CookieRefreshCache::Automatic,
                Refresh::Enabled(false) => {
                    if !stateful {
                        config.session = config.session.stateless();
                    }
                    CookieRefreshCache::Disabled
                }
                Refresh::Age { update_age } => CookieRefreshCache::UpdateAge(update_age),
            };
        }
    }
    if let Some(strategy) = options.account.store_state_strategy {
        config.account.store_state_strategy = match strategy {
            Strategy::Cookie => OAuthStateStrategy::Cookie,
            Strategy::Database => OAuthStateStrategy::Database,
        };
    }
    config.account.skip_state_cookie_check = options.account.skip_state_cookie_check;
    config.account.account_linking.trusted_providers =
        options.account.account_linking.trusted_providers;
    if let Some(providers) = options.resolved_trusted_providers {
        config = config.trusted_providers_resolver(FixtureTrustedProviders(providers));
    }
    let mut builder = if options.database {
        AuthBuilder::in_memory(config)
    } else {
        AuthBuilder::without_database(config)
    };
    if let Some(store) = options.account.store_account_cookie {
        builder = builder.store_account_cookie(store);
    }
    if let Some(request) = &options.request {
        builder = builder.plugin(ContextOrigin(request.check_origins.clone()));
    }
    let auth = builder.build().await?;
    let config = auth.context().config.as_ref();
    let trusted_origins: Vec<_> = url::Url::parse(&config.base_url)
        .ok()
        .map(|url| url.origin().ascii_serialization())
        .into_iter()
        .chain(config.trusted_origins.iter().cloned())
        .collect();
    let session = &config.session;
    let renewal = session.cookie_refresh_cache.renewal_age(
        session
            .cookie_cache
            .as_ref()
            .map_or(300.0, |cache| cache.max_age),
    );
    let mut result = json!({
        "appName": config.app_name,
        "baseURL": if config.base_url.is_empty() {
            String::new()
        } else {
            format!("{}{}", config.base_url.trim_end_matches('/'), config.base_path.trim_end_matches('/'))
        },
        "trustedOrigins": trusted_origins,
        "trustedProviders": config.account.account_linking.trusted_providers,
        "cookieSecure": session_token_cookie_attributes(config).secure.unwrap_or(false),
        "cookieName": related_cookie_name(config, "session_token"),
        "sessionConfig": {
            "expiresIn": session.expires_in.num_seconds(),
            "updateAge": session.update_age.map_or(0, |age| age.num_seconds()),
            "freshAge": session.fresh_age.map_or(0, |age| age.num_seconds()),
            "cookieRefreshCache": renewal.map_or(Value::Bool(false), |age| json!({"enabled":true,"updateAge":age})),
        },
        "skipOriginCheck": config.advanced.disable_origin_check,
        "skipCSRFCheck": config.advanced.disable_csrf_check.unwrap_or(false),
        "oauthConfig": {
            "storeStateStrategy": match config.account.store_state_strategy {
               OAuthStateStrategy::Automatic => "automatic",
               OAuthStateStrategy::Cookie => "cookie",
               OAuthStateStrategy::Database => "database",
            },
            "skipStateCookieCheck": config.account.skip_state_cookie_check,
        },
        "options": {
            "baseURL": config.base_url,
            "account": { "storeAccountCookie": config.account.store_account_cookie },
        },
    });
    if let Some(keys) = &fixture_keys {
        let name = |secret: &str| {
            keys.iter()
                .find(|(_, value)| *value == secret)
                .map(|(key, _)| key.as_str())
        };
        let managed = config.managed_secrets.as_ref();
        result["secrets"] = json!({
            "current": name(config.current_secret()),
            "version": managed.map(alibi::ManagedSecrets::current_version),
            "retained": managed.into_iter().flat_map(alibi::ManagedSecrets::verification_secrets).map(name).collect::<Vec<_>>(),
            "legacy": managed.and_then(alibi::ManagedSecrets::legacy_secret).and_then(name),
        });
    }
    if let Some(input) = options.request {
        let url = url::Url::parse(&input.url)
            .map_err(|error| alibi::AuthError::internal(error.to_string()))?;
        let path = url.path().to_owned();
        let mut request = AuthRequest::new(HttpMethod::Get, path).with_url(url);
        for (name, value) in input.headers {
            _ = request.headers.insert(name, value);
        }
        let response = auth.handle_request(request).await?;
        result["resolvedRequest"] = serde_json::from_slice(&response.body)
            .map_err(|error| alibi::AuthError::internal(error.to_string()))?;
    }
    Ok(result)
}

async fn observe_api_key_configurations(
    secret: &'static str,
    ids: Vec<Option<String>>,
) -> AuthResult<Value> {
    use alibi::plugins::api_key::{ApiKeyConfig, ApiKeyPlugin};

    let mut configs = ids.into_iter().map(|id| ApiKeyConfig {
        config_id: id.unwrap_or_default(),
        ..Default::default()
    });
    let first = configs
        .next()
        .ok_or_else(|| alibi::AuthError::internal("Missing API key configuration probe"))?;
    let plugin = configs.fold(
        ApiKeyPlugin::with_config(first),
        ApiKeyPlugin::configuration,
    );
    let auth = AuthBuilder::without_database(AuthConfig::new(secret))
        .plugin(plugin)
        .build()
        .await;
    match auth {
        Ok(_) => Ok(json!({ "error": null })),
        Err(alibi::AuthError::Config(message)) => Ok(json!({ "error": message })),
        Err(error) => Err(error),
    }
}

pub(crate) fn router(secret: &'static str) -> Router {
    Router::new().route(
        "/api/auth/__test/context-defaults",
        post(move |Json(probes): Json<Vec<Options>>| async move {
            let mut results = Vec::with_capacity(probes.len());
            for probe in probes {
                let report_error = probe.report_base_url_error;
                let observation = observe(secret, probe).await;
                results.push(if report_error {
                    match observation {
                        Ok(observation) => json!({
                            "error": null,
                            "baseOrigin": observation["options"]["baseURL"],
                            "cookieSecure": observation["cookieSecure"],
                        }),
                        Err(alibi::AuthError::Config(message)) => json!({ "error": message }),
                        Err(error) => return Err(error),
                    }
                } else {
                    observation?
                });
            }
            Ok::<_, alibi::AuthError>(Json(results))
        }),
    )
}

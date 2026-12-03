//! Observe the initialized auth options through the ordinary builder.
use alibi::config::{
    BaseUrlProtocol, DynamicBaseUrl, TrustedOriginsResolver, TrustedProvidersResolver,
};
use alibi::endpoint::{
    EndpointCall, EndpointDefinition, EndpointOptions, EndpointResponse, ServerEndpoint,
};
use alibi::utils::cookie_utils::{related_cookie_name, session_token_cookie_attributes};
use alibi::{
    AuthBuilder, AuthConfig, AuthContext, AuthPlugin, AuthRequest, AuthResponse, AuthResult,
    AuthRoute, CookieCacheConfig, CookieCacheStrategy, CookieRefreshCache, HttpMethod,
    MemoryCacheAdapter, OAuthStateStrategy,
};
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Options {
    #[serde(rename = "baseURL")]
    base_url: Option<String>,
    base_path: Option<String>,
    app_name: Option<String>,
    plugin_app_names: Vec<Option<String>>,
    secret_setup: Option<SecretSetup>,
    resolved_trusted_providers: Option<Vec<String>>,
    resolved_trusted_origins: Option<FixtureTrustedOrigins>,
    request: Option<Request>,
    direct_context: Option<DirectContext>,
    jwt_cache_startup: Option<super::startup_diagnostics_fixture::JwtCacheStartup>,
    api_key_configuration_ids: Option<Vec<Option<String>>>,
    report_base_url_error: bool,
    report_session_cache: bool,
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
    #[serde(default, rename = "includeAppName")]
    include_app_name: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectContext {
    #[serde(rename = "baseURL")]
    base_url: DirectBaseUrl,
    baseline_path: Option<String>,
    #[serde(default)]
    cross_subdomain: bool,
    #[serde(default)]
    trust_proxy: bool,
    calls: Vec<DirectCall>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectBaseUrl {
    allowed_hosts: Vec<String>,
    fallback: Option<String>,
    protocol: Option<DirectProtocol>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum DirectProtocol {
    Auto,
    Http,
    Https,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectCall {
    url: Option<String>,
    headers: Option<HashMap<String, String>>,
    #[serde(default)]
    request_headers: HashMap<String, String>,
}

#[derive(Clone, Default)]
struct DirectSourceObservations(Arc<Mutex<Vec<(&'static str, Value)>>>);

impl DirectSourceObservations {
    fn record(&self, resolver: &'static str, request: Option<&AuthRequest>) -> &'static str {
        self.0.lock().expect("fixture recorder is available").push((
            resolver,
            request.map_or(Value::Null, |request| {
                json!({
                    "method": format!("{:?}", request.method()).to_ascii_uppercase(),
                    "url": request.url().map(url::Url::as_str),
                    "marker": request.header("x-marker"),
                })
            }),
        ));
        if request.is_some() {
            "request"
        } else {
            "initial"
        }
    }

    fn take(&self) -> Vec<(&'static str, Value)> {
        std::mem::take(&mut *self.0.lock().expect("fixture recorder is available"))
    }
}

#[async_trait::async_trait]
impl TrustedOriginsResolver for DirectSourceObservations {
    async fn resolve_initial(&self) -> AuthResult<Vec<String>> {
        Ok(vec![format!(
            "https://{}.fixture.test",
            self.record("origins", None)
        )])
    }

    async fn resolve(&self, request: &AuthRequest) -> AuthResult<Vec<String>> {
        Ok(vec![format!(
            "https://{}.fixture.test",
            self.record("origins", Some(request))
        )])
    }
}

#[async_trait::async_trait]
impl TrustedProvidersResolver for DirectSourceObservations {
    async fn resolve(&self, request: Option<&AuthRequest>) -> AuthResult<Vec<String>> {
        Ok(vec![
            self.record("providers", request).into(),
            String::new(),
        ])
    }
}

struct DirectContextEndpoint;

#[async_trait::async_trait]
impl AuthPlugin<alibi::store::StatelessSchema> for DirectContextEndpoint {
    fn name(&self) -> &'static str {
        "direct-context"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        Vec::new()
    }

    fn server_endpoints(&self) -> Vec<EndpointDefinition> {
        vec![EndpointDefinition {
            name: "observeDirect",
            operation_id: "observeDirect",
            path: Some("/observe-direct".into()),
            method: HttpMethod::Post,
        }]
    }

    async fn on_request(
        &self,
        _: &AuthRequest,
        _: &AuthContext<alibi::store::StatelessSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        Ok(None)
    }

    async fn on_endpoint(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<alibi::store::StatelessSchema>,
    ) -> AuthResult<EndpointResponse> {
        let config = &ctx.config;
        let cookie = session_token_cookie_attributes(config);
        EndpointResponse::json(&json!({
            "baseURL": config.auth_url(),
            "cookieName": related_cookie_name(config, "session_token"),
            "cookieSecure": cookie.secure.unwrap_or(false),
            "cookieDomain": cookie.domain,
            "initialTrusted": config.is_origin_trusted("https://initial.fixture.test"),
            "requestTrusted": config.is_origin_trusted("https://request.fixture.test"),
            "trustedOrigins": config.trusted_origins,
            "trustedProviders": config.account.account_linking.trusted_providers,
            "requestPresent": call.request().is_some(),
            "marker": call.headers().and_then(|headers| headers.get("x-marker")),
        }))
    }
}

async fn observe_direct_context(secret: &'static str, input: DirectContext) -> AuthResult<Value> {
    let observations = DirectSourceObservations::default();
    let mut config = AuthConfig::new(secret)
        .dynamic_base_url(DynamicBaseUrl {
            allowed_hosts: input.base_url.allowed_hosts,
            fallback: input.base_url.fallback,
            protocol: input.base_url.protocol.map(|protocol| match protocol {
                DirectProtocol::Auto => BaseUrlProtocol::Auto,
                DirectProtocol::Http => BaseUrlProtocol::Http,
                DirectProtocol::Https => BaseUrlProtocol::Https,
            }),
        })
        .trusted_origins(vec!["https://configured.fixture.test".into()])
        .trusted_origins_resolver(observations.clone())
        .trusted_providers_resolver(observations.clone());
    config.advanced.trust_forwarded_host = input.trust_proxy;
    if input.cross_subdomain {
        config = config.cross_sub_domain_cookies("");
    }
    if let Some(path) = input.baseline_path {
        config = config.base_path(path);
    }
    let auth = AuthBuilder::without_database(config)
        .plugin(DirectContextEndpoint)
        .build()
        .await?;
    let startup_config = &auth.context().config;
    let startup = json!({
        "baseURL": startup_config.base_url,
        "trustedOrigins": startup_config.trusted_origins,
        "cookieDomain": session_token_cookie_attributes(startup_config).domain,
    });
    let mut results = Vec::with_capacity(input.calls.len());
    for call in input.calls {
        let request = if let Some(url) = call.url {
            let url = url::Url::parse(&url)
                .map_err(|error| alibi::AuthError::internal(error.to_string()))?;
            let mut request = AuthRequest::new(HttpMethod::Post, url.path()).with_url(url);
            request.headers = call.request_headers;
            Some(request)
        } else {
            None
        };
        let result = auth
            .dispatch_endpoint(
                ServerEndpoint::<Value>::new("direct-context", "observeDirect"),
                EndpointOptions {
                    headers: call.headers,
                    request,
                    ..Default::default()
                },
            )
            .await;
        results.push(match result {
            Ok(output) => output.decode()?,
            Err(error) => {
                let alibi::AuthError::Api {
                    status, message, ..
                } = error.error
                else {
                    return Err(error.error);
                };
                json!({ "error": message, "status": status })
            }
        });
    }
    let entries = observations.take();
    let for_resolver = |resolver| {
        entries
            .iter()
            .filter(|(role, _)| *role == resolver)
            .map(|(_, observation)| observation)
            .collect::<Vec<_>>()
    };
    Ok(json!({
        "startup": startup,
        "results": results,
        "origins": for_resolver("origins"),
        "providers": for_resolver("providers"),
        "callbackOrder": entries.iter().map(|(role, _)| role).collect::<Vec<_>>(),
    }))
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

struct ContextOrigin(Vec<String>, bool);

struct AppNameInitializer {
    name: Option<String>,
    seen: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl AuthPlugin<alibi::store::StatelessSchema> for AppNameInitializer {
    fn name(&self) -> &'static str {
        "app-name-initializer"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        Vec::new()
    }

    async fn on_request(
        &self,
        _: &AuthRequest,
        _: &AuthContext<alibi::store::StatelessSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        Ok(None)
    }

    async fn on_init(
        &self,
        ctx: &mut alibi::AuthInitContext<alibi::store::StatelessSchema>,
    ) -> AuthResult<()> {
        self.seen
            .lock()
            .expect("fixture recorder is available")
            .push(ctx.config.app_name.clone());
        if let Some(name) = &self.name {
            Arc::make_mut(&mut ctx.config).app_name.clone_from(name);
        }
        Ok(())
    }
}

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
            "baseURL": config.auth_url(),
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
        if self.1 {
            observation["appName"] = json!(config.app_name);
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
    enabled: Option<bool>,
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

    if let Some(jwt) = options.jwt_cache_startup {
        return super::startup_diagnostics_fixture::observe_jwt_cache_startup(secret, jwt).await;
    }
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
        if cache.enabled.is_some() || cache.max_age.is_some() {
            config.session.cookie_cache = Some(CookieCacheConfig {
                enabled: cache.enabled.unwrap_or(!stateful),
                strategy: if stateful {
                    CookieCacheStrategy::Compact
                } else {
                    CookieCacheStrategy::Jwe
                },
                max_age: cache.max_age.unwrap_or_else(|| {
                    if stateful {
                        300.0
                    } else {
                        config.session.effective_expires_in().num_seconds() as f64
                    }
                }),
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
    }
    .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false));
    if let Some(store) = options.account.store_account_cookie {
        builder = builder.store_account_cookie(store);
    }
    let seen_app_names = Arc::new(Mutex::new(Vec::new()));
    for name in options.plugin_app_names {
        builder = builder.plugin(AppNameInitializer {
            name,
            seen: Arc::clone(&seen_app_names),
        });
    }
    if let Some(request) = &options.request {
        builder = builder.plugin(ContextOrigin(
            request.check_origins.clone(),
            request.include_app_name,
        ));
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
        "baseURL": config.auth_url(),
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
    if options.report_session_cache {
        if options.database {
            result["options"]["database"] = json!(true);
        }
        if let Some(cache) = &session.cookie_cache {
            result["options"]["session"]["cookieCache"] = json!({
                "enabled": cache.enabled,
                "strategy": match cache.strategy {
                    CookieCacheStrategy::Compact => "compact",
                    CookieCacheStrategy::Jwt => "jwt",
                    CookieCacheStrategy::Jwe => "jwe",
                },
                "maxAge": cache.max_age,
                "refreshCache": match session.cookie_refresh_cache {
                    CookieRefreshCache::Disabled => json!(false),
                    CookieRefreshCache::Automatic => json!(true),
                    CookieRefreshCache::UpdateAge(age) => json!({"updateAge": age}),
                },
            });
        }
    }
    let init_app_names = std::mem::take(
        &mut *seen_app_names
            .lock()
            .expect("fixture recorder is available"),
    );
    if !init_app_names.is_empty() {
        result["initAppNames"] = json!(init_app_names);
    }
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
            for mut probe in probes {
                if let Some(direct) = probe.direct_context.take() {
                    results.push(match observe_direct_context(secret, direct).await {
                        Ok(observation) => observation,
                        Err(alibi::AuthError::Config(message)) => json!({ "error": message }),
                        Err(error) => return Err(error),
                    });
                    continue;
                }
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

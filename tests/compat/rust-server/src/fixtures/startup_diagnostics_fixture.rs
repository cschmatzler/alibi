use alibi::endpoint::{
    BeforeEndpointAction, EndpointCall, EndpointDefinition, EndpointHook, EndpointOptions,
    EndpointResponse, ServerEndpoint, current_endpoint_call_context,
};
use alibi::integrations::axum::AxumIntegration;
use alibi::plugin::{RouteParams, RouteSyntax};
use alibi::plugins::jwt::{
    JwtPlugin, JwtPluginConfig, JwtSignOptions, RemoteJwtPayload, SignRemoteJwt,
};
use alibi::plugins::{ApiKeyPlugin, ExpoPlugin, OpenApiConfig, OpenApiPlugin, PasskeyPlugin};
use alibi::store::StatelessSchema;
use alibi::utils::json::{JsObject, JsValue};
use alibi::{
    AuthBuilder, AuthConfig, AuthContext, AuthPlugin, AuthRequest, AuthResponse, AuthResult,
    AuthRoute, CookieCacheConfig, CookieCacheStrategy, HttpEndpointResponse, HttpMethod,
};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    http::Request,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use tracing::field::{Field, Visit};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::{Layer, layer::Context, prelude::*};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    label: String,
    plugins: Vec<Vec<(Option<String>, String)>>,
    trusted_proxies: Vec<String>,
    #[serde(default)]
    requests: Vec<String>,
    #[serde(default)]
    method_requests: Vec<(String, String)>,
    refresh_store: Option<String>,
    base_url_path: Option<String>,
    secret_override: Option<String>,
    managed_version: Option<u64>,
    #[serde(default)]
    middlewares: Vec<Vec<String>>,
    #[serde(default)]
    keys: Vec<Vec<String>>,
    #[serde(default)]
    direct_keys: Vec<String>,
    #[serde(default)]
    document_paths: Vec<String>,
    published_plugins_order: Option<String>,
    jwt_jwks_path: Option<String>,
    open_api_path: Option<String>,
    #[serde(default)]
    inspect_param_keys: bool,
}

struct ReferenceHooks {
    path: String,
    phases: Arc<Mutex<Vec<&'static str>>>,
}

#[async_trait::async_trait]
impl EndpointHook<StatelessSchema> for ReferenceHooks {
    async fn before(
        &self,
        call: &EndpointCall,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<BeforeEndpointAction>> {
        if call.path() == Some(self.path.as_str()) {
            self.phases.lock().unwrap().push("before");
            call.queue_response_header("x-reference-before", "yes");
        }
        Ok(None)
    }

    async fn after(
        &self,
        call: &EndpointCall,
        _: &AuthContext<StatelessSchema>,
        response: EndpointResponse,
    ) -> AuthResult<EndpointResponse> {
        if call.path() == Some(self.path.as_str()) {
            self.phases.lock().unwrap().push("after");
            return Ok(response.with_header("x-reference-after", "yes"));
        }
        Ok(response)
    }
}

fn reference_observation(body: &[u8], before: Option<&str>, after: Option<&str>) -> Value {
    json!({
        "reference": std::str::from_utf8(body).unwrap().contains("<title>Scalar API Reference</title>"),
        "before": before,
        "after": after,
    })
}

struct AppPlugin {
    name: &'static str,
    routes: Vec<AuthRoute>,
    logical: Vec<EndpointDefinition>,
    middlewares: Vec<String>,
    middleware_hits: Arc<Mutex<Vec<Value>>>,
    keys: HashMap<&'static str, String>,
    inspect_param_keys: bool,
}

impl AppPlugin {
    fn add_param_keys(&self, observation: &mut Value, params: &JsObject) {
        if self.inspect_param_keys {
            observation["paramKeys"] = json!(params.keys().collect::<Vec<_>>());
        }
    }
}

#[async_trait::async_trait]
impl AuthPlugin<StatelessSchema> for AppPlugin {
    fn name(&self) -> &'static str {
        self.name
    }

    fn routes(&self) -> Vec<AuthRoute> {
        self.routes.clone()
    }

    fn route_syntax(&self) -> RouteSyntax {
        RouteSyntax::BetterCall
    }

    fn server_endpoints(&self) -> Vec<EndpointDefinition> {
        self.logical.clone()
    }

    fn endpoint_key(&self, operation: &str) -> Option<&str> {
        self.keys.get(operation).map(String::as_str)
    }

    async fn on_endpoint(
        &self,
        call: &EndpointCall,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<EndpointResponse> {
        let params = call
            .params()
            .map_or_else(|| json!({}), |params| json!(params));
        EndpointResponse::json(&json!({ "owner": self.name, "params": params }))
    }

    fn http_middleware_paths(&self) -> Vec<&str> {
        self.middlewares.iter().map(String::as_str).collect()
    }

    async fn on_request(
        &self,
        _: &AuthRequest,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        Ok(None)
    }

    async fn on_http_middleware_params(
        &self,
        pattern: &str,
        _: &AuthRequest,
        params: &RouteParams,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        let mut observation = json!({
            "owner": self.name, "pattern": pattern, "params": params.strings()
        });
        self.add_param_keys(&mut observation, &params.0);
        self.middleware_hits.lock().unwrap().push(observation);
        Ok(None)
    }

    async fn on_http_endpoint(
        &self,
        _: &AuthRequest,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<HttpEndpointResponse>> {
        let call = current_endpoint_call_context()
            .ok_or_else(|| alibi::AuthError::internal("Missing matched HTTP endpoint context"))?;
        let params = call
            .params()
            .and_then(JsValue::as_object)
            .ok_or_else(|| alibi::AuthError::internal("Missing matched HTTP route parameters"))?;
        let mut observation = json!({
            "owner": self.name, "params": JsValue::Object(params.clone())
        });
        self.add_param_keys(&mut observation, params);
        let response = AuthResponse::json(200, &observation)?;
        Ok(Some(HttpEndpointResponse::Value(response)))
    }
}

#[derive(Clone, Default)]
pub(super) struct DiagnosticLog(Arc<Mutex<Vec<Value>>>);

impl DiagnosticLog {
    pub(super) fn entries(&self) -> Vec<Value> {
        self.0.lock().unwrap().clone()
    }

    pub(super) fn take_entries(&self) -> Vec<Value> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

#[derive(Default)]
struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for DiagnosticLog {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        let mut message = Message::default();
        event.record(&mut message);
        if message.0.starts_with("Endpoint path conflicts detected!")
            || message
                .0
                .starts_with("[better-auth] Warning: your BETTER_AUTH_SECRET")
            || message
                .0
                .starts_with("[better-auth] Warning: the current secret")
            || message
                .0
                .starts_with("[better-auth] `session.cookieCache.refreshCache`")
            || message
                .0
                .starts_with("[better-auth] `session.cookieCache.maxAge`")
            || message
                .0
                .starts_with("Ignoring invalid `advanced.ipAddress.trustedProxies`")
            || message.0 == "Organization plugin not found"
            || message.0 == "Stripe customers.search failed, falling back to customers.list"
            || message.0.starts_with("seatPriceId is configured on a plan")
            || message
                .0
                .starts_with("Failed to resolve plans for seat pricing validation:")
            || message.0.starts_with("Stripe webhook ")
            || message.0.starts_with("Stripe webhook:")
            || message.0.starts_with("Stripe customer ")
            || message.0.starts_with("Synced organization name to Stripe:")
            || message
                .0
                .starts_with("Failed to sync organization to Stripe:")
            || message.0.starts_with("Failed to sync seats to Stripe:")
        {
            self.0.lock().unwrap().push(json!({
                "level": event.metadata().level().as_str().to_ascii_lowercase(),
                "message": message.0,
            }));
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum JwtCacheStrategy {
    Compact,
    Jwt,
    Jwe,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct JwtCacheStartup {
    database: bool,
    session_cookie_cache: bool,
    cookie_strategy: Option<JwtCacheStrategy>,
    cookie_max_age: Option<f64>,
    cookie_enabled: Option<bool>,
    remote_signing: bool,
    remote_url: Option<String>,
    jwks_path: Option<String>,
    grace_period: Option<i64>,
}

struct UnusedSigner;

#[async_trait::async_trait]
impl SignRemoteJwt for UnusedSigner {
    async fn sign(&self, _: &RemoteJwtPayload, _: &JwtSignOptions) -> AuthResult<String> {
        Err(alibi::AuthError::internal("Startup must not sign a token"))
    }
}

pub(super) async fn observe_jwt_cache_startup(
    secret: &str,
    input: JwtCacheStartup,
) -> AuthResult<Value> {
    let mut config = AuthConfig::new(secret);
    let strategy = match input.cookie_strategy {
        Some(JwtCacheStrategy::Jwt) => CookieCacheStrategy::Jwt,
        Some(JwtCacheStrategy::Jwe) => CookieCacheStrategy::Jwe,
        Some(JwtCacheStrategy::Compact) => CookieCacheStrategy::Compact,
        None if input.database => CookieCacheStrategy::Compact,
        None => CookieCacheStrategy::Jwe,
    };
    config.session.cookie_cache = Some(CookieCacheConfig {
        strategy,
        max_age: input
            .cookie_max_age
            .unwrap_or(if input.database { 300.0 } else { 604_800.0 }),
        enabled: input.cookie_enabled.unwrap_or(!input.database),
        ..Default::default()
    });
    let builder = if input.database {
        AuthBuilder::in_memory(config)
    } else {
        AuthBuilder::without_database(config)
    };
    let mut jwt = JwtPluginConfig {
        session_cookie_cache: input.session_cookie_cache,
        remote_url: input.remote_url,
        ..Default::default()
    };
    if input.remote_signing {
        jwt.remote_signer = Some(Arc::new(UnusedSigner));
    }
    if let Some(path) = input.jwks_path {
        jwt.jwks_path = path;
    }
    let mut plugin = JwtPlugin::with_config(jwt);
    if let Some(grace) = input.grace_period {
        plugin = plugin.jwks_grace_period(chrono::Duration::seconds(grace));
    }
    let log = DiagnosticLog::default();
    let subscriber = tracing_subscriber::registry().with(log.clone());
    let result = builder
        .plugin(plugin)
        .build()
        .with_subscriber(subscriber)
        .await;
    let error = match result {
        Ok(_) => None,
        Err(alibi::AuthError::Config(message)) => Some(message),
        Err(error) => return Err(error),
    };
    Ok(json!({ "error": error, "logs": *log.0.lock().unwrap() }))
}

pub(crate) fn router(config: AuthConfig) -> Router {
    Router::new().route(
        "/api/auth/__test/startup-diagnostics",
        get(move || probe(config)),
    )
}

fn with_published_plugins(
    builder: AuthBuilder<StatelessSchema>,
    jwks_path: Option<&str>,
) -> AuthBuilder<StatelessSchema> {
    let mut jwt = JwtPluginConfig::default();
    if let Some(path) = jwks_path {
        path.clone_into(&mut jwt.jwks_path);
    }
    builder
        .plugin(PasskeyPlugin::new())
        .plugin(ExpoPlugin::default())
        .plugin(ApiKeyPlugin::builder().build())
        .plugin(JwtPlugin::with_config(jwt))
}

async fn probe(config: AuthConfig) -> AuthResult<Json<Value>> {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../fixtures/startup-diagnostics.json")).unwrap();
    let mut results = Vec::new();
    for case in cases {
        let mut config = config.clone().base_path("/api/auth");
        if let Some(secret) = case.secret_override {
            if let Some(version) = case.managed_version {
                config = config.managed_secrets(alibi::ManagedSecrets::new(version, secret));
            } else {
                config.secret = secret;
            }
        }
        let mount = if let Some(path) = case.base_url_path {
            let url = format!("{}{path}", config.base_url);
            config = config.base_url(url).base_path("/ignored-auth-mount");
            path
        } else {
            "/api/auth".to_owned()
        };
        config.advanced.ip_address.trusted_proxies = case.trusted_proxies;
        if case.refresh_store.is_some() {
            config.session.cookie_refresh_cache = alibi::CookieRefreshCache::Automatic;
        }
        if case.refresh_store.as_deref() == Some("secondary") {
            config.session.secondary_storage = Some(Arc::new(alibi::MemoryCacheAdapter::new()));
        }
        let mut builder = if case.refresh_store.as_deref() == Some("database") {
            AuthBuilder::in_memory(config)
        } else {
            AuthBuilder::without_database(config)
        }
        .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false));
        if case.published_plugins_order.as_deref() == Some("before") {
            builder = with_published_plugins(builder, case.jwt_jwks_path.as_deref());
        }
        let reference_hook_phases = Arc::new(Mutex::new(Vec::new()));
        if let Some(path) = case.open_api_path {
            builder = builder
                .plugin(OpenApiPlugin::with_config(
                    OpenApiConfig::default().path(&path),
                ))
                .endpoint_hook(ReferenceHooks {
                    path,
                    phases: Arc::clone(&reference_hook_phases),
                });
        }
        let middleware_hits = Arc::new(Mutex::new(Vec::new()));
        for (index, (name, declarations)) in ["plugin1", "plugin2", "plugin3"]
            .into_iter()
            .zip(case.plugins)
            .enumerate()
        {
            let mut plugin = AppPlugin {
                name,
                routes: Vec::new(),
                logical: Vec::new(),
                middlewares: case.middlewares.get(index).cloned().unwrap_or_default(),
                middleware_hits: Arc::clone(&middleware_hits),
                keys: HashMap::new(),
                inspect_param_keys: case.inspect_param_keys,
            };
            for (route_index, (path, method)) in declarations.into_iter().enumerate() {
                let method = HttpMethod::from_name(&method);
                let operation =
                    ["operation0", "operation1", "operation2", "operation3"][route_index];
                let key = case.keys.get(index).and_then(|keys| keys.get(route_index));
                if let Some(key) = key {
                    plugin.keys.insert(operation, key.clone());
                }
                if path.is_none() || key.is_some() {
                    plugin.logical.push(EndpointDefinition {
                        name: operation,
                        operation_id: operation,
                        path: path.clone(),
                        method: method.clone(),
                    });
                }
                if let Some(path) = path {
                    plugin.routes.push(AuthRoute::new(method, path, operation));
                }
            }
            builder = builder.plugin(plugin);
        }
        if case.published_plugins_order.as_deref() == Some("after") {
            builder = with_published_plugins(builder, case.jwt_jwks_path.as_deref());
        }
        let log = DiagnosticLog::default();
        let subscriber = tracing_subscriber::registry().with(log.clone());
        let (status, routed, direct, documented) = async move {
            let auth = Arc::new(builder.build().await?);
            let request = AuthRequest::new(HttpMethod::Get, format!("{mount}/ok"));
            let status = match auth.handle_request(request).await {
                Ok(response) => json!(response.status),
                Err(alibi::AuthError::Config(message))
                    if message.ends_with(": unsupported group repetition across segments") =>
                {
                    json!("invalid-route-pattern")
                }
                Err(error) => return Err(error),
            };
            let mut direct = Vec::new();
            for key in &case.direct_keys {
                let result = auth
                    .dispatch_endpoint(
                        ServerEndpoint::<Value>::by_key(key.as_str()),
                        EndpointOptions {
                            headers: Some(HashMap::new()),
                            ..Default::default()
                        },
                    )
                    .await;
                direct.push(match result {
                    Ok(output) if output.http_response().is_some() => {
                        let response = output.http_response().unwrap();
                        let body = reference_observation(
                            &response.body,
                            response
                                .headers
                                .get("x-reference-before")
                                .map(String::as_str),
                            response
                                .headers
                                .get("x-reference-after")
                                .map(String::as_str),
                        );
                        json!({ "key": key, "body": body })
                    }
                    Ok(output) => json!({ "key": key, "body": output.value() }),
                    Err(error) => json!({ "key": key, "status": error.error.status_code() }),
                });
            }
            let documented = if case.document_paths.is_empty() {
                Vec::new()
            } else {
                let spec = auth.openapi_spec();
                case.document_paths
                    .into_iter()
                    .filter(|path| spec.paths.contains_key(path))
                    .collect()
            };
            let router: Router =
                Router::new().nest(&mount, auth.clone().axum_router().with_state(auth));
            let mut routed = Vec::new();
            let requests = case
                .requests
                .into_iter()
                .map(|path| ("GET".to_owned(), path))
                .chain(case.method_requests);
            for (method, path) in requests {
                let request = Request::builder()
                    .method(method.as_str())
                    .uri(format!("{mount}{path}"))
                    .body(Body::empty())
                    .unwrap();
                let response = router.clone().oneshot(request).await.unwrap();
                let (parts, body) = response.into_parts();
                let body: Value = if parts.status.is_success() {
                    let bytes = to_bytes(body, 512 * 1_024).await.unwrap();
                    if parts
                        .headers
                        .get("content-type")
                        .is_some_and(|value| value.as_bytes().starts_with(b"text/html"))
                    {
                        let header = |name| {
                            parts
                                .headers
                                .get(name)
                                .and_then(|value| value.to_str().ok())
                        };
                        reference_observation(
                            &bytes,
                            header("x-reference-before"),
                            header("x-reference-after"),
                        )
                    } else {
                        serde_json::from_slice(&bytes).unwrap()
                    }
                } else {
                    Value::Null
                };
                routed.push(json!({ "status": parts.status.as_u16(), "body": body }));
            }
            Ok::<_, alibi::AuthError>((status, routed, direct, documented))
        }
        .with_subscriber(subscriber)
        .await?;
        results.push(json!({
            "label": case.label, "status": status, "logs": *log.0.lock().unwrap(),
            "routed": routed, "middlewareHits": *middleware_hits.lock().unwrap(), "direct": direct,
            "documented": documented, "referenceHookPhases": *reference_hook_phases.lock().unwrap(),
        }));
    }
    let test_mode = std::env::var("NODE_ENV").is_ok_and(|value| value == "test")
        || std::env::var("TEST").is_ok_and(|value| !matches!(value.as_str(), "" | "false"));
    Ok(Json(json!({ "testMode": test_mode, "cases": results })))
}

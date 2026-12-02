use crate::TestSchema;
use alibi::plugins::jwt::{JwtPlugin, JwtSignOptions};
use alibi::plugins::oauth_provider::mcp::{
    McpAuthHandler, McpAuthOptions, McpHandlerError, McpIntrospection, McpJwksFetch,
    McpJwtVerification, McpRequestHandler, McpVerificationOptions,
};
use alibi::{Alibi, AuthError, AuthRequest, AuthResponse, AuthResult, HttpMethod};
use axum::{
    Form, Json, Router,
    extract::OriginalUri,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tokio::sync::watch;

mod cache_aging;

const ISSUER: &str = "https://issuer.fixture.test/mcp";
const AUDIENCE: &str = "https://mcp.fixture.test/mcp/";

struct KeyServiceOutage {
    run: AtomicUsize,
    requests: AtomicUsize,
    fetches: AtomicUsize,
    online: AtomicBool,
    released: watch::Sender<bool>,
}

pub(crate) fn router(auth: Arc<Alibi<TestSchema>>, jwt: JwtPlugin) -> AuthResult<Router> {
    let origin = auth.context().config.base_url.clone();
    let policy = McpAuthOptions {
        required_scopes: vec!["mcp:read".into()],
        challenge_scopes: Some(vec!["mcp:read".into(), "mcp:write".into()]),
        ..Default::default()
    };
    let mut verification = McpVerificationOptions::new(ISSUER, AUDIENCE);
    verification.remote_verify = Some(McpIntrospection {
        url: format!("{origin}/__test/mcp/introspect"),
        client_id: "mcp-resource".into(),
        client_secret: "fixture-secret".into(),
        force: false,
        allow_missing_audience: false,
    });
    let admission_run = Arc::new(AtomicUsize::new(0));
    let scoped =
        |endpoint: &'static str, options: McpVerificationOptions, policy: McpAuthOptions| {
            let run = admission_run.clone();
            let origin = origin.clone();
            get(move |uri: OriginalUri, headers: HeaderMap| async move {
                let result = async {
                    let mut options = options;
                    let run = run.load(Ordering::Relaxed);
                    options.jwks_url = Some(format!("{origin}/__test/mcp/{endpoint}?run={run}"));
                    let handler = McpRequestHandler::new(options, policy)?;
                    handler
                        .handle(&request(&origin, uri, headers)?, operation)
                        .await
                }
                .await;
                render(result)
            })
        };
    let remote = scoped("jwks", verification, policy.clone());
    let cached = scoped(
        "cache/jwks",
        McpVerificationOptions::new(ISSUER, AUDIENCE),
        McpAuthOptions::default(),
    );
    let outage = Arc::new(KeyServiceOutage {
        run: AtomicUsize::new(0),
        requests: AtomicUsize::new(0),
        fetches: AtomicUsize::new(0),
        online: AtomicBool::new(false),
        released: watch::Sender::new(false),
    });
    let outage_origin = origin.clone();
    let admission_count = outage.clone();
    let prepare = outage.clone();
    let failing_source = outage.clone();
    let outage_auth = auth.clone();
    let release = outage.clone();
    let restore = outage.clone();
    let jwks_fetches = Arc::new(AtomicUsize::new(0));
    let cache_auth = auth.clone();
    let cache_jwt = jwt.clone();
    let cache_counter = jwks_fetches.clone();
    let jwks_auth = auth.clone();
    let local_auth = auth.clone();
    let local_origin = origin.clone();
    let selection_auth = auth.clone();
    let selection_jwt = jwt.clone();
    let presented_origin = origin.clone();
    let options_origin = origin.clone();
    Ok(
        Router::new()
            .route(
                "/api/auth/__test/mcp-cache-aging",
                get(move || async move { render(cache_aging::probe(&cache_auth, &cache_jwt).await) }),
            )
            .route(
                "/api/auth/__test/mcp-key-selection",
                get(move || async move {
                    render(key_selection(&selection_auth, &selection_jwt).await)
                }).post(move |Json(cases): Json<Vec<PresentedKeyCase>>| async move {
                    render(presented_key_ids(&presented_origin, cases).await)
                }),
            )
            .route(
                "/api/auth/__test/mcp-jwt-options",
                post(move |Json(cases): Json<Vec<PresentedJwtCase>>| async move {
                    render(presented_jwt_options(&options_origin, cases).await)
                }),
            )
            .route(
                "/__test/mcp/prepare",
                post(move || async move {
                    admission_run.fetch_add(1, Ordering::Relaxed);
                    Json(json!({"prepared": true}))
                }),
            )
            .route("/__test/mcp/cache/first", cached.clone())
            .route("/__test/mcp/cache/second", cached)
            .route(
                "/__test/mcp/outage/prepare",
                post(move || async move {
                    prepare.online.store(false, Ordering::Release);
                    prepare.requests.store(0, Ordering::Relaxed);
                    prepare.fetches.store(0, Ordering::Relaxed);
                    prepare.released.send_replace(false);
                    prepare.run.fetch_add(1, Ordering::Relaxed);
                    Json(json!({"prepared": true}))
                }),
            )
            .route(
                "/__test/mcp/outage",
                get(move |uri: OriginalUri, headers: HeaderMap| async move {
                    _ = admission_count.requests.fetch_add(1, Ordering::Relaxed);
                    let result = async {
                        let run = admission_count.run.load(Ordering::Relaxed);
                        let mut options = McpVerificationOptions::new(ISSUER, AUDIENCE);
                        options.jwks_url =
                            Some(format!("{outage_origin}/__test/mcp/outage/jwks?run={run}"));
                        let outage_handler =
                            McpRequestHandler::new(options, McpAuthOptions::default())?;
                        outage_handler
                            .handle(&request(&outage_origin, uri, headers)?, operation)
                            .await
                    }
                    .await;
                    match result {
                        Err(AuthError::Internal(message)) if message == "JWKS fetch failed" => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"code": "KEY_SERVICE_UNAVAILABLE"})),
                        )
                            .into_response(),
                        result => render(result),
                    }
                }),
            )
            .route(
                "/__test/mcp/outage/jwks",
                get(move || async move {
                    _ = failing_source.fetches.fetch_add(1, Ordering::Relaxed);
                    if !failing_source.online.load(Ordering::Acquire) {
                        let _ = failing_source
                            .released
                            .subscribe()
                            .wait_for(|released| *released)
                            .await;
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"message": "Key service temporarily unavailable"})),
                        )
                            .into_response();
                    }
                    render(
                        outage_auth
                            .handle_request(AuthRequest::new(HttpMethod::Get, "/api/auth/jwks"))
                            .await,
                    )
                }),
            )
            .route(
                "/__test/mcp/outage/status",
                get(move || async move {
                    Json(json!({
                        "requests": outage.requests.load(Ordering::Relaxed),
                        "fetches": outage.fetches.load(Ordering::Relaxed),
                    }))
                }),
            )
            .route(
                "/__test/mcp/outage/release",
                post(move || async move {
                    _ = release.released.send_replace(true);
                    Json(json!({"released": true}))
                }),
            )
            .route(
                "/__test/mcp/outage/restore",
                post(move || async move {
                    restore.online.store(true, Ordering::Release);
                    Json(json!({"restored": true}))
                }),
            )
            .route(
                "/__test/mcp/cache/count",
                get(move || async move {
                    Json(json!({"fetches": jwks_fetches.load(Ordering::Relaxed)}))
                }),
            )
            .route(
                "/__test/mcp/cache/jwks",
                get(move || async move {
                    _ = cache_counter.fetch_add(1, Ordering::Relaxed);
                    render(
                        jwks_auth
                            .handle_request(AuthRequest::new(HttpMethod::Get, "/api/auth/jwks"))
                            .await,
                    )
                }),
            )
            .route(
                "/__test/mcp/local",
                get(move |uri: OriginalUri, headers: HeaderMap| async move {
                    let result = async {
                        let handler = McpAuthHandler::new(
                            local_auth.context(),
                            Some(ISSUER.into()),
                            Some(AUDIENCE.into()),
                            None,
                            policy,
                        )?;
                        handler
                            .handle(&request(&local_origin, uri, headers)?, operation)
                            .await
                    }
                    .await;
                    render(result)
                }),
            )
            .route("/__test/mcp/remote", remote)
            .route(
                "/__test/mcp/sign",
                post(move |Json(claims): Json<Map<String, Value>>| {
                    let auth = auth.clone();
                    let jwt = jwt.clone();
                    async move {
                        let result = async {
                            let token = jwt
                                .sign_jwt(claims, &JwtSignOptions::default(), None, auth.context())
                                .await?;
                            Ok(AuthResponse::json(200, &json!({"token": token}))?)
                        }
                        .await;
                        render(result)
                    }
                }),
            )
            .route("/__test/mcp/introspect", post(introspect)),
    )
}

#[derive(Debug)]
struct FixtureKeys(Vec<Value>);

#[async_trait::async_trait]
impl McpJwksFetch for FixtureKeys {
    async fn fetch(&self) -> AuthResult<Value> {
        Ok(json!({"keys": self.0}))
    }
}

#[derive(serde::Deserialize)]
struct PresentedKeyCase {
    mode: String,
    token: String,
    key: Value,
}

#[derive(serde::Deserialize)]
struct PresentedJwtCase {
    mode: String,
    policy: String,
    token: String,
    key: Value,
    #[serde(default)]
    critical: Vec<String>,
}

fn jwt_options(policy: &str) -> AuthResult<McpJwtVerification> {
    let mut options = McpJwtVerification {
        current_date: chrono::DateTime::from_timestamp(1_800_000_000, 0),
        required_claims: vec!["present".into()],
        subject: Some("member".into()),
        algorithms: Some(vec!["EdDSA".into()]),
        typ: Some("at+jwt".into()),
        clock_tolerance_seconds: 5.0,
        maximum_token_age_seconds: Some(60.0),
    };
    match policy {
        "standard" => {}
        "without-age" => options.maximum_token_age_seconds = None,
        "media-type" => options.typ = Some("example/a".into()),
        "negative-tolerance" => options.clock_tolerance_seconds = -2.0,
        "nonfinite-tolerance" => options.clock_tolerance_seconds = f64::NAN,
        "nonfinite-age" => options.maximum_token_age_seconds = Some(f64::INFINITY),
        "deny-algorithm" => options.algorithms = Some(vec!["ES256".into()]),
        _ => return Err(AuthError::bad_request("Unknown JWT fixture policy")),
    }
    Ok(options)
}

async fn presented_jwt_options(
    origin: &str,
    cases: Vec<PresentedJwtCase>,
) -> AuthResult<AuthResponse> {
    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        results.push(
            observe_key_selection(
                origin,
                &case.mode,
                &case.token,
                vec![case.key],
                jwt_options(&case.policy)?,
                case.critical,
            )
            .await?,
        );
    }
    AuthResponse::json(200, &results).map_err(AuthError::from)
}

async fn presented_key_ids(origin: &str, cases: Vec<PresentedKeyCase>) -> AuthResult<AuthResponse> {
    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        results.push(
            observe_key_selection(
                origin,
                &case.mode,
                &case.token,
                vec![case.key],
                McpJwtVerification::default(),
                Vec::new(),
            )
            .await?,
        );
    }
    AuthResponse::json(200, &results).map_err(AuthError::from)
}

async fn key_selection(auth: &Alibi<TestSchema>, jwt: &JwtPlugin) -> AuthResult<AuthResponse> {
    let claims = Map::from_iter([
        ("iss".into(), json!(ISSUER)),
        ("aud".into(), json!(AUDIENCE)),
        ("azp".into(), json!("fixture-client")),
        ("sub".into(), json!("member")),
    ]);
    let token = jwt
        .sign_jwt(claims, &JwtSignOptions::default(), None, auth.context())
        .await?;
    let response = auth
        .handle_request(AuthRequest::new(HttpMethod::Get, "/api/auth/jwks"))
        .await?;
    let jwks: Value = serde_json::from_slice(&response.body)?;
    let key = jwks
        .get("keys")
        .and_then(Value::as_array)
        .and_then(|keys| keys.first())
        .and_then(Value::as_object)
        .ok_or_else(|| AuthError::internal("Missing fixture signing key"))?;
    let public = Value::Object(key.clone());
    let with_ops = |ops| {
        let mut key = key.clone();
        _ = key.insert("key_ops".into(), ops);
        Value::Object(key)
    };
    let cases = [
        ("single", vec![public.clone()]),
        ("ambiguous", vec![public.clone(), public.clone()]),
        (
            "duplicateOperations",
            vec![with_ops(json!(["verify", "verify"])), public.clone()],
        ),
        (
            "malformedOperations",
            vec![with_ops(json!(["verify", 7])), public],
        ),
        ("missingVerify", vec![with_ops(json!(["sign"]))]),
    ];
    let mut results = Vec::new();
    for (mode, keys) in cases {
        results.push(
            observe_key_selection(
                &auth.context().config.base_url,
                mode,
                &token,
                keys,
                McpJwtVerification::default(),
                Vec::new(),
            )
            .await?,
        );
    }
    AuthResponse::json(200, &results).map_err(AuthError::from)
}

async fn observe_key_selection(
    origin: &str,
    mode: &str,
    token: &str,
    keys: Vec<Value>,
    jwt: McpJwtVerification,
    critical: Vec<String>,
) -> AuthResult<Value> {
    let url = url::Url::parse(&format!("{origin}/api/auth/__test/mcp-key-selection"))
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let mut request = AuthRequest::new(HttpMethod::Get, url.path()).with_url(url.clone());
    _ = request
        .headers
        .insert("authorization".into(), format!("Bearer {token}"));
    let mut verification = McpVerificationOptions::new(ISSUER, AUDIENCE);
    verification.jwt = jwt;
    verification.jwks_fetch = Some(Arc::new(FixtureKeys(keys)));
    let handler = McpRequestHandler::new(verification, McpAuthOptions::default())?
        .with_critical_headers(critical);
    let response = handler
        .handle(&request, |_, _| async { Ok(AuthResponse::new(204)) })
        .await;
    let (status, invalid, message) = match response {
        Ok(response) => {
            let message = if response.status == 401 {
                let body: Value = serde_json::from_slice(&response.body)?;
                body.pointer("/error/message")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            } else {
                None
            };
            (
                response.status,
                response
                    .headers
                    .get("www-authenticate")
                    .is_some_and(|challenge| challenge.contains("error=\"invalid_token\"")),
                message,
            )
        }
        Err(AuthError::Internal(message))
            if matches!(
                message.as_str(),
                "multiple matching JWKS keys" | "unsupported JWKS key operations"
            ) =>
        {
            (500, false, None)
        }
        Err(error) => return Err(error),
    };
    Ok(json!({"mode": mode, "status": status, "invalid": invalid, "message": message}))
}

fn request(origin: &str, uri: OriginalUri, headers: HeaderMap) -> AuthResult<AuthRequest> {
    let path = uri.0.path();
    let url = url::Url::parse(&format!("{origin}{}", uri.0))
        .map_err(|_| AuthError::bad_request("Invalid fixture request URL"))?;
    let mut request = AuthRequest::new(HttpMethod::Get, path).with_url(url.clone());
    request.set_query_pairs(url.query_pairs());
    request.headers = headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.to_string(), value.to_owned()))
        })
        .collect();
    Ok(request)
}

async fn operation(
    request: &AuthRequest,
    claims: Map<String, Value>,
) -> Result<AuthResponse, McpHandlerError> {
    if request.query.contains_key("write") {
        return Err(McpHandlerError::insufficient_scope(
            &["mcp:write".into()],
            Some("Writing needs additional access"),
        )?);
    }
    Ok(AuthResponse::json(
        200,
        &json!({
            "client": claims.get("client_id"),
            "subject": claims.get("sub"),
            "scope": claims.get("scope"),
        }),
    )
    .map_err(AuthError::from)?)
}

async fn introspect(Form(form): Form<HashMap<String, String>>) -> impl IntoResponse {
    if form.get("client_id").map(String::as_str) != Some("mcp-resource")
        || form.get("client_secret").map(String::as_str) != Some("fixture-secret")
        || form.get("token_type_hint").map(String::as_str) != Some("access_token")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"message": "invalid introspection request"})),
        );
    }
    if form.get("token").map(String::as_str) != Some("opaque-active") {
        return (StatusCode::OK, Json(json!({"active": false})));
    }
    (
        StatusCode::OK,
        Json(json!({
            "active": true,
            "iss": ISSUER,
            "aud": AUDIENCE,
            "client_id": "introspected-client",
            "sub": "introspected-subject",
            "scope": "mcp:read",
        })),
    )
}

fn render(result: AuthResult<AuthResponse>) -> axum::response::Response {
    result
        .unwrap_or_else(AuthError::to_auth_response)
        .into_response()
}

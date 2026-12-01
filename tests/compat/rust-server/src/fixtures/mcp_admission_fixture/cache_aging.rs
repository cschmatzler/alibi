use super::{
    AUDIENCE, Alibi, AtomicBool, AtomicUsize, AuthError, AuthRequest, AuthResponse, AuthResult,
    HttpMethod, ISSUER, JwtPlugin, JwtSignOptions, Map, McpAuthOptions, McpJwksFetch,
    McpRequestHandler, McpVerificationOptions, Ordering, TestSchema, Value, json,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{sync::Arc, time::Duration};

const PATH: &str = "/api/auth/__test/mcp-cache-aging";

#[derive(Debug)]
struct ControlledKeys {
    online: AtomicBool,
    fetches: AtomicUsize,
    keys: Value,
}

#[async_trait::async_trait]
impl McpJwksFetch for ControlledKeys {
    async fn fetch(&self) -> AuthResult<Value> {
        _ = self.fetches.fetch_add(1, Ordering::Relaxed);
        if self.online.load(Ordering::Acquire) {
            Ok(self.keys.clone())
        } else {
            Err(AuthError::internal("JWKS fetch failed"))
        }
    }
}

pub(super) async fn probe(auth: &Alibi<TestSchema>, jwt: &JwtPlugin) -> AuthResult<AuthResponse> {
    let claims = Map::from_iter([
        ("iss".into(), json!(ISSUER)),
        ("aud".into(), json!(AUDIENCE)),
        ("azp".into(), json!("fixture-client")),
    ]);
    let token = jwt
        .sign_jwt(claims, &JwtSignOptions::default(), None, auth.context())
        .await?;
    let response = auth
        .handle_request(AuthRequest::new(HttpMethod::Get, "/api/auth/jwks"))
        .await?;
    let keys = serde_json::from_slice(&response.body)?;
    let origin = auth.context().config.base_url.clone();
    tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .map_err(|error| AuthError::internal(error.to_string()))?;
        runtime.block_on(observe(&origin, &token, keys))
    })
    .await
    .map_err(|error| AuthError::internal(error.to_string()))?
}

async fn observe(origin: &str, token: &str, keys: Value) -> AuthResult<AuthResponse> {
    let (encoded, rest) = token
        .split_once('.')
        .ok_or_else(|| AuthError::internal("Missing JWT header"))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let mut header: Map<String, Value> = serde_json::from_slice(&bytes)?;
    _ = header.insert("kid".into(), json!("unavailable-kid"));
    let unknown = format!(
        "{}.{rest}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?)
    );
    let source = Arc::new(ControlledKeys {
        online: AtomicBool::new(true),
        fetches: AtomicUsize::new(0),
        keys,
    });
    let mut options = McpVerificationOptions::new(ISSUER, AUDIENCE);
    options.jwks_fetch = Some(source.clone());
    options.jwks_cache_key = Some(Default::default());
    let handler = McpRequestHandler::new(options, McpAuthOptions::default())?;
    let url = url::Url::parse(&format!("{origin}{PATH}"))
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let mut results = Vec::new();
    for (phase, elapsed, online, token) in [
        ("warm", 0, true, token),
        ("fresh", 299_999, false, token),
        ("firstExpired", 1, false, token),
        ("cooldown", 1, false, token),
        ("unknownDuringCooldown", 0, false, unknown.as_str()),
        ("beforeRetry", 29_998, false, token),
        ("recover", 1, true, token),
        ("maximumStale", 600_000, false, token),
    ] {
        if elapsed > 0 {
            tokio::time::advance(Duration::from_millis(elapsed)).await;
        }
        source.online.store(online, Ordering::Release);
        let mut request = AuthRequest::new(HttpMethod::Get, PATH).with_url(url.clone());
        _ = request
            .headers
            .insert("authorization".into(), format!("Bearer {token}"));
        let status = match handler
            .handle(&request, |_, _| async { Ok(AuthResponse::new(204)) })
            .await
        {
            Ok(response) => response.status,
            Err(AuthError::Internal(message)) if message == "JWKS fetch failed" => 503,
            Err(error) => return Err(error),
        };
        results.push(json!({ "phase": phase, "status": status, "fetches": source.fetches.load(Ordering::Relaxed) }));
    }
    AuthResponse::json(200, &results).map_err(AuthError::from)
}

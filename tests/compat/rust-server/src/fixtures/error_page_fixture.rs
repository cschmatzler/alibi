use alibi::error::page::ErrorPageStyle;
use alibi::middleware::RateLimitConfig;
use alibi::{AuthBuilder, AuthConfig, AuthRequest, AuthResult, HttpMethod};
use axum::{Json, Router, extract::State, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct ErrorPages {
    style: Option<ErrorPageStyle>,
    destination: Option<String>,
    queries: Vec<String>,
}

pub(crate) fn router(config: AuthConfig) -> Router {
    Router::new()
        .route("/__test/api-error/pages", post(observe))
        .with_state(config)
}

async fn observe(
    State(config): State<AuthConfig>,
    Json(input): Json<ErrorPages>,
) -> AuthResult<Json<Value>> {
    let mut config = config.base_path("/api/auth");
    config.render_error_page = false;
    config.error_page_style = input.style;
    config.api_error_url = input.destination;
    let endpoint = format!("{}/api/auth/error", config.base_url);
    let auth = AuthBuilder::without_database(config)
        .rate_limit(RateLimitConfig::new().enabled(false))
        .build()
        .await?;
    let mut results = Vec::new();
    for query in input.queries {
        let mut url = url::Url::parse(&endpoint)
            .map_err(|error| alibi::AuthError::internal(error.to_string()))?;
        if !query.is_empty() {
            url.set_query(Some(&query));
        }
        let request = AuthRequest::new(HttpMethod::Get, url.path()).with_url(url);
        let response = auth.handle_request(request).await?;
        results.push(json!({
            "status": response.status,
            "location": response.headers.get("location"),
            "contentType": response.headers.get("content-type"),
            "html": String::from_utf8_lossy(&response.body),
        }));
    }
    Ok(Json(json!(results)))
}

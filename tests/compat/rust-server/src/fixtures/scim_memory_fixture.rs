use alibi::endpoint::{EndpointOptions, ServerEndpoint};
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{ScimPlugin, scim::ScimManagedConnectionOptions};
use alibi::utils::json::JsValue;
use alibi::{AuthBuilder, AuthConfig, AuthResult};
use axum::{Json, Router, response::IntoResponse, routing::post};
use serde_json::Value;
use std::sync::Arc;

pub(crate) async fn router(base: &AuthConfig) -> AuthResult<Router> {
    let mut router = Router::new();
    for (profile, explicit_store) in [("scim-memory", true), ("scim-no-db", false)] {
        router = router.merge(profile_router(base, profile, explicit_store).await?);
    }
    Ok(router)
}

async fn profile_router(
    base: &AuthConfig,
    profile: &str,
    explicit_store: bool,
) -> AuthResult<Router> {
    let path = format!("/__test/profiles/{profile}/api/auth");
    let config = base.clone().base_path(&path);
    let builder = if explicit_store {
        AuthBuilder::in_memory(config)
    } else {
        AuthBuilder::without_database(config)
    };
    let mut options =
        ScimManagedConnectionOptions::new("managed-scim-credential-hmac-secret-32-chars");
    options.max_active_credentials = 2;
    let auth = Arc::new(
        builder
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(ScimPlugin::new().managed_connections(options))
            .build()
            .await?,
    );
    let mut router = Router::new().nest(&path, auth.clone().axum_router().with_state(auth.clone()));
    router = router.route(
        &format!("/__test/server-api/{profile}"),
        post(move |Json(input): Json<Value>| {
            let auth = auth.clone();
            async move {
                let operation = match input["operation"].as_str() {
                    Some("create") => "createSCIMManagedConnection",
                    Some("rotate") => "rotateSCIMManagedCredential",
                    Some("revoke") => "revokeSCIMManagedCredential",
                    Some("events") => "listSCIMManagedConnectionEvents",
                    Some("get") => "getSCIMManagedConnection",
                    Some("list") => "listSCIMManagedConnections",
                    Some("decommission") => "decommissionSCIMManagedConnection",
                    _ => return axum::http::StatusCode::NOT_FOUND.into_response(),
                };
                let mut body = JsValue::from(&input["body"]);
                if let JsValue::Object(fields) = &mut body {
                    let expires = fields
                        .get("expiresAt")
                        .and_then(JsValue::as_str)
                        .and_then(|date| chrono::DateTime::parse_from_rfc3339(date).ok());
                    if let Some(expires) = expires {
                        _ = fields.insert("expiresAt".into(), JsValue::Date(expires.to_utc()));
                    }
                }
                let endpoint =
                    ServerEndpoint::<Value>::new("scim", operation).with_body_value(body);
                match auth
                    .dispatch_endpoint(endpoint, EndpointOptions::default())
                    .await
                {
                    Ok(output) => match output.into_response() {
                        Ok(response) => response.into_response(),
                        Err(error) => error.to_auth_response().into_response(),
                    },
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(headers) = error.headers {
                            for (name, value) in headers.iter() {
                                response.headers.append(name, value);
                            }
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    Ok(router)
}

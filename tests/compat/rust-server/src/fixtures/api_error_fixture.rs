//! Observe actual public HTTP handler return/error results at the host boundary.
use crate::TestSchema;
use alibi::seaorm::DatabaseConnection;
use alibi::{
    Alibi, ApiErrorHandler, AuthBuilder, AuthConfig, AuthContext, AuthError, AuthPlugin,
    AuthRequest, AuthResponse, AuthResult, AuthRoute, BeforeRequestAction, HttpMethod,
};
use axum::{Json, Router, extract::State, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

const FAILURE_PATH: &str = "/fixture-failure";
type Observations = Arc<Mutex<Vec<Value>>>;

struct Failure(Observations);

#[async_trait::async_trait]
impl AuthPlugin<TestSchema> for Failure {
    fn name(&self) -> &'static str {
        "application-failure"
    }
    fn routes(&self) -> Vec<AuthRoute> {
        vec![AuthRoute::post(FAILURE_PATH, "fixture_failure")]
    }

    async fn before_request(
        &self,
        request: &AuthRequest,
        _: &AuthContext<TestSchema>,
    ) -> AuthResult<Option<BeforeRequestAction>> {
        if request.path() == FAILURE_PATH
            && request.body_as_json::<Value>()?["kind"] == "before-coded"
        {
            return Err(AuthError::Upstream {
                status: 409,
                code: "APPLICATION_BEFORE_DENIED",
                message: "Application before hook rejected",
            });
        }
        Ok(None)
    }

    async fn on_request(
        &self,
        request: &AuthRequest,
        _context: &AuthContext<TestSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        if request.path() != FAILURE_PATH {
            return Ok(None);
        }
        self.0.lock().unwrap().push(json!({
            "path": request.path(),
            "method": request.method().as_str(),
            "marker": request.headers.get("x-error-marker"),
        }));
        if request.body_as_json::<Value>()?["kind"] == "coded" {
            return Err(AuthError::Api {
                status: 403,
                code: Some("APPLICATION_DENIED".into()),
                message: "Application handler rejected".into(),
            });
        }
        Err(AuthError::internal("Application handler failed"))
    }
}

struct Observer {
    errors: Observations,
    reject: bool,
}

#[async_trait::async_trait]
impl ApiErrorHandler<TestSchema> for Observer {
    async fn on_error(
        &self,
        error: &AuthError,
        context: &AuthContext<TestSchema>,
    ) -> AuthResult<()> {
        tokio::task::yield_now().await;
        let (status, code, message) = if alibi::endpoint::is_endpoint_api_error(error) {
            let (status, code, message) = error.error_payload();
            (Some(status), code, message)
        } else {
            (None, None, error_message(error))
        };
        self.errors.lock().unwrap().push(json!({
            "status": status,
            "code": code,
            "message": message,
            "basePath": context.config.base_path,
        }));
        if self.reject {
            return Err(AuthError::internal("Error observer rejected"));
        }
        Ok(())
    }
}

fn error_message(error: &AuthError) -> String {
    match error {
        AuthError::Internal(message) => message.clone(),
        error => error.to_string(),
    }
}

#[derive(Clone)]
struct Fixture {
    profiles: HashMap<&'static str, Arc<Alibi<TestSchema>>>,
    events: Observations,
    errors: Observations,
    origin: String,
}

#[derive(Deserialize)]
struct Probe {
    mode: String,
    kind: String,
    marker: String,
}

async fn invoke(State(fixture): State<Fixture>, Json(input): Json<Probe>) -> Json<Value> {
    fixture.events.lock().unwrap().clear();
    fixture.errors.lock().unwrap().clear();
    let path = format!(
        "/__test/profiles/api-error-{}/api/auth{FAILURE_PATH}",
        input.mode
    );
    let url = url::Url::parse(&format!("{}{path}", fixture.origin)).unwrap();
    let method = if input.kind == "method-miss" {
        HttpMethod::Get
    } else {
        HttpMethod::Post
    };
    let mut request = AuthRequest::new(method, path).with_url(url);
    _ = request
        .headers
        .insert("content-type".into(), "application/json".into());
    _ = request.headers.insert("origin".into(), fixture.origin);
    _ = request
        .headers
        .insert("x-error-marker".into(), input.marker);
    request.body = match input.kind.as_str() {
        "method-miss" => None,
        "invalid-json" => Some(b"{".to_vec()),
        kind => Some(serde_json::to_vec(&json!({"kind": kind})).unwrap()),
    };
    let result = fixture.profiles[input.mode.as_str()]
        .handle_request(request)
        .await;
    let mut outcome = match result {
        Ok(response) => {
            let text = String::from_utf8_lossy(&response.body);
            let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!(text));
            json!({
                "outcome": "returned",
                "status": response.status,
                "body": body,
                "headers": {
                    "content-type": response.headers.get("Content-Type"),
                    "set-cookie": response.headers.get_all("Set-Cookie").collect::<Vec<_>>(),
                },
            })
        }
        Err(error) => {
            json!({"outcome": "thrown", "name": "Error", "message": error_message(&error)})
        }
    };
    outcome["events"] = json!(*fixture.events.lock().unwrap());
    outcome["errors"] = json!(*fixture.errors.lock().unwrap());
    Json(outcome)
}

pub(crate) async fn router(base: &AuthConfig, database: DatabaseConnection) -> AuthResult<Router> {
    let events = Arc::new(Mutex::new(Vec::new()));
    let errors = Arc::new(Mutex::new(Vec::new()));
    let mut profiles = HashMap::new();
    for mode in ["masked", "throw", "observer-rejection"] {
        let mut config = base
            .clone()
            .base_path(format!("/__test/profiles/api-error-{mode}/api/auth"));
        config.throw_api_errors = mode == "throw";
        let auth = AuthBuilder::<TestSchema>::new(config.clone())
            .store(crate::backend::store::<TestSchema>(
                config,
                database.clone(),
            ))
            .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false))
            .plugin(Failure(events.clone()))
            .on_api_error(Observer {
                errors: errors.clone(),
                reject: mode == "observer-rejection",
            })
            .build()
            .await?;
        _ = profiles.insert(mode, Arc::new(auth));
    }
    Ok(Router::new()
        .route("/__test/api-error/invoke", post(invoke))
        .with_state(Fixture {
            profiles,
            events,
            errors,
            origin: base.base_url.clone(),
        }))
}

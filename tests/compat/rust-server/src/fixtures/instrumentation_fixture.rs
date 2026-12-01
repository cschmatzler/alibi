use crate::TestSchema;
use alibi::endpoint::{
    BeforeEndpointAction, EndpointCall, EndpointHook, EndpointOptions, EndpointResponse,
};
use alibi::plugins::SessionManagementPlugin;
use alibi::store::{
    AdapterAfterHook, AdapterEvent, StatelessSchema, UserCreateHook, UserUpdateHook,
    UserUpdateHookResult, transaction,
};
use alibi::{
    Alibi, AuthBuilder, AuthConfig, AuthContext, AuthError, AuthInitContext, AuthPlugin,
    AuthRequest, AuthResponse, AuthResult, AuthRoute, AuthStore, AuthTransaction, AuthUser,
    CreateUser, HttpMethod, UpdateUser,
};
use axum::{Json, Router, extract::Query, routing::get};
use opentelemetry::{
    Context, global,
    trace::{FutureExt, Status, TraceContextExt, Tracer},
};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Copy)]
enum BeforeError {
    Api,
    Redirect,
    RedirectBoundary,
    Ordinary,
}

struct BeforeHook(Option<BeforeError>);

#[async_trait::async_trait]
impl EndpointHook<StatelessSchema> for BeforeHook {
    async fn before(
        &self,
        call: &EndpointCall,
        _ctx: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<BeforeEndpointAction>> {
        match self.0 {
            None => Ok(None),
            Some(BeforeError::Api) => Err(AuthError::Api {
                status: 400,
                code: None,
                message: "trace fixture rejected".into(),
            }),
            Some(BeforeError::Redirect) => {
                call.set_response_header("location", "/done");
                Err(AuthError::Api {
                    status: 302,
                    code: None,
                    message: String::new(),
                })
            }
            Some(BeforeError::RedirectBoundary) => Err(AuthError::Api {
                status: 300,
                code: None,
                message: String::new(),
            }),
            Some(BeforeError::Ordinary) => Err(AuthError::internal("trace fixture error")),
        }
    }

    fn matches_after(
        &self,
        _call: &EndpointCall,
        _ctx: &AuthContext<StatelessSchema>,
        _response: &EndpointResponse,
    ) -> AuthResult<bool> {
        Ok(false)
    }
}

struct AfterPlugin {
    transport_hooks: bool,
    database_hooks: bool,
    database_after_hooks: bool,
    middleware_calls: Option<Arc<Mutex<Vec<Value>>>>,
    stop_middleware: bool,
}

struct TraceUserHooks;

#[async_trait::async_trait]
impl UserCreateHook<StatelessSchema> for TraceUserHooks {
    async fn before_create(
        &self,
        mut user: CreateUser,
        _context: &AuthContext<StatelessSchema>,
        _transaction: Option<&dyn AuthTransaction<StatelessSchema>>,
    ) -> AuthResult<CreateUser> {
        user.name = Some("From hook".into());
        Ok(user)
    }
}

#[async_trait::async_trait]
impl UserUpdateHook<StatelessSchema> for TraceUserHooks {
    async fn before_update(
        &self,
        _id: &str,
        _data: &alibi::utils::json::JsObject,
        _context: &AuthContext<StatelessSchema>,
        _transaction: Option<&dyn AuthTransaction<StatelessSchema>>,
    ) -> AuthResult<UserUpdateHookResult> {
        Ok(UserUpdateHookResult::Continue)
    }
}

#[async_trait::async_trait]
impl AdapterAfterHook<StatelessSchema> for TraceUserHooks {
    fn observes(&self, event: &AdapterEvent<StatelessSchema>) -> bool {
        matches!(
            event,
            AdapterEvent::UserCreated(_) | AdapterEvent::UserUpdated(_)
        )
    }

    async fn after_write(
        &self,
        _event: &AdapterEvent<StatelessSchema>,
        _database: &dyn AuthStore<StatelessSchema>,
    ) -> AuthResult<()> {
        Ok(())
    }
}

#[async_trait::async_trait]
impl AuthPlugin<StatelessSchema> for AfterPlugin {
    fn name(&self) -> &'static str {
        "trace-fixture"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        Vec::new()
    }

    fn endpoint_hooks(&self) -> Vec<&dyn EndpointHook<StatelessSchema>> {
        vec![self]
    }

    fn instruments_http_request(&self) -> bool {
        self.transport_hooks
    }

    fn instruments_http_response(&self) -> bool {
        self.transport_hooks
    }

    fn http_endpoint_hooks(&self) -> Vec<&dyn EndpointHook<StatelessSchema>> {
        self.endpoint_hooks()
    }

    fn http_middleware_paths(&self) -> Vec<&str> {
        if self.middleware_calls.is_some() {
            vec!["/get-session", "/:endpoint", "/**"]
        } else {
            Vec::new()
        }
    }

    async fn on_http_middleware(
        &self,
        path: &str,
        _request: &AuthRequest,
        params: &HashMap<String, String>,
        _context: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        let calls = self
            .middleware_calls
            .as_ref()
            .ok_or_else(|| AuthError::internal("Unconfigured tracing middleware"))?;
        calls
            .lock()
            .map_err(|_| AuthError::internal("Tracing fixture lock failed"))?
            .push(json!({ "path": path, "params": params }));
        if path == "/:endpoint" && self.stop_middleware {
            return Ok(Some(AuthResponse::json(
                202,
                &json!({ "from": "middleware" }),
            )?));
        }
        Ok(None)
    }

    async fn on_init(&self, context: &mut AuthInitContext<StatelessSchema>) -> AuthResult<()> {
        if self.database_hooks {
            context.register_user_create_hook(Arc::new(TraceUserHooks));
            context.register_user_update_hook(Arc::new(TraceUserHooks));
        }
        if self.database_after_hooks {
            context.register_adapter_after_hook(Arc::new(TraceUserHooks));
        }
        Ok(())
    }

    async fn on_request(
        &self,
        _request: &AuthRequest,
        _context: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        Ok(None)
    }
}

impl EndpointHook<StatelessSchema> for AfterPlugin {
    fn matches_before(
        &self,
        _call: &EndpointCall,
        _ctx: &AuthContext<StatelessSchema>,
    ) -> AuthResult<bool> {
        Ok(false)
    }

    fn matches_after(
        &self,
        call: &EndpointCall,
        _ctx: &AuthContext<StatelessSchema>,
        _response: &EndpointResponse,
    ) -> AuthResult<bool> {
        Ok(call.path() == Some("/get-session"))
    }
}

static EXPORTER: OnceLock<InMemorySpanExporter> = OnceLock::new();

#[derive(serde::Deserialize)]
struct TraceQuery {
    transport: Option<String>,
}

pub(crate) fn router(config: AuthConfig) -> Router<Arc<Alibi<TestSchema>>> {
    Router::new().route(
        "/api/auth/__test/instrumentation",
        get(move |Query(query)| probe(config, query)),
    )
}

async fn probe(config: AuthConfig, query: TraceQuery) -> AuthResult<Json<Value>> {
    let exporter = EXPORTER.get_or_init(|| {
        let exporter = InMemorySpanExporter::default();
        global::set_tracer_provider(
            SdkTracerProvider::builder()
                .with_simple_exporter(exporter.clone())
                .build(),
        );
        exporter
    });
    let mut results = Vec::new();
    for enabled in [true, false] {
        let mut config = config.clone();
        config.experimental.instrumentation.enabled = enabled;
        let database_hooks = query.transport.as_deref() == Some("database-hooks");
        let database_after_hooks = query.transport.as_deref() == Some("database-after-hooks");
        let transport = query.transport.as_deref();
        let middleware_calls = transport
            .is_some_and(|name| name.starts_with("http-middleware"))
            .then(|| Arc::new(Mutex::new(Vec::new())));
        let before_error = match query.transport.as_deref() {
            Some("before-api-error") => Some(BeforeError::Api),
            Some("before-redirect") => Some(BeforeError::Redirect),
            Some("before-redirect-boundary") => Some(BeforeError::RedirectBoundary),
            Some("before-ordinary") => Some(BeforeError::Ordinary),
            _ => None,
        };
        let auth = AuthBuilder::<StatelessSchema>::in_memory(config)
            .endpoint_hook(BeforeHook(before_error))
            .plugin(AfterPlugin {
                transport_hooks: query.transport.as_deref() == Some("http-hooks"),
                database_hooks,
                database_after_hooks,
                middleware_calls: middleware_calls.clone(),
                stop_middleware: transport == Some("http-middleware-stop"),
            })
            .build()
            .await?;
        exporter.reset();
        let context =
            Context::current_with_span(global::tracer("application").start("app request"));
        let result = if database_hooks {
            run_database_hooks(auth.context())
                .with_context(context.clone())
                .await
        } else if database_after_hooks {
            run_database_after_hooks(auth.context())
                .with_context(context.clone())
                .await
        } else if matches!(
            transport,
            Some(
                "http"
                    | "http-hooks"
                    | "http-middleware"
                    | "http-middleware-stop"
                    | "http-middleware-missing"
            )
        ) {
            let path = if transport == Some("http-middleware-missing") {
                "/api/auth/absent-route"
            } else {
                "/api/auth/get-session"
            };
            auth.handle_request(AuthRequest::new(HttpMethod::Get, path))
                .with_context(context.clone())
                .await
        } else {
            auth.dispatch_endpoint(
                SessionManagementPlugin::get_session_endpoint(),
                EndpointOptions {
                    headers: Some(Default::default()),
                    ..Default::default()
                },
            )
            .with_context(context.clone())
            .await
            .map_or_else(
                |failure| {
                    if before_error.is_none() {
                        return Err(failure.error);
                    }
                    AuthResponse::json(
                        200,
                        &json!({
                            "status": failure.error.status_code(),
                            "location": failure.headers.as_ref().and_then(|headers| headers.get("location")),
                        }),
                    )
                    .map_err(AuthError::from)
                },
                |output| output.into_response(),
            )
        };
        context.span().end();
        let result = result?;
        let value = if let Some(calls) = middleware_calls {
            let body: Value = if result.body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&result.body)?
            };
            let calls = calls
                .lock()
                .map_err(|_| AuthError::internal("Tracing fixture lock failed"))?;
            json!({ "status": result.status, "body": body, "calls": *calls })
        } else {
            serde_json::from_slice(&result.body)?
        };
        let spans = exporter
            .get_finished_spans()
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let names = spans
            .iter()
            .map(|span| (span.span_context.span_id(), span.name.as_ref()))
            .collect::<HashMap<_, _>>();
        let mut observed = spans
            .iter()
            .map(|span| {
                let attributes = span
                    .attributes
                    .iter()
                    .map(|kv| {
                        let value = match &kv.value {
                            opentelemetry::Value::I64(value) => json!(value),
                            other => json!(other.as_str()),
                        };
                        (kv.key.as_str(), value)
                    })
                    .collect::<BTreeMap<_, _>>();
                let mut report = json!({
                    "name": span.name.as_ref(),
                    "scope": span.instrumentation_scope.name(),
                    "version": span.instrumentation_scope.version(),
                    "parent": names.get(&span.parent_span_id),
                    "attributes": attributes,
                });
                if before_error.is_some() {
                    let (status, message) = match &span.status {
                        Status::Unset => ("unset", None),
                        Status::Ok => ("ok", None),
                        Status::Error { description } => ("error", Some(description.as_ref())),
                    };
                    report["status"] = json!({ "kind": status, "message": message });
                    report["exceptions"] = json!(
                        span.events
                            .iter()
                            .filter(|event| event.name == "exception")
                            .map(|event| event
                                .attributes
                                .iter()
                                .filter(|attribute| matches!(
                                    attribute.key.as_str(),
                                    "exception.type" | "exception.message"
                                ))
                                .map(|attribute| (attribute.key.as_str(), attribute.value.as_str()))
                                .collect::<BTreeMap<_, _>>())
                            .collect::<Vec<_>>()
                    );
                }
                (span.name.as_ref(), report)
            })
            .collect::<Vec<_>>();
        observed.sort_by_key(|(name, _)| name.to_ascii_lowercase());
        results.push(json!({
            "result": value,
            "completed": spans.iter().map(|span| span.name.as_ref()).collect::<Vec<_>>(),
            "spans": observed.into_iter().map(|(_, span)| span).collect::<Vec<_>>(),
        }));
    }
    Ok(Json(json!(results)))
}

async fn run_database_hooks(context: &AuthContext<StatelessSchema>) -> AuthResult<AuthResponse> {
    let created = context
        .database
        .create_user(
            CreateUser::new()
                .with_name("Original user")
                .with_email("trace-hooks@example.test"),
        )
        .await?;
    let updated = context
        .database
        .update_user(
            created.id().as_ref(),
            UpdateUser {
                name: Some("Updated".into()),
                ..Default::default()
            },
        )
        .await?;
    let stored = context
        .database
        .get_user_by_id(created.id().as_ref())
        .await?;
    Ok(AuthResponse::json(
        200,
        &json!({ "created": created.name(), "updated": updated.name(), "stored": stored.as_ref().and_then(AuthUser::name) }),
    )?)
}

async fn run_database_after_hooks(
    context: &AuthContext<StatelessSchema>,
) -> AuthResult<AuthResponse> {
    let result = transaction(context.database.as_ref(), |database| {
        Box::pin(async move {
            let created = database
                .create_user_record(
                    CreateUser::new()
                        .with_name("Original user")
                        .with_email("trace-after-hooks@example.test"),
                )
                .await?;
            let updated = database
                .update_user_record(
                    created.id().as_ref(),
                    UpdateUser {
                        name: Some("Updated".into()),
                        ..Default::default()
                    },
                )
                .await?;
            let stored = database.get_user_by_id(created.id().as_ref()).await?;
            Ok(json!({
                "created": created.name(),
                "updated": updated.name(),
                "stored": stored.as_ref().and_then(AuthUser::name),
            }))
        })
    })
    .await?;
    Ok(AuthResponse::json(200, &result)?)
}

use crate::TestSchema;
use alibi::endpoint::{EndpointCall, EndpointHook, EndpointOptions, EndpointResponse};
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
    trace::{FutureExt, TraceContextExt, Tracer},
};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};

struct BeforeHook;

impl EndpointHook<StatelessSchema> for BeforeHook {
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
        let auth = AuthBuilder::<StatelessSchema>::in_memory(config)
            .endpoint_hook(BeforeHook)
            .plugin(AfterPlugin {
                transport_hooks: query.transport.as_deref() == Some("http-hooks"),
                database_hooks,
                database_after_hooks,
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
        } else if matches!(query.transport.as_deref(), Some("http" | "http-hooks")) {
            auth.handle_request(AuthRequest::new(HttpMethod::Get, "/api/auth/get-session"))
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
            .map_err(|error| error.error)
            .and_then(|output| output.into_response())
        };
        context.span().end();
        let result = result?;
        let value: Value = serde_json::from_slice(&result.body)?;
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
                (
                    span.name.as_ref(),
                    json!({
                        "name": span.name.as_ref(),
                        "scope": span.instrumentation_scope.name(),
                        "version": span.instrumentation_scope.version(),
                        "parent": names.get(&span.parent_span_id),
                        "attributes": attributes,
                    }),
                )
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

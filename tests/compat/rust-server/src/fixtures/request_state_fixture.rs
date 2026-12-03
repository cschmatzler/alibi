use alibi::endpoint::{
    BeforeEndpointAction, EndpointCall, EndpointDefinition, EndpointHook, EndpointResponse,
    ServerEndpoint,
};
use alibi::request_state::{
    RequestState, RequestStateStore, define_request_state, get_current_request_state,
    has_request_state, run_with_request_state,
};
use alibi::store::StatelessSchema;
use alibi::{
    Alibi, AuthBuilder, AuthConfig, AuthContext, AuthError, AuthPlugin, AuthRequest, AuthResponse,
    AuthResult, AuthRoute, HttpMethod,
};
use axum::{Json, Router, routing::get};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const PATH: &str = "/request-state-sample";
const OPERATION: &str = "stateSample";
const PLUGIN: &str = "request-state-sample";
const COUNTER_HEADER: &str = "x-request-state-counter";

struct StateSample {
    counter: Arc<RequestState<usize>>,
    independent: RequestState<usize>,
}

#[async_trait::async_trait]
impl AuthPlugin<StatelessSchema> for StateSample {
    fn name(&self) -> &'static str {
        PLUGIN
    }

    fn routes(&self) -> Vec<AuthRoute> {
        vec![AuthRoute::get(PATH, OPERATION)]
    }

    fn server_endpoints(&self) -> Vec<EndpointDefinition> {
        vec![EndpointDefinition {
            name: OPERATION,
            operation_id: OPERATION,
            path: Some(PATH.into()),
            method: HttpMethod::Get,
        }]
    }

    fn endpoint_hooks(&self) -> Vec<&dyn EndpointHook<StatelessSchema>> {
        vec![self]
    }

    fn http_endpoint_hooks(&self) -> Vec<&dyn EndpointHook<StatelessSchema>> {
        vec![self]
    }

    async fn on_request(
        &self,
        request: &AuthRequest,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<AuthResponse>> {
        if request.path() != PATH {
            return Ok(None);
        }
        Ok(Some(
            EndpointResponse::json(&self.observe().await?)?.to_response()?,
        ))
    }

    async fn on_endpoint(
        &self,
        _: &EndpointCall,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<EndpointResponse> {
        EndpointResponse::json(&self.observe().await?)
    }
}

impl StateSample {
    async fn observe(&self) -> AuthResult<Value> {
        let count = *self.counter.get().await?;
        tokio::task::yield_now().await;
        let after_yield = *self.counter.get().await?;
        let independent = *self.independent.get().await?;
        self.counter.set(count + 10)?;
        Ok(json!({"count": count, "afterYield": after_yield, "independent": independent}))
    }
}

#[async_trait::async_trait]
impl EndpointHook<StatelessSchema> for StateSample {
    fn matches_before(
        &self,
        call: &EndpointCall,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<bool> {
        Ok(call.operation_id() == OPERATION)
    }

    async fn before(
        &self,
        _: &EndpointCall,
        _: &AuthContext<StatelessSchema>,
    ) -> AuthResult<Option<BeforeEndpointAction>> {
        self.counter.set(*self.counter.get().await? + 1)?;
        Ok(None)
    }

    fn matches_after(
        &self,
        call: &EndpointCall,
        _: &AuthContext<StatelessSchema>,
        _: &EndpointResponse,
    ) -> AuthResult<bool> {
        Ok(call.operation_id() == OPERATION)
    }

    async fn after(
        &self,
        _: &EndpointCall,
        _: &AuthContext<StatelessSchema>,
        response: EndpointResponse,
    ) -> AuthResult<EndpointResponse> {
        let count = *self.counter.get().await?;
        self.counter.set(count + 100)?;
        Ok(response.with_header(COUNTER_HEADER, count.to_string()))
    }
}

async fn call_direct(auth: &Alibi<StatelessSchema>) -> AuthResult<Value> {
    let output = auth
        .dispatch_endpoint(
            ServerEndpoint::<Value>::new(PLUGIN, OPERATION),
            Default::default(),
        )
        .await
        .map_err(|error| error.error)?;
    Ok(json!({"body": output.decode()?, "counter": output.headers().get(COUNTER_HEADER)}))
}

async fn call_http(auth: &Alibi<StatelessSchema>) -> AuthResult<Value> {
    let response = auth
        .handle_request(AuthRequest::new(
            HttpMethod::Get,
            format!("/api/auth{PATH}"),
        ))
        .await?;
    if response.status != 200 {
        return Err(AuthError::internal(format!(
            "Request state sample returned {}",
            response.status
        )));
    }
    let body: Value = serde_json::from_slice(&response.body)?;
    Ok(json!({"body": body, "counter": response.headers.get(COUNTER_HEADER)}))
}

async fn probe(config: AuthConfig) -> AuthResult<Json<Value>> {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::new(define_request_state({
        let calls = Arc::clone(&calls);
        move || {
            _ = calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(0usize))
        }
    }));
    let auth = AuthBuilder::in_memory(config.base_path("/api/auth"))
        .plugin(StateSample {
            counter: Arc::clone(&counter),
            independent: define_request_state(|| std::future::ready(Ok(70usize))),
        })
        .build()
        .await?;
    let outside = has_request_state();
    let missing = get_current_request_state()
        .unwrap_err()
        .to_string()
        .contains("No request state found");
    let scope = RequestStateStore::default();
    let reused = run_with_request_state(scope.clone(), async {
        counter.set(5)?;
        let first = call_direct(&auth).await?;
        let nested = run_with_request_state(RequestStateStore::default(), call_direct(&auth)).await?;
        let second = call_direct(&auth).await?;
        let background_counter = Arc::clone(&counter);
        alibi::start_background_task(async move {
            tokio::task::yield_now().await;
            background_counter.set(*background_counter.get().await? + 1)
        }).await?.await?;
        let detached = *counter.get().await?;
        let restored = get_current_request_state()?.same_scope(&scope);
        Ok::<_, AuthError>(json!({"first": first, "nested": nested, "second": second, "restored": restored, "detached": detached}))
    }).await?;
    let (direct, first_http, second_http) =
        tokio::try_join!(call_direct(&auth), call_http(&auth), call_http(&auth))?;
    Ok(Json(json!({
        "outside": outside,
        "missing": missing,
        "reused": reused,
        "direct": direct,
        "http": [first_http, second_http],
        "after": has_request_state(),
        "initializations": calls.load(Ordering::SeqCst),
    })))
}

pub(crate) fn router(config: AuthConfig) -> Router {
    Router::new().route(
        "/api/auth/__test/request-state",
        get(move || probe(config.clone())),
    )
}

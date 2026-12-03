//! Trusted endpoint calls keep logical input separate from an optional HTTP request.

use crate::AuthContext;
use crate::session::SessionRequest;
use crate::types::RequestExtensions;
use crate::utils::LockUnpoisoned;
use crate::utils::json::JsValue;
use crate::wire::{SessionView, UserView};
use crate::{AuthError, AuthRequest, AuthResult, AuthSchema, Headers, HttpMethod};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex};

/// An operation registered by an installed plugin, independently of its HTTP routes.
#[derive(Clone, Debug)]
pub struct EndpointDefinition {
    pub name: &'static str,
    pub operation_id: &'static str,
    pub path: Option<String>,
    pub method: HttpMethod,
}

/// Typed operation input. Dispatch decodes the final input after before-hook patches.
#[derive(Clone, Debug)]
pub struct ServerEndpoint<T> {
    plugin: &'static str,
    name: &'static str,
    key: Option<String>,
    body: Option<JsValue>,
    query: Option<JsValue>,
    params: Option<JsValue>,
    suppress_session_refresh: bool,
    output: PhantomData<fn() -> T>,
}

impl<T> ServerEndpoint<T> {
    #[must_use]
    pub const fn new(plugin: &'static str, name: &'static str) -> Self {
        Self {
            plugin,
            name,
            key: None,
            body: None,
            query: None,
            params: None,
            suppress_session_refresh: false,
            output: PhantomData,
        }
    }

    /// Resolve the effective operation by its shared Better Auth endpoint key.
    #[must_use]
    pub fn by_key(key: impl Into<String>) -> Self {
        let mut endpoint = Self::new("", "");
        endpoint.key = Some(key.into());
        endpoint
    }

    /// # Errors
    /// Returns an error if application input cannot be serialized.
    pub fn with_body(mut self, body: &impl Serialize) -> AuthResult<Self> {
        self.body = Some(crate::utils::json::parse_value(
            &crate::utils::json::to_string(body)?,
        )?);
        Ok(self)
    }

    /// # Errors
    /// Returns an error if application input cannot be serialized.
    pub fn with_query(mut self, query: &impl Serialize) -> AuthResult<Self> {
        self.query = Some(crate::utils::json::parse_value(
            &crate::utils::json::to_string(query)?,
        )?);
        Ok(self)
    }

    #[must_use]
    pub fn with_body_value(mut self, body: JsValue) -> Self {
        self.body = Some(body);
        self
    }

    #[must_use]
    pub fn with_query_value(mut self, query: JsValue) -> Self {
        self.query = Some(query);
        self
    }

    /// Supply logical path parameters independently of an HTTP request.
    ///
    /// # Errors
    /// Returns an error if application input cannot be serialized.
    pub fn with_params(mut self, params: &impl Serialize) -> AuthResult<Self> {
        self.params = Some(crate::utils::json::parse_value(
            &crate::utils::json::to_string(params)?,
        )?);
        Ok(self)
    }

    #[must_use]
    pub fn with_params_value(mut self, params: JsValue) -> Self {
        self.params = Some(params);
        self
    }

    /// Ask the session reader to skip renewal for this trusted call.
    ///
    /// Framework renders without writable cookies can still read sessions and
    /// receive the normal deferred-refresh output for the endpoint.
    #[must_use]
    pub const fn without_session_refresh(mut self) -> Self {
        self.suppress_session_refresh = true;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub const fn session_refresh_suppressed(&self) -> bool {
        self.suppress_session_refresh
    }

    #[must_use]
    pub const fn params(&self) -> Option<&JsValue> {
        self.params.as_ref()
    }

    #[must_use]
    /// The explicit plugin name, or an empty string for a key-based call.
    pub const fn plugin(&self) -> &'static str {
        self.plugin
    }

    #[must_use]
    pub fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    /// The explicit operation name, or an empty string for a key-based call.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    #[must_use]
    pub fn input(self) -> (Option<JsValue>, Option<JsValue>) {
        (self.body, self.query)
    }
}

/// Per-call options. Absent headers remain distinct from an explicitly empty collection.
#[derive(Clone, Debug, Default)]
pub struct EndpointOptions {
    pub headers: Option<HashMap<String, String>>,
    pub request: Option<AuthRequest>,
    pub method: Option<HttpMethod>,
}

#[derive(Clone, Debug, Default)]
struct EndpointState {
    session: Option<SessionView>,
    principal: Option<(UserView, SessionView)>,
    response_headers: Headers,
    session_observation: Option<(UserView, SessionView)>,
}

struct VerifiedEndpointUser<S: AuthSchema> {
    user: S::User,
    config: Arc<crate::AuthConfig>,
    database: Arc<dyn crate::AuthStore<S>>,
}

/// Runtime normalization phase, retaining absence in original logical inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointPhase {
    Raw,
    Middleware,
    Handler,
}

/// Genuine logical endpoint data available to hooks and application callbacks.
///
/// Clones share trusted session state, observed snapshots and queued headers.
/// Every public dispatch constructs fresh state; supplied HTTP metadata cannot
/// carry a caller-populated virtual principal into this context.
#[derive(Clone, Debug)]
pub struct EndpointCall {
    operation_id: String,
    path: Option<String>,
    method: Option<HttpMethod>,
    body: Option<JsValue>,
    query: Option<JsValue>,
    params: Option<JsValue>,
    headers: Option<HashMap<String, String>>,
    request: Option<AuthRequest>,
    default_method: HttpMethod,
    phase: EndpointPhase,
    extensions: RequestExtensions,
    state: Arc<Mutex<EndpointState>>,
    request_state: crate::request_state::RequestStateStore,
}

impl EndpointCall {
    #[must_use]
    pub fn new(
        definition: &EndpointDefinition,
        body: Option<JsValue>,
        query: Option<JsValue>,
        options: EndpointOptions,
    ) -> Self {
        Self {
            operation_id: definition.operation_id.into(),
            path: definition.path.clone(),
            method: options.method,
            body,
            query,
            params: None,
            headers: options.headers.map(|headers| {
                headers
                    .into_iter()
                    .map(|(name, value)| (name.to_ascii_lowercase(), value))
                    .collect()
            }),
            request: options.request.map(AuthRequest::into_dispatch_input),
            default_method: match &definition.method {
                HttpMethod::Wildcard => HttpMethod::Get,
                method => method.clone(),
            },
            phase: EndpointPhase::Raw,
            extensions: RequestExtensions::default(),
            state: Arc::new(Mutex::new(EndpointState::default())),
            request_state: crate::request_state::current_request_state().unwrap_or_default(),
        }
    }

    /// Logical HTTP endpoint input after physical routing and body parsing.
    /// The original physical request remains separate from normalized hook input.
    #[must_use]
    pub fn from_http_request(request: &AuthRequest, route: &crate::AuthRoute) -> Self {
        let body = request
            .extensions()
            .get::<crate::types::ParsedRequestBody>()
            .and_then(|body| match body.as_ref() {
                crate::types::ParsedRequestBody::Value(value) => Some(value.clone()),
                crate::types::ParsedRequestBody::Opaque(_) => None,
            });
        let query = request.query_as_js_value();
        let definition = EndpointDefinition {
            name: "http",
            operation_id: "http",
            path: Some(route.context_path.as_ref().unwrap_or(&route.path).clone()),
            method: route.method.clone(),
        };
        let mut call = Self::new(
            &definition,
            body,
            Some(query),
            EndpointOptions {
                headers: Some(request.headers.clone()),
                request: Some(
                    crate::hooks::current_request_hook_context()
                        .map_or_else(|| request.clone(), |context| context.request),
                ),
                method: Some(request.method.clone()),
            },
        );
        call.operation_id.clone_from(&route.operation_id);
        call.params = request
            .extensions()
            .get::<crate::plugin::RouteParams>()
            .map(|params| JsValue::Object(params.0.clone()))
            .or_else(|| {
                request
                    .extensions()
                    .get::<crate::plugin::ResolvedEndpoint>()
                    .map(|matched| {
                        JsValue::Object(
                            matched
                                .params
                                .iter()
                                .map(|(name, value)| {
                                    (name.as_str().into(), JsValue::String(value.as_str().into()))
                                })
                                .collect(),
                        )
                    })
            });
        call
    }

    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    #[must_use]
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    #[must_use]
    pub const fn method(&self) -> Option<&HttpMethod> {
        self.method.as_ref()
    }

    #[must_use]
    pub const fn body(&self) -> Option<&JsValue> {
        self.body.as_ref()
    }

    #[must_use]
    pub const fn query(&self) -> Option<&JsValue> {
        self.query.as_ref()
    }

    /// Retain supplied logical parameters in every genuine callback frame.
    #[must_use]
    pub fn with_params_value(mut self, params: JsValue) -> Self {
        self.params = Some(params);
        self
    }

    #[must_use]
    pub const fn params(&self) -> Option<&JsValue> {
        self.params.as_ref()
    }

    #[must_use]
    pub const fn headers(&self) -> Option<&HashMap<String, String>> {
        self.headers.as_ref()
    }

    /// Replace logical headers after a physical/plugin header transformation.
    /// Session state and the distinct physical Request are retained.
    pub fn replace_headers(&mut self, headers: HashMap<String, String>) {
        self.headers = Some(headers);
    }

    #[must_use]
    pub const fn request(&self) -> Option<&AuthRequest> {
        self.request.as_ref()
    }

    #[must_use]
    pub const fn phase(&self) -> EndpointPhase {
        self.phase
    }

    #[must_use]
    pub fn has_body(&self) -> bool {
        self.phase != EndpointPhase::Raw || self.body.is_some()
    }

    #[must_use]
    pub fn has_query(&self) -> bool {
        self.phase != EndpointPhase::Raw || self.query.is_some()
    }

    #[must_use]
    pub fn has_method(&self) -> bool {
        self.phase != EndpointPhase::Raw || self.method.is_some()
    }

    /// Middleware callbacks have their own path/query defaults; matchers retain raw input.
    #[must_use]
    pub fn middleware_context(&self) -> Self {
        let mut context = self.clone();
        context.phase = EndpointPhase::Middleware;
        if context.path.as_ref().is_none_or(String::is_empty) {
            context.path = Some("/".into());
        }
        context
    }

    /// A handler receives validated data and its registered method/path defaults.
    #[must_use]
    pub fn handler_context(&self, body: Option<JsValue>, query: Option<JsValue>) -> Self {
        let mut context = self.clone();
        context.phase = EndpointPhase::Handler;
        if context.path.as_ref().is_none_or(String::is_empty) {
            context.path = Some("virtual:".into());
        }
        if context.method.is_none() {
            context.method = Some(context.default_method.clone());
        }
        context.body = body;
        context.query = query;
        context
    }

    /// The nested session getter preserves caller input and validates its own query.
    pub(crate) fn session_read_context(&self) -> Self {
        let mut context = self.clone();
        context.phase = EndpointPhase::Handler;
        if context.path.as_ref().is_none_or(String::is_empty) {
            context.path = Some("virtual:".into());
        }
        context.method = Some(HttpMethod::Get);
        let mut query = indexmap::IndexMap::new();
        for name in ["disableCookieCache", "disableRefresh"] {
            if self
                .query
                .as_ref()
                .and_then(|value| value.get(name))
                .is_some()
            {
                _ = query.insert(name.into(), JsValue::Bool(self.session_query_truthy(name)));
            }
        }
        context.query = Some(JsValue::Object(query));
        context
    }

    #[must_use]
    pub const fn extensions(&self) -> &RequestExtensions {
        &self.extensions
    }

    #[must_use]
    pub const fn default_method(&self) -> &HttpMethod {
        &self.default_method
    }

    #[must_use]
    pub fn virtual_session(&self) -> Option<SessionView> {
        self.state.lock_unpoisoned().session.clone()
    }

    /// Retain the actual model and snapshot after a trusted hook has authenticated them.
    /// This is an application/plugin authority boundary, never client input.
    pub fn establish_session<S: AuthSchema>(
        &self,
        user: S::User,
        user_view: UserView,
        session: SessionView,
        context: &AuthContext<S>,
    ) {
        self.extensions.insert(VerifiedEndpointUser::<S> {
            user,
            config: context.config.clone(),
            database: context.database.clone(),
        });
        let mut state = self.state.lock_unpoisoned();
        state.principal = Some((user_view, session.clone()));
        state.session = Some(session);
    }

    /// Callback-visible authenticated data. This observation does not confer authority.
    #[must_use]
    pub fn session(&self) -> Option<(UserView, SessionView)> {
        self.state.lock_unpoisoned().principal.clone()
    }

    pub(crate) fn clear_authenticated_session(&self) {
        let mut state = self.state.lock_unpoisoned();
        state.session = None;
        state.principal = None;
    }

    pub fn record_authenticated_session(&self, user: UserView, session: SessionView) {
        self.state.lock_unpoisoned().principal = Some((user, session));
    }

    #[must_use]
    pub fn authenticated_user<S: AuthSchema>(&self, context: &AuthContext<S>) -> Option<S::User> {
        self.extensions
            .get::<VerifiedEndpointUser<S>>()
            .filter(|user| {
                Arc::ptr_eq(&user.config, &context.config)
                    && Arc::ptr_eq(&user.database, &context.database)
            })
            .map(|user| user.user.clone())
    }

    pub fn set_response_header(&self, name: impl Into<String>, value: impl Into<String>) {
        _ = self
            .state
            .lock_unpoisoned()
            .response_headers
            .insert(name, value);
    }

    pub fn queue_response_header(&self, name: impl Into<String>, value: impl Into<String>) {
        self.state
            .lock_unpoisoned()
            .response_headers
            .append(name, value);
    }

    pub fn take_response_headers(&self) -> Headers {
        std::mem::take(&mut self.state.lock_unpoisoned().response_headers)
    }

    pub fn set_session_hook_snapshot(&self, user: UserView, session: SessionView) {
        self.state.lock_unpoisoned().session_observation = Some((user, session));
    }

    /// Forget the session this call observed, so completed hooks see none.
    pub fn clear_session_hook_snapshot(&self) {
        let mut state = self.state.lock_unpoisoned();
        state.session_observation = None;
        state.principal = None;
    }

    #[must_use]
    pub fn session_hook_snapshot(&self) -> Option<(UserView, SessionView)> {
        self.state.lock_unpoisoned().session_observation.clone()
    }

    /// # Errors
    /// Returns a typed decoding error for the current, post-hook body.
    pub fn body_as<T: DeserializeOwned + 'static>(&self) -> AuthResult<T> {
        Ok(crate::utils::json::from_value(
            self.body.clone().unwrap_or(JsValue::Null),
        )?)
    }

    /// # Errors
    /// Returns a typed decoding error for the current, post-hook query.
    pub fn query_as<T: DeserializeOwned + 'static>(&self) -> AuthResult<T> {
        Ok(crate::utils::json::from_value(
            self.query.clone().unwrap_or(JsValue::Null),
        )?)
    }
}

/// Context patches accumulate without replacing the original input seen by later before hooks.
#[derive(Clone, Debug, Default)]
pub struct EndpointContextPatch {
    pub method: Option<HttpMethod>,
    pub request: Option<AuthRequest>,
    pub path: Option<String>,
    pub body: Option<JsValue>,
    pub query: Option<JsValue>,
    pub params: Option<JsValue>,
    pub headers: Option<HashMap<String, String>>,
}

impl EndpointContextPatch {
    pub fn merge(&mut self, patch: Self) {
        if let Some(method) = patch.method {
            self.method = Some(method);
        }
        if let Some(request) = patch.request {
            self.request = Some(request);
        }
        if let Some(path) = patch.path {
            self.path = Some(path);
        }
        merge_optional(&mut self.body, patch.body);
        merge_optional(&mut self.query, patch.query);
        merge_optional(&mut self.params, patch.params);
        if let Some(headers) = patch.headers {
            self.headers.get_or_insert_with(HashMap::new).extend(
                headers
                    .into_iter()
                    .map(|(name, value)| (name.to_ascii_lowercase(), value)),
            );
        }
    }

    pub fn apply(self, call: &mut EndpointCall) {
        if let Some(method) = self.method {
            call.method = Some(method);
        }
        if let Some(request) = self.request {
            call.request = Some(request.into_dispatch_input());
        }
        if let Some(path) = self.path {
            call.path = Some(path);
        }
        merge_optional(&mut call.body, self.body);
        merge_optional(&mut call.query, self.query);
        merge_optional(&mut call.params, self.params);
        if let Some(headers) = self.headers {
            call.headers
                .get_or_insert_with(HashMap::new)
                .extend(headers);
        }
    }
}

fn merge_optional(target: &mut Option<JsValue>, patch: Option<JsValue>) {
    if let Some(patch) = patch.filter(|value| !value.is_null()) {
        if let Some(target) = target {
            merge_value(target, patch);
        } else {
            *target = Some(patch);
        }
    }
}

fn merge_value(target: &mut JsValue, patch: JsValue) {
    if let (JsValue::Object(target), JsValue::Object(patch)) = (&mut *target, &patch) {
        for (name, value) in patch {
            if value.is_null() || matches!(name.as_str(), Some("__proto__" | "constructor")) {
                continue;
            }
            if let Some(target) = target.get_mut(name) {
                merge_value(target, value.clone());
            } else {
                _ = target.insert(name.clone(), value.clone());
            }
        }
    } else {
        *target = patch;
    }
}

/// A before hook can accumulate input changes or finish without reaching the handler/after hooks.
#[derive(Debug)]
pub enum BeforeEndpointAction {
    Patch(Box<EndpointContextPatch>),
    Respond(EndpointResponse),
    /// Reject with an intentional API error and its complete public body.
    Reject(EndpointResponse),
}

/// Validated handler input. The dispatcher retains raw patched data for after hooks.
#[derive(Clone, Debug, Default)]
pub struct EndpointInput {
    pub body: Option<JsValue>,
    pub query: Option<JsValue>,
}

/// A returned value or intentional API error, available to completed endpoint hooks.
#[derive(Debug)]
pub struct EndpointResponse {
    result: Result<JsValue, AuthError>,
    http_response: Option<crate::AuthResponse>,
    error_body: Option<JsValue>,
    error_body_absent: bool,
    headers: Headers,
    status: Option<u16>,
}

impl EndpointResponse {
    #[must_use]
    pub fn value(value: JsValue) -> Self {
        Self {
            result: Ok(value),
            http_response: None,
            error_body: None,
            error_body_absent: false,
            headers: Headers::new(),
            status: None,
        }
    }

    /// # Errors
    /// Returns an error if the endpoint value cannot be serialized.
    pub fn json(value: &impl Serialize) -> AuthResult<Self> {
        Ok(Self::value(crate::utils::json::to_js_value(value)?))
    }

    /// Return no logical value and an empty successful HTTP response.
    #[must_use]
    pub fn empty() -> Self {
        let mut response = Self::value(JsValue::Null);
        response.http_response = Some(crate::AuthResponse::new(200));
        response
    }

    /// Return an actual HTTP response value, retaining its bytes, status and headers.
    ///
    /// Endpoint hooks still run. Accumulated hook headers and status remain
    /// separate from this response until it is forwarded to HTTP.
    #[must_use]
    pub fn from_http_response(response: crate::AuthResponse) -> Self {
        let mut result = Self::value(JsValue::Object(indexmap::IndexMap::new()));
        result.http_response = Some(response);
        result
    }

    #[must_use]
    pub const fn http_response(&self) -> Option<&crate::AuthResponse> {
        self.http_response.as_ref()
    }

    pub fn http_response_mut(&mut self) -> Option<&mut crate::AuthResponse> {
        self.http_response.as_mut()
    }

    /// Forward the returned value as HTTP, preserving a response value's own status and body.
    ///
    /// # Errors
    /// Returns a serialization error for a JSON value or an intentional API error.
    pub fn to_response(&self) -> AuthResult<crate::AuthResponse> {
        let response = match &self.result {
            Ok(value) => match &self.http_response {
                Some(response) => response.clone(),
                None => crate::AuthResponse::json_value(self.status.unwrap_or(200), value)?,
            },
            Err(error) => {
                let (status, code, message) = error.error_payload();
                let mut response = crate::AuthResponse::json(
                    self.status.unwrap_or(status),
                    &crate::ErrorCodeMessageResponse { code, message },
                )?;
                if self.error_body_absent {
                    response.body.clear();
                } else if let Some(body) = self.error_body.as_ref().or_else(|| error.api_document())
                {
                    response.body = crate::utils::json::stringify(body)?.unwrap_or_default();
                }
                response
            }
        };
        Ok(forward_response_headers(response, &self.headers))
    }

    #[must_use]
    pub fn error(error: AuthError) -> Self {
        let status = Some(error.status_code());
        Self {
            result: Err(error),
            http_response: None,
            error_body: None,
            error_body_absent: false,
            headers: Headers::new(),
            status,
        }
    }

    /// Preserve an intentional redirect error, including its absent body and Location.
    #[must_use]
    pub fn redirect(location: impl Into<String>) -> Self {
        Self::error(AuthError::Api {
            status: 302,
            code: None,
            message: String::new(),
        })
        .without_error_body()
        .with_header("location", location)
    }

    /// Retain the distinction between an absent error body and an explicit JSON null.
    #[must_use]
    pub fn without_error_body(mut self) -> Self {
        self.error_body = None;
        self.error_body_absent = true;
        self
    }

    #[must_use]
    pub const fn error_body_is_absent(&self) -> bool {
        self.error_body_absent
    }

    #[must_use]
    pub fn with_error_body(mut self, body: JsValue) -> Self {
        self.error_body_absent = false;
        self.error_body = Some(body);
        self
    }

    #[must_use]
    pub const fn error_body(&self) -> Option<&JsValue> {
        self.error_body.as_ref()
    }

    pub const fn result(&self) -> &Result<JsValue, AuthError> {
        &self.result
    }

    #[must_use]
    pub const fn headers(&self) -> &Headers {
        &self.headers
    }

    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        self.status
    }

    pub fn set_status(&mut self, status: Option<u16>) {
        self.status = status;
    }

    #[must_use]
    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.merge_header(name.into(), value.into());
        self
    }

    pub fn merge_headers(&mut self, headers: Headers) {
        self.headers.merge(headers);
    }

    /// Retain earlier hook headers, with handler headers winning on overlap.
    pub fn prepend_headers(&mut self, headers: Headers) {
        let current = std::mem::replace(&mut self.headers, headers);
        self.merge_headers(current);
    }

    /// Replace a returned value while retaining the actual handler status and headers.
    pub fn replace(&mut self, value: JsValue) {
        self.result = Ok(value);
        self.http_response = None;
        self.error_body = None;
        self.error_body_absent = false;
    }

    pub fn replace_error(&mut self, error: AuthError) {
        self.result = Err(error);
        self.http_response = None;
        self.error_body = None;
        self.error_body_absent = false;
    }

    pub fn into_output<T>(self) -> Result<EndpointOutput<T>, EndpointError> {
        match self.result {
            Ok(value) => Ok(EndpointOutput {
                value,
                http_response: self.http_response,
                headers: self.headers,
                status: self.status,
                output: PhantomData,
            }),
            Err(error) => Err(EndpointError {
                body: self
                    .error_body
                    .or_else(|| error.api_document().cloned())
                    .map(Box::new),
                error,
                headers: Some(self.headers),
                body_absent: self.error_body_absent,
            }),
        }
    }
}

/// Installed application middleware for logical endpoint calls.
#[async_trait::async_trait]
pub trait EndpointHook<S: AuthSchema>: Send + Sync {
    /// Emit a separate hook span. Core endpoint implementation details can
    /// opt out while remaining part of the parent endpoint's trace.
    fn trace_as_endpoint_hook(&self) -> bool {
        true
    }

    /// Matchers observe raw logical context, before middleware normalization.
    /// # Errors
    /// Returns an application matcher error, which dispatch logs and masks.
    fn matches_before(&self, _call: &EndpointCall, _ctx: &AuthContext<S>) -> AuthResult<bool> {
        Ok(true)
    }

    /// # Errors
    /// Propagates actual callback failures without reaching later hooks or the handler.
    async fn before(
        &self,
        _call: &EndpointCall,
        _ctx: &AuthContext<S>,
    ) -> AuthResult<Option<BeforeEndpointAction>> {
        Ok(None)
    }

    /// # Errors
    /// Propagates actual after-matcher failures.
    fn matches_after(
        &self,
        _call: &EndpointCall,
        _ctx: &AuthContext<S>,
        _response: &EndpointResponse,
    ) -> AuthResult<bool> {
        Ok(true)
    }

    /// # Errors
    /// API errors replace the result and continue; ordinary failures abort remaining hooks.
    async fn after(
        &self,
        _call: &EndpointCall,
        _ctx: &AuthContext<S>,
        response: EndpointResponse,
    ) -> AuthResult<EndpointResponse> {
        Ok(response)
    }
}

/// A successful call retains the actual value, since after hooks can replace its shape.
#[derive(Debug)]
pub struct EndpointOutput<T> {
    value: JsValue,
    http_response: Option<crate::AuthResponse>,
    headers: Headers,
    status: Option<u16>,
    output: PhantomData<fn() -> T>,
}

impl<T> EndpointOutput<T> {
    /// The unforwarded response value, separate from accumulated endpoint headers.
    #[must_use]
    pub const fn http_response(&self) -> Option<&crate::AuthResponse> {
        self.http_response.as_ref()
    }

    /// Forward the result to HTTP, merging safe hook headers and repeated cookies.
    ///
    /// A response value retains its own body and status. A JSON replacement
    /// from an after hook is serialized using the endpoint status instead.
    ///
    /// # Errors
    /// Returns a serialization error for a JSON result.
    pub fn into_response(self) -> AuthResult<crate::AuthResponse> {
        let response = match self.http_response {
            Some(response) => response,
            None => crate::AuthResponse::json_value(self.status.unwrap_or(200), &self.value)?,
        };
        Ok(forward_response_headers(response, &self.headers))
    }
    /// Decode through a native lossless contract, rather than ordinary Serde JSON.
    pub fn decode_lossless<R: crate::utils::json::FromJsValue>(&self) -> AuthResult<R> {
        if self.http_response.is_some() {
            return Err(AuthError::internal(
                "Endpoint returned an HTTP response; use http_response or into_response",
            ));
        }
        R::from_js_value(self.value.clone()).map_err(|error| AuthError::internal(error.to_string()))
    }

    #[must_use]
    pub const fn value(&self) -> &JsValue {
        &self.value
    }

    #[must_use]
    pub const fn headers(&self) -> &Headers {
        &self.headers
    }

    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        self.status
    }
}

impl<T: DeserializeOwned + 'static> EndpointOutput<T> {
    /// # Errors
    /// Returns an error if an application hook replaced the expected output type.
    pub fn decode(&self) -> AuthResult<T> {
        if self
            .http_response
            .as_ref()
            .is_some_and(|response| !(response.body.is_empty() && self.value == JsValue::Null))
        {
            return Err(AuthError::internal(
                "Endpoint returned an HTTP response; use http_response or into_response",
            ));
        }
        Ok(crate::utils::json::from_value(self.value.clone())?)
    }
}

fn forward_response_headers(
    mut response: crate::AuthResponse,
    headers: &Headers,
) -> crate::AuthResponse {
    for (name, value) in headers {
        // Match the pinned HTTP conversion boundary: these are request-only,
        // transport-managed or hop-by-hop headers, even when emitted by a hook.
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "host"
                | "user-agent"
                | "referer"
                | "from"
                | "expect"
                | "authorization"
                | "proxy-authorization"
                | "cookie"
                | "origin"
                | "accept-charset"
                | "accept-encoding"
                | "accept-language"
                | "if-match"
                | "if-none-match"
                | "if-modified-since"
                | "if-unmodified-since"
                | "if-range"
                | "range"
                | "max-forwards"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "te"
                | "upgrade"
                | "trailer"
                | "proxy-connection"
                | "content-length"
        ) {
            continue;
        }
        response.headers.merge_header(name.clone(), value.clone());
    }
    response
}

/// Actual application/API failure, with headers accumulated before an API error.
#[derive(Debug)]
pub struct EndpointError {
    pub error: AuthError,
    pub headers: Option<Headers>,
    pub body: Option<Box<JsValue>>,
    /// True when the API intentionally supplied no body, including redirect errors.
    pub body_absent: bool,
}

impl From<AuthError> for EndpointError {
    fn from(error: AuthError) -> Self {
        Self {
            body: error.api_document().cloned().map(Box::new),
            error,
            headers: None,
            body_absent: false,
        }
    }
}

impl std::fmt::Display for EndpointError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(formatter)
    }
}

impl std::error::Error for EndpointError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Intentional endpoint/API errors continue through after hooks; ordinary failures propagate.
#[must_use]
pub fn is_endpoint_api_error(error: &AuthError) -> bool {
    matches!(
        error,
        AuthError::Api { .. } | AuthError::ApiDocument { .. } | AuthError::Upstream { .. }
    ) || error.status_code() < 500
}

tokio::task_local! { static ENDPOINT_CALL_CONTEXT: Option<EndpointCall>; }

#[must_use]
pub fn current_endpoint_call_context() -> Option<EndpointCall> {
    ENDPOINT_CALL_CONTEXT.try_with(Clone::clone).ok().flatten()
}

pub async fn with_endpoint_call_context<T>(
    call: EndpointCall,
    future: impl Future<Output = T>,
) -> T {
    let request = call
        .request()
        .map(crate::hooks::RequestHookContext::from_request);
    let state = call.request_state.clone();
    crate::hooks::with_optional_request_hook_context(
        request,
        ENDPOINT_CALL_CONTEXT.scope(
            Some(call),
            crate::request_state::run_with_request_state(state, future),
        ),
    )
    .await
}

/// Isolate an independent HTTP dispatch from an enclosing logical endpoint call.
pub async fn without_endpoint_call_context<T>(future: impl Future<Output = T>) -> T {
    ENDPOINT_CALL_CONTEXT.scope(None, future).await
}

#[cfg(test)]
mod lossless_tests {
    use super::*;
    use crate::utils::json::{JsString, parse_value};

    #[test]
    fn nested_serializable_dto_retains_native_logical_values_until_http_encoding() {
        #[derive(serde::Serialize)]
        struct Envelope<T> {
            value: T,
        }
        #[derive(serde::Serialize)]
        struct Fields {
            #[serde(serialize_with = "crate::utils::json::serialize")]
            profile: JsValue,
        }
        let date = chrono::DateTime::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        let mut profile = parse_value(
            r#"{"\ud800":"\udc00","literal":{"alibi::JsString/utf16-v1":[55296]},"array":[null]}"#,
        )
        .unwrap();
        let fields = profile.as_object_mut().unwrap();
        fields.insert("undefined".into(), JsValue::Undefined);
        fields.insert("null".into(), JsValue::Null);
        fields.insert("date".into(), JsValue::Date(date));
        fields.insert("array".into(), JsValue::Array(vec![JsValue::Undefined]));
        let dto = Envelope {
            value: Fields {
                profile: profile.clone(),
            },
        };
        assert!(serde_json::to_value(&dto).is_err());
        let response = EndpointResponse::json(&dto).unwrap();
        let observed = &response.result.as_ref().unwrap()["value"]["profile"];
        assert_eq!(observed, &profile);
        assert_eq!(observed.get("undefined"), Some(&JsValue::Undefined));
        assert_eq!(observed.get("date"), Some(&JsValue::Date(date)));
        let direct_http = crate::AuthResponse::json(200, &dto).unwrap();
        let endpoint_http = response.to_response().unwrap();
        assert_eq!(direct_http.body, endpoint_http.body);
        let wire = parse_value(std::str::from_utf8(&direct_http.body).unwrap()).unwrap();
        let profile = &wire["value"]["profile"];
        assert_eq!(
            profile.as_object().unwrap()[&JsString::from_code_units(vec![0xd800])]
                .as_js_string()
                .unwrap()
                .code_units(),
            &[0xdc00]
        );
        assert!(profile.get("undefined").is_none());
        assert_eq!(profile.get("null"), Some(&JsValue::Null));
        assert_eq!(profile["array"][0], JsValue::Null);
        assert_eq!(profile["date"].as_str(), Some("2023-11-14T22:13:20.123Z"));
        assert_eq!(
            profile["literal"]["alibi::JsString/utf16-v1"][0].as_f64(),
            Some(55296.0)
        );
        let root = EndpointResponse::json(&JsValue::Undefined).unwrap();
        assert_eq!(root.result.as_ref().unwrap(), &JsValue::Undefined);
        assert!(root.to_response().unwrap().body.is_empty());
        assert!(serde_json::to_value(JsValue::Undefined).is_err());
    }

    #[test]
    fn logical_output_http_and_lossless_decode_retain_code_units() {
        let mut value = parse_value(r#"{"\ud800":"\ud83d","array":["\ude00"]}"#).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("omitted".into(), JsValue::Undefined);
        let expected = br#"{"\ud800":"\ud83d","array":["\ude00"]}"#;
        let response = EndpointResponse::value(value.clone());
        assert_eq!(response.result.as_ref().unwrap(), &value);
        assert_eq!(response.to_response().unwrap().body, expected);
        let output = EndpointOutput::<JsValue> {
            value: value.clone(),
            http_response: None,
            headers: Headers::new(),
            status: Some(201),
            output: PhantomData,
        };
        let decoded = output.decode_lossless::<JsValue>().unwrap();
        assert!(decoded.get("omitted").unwrap().is_undefined());
        assert_eq!(
            decoded.as_object().unwrap()[&JsString::from_code_units(vec![0xd800])]
                .as_js_string()
                .unwrap()
                .code_units(),
            &[0xd83d]
        );
        let http = output.into_response().unwrap();
        assert_eq!(http.body, expected);
        assert_eq!(http.status, 201);
        let mut error = EndpointResponse::error(AuthError::bad_request("bad"));
        error.error_body = Some(value);
        assert_eq!(error.to_response().unwrap().body, expected);
    }
}

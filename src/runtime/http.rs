use super::endpoint_hooks::with_http_endpoint_call_context;
use super::endpoint_registry::EndpointOwner;
use super::http_hooks::apply_http_endpoint_input;
use super::route_pattern::{RouteMatch, segments};
use super::{
    Alibi, Arc, AuthContext, AuthError, AuthRequest, AuthResponse, AuthResult, AuthRoute,
    AuthSchema, BeforeRequestAction, HttpEndpointResponse, HttpMethod, HttpRequestAction,
    Middleware, RequestHookContext, middleware, parse_dispatch_body,
    with_request_hook_context_value,
};
use alibi_core::instrumentation::{AuthSpan, http_method_name};
use alibi_core::plugin::RouteSyntax;

/// Application callback for errors that reach the HTTP router's error boundary.
#[async_trait::async_trait]
pub trait ApiErrorHandler<S: AuthSchema>: Send + Sync {
    async fn on_error(&self, error: &AuthError, context: &AuthContext<S>) -> AuthResult<()>;
}

struct HttpEndpointTrace {
    span: Arc<AuthSpan>,
    operation_id: String,
}

impl<S: AuthSchema> Alibi<S> {
    /// Handle an authentication request.
    ///
    /// Errors from plugins and core handlers are automatically converted
    /// into standardized JSON responses via [`AuthError::to_auth_response`],
    /// producing `{ "message": "..." }` with the appropriate HTTP status code.
    ///
    /// This future is owned by the caller: dropping or aborting it cancels
    /// unfinished dispatch without rolling back already committed writes.
    /// Independently owned background callbacks already launched can continue.
    /// Hosts that require continuation after disconnect must retain the future
    /// in an owned task. Dropping a Tokio task's `JoinHandle` does not cancel it.
    /// The Axum integration already supervises fully buffered requests this way.
    ///
    /// # Errors
    ///
    /// Propagates errors from after-response middleware and ordinary endpoint
    /// failures when `AuthConfig::throw_api_errors` is enabled. Explicit API errors
    /// retain their HTTP responses.
    pub async fn handle_request(&self, req: AuthRequest) -> AuthResult<AuthResponse> {
        let mut req = req.into_dispatch_input();
        req.extensions()
            .insert(self.config.advanced.ip_address.clone());

        let context = match self.resolve_request_config(&req).await {
            Ok(config) => {
                let mut context = self.context.clone();
                context.config = Arc::new(config);
                context
            }
            Err(error @ AuthError::Config(_))
                if self.config.dynamic_base_url.is_some() || self.config.base_url.is_empty() =>
            {
                // Authority resolution fails outside the API router in the pinned host.
                return Ok(AuthError::CallbackFailure(Box::new(error)).to_auth_response());
            }
            Err(error) => return Ok(error.to_auth_response()),
        };
        // Source resolves request-local configuration before physical HTTP hooks.
        // Replacements change routing, but do not resolve origins/providers again.
        // The published handler constructs its router before reading request
        // policy. Keep that failure at the HTTP boundary and cache the parse.
        self.route_patterns.validate_http()?;
        if let Some(response) = self.prepare_http_request(&mut req, &context).await? {
            return middleware::run_after(&self.transport_middlewares, &req, response).await;
        }
        let request_context = RequestHookContext::from_request(&req);
        alibi_core::endpoint::without_endpoint_call_context(with_request_hook_context_value(
            request_context,
            async {
                let mut inside_router = false;
                let mut run_after_hooks = false;
                let mut ordinary_handler_error = false;
                // Keep the public request future bounded while scoped context
                // and route-specific authentication retain their actual state.
                let dispatch = Box::pin(self.handle_request_inner(
                    &mut req,
                    &mut inside_router,
                    &mut run_after_hooks,
                    &context,
                ))
                .await;
                let trace = req.extensions().get::<HttpEndpointTrace>();
                let mut response = match dispatch {
                    Ok(response) => response,
                    Err(err) => {
                        let api_error = alibi_core::endpoint::is_endpoint_api_error(&err);
                        if let Some(trace) = &trace
                            && !api_error
                        {
                            trace.span.record_error(&err);
                            trace.span.end();
                        }
                        if context.config.throw_api_errors && !api_error {
                            return Err(unwrap_callback_failure(err));
                        }
                        if inside_router && (!run_after_hooks || !api_error) {
                            self.notify_api_error(&context, &err).await;
                        }
                        if matches!(err, AuthError::CallbackFailure(_)) {
                            run_after_hooks = false;
                            ordinary_handler_error = true;
                        }
                        err.to_auth_response()
                    }
                };
                let (mut cache_headers, mut ordinary_cache_error) =
                    alibi_core::session::cookie_cache::runtime::take_issuance(req.extensions());
                // HTTP handlers publish into their logical frame; legacy paths
                // retain the physical request accumulator. Drain both owners.
                if let Some(frame) = req
                    .extensions()
                    .get::<super::http_hooks::HttpEndpointFrame>()
                {
                    let (headers, ordinary_error) =
                        alibi_core::session::cookie_cache::runtime::take_issuance(
                            frame.call.extensions(),
                        );
                    cache_headers.extend(headers);
                    ordinary_cache_error |= ordinary_error;
                }
                if ordinary_handler_error || ordinary_cache_error {
                    run_after_hooks = false;
                    response = AuthResponse::new(500);
                    // Ordinary exceptions escape upstream dispatch before its header
                    // accumulator is published. Committed writes remain untouched.
                    _ = req.take_response_headers();
                    cache_headers.clear();
                }
                if alibi_plugins::oauth_proxy::take_unhandled_error(&req) {
                    run_after_hooks = false;
                }
                let mut nested_headers = req.take_response_headers();
                nested_headers.merge(response.headers);
                for header in cache_headers {
                    nested_headers.append("Set-Cookie", header);
                }
                response.headers = nested_headers;
                let mut hook_request = req.clone();
                let base_path = self.config.base_path.trim_end_matches('/');
                if !base_path.is_empty() {
                    hook_request.path = req
                        .path()
                        .strip_prefix(base_path)
                        .filter(|suffix| suffix.starts_with('/'))
                        .unwrap_or_else(|| req.path())
                        .to_owned();
                }
                if let Some(frame) = req
                    .extensions()
                    .get::<super::http_hooks::HttpEndpointFrame>()
                {
                    if let Some(path) = frame.call.path() {
                        path.clone_into(&mut hook_request.path);
                    }
                    if let Some(method) = frame.call.method() {
                        hook_request.method = method.clone();
                    }
                }
                if run_after_hooks {
                    let completed = self.after_http_endpoint(
                        &hook_request,
                        &context,
                        response,
                        trace.as_ref().map(|trace| trace.operation_id.as_str()),
                    );
                    let completed = if let Some(trace) = &trace {
                        trace.span.run(Box::pin(completed)).await
                    } else {
                        Box::pin(completed).await
                    };
                    response = match completed {
                        Ok(response) => response,
                        Err(error) => {
                            if let Some(trace) = &trace {
                                trace.span.record_error(&error);
                                trace.span.end();
                            }
                            if context.config.throw_api_errors
                                && !alibi_core::endpoint::is_endpoint_api_error(&error)
                            {
                                return Err(unwrap_callback_failure(error));
                            }
                            if !alibi_core::endpoint::is_endpoint_api_error(&error) {
                                self.notify_api_error(&context, &error).await;
                            }
                            run_after_hooks = false;
                            _ = req.take_response_headers();
                            error.to_auth_response()
                        }
                    };
                }
                for plugin in self.plugins.iter().filter(|_| run_after_hooks) {
                    let accumulated_headers = response.headers.clone();
                    response = match plugin
                        .after_request(&hook_request, &context, response)
                        .await
                    {
                        Ok(response) => response,
                        Err(error @ AuthError::CallbackFailure(_)) => {
                            if context.config.throw_api_errors {
                                return Err(unwrap_callback_failure(error));
                            }
                            self.notify_api_error(&context, &error).await;
                            // An ordinary application exception aborts completed hooks.
                            // Source drops accumulated headers, including already-issued
                            // cookies, while preserving the committed authentication writes.
                            response = error.to_auth_response();
                            break;
                        }
                        Err(error) => {
                            let mut rejected = error.to_auth_response();
                            for (name, value) in accumulated_headers {
                                if name.eq_ignore_ascii_case("set-cookie") {
                                    rejected.headers.append(name, value);
                                } else if !rejected.headers.contains_key(&name) {
                                    _ = rejected.headers.insert(name, value);
                                }
                            }
                            rejected
                        }
                    };
                    response.headers.merge(req.take_response_headers());
                }
                if let Some(trace) = trace {
                    trace.span.end();
                }
                let mut response = middleware::run_after(&self.middlewares, &req, response).await?;
                for plugin in &self.plugins {
                    let span = AuthSpan::http_hook(
                        context.config.experimental.instrumentation.enabled
                            && plugin.instruments_http_response(),
                        plugin.name(),
                        Some(response.status),
                    );
                    if let Some(replacement) = span
                        .run_result(plugin.on_http_response(&req, &context, &response))
                        .await?
                    {
                        response = replacement;
                        break;
                    }
                }
                let response = self.cors.after_request(&req, response).await?;
                middleware::run_after(&self.transport_middlewares, &req, response).await
            },
        ))
        .await
    }

    async fn notify_api_error(&self, context: &AuthContext<S>, error: &AuthError) {
        if let Some(handler) = &self.api_error_handler
            && !context.config.throw_api_errors
            && error.status_code() != 302
        {
            let cause = match error {
                AuthError::CallbackFailure(cause) => cause,
                error => error,
            };
            if let Err(failure) = handler.on_error(cause, context).await {
                tracing::error!(%failure, "onAPIError.onError threw");
            }
        }
    }

    pub(in crate::runtime) async fn prepare_http_request(
        &self,
        req: &mut AuthRequest,
        context: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        let disabled_path =
            alibi_core::utils::normalize_auth_path(req.path(), &self.config.base_path);
        if self.config.is_path_disabled(disabled_path) {
            let mut response =
                AuthResponse::new(404).with_header("content-type", "text/plain; charset=UTF-8");
            response.body = b"Not Found".to_vec();
            return Ok(Some(response));
        }

        self.check_runtime_schema().await?;
        if let Some(response) = middleware::run_before(&self.transport_middlewares, req).await? {
            return Ok(Some(response));
        }

        for plugin in &self.plugins {
            let span = AuthSpan::http_hook(
                context.config.experimental.instrumentation.enabled
                    && plugin.instruments_http_request(),
                plugin.name(),
                None,
            );
            if let Some(action) = span
                .run_result(plugin.on_http_request_action(req, context))
                .await?
            {
                match action {
                    HttpRequestAction::Respond(response) => return Ok(Some(response)),
                    HttpRequestAction::ReplaceRequest(replacement) => {
                        *req = replacement.into_dispatch_input();
                        req.extensions()
                            .insert(context.config.advanced.ip_address.clone());
                    }
                }
            }
        }

        Ok(None)
    }

    pub(in crate::runtime) async fn handle_request_inner(
        &self,
        req: &mut AuthRequest,
        inside_router: &mut bool,
        run_after_hooks: &mut bool,
        context: &AuthContext<S>,
    ) -> AuthResult<AuthResponse> {
        if let Some(response) = self.cors.before_request(req).await? {
            return Ok(response);
        }
        if let Some(response) = middleware::run_before(&self.middlewares, req).await? {
            return Ok(response);
        }

        // Internal routing strips the base path ("/api/auth/sign-in/email" becomes
        // "/sign-in/email") before plugin hooks, so `before_request` and
        // `on_request` see the same path.
        let base_path = self.config.base_path.trim_end_matches('/');
        let stripped_path = if !base_path.is_empty() {
            req.path()
                .strip_prefix(base_path)
                .filter(|suffix| suffix.starts_with('/'))
                .unwrap_or_else(|| req.path())
        } else {
            req.path()
        };

        if stripped_path.is_empty() || stripped_path.contains("//") {
            return Ok(AuthResponse::new(404));
        }
        let trailing_slash = stripped_path.ends_with('/');
        let mut internal_req = if stripped_path == req.path() {
            req.clone()
        } else {
            let mut r = req.clone();
            stripped_path.clone_into(&mut r.path);
            r
        };

        if self.config.advanced.skip_trailing_slashes {
            internal_req.path = internal_req.path.trim_end_matches('/').to_owned();
        }

        // The pinned router resolves the endpoint before dispatching hooks.
        // An unknown path or method cannot trigger authentication side effects.
        let routing_path = internal_req.path().trim_end_matches('/');
        let path_segments = segments(routing_path);
        let routes = self.endpoints.http_routes(&self.plugins);
        let mut selected: Option<(EndpointOwner, &AuthRoute, RouteMatch)> = None;
        for (owner, route) in routes.iter() {
            let matches_method = match &route.method {
                HttpMethod::Other(name) => name
                    .bytes()
                    .map(|byte| byte.to_ascii_uppercase())
                    .eq(internal_req.method.as_str().bytes()),
                method => method == internal_req.method(),
            };
            let plugin = owner.plugin(&self.plugins);
            let name = plugin.map_or("core", |plugin| plugin.name());
            if !matches_method || self.openapi.is_server_only(name, route) {
                continue;
            }
            let syntax = plugin.map_or(RouteSyntax::Native, |plugin| plugin.route_syntax());
            let Some(matched) = self
                .route_patterns
                .best(&route.path, syntax, &path_segments)?
            else {
                continue;
            };
            if selected
                .as_ref()
                .is_none_or(|(_, _, best)| matched.order > best.order)
            {
                selected = Some((*owner, route, matched));
            }
        }
        let Some((owner, global_route, matched)) = selected else {
            return Ok(AuthResponse::new(404));
        };
        let plugin = owner.plugin(&self.plugins);
        let endpoint_trailing_slash = global_route.path.ends_with('/');
        if !self.config.advanced.skip_trailing_slashes && trailing_slash != endpoint_trailing_slash
        {
            return Ok(AuthResponse::new(404));
        }
        *inside_router = true;
        let parses_body = plugin.is_none_or(|plugin| plugin.parses_body(global_route));
        if parses_body {
            let allowed_media_types = plugin.map_or_else(
                || vec!["application/json"],
                |plugin| plugin.allowed_media_types(global_route),
            );
            // Hosts can pass a bodyless POST as an empty stream. Without a
            // Content-Type, an empty stream is no body, not a media type error.
            if !allowed_media_types.is_empty()
                && internal_req.body.as_ref().is_some_and(Vec::is_empty)
                && !internal_req.headers.iter().any(|(key, value)| {
                    key.eq_ignore_ascii_case("content-type") && !value.is_empty()
                })
            {
                internal_req.body = None;
            }
            parse_dispatch_body(&internal_req, &allowed_media_types).await?;
        } else {
            internal_req.body = None;
        }
        self.request_protection
            .with_auth_config(Arc::clone(&context.config))
            .check_request_origin(&internal_req)?;

        if let Some(response) = self.run_http_middlewares(&internal_req, context).await? {
            return Ok(response);
        }

        let route = global_route
            .context_path
            .as_deref()
            .unwrap_or(&global_route.path);
        let context_match = if global_route.context_path.is_some() {
            let syntax = plugin.map_or(RouteSyntax::Native, |plugin| plugin.route_syntax());
            self.route_patterns
                .best(route, syntax, &segments(internal_req.path()))?
        } else {
            None
        };
        let params = context_match.unwrap_or(matched).params;
        internal_req
            .extensions()
            .insert(alibi_core::plugin::ResolvedEndpoint {
                path: route.to_owned(),
                params: params.strings(),
            });
        internal_req.extensions().insert(params);

        let owner_name = plugin.map_or("core", |plugin| plugin.name());
        let operation_id = self
            .openapi
            .operation_id_for(owner_name, &global_route.method, route)
            .unwrap_or(&global_route.operation_id);
        let span = Arc::new(AuthSpan::endpoint(
            context.config.experimental.instrumentation.enabled,
            || format!("{} {route}", http_method_name(&global_route.method)),
            route,
            operation_id,
        ));
        if context.config.experimental.instrumentation.enabled {
            req.extensions().insert(HttpEndpointTrace {
                span: Arc::clone(&span),
                operation_id: operation_id.to_owned(),
            });
        }
        span.run(Box::pin(async {
            if let Some(response) = self
                .before_http_endpoint(&mut internal_req, global_route, context, operation_id)
                .await?
            {
                return Ok(response);
            }
            if let Some(frame) = internal_req
                .extensions()
                .get::<super::http_hooks::HttpEndpointFrame>()
            {
                req.extensions().insert((*frame).clone());
            }

            for plugin in &self.plugins {
                if let Some(action) = plugin.before_request(&internal_req, context).await? {
                    match action {
                        BeforeRequestAction::Respond(response) => {
                            return Ok(response);
                        }
                        BeforeRequestAction::InjectSession { session } => {
                            // Completed-response hooks must retain the authenticated
                            // context established by before hooks.
                            req.set_virtual_session(session.clone());
                            internal_req.set_virtual_session(session);
                        }
                        BeforeRequestAction::ReplaceHeaders { headers } => {
                            if let Some(frame) = internal_req
                                .extensions()
                                .get::<super::http_hooks::HttpEndpointFrame>()
                            {
                                let mut frame = (*frame).clone();
                                frame.legacy_headers = Some(headers.clone());
                                internal_req.extensions().insert(frame);
                            }
                            req.headers.clone_from(&headers);
                            internal_req.headers = headers;
                        }
                    }
                }
            }

            // Source accumulates returned context patches until all before hooks finish.
            apply_http_endpoint_input(&mut internal_req)?;
            req.headers.clone_from(&internal_req.headers);
            req.body.clone_from(&internal_req.body);
            req.set_query_pairs(internal_req.query.keys().flat_map(|name| {
                internal_req
                    .query_values(name)
                    .into_iter()
                    .flatten()
                    .map(|value| (name.clone(), value.clone()))
            }));

            // A before-hook response or rejection returns immediately upstream.
            // Only endpoint dispatch reaches the completed-response hook pipeline.
            *run_after_hooks = true;

            let handler_span = AuthSpan::endpoint(
                context.config.experimental.instrumentation.enabled,
                || format!("handler {route}"),
                route,
                operation_id,
            );
            let handler = async {
                if owner == EndpointOwner::Builtin
                    && let Some(response) = self
                        .handle_core_request(global_route, &internal_req, context)
                        .await?
                {
                    return Ok(response);
                }
                if let Some(plugin) = plugin
                    && let Some(response) = plugin
                        .on_http_endpoint(&internal_req, context)
                        .await
                        .map_err(wrap_unhandled_http_error)?
                {
                    return match response {
                        HttpEndpointResponse::Value(response) => Ok(response),
                        HttpEndpointResponse::Response(response) => {
                            if let Some(frame) = internal_req
                                .extensions()
                                .get::<super::http_hooks::HttpEndpointFrame>()
                            {
                                *frame
                                    .returned_response
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(response.clone());
                            }
                            Ok(response)
                        }
                        HttpEndpointResponse::Raw(response) => {
                            *run_after_hooks = false;
                            // A raw endpoint response bypasses the dispatch accumulator.
                            _ = internal_req.take_response_headers();
                            _ = alibi_core::session::cookie_cache::runtime::take_issuance(
                                internal_req.extensions(),
                            );
                            if let Some(frame) = internal_req
                                .extensions()
                                .get::<super::http_hooks::HttpEndpointFrame>()
                            {
                                _ = alibi_core::session::cookie_cache::runtime::take_issuance(
                                    frame.call.extensions(),
                                );
                            }
                            Ok(response)
                        }
                    };
                }
                Err(AuthError::not_found("No handler found for this request"))
            };
            let response = if let Some(frame) = internal_req
                .extensions()
                .get::<super::http_hooks::HttpEndpointFrame>()
            {
                let result = handler_span
                    .run(with_http_endpoint_call_context(
                        frame.call.clone(),
                        Box::pin(handler),
                    ))
                    .await;
                if let Err(error) = &result
                    && alibi_core::endpoint::is_endpoint_api_error(error)
                {
                    *frame
                        .error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(error.error_payload());
                }
                result
            } else {
                // Store/plugin callbacks still have a genuine endpoint when no
                // application hook required an accumulated HTTP frame.
                let call = alibi_core::endpoint::EndpointCall::from_http_request(
                    &internal_req,
                    global_route,
                );
                call.extensions().insert((*context.config).clone());
                handler_span
                    .run(with_http_endpoint_call_context(call, Box::pin(handler)))
                    .await
            };
            if let Err(error) = &response {
                handler_span.record_error(error);
            }
            response
        }))
        .await
    }

    async fn run_http_middlewares(
        &self,
        request: &AuthRequest,
        context: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        let mut matched = Vec::new();
        let path = segments(request.path());
        for plugin in &self.plugins {
            for pattern in plugin.http_middleware_paths() {
                for RouteMatch { order, params } in
                    self.route_patterns
                        .all(pattern, plugin.route_syntax(), &path)?
                {
                    matched.push((order, plugin, pattern, params));
                }
            }
        }
        // The upstream router visits catch-all, parameter and literal edges in that order.
        // Stable ordering retains registration order at the same route.
        matched.sort_by(|left, right| left.0.cmp(&right.0));
        for (_, plugin, pattern, params) in matched {
            let span = AuthSpan::http_middleware(
                context.config.experimental.instrumentation.enabled,
                plugin.name(),
                pattern,
            );
            let result = span
                .run_result(plugin.on_http_middleware_params(pattern, request, &params, context))
                .await
                .map_err(wrap_unhandled_http_error)?;
            if result.is_some() {
                return Ok(result);
            }
        }
        Ok(None)
    }
}

fn wrap_unhandled_http_error(error: AuthError) -> AuthError {
    if alibi_core::endpoint::is_endpoint_api_error(&error)
        || matches!(
            error,
            AuthError::CallbackFailure(_) | AuthError::Encryption(_)
        )
    {
        error
    } else {
        AuthError::CallbackFailure(Box::new(error))
    }
}

/// A callback failure's cause, for hosts that rethrow application errors.
fn unwrap_callback_failure(error: AuthError) -> AuthError {
    match error {
        AuthError::CallbackFailure(cause) => *cause,
        error => error,
    }
}

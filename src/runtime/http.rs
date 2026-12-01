use super::endpoint_hooks::with_http_endpoint_call_context;
use super::http_hooks::apply_http_endpoint_input;
use super::{
    Alibi, Arc, AuthContext, AuthError, AuthRequest, AuthResponse, AuthResult, AuthRoute,
    AuthSchema, BeforeRequestAction, HttpEndpointResponse, HttpMethod, HttpRequestAction,
    Middleware, RequestHookContext, core_paths, middleware, parse_dispatch_body,
    with_request_hook_context_value,
};
use alibi_core::instrumentation::{AuthSpan, http_method_name};
use std::collections::HashMap;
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

        let context = match self.config.resolve_request(&req).await {
            Ok(config) => {
                let mut context = self.context.clone();
                context.config = Arc::new(config);
                context
            }
            Err(error @ AuthError::Config(_)) if self.config.dynamic_base_url.is_some() => {
                // Authority resolution fails outside the API router in the pinned host.
                return Ok(AuthError::CallbackFailure(Box::new(error)).to_auth_response());
            }
            Err(error) => return Ok(error.to_auth_response()),
        };
        // Source resolves request-local configuration before physical HTTP hooks.
        // Replacements change routing, but do not resolve origins/providers again.
        if let Some(response) = self.prepare_http_request(&mut req, &context).await? {
            return middleware::run_after(&self.transport_middlewares, &req, response).await;
        }
        let request_context = RequestHookContext::from_request(&req);
        alibi_core::endpoint::without_endpoint_call_context(with_request_hook_context_value(
            request_context,
            async {
                let mut run_after_hooks = false;
                let mut ordinary_handler_error = false;
                // Keep the public request future bounded while scoped context
                // and route-specific authentication retain their actual state.
                let dispatch =
                    Box::pin(self.handle_request_inner(&mut req, &mut run_after_hooks, &context))
                        .await;
                let trace = req.extensions().get::<HttpEndpointTrace>();
                let mut response = match dispatch {
                    Ok(response) => response,
                    Err(err) => {
                        if let Some(trace) = &trace
                            && !alibi_core::endpoint::is_endpoint_api_error(&err)
                        {
                            trace.span.record_error(&err);
                            trace.span.end();
                        }
                        if context.config.throw_api_errors
                            && !alibi_core::endpoint::is_endpoint_api_error(&err)
                        {
                            return Err(unwrap_callback_failure(err));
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
                let base_path = &self.config.base_path;
                if !base_path.is_empty() && base_path != "/" {
                    hook_request.path = req
                        .path()
                        .strip_prefix(base_path)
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

    pub(in crate::runtime) async fn prepare_http_request(
        &self,
        req: &mut AuthRequest,
        context: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        let base_path = self.config.base_path.trim_end_matches('/');
        let requested_path = req
            .path()
            .strip_prefix(base_path)
            .filter(|suffix| suffix.starts_with('/'))
            .unwrap_or_else(|| req.path());
        let disabled_path = requested_path.trim_end_matches('/');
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
        let base_path = &self.config.base_path;
        let stripped_path = if !base_path.is_empty() && base_path != "/" {
            req.path()
                .strip_prefix(base_path)
                .filter(|suffix| suffix.starts_with('/'))
                .unwrap_or_else(|| req.path())
        } else {
            req.path()
        };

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
        let core_route = matches!(
            (internal_req.method(), internal_req.path()),
            (HttpMethod::Get, core_paths::OK | core_paths::ERROR)
                | (HttpMethod::Post, core_paths::UPDATE_USER)
        );
        let plugin_route = self.plugins.iter().find_map(|plugin| {
            plugin
                .routes()
                .into_iter()
                .find(|route| {
                    route.method == internal_req.method
                        && !self.openapi.is_server_only(plugin.name(), route)
                        && route_path_matches(&route.path, internal_req.path())
                })
                .map(|route| (plugin, route))
        });
        if (!core_route && plugin_route.is_none()) || internal_req.path().contains("//") {
            return Ok(AuthResponse::new(404));
        }
        let parses_body = plugin_route
            .as_ref()
            .is_none_or(|(plugin, route)| plugin.parses_body(route));
        if parses_body {
            let allowed_media_types = plugin_route.as_ref().map_or_else(
                || vec!["application/json"],
                |(plugin, route)| plugin.allowed_media_types(route),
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

        let context_path = plugin_route
            .as_ref()
            .map_or_else(
                || internal_req.path(),
                |(_, route)| route.context_path.as_deref().unwrap_or(&route.path),
            )
            .to_owned();
        let params = context_path
            .split('/')
            .zip(internal_req.path().split('/'))
            .filter_map(|(part, value)| {
                let name = part.strip_prefix(':').or_else(|| {
                    part.strip_prefix('{')
                        .and_then(|name| name.strip_suffix('}'))
                })?;
                Some((name.to_owned(), value.to_owned()))
            })
            .collect();
        internal_req
            .extensions()
            .insert(alibi_core::plugin::ResolvedEndpoint {
                path: context_path,
                params,
            });

        let global_route = plugin_route.as_ref().map_or_else(
            || {
                AuthRoute::new(
                    internal_req.method.clone(),
                    internal_req.path.clone(),
                    match internal_req.path() {
                        core_paths::OK => "ok",
                        core_paths::ERROR => "error",
                        _ => "updateUser",
                    },
                )
            },
            |(_, route)| route.clone(),
        );
        let route = global_route
            .context_path
            .as_deref()
            .unwrap_or(&global_route.path);
        let owner = plugin_route
            .as_ref()
            .map_or("core", |(plugin, _)| plugin.name());
        let operation_id = self
            .openapi
            .operation_id_for(owner, &global_route.method, route)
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
                .before_http_endpoint(&mut internal_req, &global_route, context, operation_id)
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
                if let Some(response) = self.handle_core_request(&internal_req, context).await? {
                    return Ok(response);
                }
                if let Some((plugin, _route)) = plugin_route
                    && let Some(response) = plugin
                        .on_http_endpoint(&internal_req, context)
                        .await
                        .map_err(wrap_unhandled_http_error)?
                {
                    return match response {
                        HttpEndpointResponse::Value(response) => Ok(response),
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
                    &global_route,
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
        for plugin in &self.plugins {
            for pattern in plugin.http_middleware_paths() {
                if let Some((order, params)) = match_http_middleware(pattern, request.path()) {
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
                .run_result(plugin.on_http_middleware(pattern, request, &params, context))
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

fn route_path_matches(pattern: &str, path: &str) -> bool {
    let pattern_parts = pattern.split('/');
    let mut path_parts = path.split('/');
    for part in pattern_parts {
        if part == "*" {
            return true;
        }
        let Some(actual) = path_parts.next() else {
            return false;
        };
        let parameter = part.starts_with(':') || (part.starts_with('{') && part.ends_with('}'));
        if (parameter && actual.is_empty()) || (!parameter && part != actual) {
            return false;
        }
    }
    path_parts.next().is_none()
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum MiddlewareRoutePart {
    CatchAll,
    Parameter,
    Literal,
    OptionalTerminal,
    Terminal,
}

fn match_http_middleware(
    pattern: &str,
    path: &str,
) -> Option<(Vec<MiddlewareRoutePart>, HashMap<String, String>)> {
    use MiddlewareRoutePart::{CatchAll, Literal, OptionalTerminal, Parameter, Terminal};
    fn segments(value: &str) -> impl Iterator<Item = &str> {
        value
            .trim_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
    }
    let mut pattern = segments(pattern).peekable();
    let mut path = segments(path);
    let mut params = HashMap::new();
    let mut order = Vec::new();
    let mut unnamed = 0;
    while let Some(segment) = pattern.next() {
        if segment == "**" || segment.starts_with("**:") {
            if pattern.peek().is_some() {
                return None;
            }
            let remainder = path.collect::<Vec<_>>().join("/");
            let name = segment.strip_prefix("**:");
            if name.is_some() && remainder.is_empty() {
                return None;
            }
            params.insert(name.unwrap_or("_").into(), remainder);
            order.extend([
                CatchAll,
                if name.is_none() {
                    OptionalTerminal
                } else {
                    Terminal
                },
            ]);
            return Some((order, params));
        }
        match (segment, path.next()) {
            ("*", actual) if actual.is_some() || pattern.peek().is_none() => {
                if let Some(actual) = actual {
                    params.insert(unnamed.to_string(), actual.into());
                }
                unnamed += 1;
                order.push(Parameter);
                if pattern.peek().is_none() {
                    order.push(OptionalTerminal);
                    return path.next().is_none().then_some((order, params));
                }
            }
            (segment, Some(actual)) if segment.starts_with(':') => {
                params.insert(segment[1..].into(), actual.into());
                order.push(Parameter);
            }
            (segment, Some(actual)) if segment == actual => order.push(Literal),
            _ => return None,
        }
    }
    if path.next().is_some() {
        return None;
    }
    order.push(Terminal);
    Some((order, params))
}

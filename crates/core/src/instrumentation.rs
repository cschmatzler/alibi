use crate::{AuthError, HttpMethod, endpoint::is_endpoint_api_error};
use opentelemetry::{
    Context, InstrumentationScope, KeyValue, global,
    trace::{FutureExt, Status, TraceContextExt, Tracer},
};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

pub const HTTP_ROUTE: &str = "http.route";
pub const OPERATION_ID: &str = "better_auth.operation_id";
pub const STATUS_CODE: &str = "http.response.status_code";
const HOOK_TYPE: &str = "better_auth.hook.type";
const HOOK_CONTEXT: &str = "better_auth.context";

static SCOPE: LazyLock<InstrumentationScope> = LazyLock::new(|| {
    InstrumentationScope::builder("better-auth")
        .with_version("1.7.29")
        .build()
});

pub struct AuthSpan {
    context: Option<Context>,
    ended: AtomicBool,
}

impl AuthSpan {
    #[must_use]
    pub fn endpoint(
        enabled: bool,
        name: impl FnOnce() -> String,
        route: &str,
        operation: &str,
    ) -> Self {
        if !enabled {
            return Self::from_context(None);
        }
        Self::start(name(), endpoint_attributes(route, operation))
    }

    #[must_use]
    pub fn endpoint_hook(
        enabled: bool,
        phase: &'static str,
        plugin: Option<&str>,
        route: &str,
        operation: &str,
    ) -> Self {
        if !enabled {
            return Self::from_context(None);
        }
        let label = plugin.map_or_else(|| "user".to_owned(), |id| format!("plugin:{id}"));
        let name = format!("hook {phase} {route} {label}");
        let mut attributes = endpoint_attributes(route, operation);
        attributes.extend([
            KeyValue::new(HOOK_TYPE, phase),
            KeyValue::new(HOOK_CONTEXT, label),
        ]);
        Self::start(name, attributes)
    }

    #[must_use]
    pub fn http_hook(enabled: bool, plugin: &str, status: Option<u16>) -> Self {
        if !enabled {
            return Self::from_context(None);
        }
        let phase = if status.is_some() {
            "onResponse"
        } else {
            "onRequest"
        };
        let mut attributes = vec![
            KeyValue::new(HOOK_TYPE, phase),
            KeyValue::new(HOOK_CONTEXT, format!("plugin:{plugin}")),
        ];
        if let Some(status) = status {
            attributes.push(KeyValue::new(STATUS_CODE, i64::from(status)));
        }
        Self::start(format!("{phase} {plugin}"), attributes)
    }

    #[must_use]
    pub fn http_middleware(enabled: bool, plugin: &str, pattern: &str) -> Self {
        if !enabled {
            return Self::from_context(None);
        }
        Self::start(
            format!("middleware {pattern} {plugin}"),
            vec![
                KeyValue::new(HOOK_TYPE, "middleware"),
                KeyValue::new(HTTP_ROUTE, pattern.to_owned()),
                KeyValue::new(HOOK_CONTEXT, format!("plugin:{plugin}")),
            ],
        )
    }

    pub(crate) fn database_operation(
        enabled: bool,
        operation: &'static str,
        collection: &'static str,
    ) -> Self {
        if !enabled {
            return Self::from_context(None);
        }
        Self::start(
            format!("db {operation} {collection}"),
            vec![
                KeyValue::new("db.operation.name", operation),
                KeyValue::new("db.collection.name", collection),
            ],
        )
    }

    pub(crate) fn database_hook(
        enabled: bool,
        phase: &'static str,
        collection: &'static str,
        plugin: Option<&str>,
    ) -> Self {
        if !enabled {
            return Self::from_context(None);
        }
        let source = plugin.map_or_else(|| "user".to_owned(), |id| format!("plugin:{id}"));
        Self::start(
            format!("db {phase} {collection}"),
            vec![
                KeyValue::new(HOOK_TYPE, phase),
                KeyValue::new("db.collection.name", collection),
                KeyValue::new(HOOK_CONTEXT, source),
            ],
        )
    }

    pub async fn run_result<T>(
        &self,
        future: impl Future<Output = crate::AuthResult<T>>,
    ) -> crate::AuthResult<T> {
        let result = self.run(future).await;
        if let Err(error) = &result {
            self.record_error(error);
        }
        result
    }

    fn start(name: String, attributes: Vec<KeyValue>) -> Self {
        let parent = Context::current();
        let tracer = global::tracer_with_scope(SCOPE.clone());
        let span = tracer
            .span_builder(name)
            .with_attributes(attributes)
            .start_with_context(&tracer, &parent);
        Self::from_context(Some(parent.with_span(span)))
    }

    fn from_context(context: Option<Context>) -> Self {
        Self {
            context,
            ended: AtomicBool::new(false),
        }
    }

    pub async fn run<T>(&self, future: impl Future<Output = T>) -> T {
        match &self.context {
            Some(context) => future.with_context(context.clone()).await,
            None => future.await,
        }
    }

    pub fn record_error(&self, error: &AuthError) {
        let Some(context) = &self.context else {
            return;
        };
        let span = context.span();
        if !span.is_recording() {
            return;
        }
        let status = error.status_code();
        let is_api_error = is_endpoint_api_error(error);
        if is_api_error && (300..400).contains(&status) {
            span.set_attribute(KeyValue::new(STATUS_CODE, i64::from(status)));
            span.set_status(Status::Ok);
            return;
        }
        let mut cause = error;
        while let AuthError::CallbackFailure(inner) = cause {
            cause = inner;
        }
        let message = if is_api_error || status < 500 {
            error.error_payload().2
        } else if let AuthError::Internal(message) = cause {
            message.clone()
        } else {
            "Internal server error".to_owned()
        };
        span.add_event(
            "exception",
            vec![
                KeyValue::new(
                    "exception.type",
                    if is_api_error { "APIError" } else { "Error" },
                ),
                KeyValue::new("exception.message", message.clone()),
            ],
        );
        span.set_status(Status::error(message));
    }
}

fn endpoint_attributes(route: &str, operation: &str) -> Vec<KeyValue> {
    vec![
        KeyValue::new(HTTP_ROUTE, route.to_owned()),
        KeyValue::new(OPERATION_ID, operation.to_owned()),
    ]
}

impl AuthSpan {
    pub fn end(&self) {
        if let Some(context) = &self.context
            && !self.ended.swap(true, Ordering::Relaxed)
        {
            context.span().end();
        }
    }
}

impl Drop for AuthSpan {
    fn drop(&mut self) {
        self.end();
    }
}

#[must_use]
pub const fn http_method_name(method: &HttpMethod) -> &'static str {
    match method {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Delete => "DELETE",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Options => "OPTIONS",
        HttpMethod::Head => "HEAD",
    }
}

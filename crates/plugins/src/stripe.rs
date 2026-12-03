//! Stripe webhook admission and subscription endpoints.
mod billing;
mod client;
mod customer;
mod customer_hooks;
mod lifecycle;
pub(crate) mod organization;
mod params;
mod subscriptions;
mod success;
mod upgrade;
mod webhook_subscriptions;

use alibi_core::endpoint::{
    EndpointCall, EndpointDefinition, EndpointInput, EndpointResponse, ServerEndpoint,
};
pub use alibi_core::store::StripeCustomerReference;
use alibi_core::utils::javascript::trim;
use alibi_core::utils::json::{JsValue, parse_value};
use alibi_core::{
    AuthContext, AuthError, AuthPlugin, AuthRequest, AuthResponse, AuthResult, AuthRoute,
    AuthSchema, HttpMethod, PluginOpenApiMetadata,
};
pub use billing::StripePortal;
use chrono::Utc;
pub use client::{StripeApi, StripeApiError, StripeHttpClient, StripeRequestOptions};
pub use customer_hooks::{StripeOrganizationCustomerHooks, StripeUserCustomerHooks};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::json;
use sha2::Sha256;
use std::fmt::Write as _;
use std::sync::Arc;
pub use subscriptions::{
    StripePlan, StripePlanSource, StripeReferenceAuthorizer, StripeSubscription,
    StripeSubscriptionLookup, StripeSubscriptionStore, StripeSubscriptions,
};
use subtle::ConstantTimeEq as _;
pub use upgrade::{StripeCheckoutOptions, StripeCheckoutParameters};
pub use webhook_subscriptions::{
    StripeSubscriptionEvent, StripeSubscriptionEventHandler, StripeSubscriptionEventKind,
};

const WEBHOOK_PATH: &str = "/stripe/webhook";
const WEBHOOK: &str = "stripeWebhook";
const TIMESTAMP_TOLERANCE: i64 = 300;

struct SubscriptionRoute {
    path: &'static str,
    name: &'static str,
    operation: &'static str,
    method: HttpMethod,
    needs_client: bool,
}

const SUBSCRIPTION_ROUTES: &[SubscriptionRoute] = &[
    SubscriptionRoute {
        path: upgrade::PATH,
        name: upgrade::OPERATION,
        operation: upgrade::OPERATION,
        method: HttpMethod::Post,
        needs_client: true,
    },
    SubscriptionRoute {
        path: subscriptions::LIST_PATH,
        name: subscriptions::LIST,
        operation: subscriptions::LIST,
        method: HttpMethod::Get,
        needs_client: false,
    },
    SubscriptionRoute {
        path: billing::PATH,
        name: billing::OPERATION,
        operation: billing::OPERATION,
        method: HttpMethod::Post,
        needs_client: true,
    },
    SubscriptionRoute {
        path: lifecycle::CANCEL_PATH,
        name: lifecycle::CANCEL,
        operation: lifecycle::CANCEL,
        method: HttpMethod::Post,
        needs_client: true,
    },
    SubscriptionRoute {
        path: lifecycle::RESTORE_PATH,
        name: lifecycle::RESTORE,
        operation: lifecycle::RESTORE,
        method: HttpMethod::Post,
        needs_client: true,
    },
    SubscriptionRoute {
        path: success::PATH,
        name: success::NAME,
        operation: success::OPERATION,
        method: HttpMethod::Get,
        needs_client: true,
    },
];

/// Observe the event after verifying the Stripe signature and decoding its body.
#[async_trait::async_trait]
pub trait StripeEventHandler: Send + Sync {
    async fn on_event(&self, event: &JsValue) -> AuthResult<()>;
}

pub struct StripePlugin {
    webhook_secret: String,
    on_event: Option<Arc<dyn StripeEventHandler>>,
    subscriptions: Option<StripeSubscriptions>,
    organization_billing: Option<bool>,
    api: Option<Arc<dyn StripeApi>>,
    create_customer_on_signup: bool,
    user_customer_hooks: Option<Arc<dyn StripeUserCustomerHooks>>,
}

impl StripePlugin {
    #[must_use]
    pub fn new(webhook_secret: impl Into<String>) -> Self {
        Self {
            webhook_secret: webhook_secret.into(),
            on_event: None,
            subscriptions: None,
            organization_billing: None,
            api: None,
            create_customer_on_signup: false,
            user_customer_hooks: None,
        }
    }

    #[must_use]
    pub fn on_event(mut self, handler: impl StripeEventHandler + 'static) -> Self {
        self.on_event = Some(Arc::new(handler));
        self
    }

    /// Handle a Stripe webhook through the server API with its original request.
    #[must_use]
    pub const fn webhook_endpoint() -> ServerEndpoint<JsValue> {
        ServerEndpoint::new("stripe", WEBHOOK)
    }

    /// Enable subscription routes using the application's subscription store.
    #[must_use]
    pub fn subscriptions(mut self, mut subscriptions: StripeSubscriptions) -> Self {
        if let Some(enabled) = self.organization_billing {
            subscriptions.organizations = enabled;
        }
        self.subscriptions = Some(subscriptions);
        self
    }

    /// Enable organization customer hooks with or without subscription endpoints.
    #[must_use]
    pub fn organizations(mut self, enabled: bool) -> Self {
        self.organization_billing = Some(enabled);
        if let Some(subscriptions) = &mut self.subscriptions {
            subscriptions.organizations = enabled;
        }
        self
    }

    fn organizations_enabled(&self) -> bool {
        self.organization_billing.unwrap_or_else(|| {
            self.subscriptions
                .as_ref()
                .is_some_and(|options| options.organizations)
        })
    }

    /// Enable subscription operations that call Stripe's API.
    #[must_use]
    pub fn api(mut self, api: impl StripeApi + 'static) -> Self {
        self.api = Some(Arc::new(api));
        self
    }

    #[must_use]
    pub const fn create_customer_on_signup(mut self, enabled: bool) -> Self {
        self.create_customer_on_signup = enabled;
        self
    }

    #[must_use]
    pub fn user_customer_hooks(mut self, hooks: impl StripeUserCustomerHooks + 'static) -> Self {
        self.user_customer_hooks = Some(Arc::new(hooks));
        self
    }

    fn subscription_routes(&self) -> impl Iterator<Item = &SubscriptionRoute> {
        SUBSCRIPTION_ROUTES.iter().filter(|route| {
            self.subscriptions.is_some() && (!route.needs_client || self.api.is_some())
        })
    }

    async fn webhook<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let Some((request, body)) = call
            .request()
            .and_then(|request| request.body.as_deref().map(|body| (request, body)))
        else {
            return Err(stripe_error(
                400,
                "INVALID_REQUEST_BODY",
                "Invalid request body",
            ));
        };
        let signature = request
            .header("stripe-signature")
            .filter(|signature| !signature.is_empty())
            .ok_or_else(|| {
                stripe_error(
                    400,
                    "STRIPE_SIGNATURE_NOT_FOUND",
                    "Stripe signature not found",
                )
            })?;
        if self.webhook_secret.is_empty() {
            return Err(stripe_error(
                500,
                "STRIPE_WEBHOOK_SECRET_NOT_FOUND",
                "Stripe webhook secret not found",
            ));
        }
        let body = String::from_utf8_lossy(body);
        let payload = body.strip_prefix('\u{feff}').unwrap_or(&body);
        let event = verify_signature(
            signature,
            payload,
            &self.webhook_secret,
            Utc::now().timestamp(),
        )
        .then(|| parse_value(payload).ok())
        .flatten()
        .filter(|event| {
            event.is_truthy()
                && event.get("object").and_then(JsValue::as_str) != Some("v2.core.event")
        })
        .ok_or_else(|| {
            stripe_error(
                400,
                "FAILED_TO_CONSTRUCT_STRIPE_EVENT",
                "Failed to construct Stripe event",
            )
        })?;
        if let (Some(subscriptions), Some(api)) = (&self.subscriptions, self.api.as_deref())
            && let Err(error) = subscriptions
                .subscription_event(api, &event, call, ctx)
                .await
        {
            tracing::error!(%error, "Stripe subscription webhook failed");
        }
        if let Some(handler) = &self.on_event {
            handler.on_event(&event).await.map_err(|error| {
                tracing::error!(%error, "Stripe webhook callback failed");
                stripe_error(400, "STRIPE_WEBHOOK_ERROR", "Stripe webhook error")
            })?;
        }
        EndpointResponse::json(&json!({"success": true}))
    }
}

fn stripe_error(status: u16, code: &'static str, message: &'static str) -> AuthError {
    AuthError::Upstream {
        status,
        code,
        message,
    }
}

fn signature_timestamp(value: &str) -> Option<i64> {
    let value = trim(value);
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    let digit_count = digits.bytes().take_while(u8::is_ascii_digit).count();
    if digit_count == 0 {
        return None;
    }
    let end = value.len() - digits.len() + digit_count;
    value.get(..end)?.parse().ok()
}

fn verify_signature(header: &str, payload: &str, secret: &str, now: i64) -> bool {
    if payload.is_empty()
        || secret
            .bytes()
            .all(|value| matches!(value, b' ' | b'\t'..=b'\r'))
    {
        return false;
    }
    let entries = || {
        header.split(',').filter_map(|part| {
            let mut fields = part.split('=');
            Some((fields.next()?, fields.next()?))
        })
    };
    let Some(timestamp) = entries()
        .filter(|(field, _)| *field == "t")
        .last()
        .and_then(|(_, value)| signature_timestamp(value))
        .filter(|timestamp| *timestamp != -1)
    else {
        return false;
    };
    if now.saturating_sub(timestamp) > TIMESTAMP_TOLERANCE {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(payload.as_bytes());
    let mut expected = String::with_capacity(64);
    for byte in mac.finalize().into_bytes() {
        _ = write!(expected, "{byte:02x}");
    }
    entries()
        .filter(|(field, _)| *field == "v1")
        .fold(false, |matched, (_, value)| {
            matched | bool::from(expected.as_bytes().ct_eq(value.as_bytes()))
        })
}

#[async_trait::async_trait]
impl<S: AuthSchema> AuthPlugin<S> for StripePlugin {
    fn name(&self) -> &'static str {
        "stripe"
    }

    async fn on_init(&self, ctx: &mut alibi_core::AuthInitContext<S>) -> AuthResult<()> {
        let organizations = self.organizations_enabled();
        if !organizations && let Some(subscriptions) = &self.subscriptions {
            subscriptions.validate_seat_pricing().await;
        }
        if let Some(api) = &self.api {
            if organizations && !ctx.has_plugin("organization") {
                tracing::error!("Organization plugin not found");
                return Ok(());
            }
            ctx.register_adapter_after_hook(Arc::new(customer_hooks::UserCustomerSync {
                api: Arc::clone(api),
                create_on_signup: self.create_customer_on_signup,
                hooks: self.user_customer_hooks.clone(),
            }));
            if organizations {
                ctx.extensions.insert(organization::OrganizationBilling {
                    subscriptions: self.subscriptions.clone(),
                    api: Arc::clone(api),
                });
            }
        }
        Ok(())
    }

    fn routes(&self) -> Vec<AuthRoute> {
        [AuthRoute::post(WEBHOOK_PATH, "handleStripeWebhook")]
            .into_iter()
            .chain(
                self.subscription_routes()
                    .map(|route| AuthRoute::new(route.method.clone(), route.path, route.operation)),
            )
            .collect()
    }

    fn parses_body(&self, route: &AuthRoute) -> bool {
        route.path != WEBHOOK_PATH
    }

    fn static_openapi_metadata(&self) -> PluginOpenApiMetadata {
        let mut metadata =
            crate::metadata::plugin_metadata("stripe", &<Self as AuthPlugin<S>>::routes(self));
        metadata.models.retain(|model| match model.name.as_str() {
            "Subscription" => self.subscriptions.is_some(),
            "Organization" => self.organizations_enabled(),
            _ => true,
        });
        metadata
    }

    fn user_fields(&self) -> alibi_core::field_policy::FieldConfigs {
        [(
            "stripeCustomerId".to_owned(),
            alibi_core::field_policy::FieldConfig::new(json!({"type": "string"})).read_only(),
        )]
        .into_iter()
        .collect()
    }

    fn server_endpoints(&self) -> Vec<EndpointDefinition> {
        [crate::endpoint::definition(
            WEBHOOK,
            "handleStripeWebhook",
            Some(WEBHOOK_PATH),
            HttpMethod::Post,
        )]
        .into_iter()
        .chain(self.subscription_routes().map(|route| {
            crate::endpoint::definition(
                route.name,
                route.operation,
                Some(route.path),
                route.method.clone(),
            )
        }))
        .collect()
    }

    fn validate_endpoint(
        &self,
        call: &EndpointCall,
        _ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointInput> {
        use crate::endpoint::validate_fields;
        let mut input = EndpointInput {
            body: call.body().cloned(),
            query: call.query().cloned(),
        };
        let body_fields = match call.operation_id() {
            upgrade::OPERATION => Some(upgrade::BODY),
            billing::OPERATION => Some(billing::BODY),
            lifecycle::CANCEL => Some(lifecycle::CANCEL_BODY),
            lifecycle::RESTORE => Some(lifecycle::RESTORE_BODY),
            _ => None,
        };
        if let Some(fields) = body_fields {
            input.body = Some(validate_fields(call.body(), "body", fields)?);
        }
        match call.operation_id() {
            subscriptions::LIST => input.query = subscriptions::list_query(call.query())?,
            success::OPERATION => {
                input.query = call
                    .query()
                    .map(|query| validate_fields(Some(query), "query", success::QUERY))
                    .transpose()?
            }
            _ => {}
        }
        Ok(input)
    }

    async fn on_endpoint(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        if call.operation_id() == "handleStripeWebhook" {
            return self.webhook(call, ctx).await;
        }
        let Some(subscriptions) = &self.subscriptions else {
            return Err(AuthError::not_implemented(
                "Stripe subscriptions are disabled",
            ));
        };
        if call.operation_id() == subscriptions::LIST {
            return subscriptions.list(call, ctx).await;
        }
        let Some(api) = self.api.as_deref() else {
            return Err(AuthError::not_implemented(
                "Stripe API client is unavailable",
            ));
        };
        match call.operation_id() {
            upgrade::OPERATION => subscriptions.upgrade(api, call, ctx).await,
            billing::OPERATION => subscriptions.billing_portal(api, call, ctx).await,
            lifecycle::CANCEL => subscriptions.cancel(api, call, ctx).await,
            lifecycle::RESTORE => subscriptions.restore(api, call, ctx).await,
            success::OPERATION => subscriptions.success(api, call, ctx).await,
            _ => Err(AuthError::not_implemented("Stripe endpoint is unavailable")),
        }
    }

    async fn on_request(
        &self,
        request: &AuthRequest,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        if let Some(route) = self
            .subscription_routes()
            .find(|route| request.path() == route.path && request.method() == &route.method)
        {
            let call = alibi_core::endpoint::current_endpoint_call_context().unwrap_or_else(|| {
                EndpointCall::from_http_request(
                    request,
                    &AuthRoute::new(route.method.clone(), route.path, route.operation),
                )
            });
            let input = self.validate_endpoint(&call, ctx)?;
            let call = call.handler_context(input.body, input.query);
            return Ok(Some(self.on_endpoint(&call, ctx).await?.to_response()?));
        }
        if request.path() != WEBHOOK_PATH || *request.method() != HttpMethod::Post {
            return Ok(None);
        }
        let call = alibi_core::endpoint::current_endpoint_call_context().unwrap_or_else(|| {
            EndpointCall::from_http_request(
                request,
                &AuthRoute::post(WEBHOOK_PATH, "handleStripeWebhook"),
            )
        });
        Ok(Some(self.webhook(&call, ctx).await?.to_response()?))
    }
}

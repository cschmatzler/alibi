use super::customer_hooks::StripeOrganizationCustomerHooks;
use super::stripe_error;
use super::upgrade::StripeCheckoutParameters;
use super::webhook_subscriptions::StripeSubscriptionEventHandler;
use crate::authentication_helpers::{JsonField, JsonFieldKind};
use alibi_core::endpoint::{EndpointCall, EndpointResponse, ServerEndpoint};
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthContext, AuthResult, AuthSchema, AuthSession, SessionView, UserView};
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;

pub(super) const LIST_PATH: &str = "/subscription/list";
pub(super) const LIST: &str = "listActiveSubscriptions";

pub(super) const CUSTOMER_TYPE: JsonField = JsonField {
    name: "customerType",
    kind: JsonFieldKind::OneOf(&["user", "organization"]),
    required: false,
};
const REFERENCE_FIELDS: &[JsonField] = &[JsonField::string("referenceId", false), CUSTOMER_TYPE];

pub use alibi_core::store::{
    StripeSubscription, StripeSubscriptionLookup, StripeSubscriptionStore,
};

/// Pricing and limit metadata associated with a subscription plan.
#[derive(Clone, Debug, Default)]
pub struct StripePlan {
    pub name: String,
    pub price_id: Option<String>,
    pub annual_discount_price_id: Option<String>,
    pub limits: Option<Value>,
    pub lookup_key: Option<String>,
    pub annual_discount_lookup_key: Option<String>,
    pub seat_price_id: Option<String>,
    /// Extra Stripe Checkout line items, including inline price data.
    pub line_items: Vec<Value>,
    pub free_trial_days: Option<u32>,
    pub proration_behavior: Option<String>,
}

impl StripePlan {
    pub(super) fn seat_price(&self) -> Option<&str> {
        self.seat_price_id.as_deref().filter(|id| !id.is_empty())
    }
}

pub(super) fn subscription_items(subscription: &Value) -> &[Value] {
    subscription["items"]["data"]
        .as_array()
        .map_or(&[], Vec::as_slice)
}

pub(super) fn resolve_plan_item<'item, 'plan>(
    items: &'item [Value],
    plans: &'plan [StripePlan],
) -> Option<(&'item Value, Option<&'plan StripePlan>)> {
    items
        .iter()
        .find_map(|item| {
            let price = &item["price"];
            let id = price["id"].as_str();
            let lookup = price["lookup_key"].as_str().filter(|key| !key.is_empty());
            plans
                .iter()
                .find(|plan| {
                    id.is_some_and(|id| {
                        plan.price_id.as_deref() == Some(id)
                            || plan.annual_discount_price_id.as_deref() == Some(id)
                    }) || lookup.is_some_and(|key| {
                        plan.lookup_key.as_deref() == Some(key)
                            || plan.annual_discount_lookup_key.as_deref() == Some(key)
                    })
                })
                .map(|plan| (item, Some(plan)))
        })
        .or(match items {
            [only] => Some((only, None)),
            _ => None,
        })
}

pub(super) fn subscription_quantity(items: &[Value], item: &Value, plan: &StripePlan) -> Value {
    let seat_item = plan
        .seat_price()
        .and_then(|id| items.iter().find(|item| item["price"]["id"] == id));
    seat_item
        .unwrap_or(item)
        .get("quantity")
        .filter(|value| !value.is_null())
        .cloned()
        .unwrap_or_else(|| Value::from(1))
}

/// Load the configured plans. Implement this for plans provided dynamically.
#[async_trait::async_trait]
pub trait StripePlanSource: Send + Sync {
    async fn plans(&self) -> AuthResult<Vec<StripePlan>>;
}

#[async_trait::async_trait]
impl StripePlanSource for Vec<StripePlan> {
    async fn plans(&self) -> AuthResult<Vec<StripePlan>> {
        Ok(self.clone())
    }
}

/// Authorize use of an organization or another user's reference ID.
#[async_trait::async_trait]
pub trait StripeReferenceAuthorizer: Send + Sync {
    async fn authorize(
        &self,
        user: &UserView,
        session: &SessionView,
        reference_id: &str,
        action: &str,
        call: &EndpointCall,
    ) -> AuthResult<bool>;
}

#[derive(Clone)]
pub struct StripeSubscriptions {
    store: Option<Arc<dyn StripeSubscriptionStore>>,
    plans: Arc<dyn StripePlanSource>,
    authorize_reference: Option<Arc<dyn StripeReferenceAuthorizer>>,
    pub(super) organizations: bool,
    pub(super) require_email_verification: bool,
    pub(super) checkout_parameters: Option<Arc<dyn StripeCheckoutParameters>>,
    pub(super) subscription_events: Option<Arc<dyn StripeSubscriptionEventHandler>>,
    pub(super) organization_customer_hooks: Option<Arc<dyn StripeOrganizationCustomerHooks>>,
}

pub(super) struct StripeReference {
    pub id: String,
    pub organization: bool,
    pub user: UserView,
    pub session: SessionView,
}

impl StripeReference {
    pub(super) fn customer_reference_id(&self) -> &str {
        if self.organization {
            &self.id
        } else {
            &self.user.id
        }
    }
}

impl StripeSubscriptions {
    #[must_use]
    pub fn new(
        store: impl StripeSubscriptionStore + 'static,
        plans: impl StripePlanSource + 'static,
    ) -> Self {
        let mut subscriptions = Self::using_auth_store(plans);
        subscriptions.store = Some(Arc::new(store));
        subscriptions
    }

    /// Persist Stripe subscriptions through the configured auth database.
    #[must_use]
    pub fn using_auth_store(plans: impl StripePlanSource + 'static) -> Self {
        Self {
            store: None,
            plans: Arc::new(plans),
            authorize_reference: None,
            organizations: false,
            require_email_verification: false,
            checkout_parameters: None,
            subscription_events: None,
            organization_customer_hooks: None,
        }
    }

    #[must_use]
    pub fn authorize_reference(
        mut self,
        authorizer: impl StripeReferenceAuthorizer + 'static,
    ) -> Self {
        self.authorize_reference = Some(Arc::new(authorizer));
        self
    }

    #[must_use]
    pub const fn organizations(mut self, enabled: bool) -> Self {
        self.organizations = enabled;
        self
    }

    #[must_use]
    pub const fn require_email_verification(mut self, required: bool) -> Self {
        self.require_email_verification = required;
        self
    }

    #[must_use]
    pub fn checkout_parameters(
        mut self,
        parameters: impl StripeCheckoutParameters + 'static,
    ) -> Self {
        self.checkout_parameters = Some(Arc::new(parameters));
        self
    }

    #[must_use]
    pub fn subscription_events(
        mut self,
        handler: impl StripeSubscriptionEventHandler + 'static,
    ) -> Self {
        self.subscription_events = Some(Arc::new(handler));
        self
    }

    #[must_use]
    pub fn organization_customer_hooks(
        mut self,
        hooks: impl StripeOrganizationCustomerHooks + 'static,
    ) -> Self {
        self.organization_customer_hooks = Some(Arc::new(hooks));
        self
    }

    pub(super) async fn plans(&self) -> AuthResult<Vec<StripePlan>> {
        self.plans.plans().await
    }

    pub(super) async fn plans_for_items(&self, items: &[Value]) -> AuthResult<Vec<StripePlan>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        self.plans().await
    }

    pub(super) async fn validate_seat_pricing(&self) {
        let plans = Arc::clone(&self.plans);
        let check = async move {
            match plans.plans().await {
                Ok(plans) if plans.iter().any(|plan| plan.seat_price().is_some()) => {
                    tracing::error!(
                        "seatPriceId is configured on a plan but stripe organization option is not enabled. Seat-based billing requires `organization: {{ enabled: true }}` in stripe plugin options."
                    );
                }
                Ok(_) => {}
                Err(alibi_core::AuthError::Internal(message)) => {
                    tracing::error!(
                        "Failed to resolve plans for seat pricing validation: {message}"
                    );
                }
                Err(error) => {
                    tracing::error!("Failed to resolve plans for seat pricing validation: {error}");
                }
            }
            Ok(())
        };
        if let Err(error) = alibi_core::background_tasks::start_background_task_for(
            "Stripe seat pricing validation",
            check,
        )
        .await
        {
            tracing::error!("Failed to resolve plans for seat pricing validation: {error}");
        }
    }

    pub(super) fn store<'a, S: AuthSchema>(
        &'a self,
        ctx: &'a AuthContext<S>,
    ) -> AuthResult<&'a dyn StripeSubscriptionStore> {
        self.store
            .as_deref()
            .or_else(|| ctx.database.stripe_subscriptions())
            .ok_or_else(|| {
                alibi_core::AuthError::config("The auth database has no Stripe subscription store")
            })
    }

    pub(super) async fn reference<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
        input: Option<&JsValue>,
        action: &str,
    ) -> AuthResult<StripeReference> {
        let (user, session) = crate::helpers::ordinary_session(call, ctx).await?;
        let user = match user {
            alibi_core::AuthenticatedUser::Stored(user) => ctx.user_view(&user)?,
            alibi_core::AuthenticatedUser::Cached(user) => *user,
        };
        call.record_authenticated_session(user.clone(), session.clone());
        let explicit_reference = input
            .and_then(|query| query.get("referenceId"))
            .and_then(alibi_core::utils::json::JsValue::as_str)
            .filter(|reference| !reference.is_empty());
        let organization = input
            .and_then(|query| query.get("customerType"))
            .and_then(alibi_core::utils::json::JsValue::as_str)
            == Some("organization");
        let reference_id = if organization {
            if !self.organizations {
                return Err(stripe_error(
                    400,
                    "ORGANIZATION_SUBSCRIPTION_NOT_ENABLED",
                    "Organization subscription is not enabled",
                ));
            }
            if self.authorize_reference.is_none() {
                return Err(stripe_error(
                    400,
                    "AUTHORIZE_REFERENCE_REQUIRED",
                    "Organization subscriptions require authorizeReference callback to be configured",
                ));
            }
            explicit_reference
                .or_else(|| session.active_organization_id().filter(|id| !id.is_empty()))
                .ok_or_else(|| stripe_error(
                    400,
                    "ORGANIZATION_REFERENCE_ID_REQUIRED",
                    "Reference ID is required. Provide referenceId or set activeOrganizationId in session",
                ))?
        } else {
            explicit_reference.unwrap_or(&user.id)
        };
        if organization || reference_id != user.id {
            let authorizer = self.authorize_reference.as_ref().ok_or_else(|| {
                stripe_error(
                    400,
                    "REFERENCE_ID_NOT_ALLOWED",
                    "Reference id is not allowed",
                )
            })?;
            if !authorizer
                .authorize(&user, &session, reference_id, action, call)
                .await?
            {
                return Err(stripe_error(401, "UNAUTHORIZED", "Unauthorized access"));
            }
        }

        Ok(StripeReference {
            id: reference_id.to_owned(),
            organization,
            user,
            session,
        })
    }

    pub(super) async fn list<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let reference = self
            .reference(call, ctx, call.query(), "list-subscription")
            .await?;
        let limit = ctx.config.advanced.database.find_many_limit();
        let subscriptions = self
            .store(ctx)?
            .list_active_subscriptions_page(&reference.id, limit)
            .await?;
        if subscriptions.is_empty() {
            return EndpointResponse::json(&Vec::<StripeSubscription>::new());
        }
        let max_results = match limit {
            alibi_core::config::FindManyLimit::Integer(value) => value,
            alibi_core::config::FindManyLimit::Number(_) => subscriptions.len(),
        };
        let plans = self.plans().await?;
        let output = subscriptions
            .into_iter()
            .filter(|record| record.belongs_to(&reference.id) && record.active())
            .take(max_results)
            .map(|mut subscription| {
                subscription.fields.retain(|key, _| {
                    !matches!(
                        key.as_str(),
                        "id" | "referenceId" | "plan" | "status" | "limits" | "priceId"
                    )
                });
                if let Some(plan) = plans
                    .iter()
                    .find(|plan| plan.name.to_lowercase() == subscription.plan.to_lowercase())
                {
                    let price_id = if subscription
                        .fields
                        .get("billingInterval")
                        .and_then(Value::as_str)
                        == Some("year")
                    {
                        plan.annual_discount_price_id
                            .as_ref()
                            .or(plan.price_id.as_ref())
                    } else {
                        plan.price_id.as_ref()
                    };
                    if let Some(price_id) = price_id {
                        _ = subscription
                            .fields
                            .insert("priceId".into(), Value::String(price_id.clone()));
                    }
                    if let Some(limits) = &plan.limits {
                        _ = subscription.fields.insert("limits".into(), limits.clone());
                    }
                }
                subscription
            })
            .collect::<Vec<_>>();
        EndpointResponse::json(&output)
    }
}

impl super::StripePlugin {
    /// List active and trialing subscriptions through the logical server API.
    ///
    /// # Errors
    /// Returns an error if the query cannot be serialized.
    pub fn list_active_subscriptions_endpoint(
        query: &impl Serialize,
    ) -> AuthResult<ServerEndpoint<Vec<StripeSubscription>>> {
        ServerEndpoint::new("stripe", LIST).with_query(query)
    }
}

pub(super) fn list_query(
    query: Option<&alibi_core::utils::json::JsValue>,
) -> AuthResult<Option<alibi_core::utils::json::JsValue>> {
    query
        .map(|query| crate::endpoint::validate_fields(Some(query), "query", REFERENCE_FIELDS))
        .transpose()
}

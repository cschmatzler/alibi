use super::billing::{StripePortal, absolute_url, check_callback_url};
use super::client::{StripeApi, StripeApiError, StripeRequestOptions};
use super::customer::{billing_customer, protected_metadata};
use super::lifecycle::{active, stripe_bad_request};
use super::params::{post_with_options, price};
use super::stripe_error;
use super::subscriptions::{
    CUSTOMER_TYPE, StripePlan, StripeReference, StripeSubscription, StripeSubscriptionLookup,
    StripeSubscriptions,
};
use super::success::matches_price;
use crate::authentication_helpers::{JsonField, JsonFieldKind};
use alibi_core::endpoint::{EndpointCall, EndpointResponse, ServerEndpoint};
use alibi_core::utils::javascript::encode_uri_component;
use alibi_core::{
    AuthContext, AuthError, AuthResult, AuthSchema, HttpMethod, SessionView, UserView,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value, json};

#[path = "upgrade_items.rs"]
mod items;

pub(super) const PATH: &str = "/subscription/upgrade";
pub(super) const OPERATION: &str = "upgradeSubscription";
pub(super) const BODY: &[JsonField] = &[
    JsonField::string("plan", true),
    field("annual", JsonFieldKind::Boolean),
    JsonField::string("referenceId", false),
    JsonField::string("subscriptionId", false),
    CUSTOMER_TYPE,
    field("metadata", JsonFieldKind::Record),
    field("seats", JsonFieldKind::Number),
    field("locale", JsonFieldKind::CustomString),
    JsonField::string("successUrl", false),
    JsonField::string("cancelUrl", false),
    JsonField::string("returnUrl", false),
    field("scheduleAtPeriodEnd", JsonFieldKind::Boolean),
    field("disableRedirect", JsonFieldKind::Boolean),
];

const fn field(name: &'static str, kind: JsonFieldKind) -> JsonField {
    JsonField {
        name,
        kind,
        required: false,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    plan: String,
    #[serde(default)]
    annual: bool,
    subscription_id: Option<String>,
    metadata: Option<Map<String, Value>>,
    seats: Option<Number>,
    locale: Option<String>,
    success_url: Option<String>,
    cancel_url: Option<String>,
    return_url: Option<String>,
    #[serde(default)]
    schedule_at_period_end: bool,
    #[serde(default)]
    disable_redirect: bool,
}

impl Request {
    fn seats(&self) -> Value {
        self.seats
            .as_ref()
            .filter(|number| number.as_f64() != Some(0.0))
            .map_or_else(|| json!(1), |number| Value::Number(number.clone()))
    }

    fn return_url(&self) -> &str {
        self.return_url
            .as_deref()
            .filter(|value| !value.is_empty())
            .unwrap_or("/")
    }
}

/// Checkout parameters and Stripe request options supplied by an application.
#[derive(Clone, Debug, Default)]
pub struct StripeCheckoutOptions {
    pub params: Map<String, Value>,
    pub request_options: StripeRequestOptions,
}

#[async_trait::async_trait]
pub trait StripeCheckoutParameters: Send + Sync {
    async fn parameters(
        &self,
        user: &UserView,
        session: &SessionView,
        plan: &StripePlan,
        subscription: &StripeSubscription,
        call: &EndpointCall,
    ) -> AuthResult<StripeCheckoutOptions>;
}

struct Selection {
    plan: StripePlan,
    customer: String,
    price_id: String,
    metered: bool,
    member_count: Option<i64>,
}

impl Selection {
    fn seats(&self, body: &Request) -> Value {
        self.member_count
            .map_or_else(|| body.seats(), |count| json!(count))
    }

    fn base_quantity(&self, body: &Request) -> Option<Value> {
        (!self.metered).then(|| {
            if self.member_count.is_some() {
                json!(1)
            } else {
                body.seats()
            }
        })
    }
}

impl StripeSubscriptions {
    pub(super) async fn upgrade<S: AuthSchema>(
        &self,
        client: &dyn StripeApi,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let reference = self
            .reference(call, ctx, call.body(), "upgrade-subscription")
            .await?;
        let body: Request = call.body_as()?;
        for target in [&body.success_url, &body.cancel_url, &body.return_url]
            .into_iter()
            .flatten()
        {
            check_callback_url(call, ctx, target)?;
        }
        if self.require_email_verification && !reference.user.email_verified {
            return Err(stripe_error(
                400,
                "EMAIL_VERIFICATION_REQUIRED",
                "Email verification is required before you can subscribe to a plan",
            ));
        }

        let store = self.store(ctx)?;
        let plans = self.plans().await?;
        let plan = plan_by_name(&plans, &body.plan).cloned().ok_or_else(|| {
            stripe_error(
                400,
                "SUBSCRIPTION_PLAN_NOT_FOUND",
                "Subscription plan not found",
            )
        })?;
        let requested_id = body.subscription_id.as_deref().filter(|id| !id.is_empty());
        let specified = match requested_id {
            Some(id) => Some(
                store
                    .find_subscription(StripeSubscriptionLookup::StripeId(id))
                    .await?
                    .filter(|row| row.belongs_to(&reference.id))
                    .ok_or_else(|| subscription_not_found(400))?,
            ),
            None => None,
        };
        let customer = billing_customer(
            client,
            ctx,
            store,
            &reference,
            specified.as_ref(),
            body.metadata.as_ref(),
            call,
            self.organization_customer_hooks.as_deref(),
        )
        .await?;
        let (current, incomplete) = if let Some(specified) = specified {
            match specified.status.as_str() {
                "active" | "trialing" => (Some(specified), None),
                "incomplete" => (None, Some(specified)),
                _ => (None, None),
            }
        } else {
            let current = store
                .list_active_subscriptions(&reference.id, 1)
                .await?
                .into_iter()
                .find(|row| row.belongs_to(&reference.id) && row.active());
            let incomplete = if current.is_none() {
                store.find_incomplete_subscription(&reference.id).await?
            } else {
                None
            };
            (current, incomplete)
        };
        let remote = client
            .request(
                HttpMethod::Get,
                &["subscriptions"],
                &[("customer", &customer)],
            )
            .await
            .map_err(stripe_internal)?;
        let stripe_id = requested_id.or_else(|| {
            current
                .as_ref()
                .and_then(|row| row.string("stripeSubscriptionId"))
        });
        let remote_subscription = stripe_id.and_then(|stripe_id| {
            remote["data"]
                .as_array()?
                .iter()
                .find(|row| row["id"] == stripe_id && active(row))
        });
        let plan_item = if let Some(remote) = remote_subscription {
            let plans = self.plans().await?;
            let items = remote["items"]["data"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            items
                .iter()
                .find(|item| plans.iter().any(|plan| matches_price(plan, &item["price"])))
                .or_else(|| (items.len() == 1).then(|| &items[0]))
        } else {
            None
        };

        let (price_id, metered) = resolve_price(client, &plan, body.annual).await?;
        let member_count = if plan.seat_price_id.is_some() && reference.organization {
            Some(
                ctx.database
                    .count_organization_members(&reference.id)
                    .await?,
            )
        } else {
            None
        };
        let selection = Selection {
            plan,
            customer,
            price_id,
            metered,
            member_count,
        };
        let current_matches = current.as_ref().is_some_and(|row| {
            let seats = row.fields.get("seats").and_then(Value::as_f64);
            let period_end = row
                .string("periodEnd")
                .and_then(|date| DateTime::parse_from_rfc3339(date).ok());
            row.status == "active"
                && row.plan == body.plan
                && (member_count.is_some() || seats == body.seats().as_f64())
                && (row.fields.get("periodEnd").is_none_or(Value::is_null)
                    || period_end.is_some_and(|end| end > Utc::now()))
        });
        if current_matches
            && plan_item.is_some_and(|item| item["price"]["id"] == selection.price_id)
        {
            return Err(stripe_error(
                400,
                "ALREADY_SUBSCRIBED_PLAN",
                "You're already subscribed to this plan",
            ));
        }

        if let Some(remote) = remote_subscription {
            let url = self
                .change_subscription(
                    client,
                    store,
                    &selection,
                    &body,
                    remote,
                    plan_item,
                    current.as_ref(),
                    &absolute_url(ctx, body.return_url()),
                )
                .await?;
            return EndpointResponse::json(&StripePortal {
                url,
                redirect: !body.disable_redirect,
            });
        }

        let local = if let Some(current) = current {
            current
        } else if let Some(mut pending) = incomplete {
            let patch = subscription_patch(json!({
                "plan": selection.plan.name.to_lowercase(),
                "seats": selection.seats(&body)
            }));
            store.update_subscription(&pending.id, patch).await?;
            if let Some(updated) = store
                .find_subscription(StripeSubscriptionLookup::LocalId(&pending.id))
                .await?
            {
                pending = updated;
            }
            pending
        } else {
            let id = ctx.config.advanced.database.generated_id("subscription")?;
            store
                .create_subscription(
                    id.as_deref(),
                    &reference.id,
                    &selection.plan.name.to_lowercase(),
                    &selection.customer,
                    selection.seats(&body),
                )
                .await?
        };
        let mut options = match &self.checkout_parameters {
            Some(callback) => callback
                .parameters(
                    &reference.user,
                    &reference.session,
                    &selection.plan,
                    &local,
                    call,
                )
                .await
                .map_err(alibi_core::store::adapter::callback_error)?,
            None => StripeCheckoutOptions::default(),
        };
        let has_trialed = store.has_trialed(&reference.id).await?;
        let trial = selection.plan.free_trial_days.filter(|_| !has_trialed);
        let success_url = format!(
            "{}/subscription/success?callbackURL={}&checkoutSessionId={{CHECKOUT_SESSION_ID}}",
            absolute_url(ctx, &ctx.config.base_path).trim_end_matches('/'),
            encode_uri_component(body.success_url.as_deref().unwrap_or("/"))
        );
        let cancel_url = absolute_url(ctx, body.cancel_url.as_deref().unwrap_or("/"));
        checkout_params(
            &mut options.params,
            &reference,
            &selection,
            &local,
            &body,
            trial,
            &success_url,
            &cancel_url,
        );
        let mut checkout = post_with_options(
            client,
            &["checkout", "sessions"],
            &Value::Object(options.params),
            &options.request_options,
        )
        .await
        .map_err(stripe_bad_request)?;
        let object = checkout
            .as_object_mut()
            .ok_or_else(|| AuthError::internal("Invalid Stripe Checkout session"))?;
        _ = object.insert("redirect".into(), Value::Bool(!body.disable_redirect));
        EndpointResponse::json(&checkout)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Checkout parameters come from independent inputs"
)]
fn checkout_params(
    params: &mut Map<String, Value>,
    reference: &StripeReference,
    selection: &Selection,
    local: &StripeSubscription,
    body: &Request,
    trial: Option<u32>,
    success_url: &str,
    cancel_url: &str,
) {
    let internal = [
        ("userId", reference.user.id.as_str()),
        ("subscriptionId", local.id.as_str()),
        ("referenceId", reference.id.as_str()),
    ];
    let metadata = |additional: Option<&Value>| {
        let mut combined = body.metadata.clone().unwrap_or_default();
        if let Some(additional) = additional.and_then(Value::as_object) {
            combined.extend(additional.clone());
        }
        Value::Object(protected_metadata(Some(&combined), internal))
    };
    let mut subscription_data = Map::new();
    if let Some(days) = trial {
        _ = subscription_data.insert("trial_period_days".into(), json!(days));
    }
    if let Some(additional) = params.get("subscription_data").and_then(Value::as_object) {
        subscription_data.extend(additional.clone());
    }
    let subscription_metadata = metadata(subscription_data.get("metadata"));
    _ = subscription_data.insert("metadata".into(), subscription_metadata);
    let checkout_metadata = metadata(params.get("metadata"));

    let mut line_items = Vec::new();
    if selection.member_count.is_none() || selection.plan.seat_price_id != selection.plan.price_id {
        line_items.push(price(&selection.price_id, selection.base_quantity(body)));
    }
    if let (Some(count), Some(seat_price)) = (selection.member_count, &selection.plan.seat_price_id)
    {
        line_items.push(price(seat_price, Some(json!(count))));
    }
    line_items.extend(selection.plan.line_items.iter().cloned());
    if let Some(locale) = &body.locale {
        _ = params.insert("locale".into(), json!(locale));
    }
    _ = params.remove("customer_email");
    let default_customer_update = if reference.organization {
        json!({"address": "auto"})
    } else {
        json!({"address": "auto", "name": "auto"})
    };
    if params.get("customer_update").is_none_or(Value::is_null) {
        _ = params.insert("customer_update".into(), default_customer_update);
    }
    params.extend([
        ("mode".into(), json!("subscription")),
        ("customer".into(), json!(selection.customer)),
        ("success_url".into(), json!(success_url)),
        ("cancel_url".into(), json!(cancel_url)),
        ("line_items".into(), json!(line_items)),
        ("client_reference_id".into(), json!(reference.id)),
        ("subscription_data".into(), Value::Object(subscription_data)),
        ("metadata".into(), checkout_metadata),
    ]);
}

fn plan_by_name<'a>(plans: &'a [StripePlan], name: &str) -> Option<&'a StripePlan> {
    let name = name.to_lowercase();
    plans.iter().find(|plan| plan.name.to_lowercase() == name)
}

async fn resolve_price(
    client: &dyn StripeApi,
    plan: &StripePlan,
    annual: bool,
) -> AuthResult<(String, bool)> {
    let (price_id, lookup_key) = if annual {
        (
            &plan.annual_discount_price_id,
            &plan.annual_discount_lookup_key,
        )
    } else {
        (&plan.price_id, &plan.lookup_key)
    };
    let resolved = resolve_remote_price(client, price_id.as_deref(), lookup_key.as_deref())
        .await
        .ok()
        .flatten();
    let selected_id = resolved
        .as_ref()
        .and_then(|price| price["id"].as_str())
        .or(price_id.as_deref())
        .filter(|id| !id.is_empty())
        .ok_or_else(|| bad_request("Price ID not found for the selected plan"))?;
    let metered = resolved
        .as_ref()
        .is_some_and(|price| price["recurring"]["usage_type"] == "metered");
    Ok((selected_id.into(), metered))
}

async fn resolve_remote_price(
    client: &dyn StripeApi,
    id: Option<&str>,
    lookup_key: Option<&str>,
) -> Result<Option<Value>, StripeApiError> {
    if let Some(lookup_key) = lookup_key.filter(|key| !key.is_empty()) {
        let prices = client
            .request(
                HttpMethod::Get,
                &["prices"],
                &[
                    ("lookup_keys[0]", lookup_key),
                    ("active", "true"),
                    ("limit", "1"),
                ],
            )
            .await?;
        if let Some(price) = prices["data"].as_array().and_then(|rows| rows.first()) {
            return Ok(Some(price.clone()));
        }
    }
    match id.filter(|id| !id.is_empty()) {
        Some(id) => client
            .request(HttpMethod::Get, &["prices", id], &[])
            .await
            .map(Some),
        None => Ok(None),
    }
}

fn subscription_patch(fields: Value) -> Map<String, Value> {
    match fields {
        Value::Object(fields) => fields,
        _ => Map::new(),
    }
}

fn bad_request(message: &str) -> AuthError {
    AuthError::Api {
        status: 400,
        code: None,
        message: message.into(),
    }
}

fn subscription_not_found(status: u16) -> AuthError {
    stripe_error(status, "SUBSCRIPTION_NOT_FOUND", "Subscription not found")
}

fn stripe_internal(error: StripeApiError) -> AuthError {
    tracing::error!(code = error.code, "Stripe API request failed");
    AuthError::internal("Stripe API request failed")
}

impl super::StripePlugin {
    /// Start Checkout or change an existing subscription through the logical API.
    ///
    /// # Errors
    /// Returns an error if the body cannot be serialized.
    pub fn upgrade_subscription_endpoint(
        body: &impl Serialize,
    ) -> AuthResult<ServerEndpoint<Value>> {
        ServerEndpoint::new("stripe", OPERATION).with_body(body)
    }
}

use super::client::StripeApi;
use super::lifecycle::{cancel_fields, stripe_bad_request, timestamp};
use super::params::expandable_id;
use super::subscriptions::{
    StripePlan, StripeSubscription, StripeSubscriptionLookup, StripeSubscriptionStore,
    StripeSubscriptions,
};
use super::success::matches_price;
use alibi_core::endpoint::EndpointCall;
use alibi_core::store::StripeCustomerReference;
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthContext, AuthResult, AuthSchema, HttpMethod};
use serde_json::{Map, Value, json};

/// The lifecycle notification emitted after processing a Stripe event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StripeSubscriptionEventKind {
    CheckoutCompleted,
    DashboardCreated,
    Updated,
    CancellationScheduled,
    Deleted,
    TrialStarted,
    TrialEnded,
    TrialExpired,
}

/// The event that triggered the write and the subscription returned by the database.
pub struct StripeSubscriptionEvent<'a> {
    pub kind: StripeSubscriptionEventKind,
    pub event: &'a JsValue,
    pub stripe_subscription: &'a Value,
    pub subscription: Option<&'a StripeSubscription>,
    pub plan: Option<&'a StripePlan>,
    pub cancellation_details: Option<&'a Value>,
    pub call: &'a EndpointCall,
}

#[async_trait::async_trait]
pub trait StripeSubscriptionEventHandler: Send + Sync {
    async fn on_subscription_event(&self, event: StripeSubscriptionEvent<'_>) -> AuthResult<()>;
}

struct Event<'a> {
    original: &'a JsValue,
    call: &'a EndpointCall,
    stripe: &'a Value,
    plan: Option<&'a StripePlan>,
    local: Option<&'a StripeSubscription>,
}

impl Event<'_> {
    async fn emit(
        &self,
        handler: Option<&dyn StripeSubscriptionEventHandler>,
        kind: StripeSubscriptionEventKind,
    ) -> AuthResult<()> {
        if let Some(handler) = handler {
            handler
                .on_subscription_event(StripeSubscriptionEvent {
                    kind,
                    event: self.original,
                    stripe_subscription: self.stripe,
                    subscription: self.local,
                    plan: self.plan,
                    cancellation_details: self
                        .stripe
                        .get("cancellation_details")
                        .filter(|details| !details.is_null()),
                    call: self.call,
                })
                .await?;
        }
        Ok(())
    }
}

impl StripeSubscriptions {
    pub(super) async fn subscription_event<S: AuthSchema>(
        &self,
        client: &dyn StripeApi,
        original: &JsValue,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<()> {
        let Some(kind) = original.get("type").and_then(JsValue::as_str) else {
            return Ok(());
        };
        if !matches!(
            kind,
            "checkout.session.completed"
                | "customer.subscription.created"
                | "customer.subscription.updated"
                | "customer.subscription.deleted"
        ) {
            return Ok(());
        }
        let Some(object) = original.get("data").and_then(|data| data.get("object")) else {
            return Ok(());
        };
        let object = object.to_json_value()?;
        let store = self.store(ctx)?;
        let mut event = Event {
            original,
            call,
            stripe: &object,
            plan: None,
            local: None,
        };
        let handler = self.subscription_events.as_deref();
        let limit = ctx.config.advanced.database.find_many_limit();
        match kind {
            "checkout.session.completed" => {
                if object["mode"] != "subscription" {
                    return Ok(());
                }
                let Some(stripe_id) = expandable_id(&object["subscription"]) else {
                    return Ok(());
                };
                let stripe = client
                    .request(HttpMethod::Get, &["subscriptions", stripe_id], &[])
                    .await
                    .map_err(stripe_bad_request)?;
                let plans = self.plans().await?;
                let items = stripe_items(&stripe);
                let Some((item, Some(plan))) = resolve_item(items, &plans) else {
                    return Ok(());
                };
                let has_reference = text(&object["client_reference_id"])
                    .or_else(|| text(&object["metadata"]["referenceId"]))
                    .is_some();
                let Some(local_id) =
                    text(&object["metadata"]["subscriptionId"]).filter(|_| has_reference)
                else {
                    return Ok(());
                };
                let mut fields = stripe_fields(&stripe, item);
                apply_plan(&mut fields, items, item, plan);
                _ = fields.insert("stripeSubscriptionId".into(), json!(stripe_id));
                let trial_started = fields.contains_key("trialStart");
                store.update_subscription(local_id, fields).await?;
                let local = store
                    .find_subscription(StripeSubscriptionLookup::LocalId(local_id))
                    .await?;
                let event = Event {
                    stripe: &stripe,
                    plan: Some(plan),
                    local: local.as_ref(),
                    ..event
                };
                if trial_started && plan.free_trial_days.is_some() {
                    event
                        .emit(handler, StripeSubscriptionEventKind::TrialStarted)
                        .await?;
                }
                event
                    .emit(handler, StripeSubscriptionEventKind::CheckoutCompleted)
                    .await?;
            }
            "customer.subscription.created" => {
                let Some(lookup) = event_lookup(&object) else {
                    return Ok(());
                };
                let Some(customer) = text(&object["customer"]) else {
                    return Ok(());
                };
                if store.find_subscription(lookup).await?.is_some() {
                    return Ok(());
                }
                let Some(owner) =
                    customer_owner(store, client, customer, self.organizations).await?
                else {
                    return Ok(());
                };
                let plans = self.plans().await?;
                let items = stripe_items(&object);
                let Some((item, Some(plan))) = resolve_item(items, &plans) else {
                    return Ok(());
                };
                let Some(status) = text(&object["status"]) else {
                    return Ok(());
                };
                let mut fields = stripe_fields(&object, item);
                apply_plan(&mut fields, items, item, plan);
                // The creation path applies the schema's cancellation defaults.
                for key in ["status", "plan", "cancelAt", "canceledAt", "endedAt"] {
                    _ = fields.shift_remove(key);
                }
                _ = fields.insert("cancelAtPeriodEnd".into(), json!(false));
                _ = fields.insert("stripeCustomerId".into(), json!(customer));
                let local = store
                    .insert_subscription(StripeSubscription {
                        id: ctx
                            .config
                            .advanced
                            .database
                            .generated_id("subscription")?
                            .unwrap_or_default(),
                        reference_id: owner.reference_id,
                        plan: plan.name.to_lowercase(),
                        status: status.into(),
                        fields: fields.into_iter().collect(),
                    })
                    .await?;
                event.plan = Some(plan);
                event.local = Some(&local);
                event
                    .emit(handler, StripeSubscriptionEventKind::DashboardCreated)
                    .await?;
            }
            "customer.subscription.updated" => {
                let plans = self.plans().await?;
                let items = stripe_items(&object);
                let Some((item, plan)) = resolve_item(items, &plans) else {
                    return Ok(());
                };
                let Some(lookup) = event_lookup(&object) else {
                    return Ok(());
                };
                let Some(previous) =
                    existing_subscription(store, lookup, text(&object["customer"]), limit).await?
                else {
                    return Ok(());
                };
                let mut fields = stripe_fields(&object, item);
                if let Some(plan) = plan {
                    apply_plan(&mut fields, items, item, plan);
                }
                _ = fields.insert(
                    "stripeScheduleId".into(),
                    json!(expandable_id(&object["schedule"])),
                );
                store.update_subscription(&previous.id, fields).await?;
                let Some(local) = store
                    .find_subscription(StripeSubscriptionLookup::LocalId(&previous.id))
                    .await?
                else {
                    return Ok(());
                };
                event.plan = plan;
                event.local = Some(&local);
                let canceled = object["status"] == "active"
                    && (object["cancel_at_period_end"] == true
                        || timestamp(&object["cancel_at"]).is_some())
                    && !previous.pending_cancel();
                if canceled {
                    event
                        .emit(handler, StripeSubscriptionEventKind::CancellationScheduled)
                        .await?;
                }
                event
                    .emit(handler, StripeSubscriptionEventKind::Updated)
                    .await?;
                if previous.status == "trialing"
                    && plan.is_some_and(|plan| plan.free_trial_days.is_some())
                {
                    match object["status"].as_str() {
                        Some("active") => {
                            event
                                .emit(handler, StripeSubscriptionEventKind::TrialEnded)
                                .await?
                        }
                        Some("incomplete_expired") => {
                            event
                                .emit(handler, StripeSubscriptionEventKind::TrialExpired)
                                .await?
                        }
                        _ => {}
                    }
                }
            }
            "customer.subscription.deleted" => {
                let Some(stripe_id) = text(&object["id"]) else {
                    return Ok(());
                };
                let Some(previous) = store
                    .find_subscription(StripeSubscriptionLookup::StripeId(stripe_id))
                    .await?
                else {
                    return Ok(());
                };
                let mut fields = stripe_termination_fields(&object);
                fields.extend([
                    ("status".into(), json!("canceled")),
                    ("stripeScheduleId".into(), Value::Null),
                ]);
                store.update_subscription(&previous.id, fields).await?;
                if let Some(local) = store
                    .find_subscription(StripeSubscriptionLookup::LocalId(&previous.id))
                    .await?
                {
                    event.local = Some(&local);
                    event
                        .emit(handler, StripeSubscriptionEventKind::Deleted)
                        .await?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

async fn existing_subscription(
    store: &dyn StripeSubscriptionStore,
    lookup: StripeSubscriptionLookup<'_>,
    customer: Option<&str>,
    limit: alibi_core::config::FindManyLimit,
) -> AuthResult<Option<StripeSubscription>> {
    let exact = store.find_subscription(lookup).await?;
    let Some(customer) = customer.filter(|_| exact.is_none()) else {
        return Ok(exact);
    };
    let mut local = store
        .list_stripe_customer_subscriptions_page(customer, limit)
        .await?;
    Ok(if local.len() == 1 {
        local.pop()
    } else {
        local.into_iter().find(StripeSubscription::active)
    })
}

async fn customer_owner(
    store: &dyn StripeSubscriptionStore,
    client: &dyn StripeApi,
    customer: &str,
    organizations: bool,
) -> AuthResult<Option<StripeCustomerReference>> {
    let mut owners = store
        .stripe_customer_references(customer, organizations, 2)
        .await?;
    if owners.len() <= 1 {
        return Ok(owners.pop());
    }
    let remote = client
        .request(HttpMethod::Get, &["customers", customer], &[])
        .await
        .map_err(stripe_bad_request)?;
    if remote["deleted"] == true {
        return Ok(None);
    }
    let metadata = &remote["metadata"];
    let (organization, reference_id) = match metadata["customerType"].as_str() {
        Some("user") => (false, text(&metadata["userId"])),
        Some("organization") if organizations => (true, text(&metadata["organizationId"])),
        _ => return Ok(None),
    };
    let Some(reference_id) = reference_id else {
        return Ok(None);
    };
    if store
        .stripe_customer_id(reference_id, organization)
        .await?
        .as_deref()
        != Some(customer)
    {
        return Ok(None);
    }
    Ok(Some(StripeCustomerReference {
        reference_id: reference_id.into(),
        organization,
    }))
}

fn text(value: &Value) -> Option<&str> {
    value.as_str().filter(|value| !value.is_empty())
}

fn event_lookup(object: &Value) -> Option<StripeSubscriptionLookup<'_>> {
    text(&object["metadata"]["subscriptionId"])
        .map(StripeSubscriptionLookup::LocalId)
        .or_else(|| text(&object["id"]).map(StripeSubscriptionLookup::StripeId))
}

fn stripe_items(stripe: &Value) -> &[Value] {
    stripe["items"]["data"]
        .as_array()
        .map_or(&[], Vec::as_slice)
}

fn resolve_item<'a, 'b>(
    items: &'a [Value],
    plans: &'b [StripePlan],
) -> Option<(&'a Value, Option<&'b StripePlan>)> {
    items
        .iter()
        .find_map(|item| {
            plans
                .iter()
                .find(|plan| matches_price(plan, &item["price"]))
                .map(|plan| (item, Some(plan)))
        })
        .or_else(|| match items {
            [only] => Some((only, None)),
            _ => None,
        })
}

fn stripe_termination_fields(stripe: &Value) -> Map<String, Value> {
    let mut fields = cancel_fields(stripe);
    _ = fields.insert(
        "endedAt".into(),
        timestamp(&stripe["ended_at"]).unwrap_or(Value::Null),
    );
    if let (Some(start), Some(end)) = (
        timestamp(&stripe["trial_start"]),
        timestamp(&stripe["trial_end"]),
    ) {
        fields.extend([("trialStart".into(), start), ("trialEnd".into(), end)]);
    }
    fields
}

fn stripe_fields(stripe: &Value, item: &Value) -> Map<String, Value> {
    let mut fields = stripe_termination_fields(stripe);
    fields.extend([
        (
            "periodStart".into(),
            timestamp(&item["current_period_start"]).unwrap_or(Value::Null),
        ),
        (
            "periodEnd".into(),
            timestamp(&item["current_period_end"]).unwrap_or(Value::Null),
        ),
    ]);
    for (key, value) in [
        ("status", stripe.get("status")),
        ("stripeSubscriptionId", stripe.get("id")),
        (
            "billingInterval",
            item["price"]["recurring"].get("interval"),
        ),
        ("seats", item.get("quantity")),
    ] {
        if let Some(value) = value {
            _ = fields.insert(key.into(), value.clone());
        }
    }
    fields
}

fn apply_plan(fields: &mut Map<String, Value>, items: &[Value], item: &Value, plan: &StripePlan) {
    let seat_item = plan
        .seat_price_id
        .as_deref()
        .and_then(|id| items.iter().find(|item| item["price"]["id"] == id));
    let seats = seat_item
        .unwrap_or(item)
        .get("quantity")
        .filter(|value| !value.is_null())
        .cloned()
        .unwrap_or_else(|| json!(1));
    fields.extend([
        ("plan".into(), json!(plan.name.to_lowercase())),
        ("seats".into(), seats),
    ]);
}

use super::super::params::{expandable_id, post, price};
use super::{
    Request, Selection, StripeApi, StripeSubscription, StripeSubscriptionLookup,
    StripeSubscriptions, bad_request, plan_by_name, stripe_bad_request, stripe_internal,
    subscription_not_found, subscription_patch,
};
use alibi_core::store::StripeSubscriptionStore;
use alibi_core::{AuthError, AuthResult, HttpMethod};
use indexmap::IndexMap;
use serde_json::{Value, json};

const SCHEDULE_SOURCE: &str = "@better-auth/stripe";

impl StripeSubscriptions {
    #[expect(
        clippy::too_many_arguments,
        reason = "An upgrade uses a price selection and both Stripe and local records"
    )]
    pub(super) async fn change_subscription(
        &self,
        client: &dyn StripeApi,
        store: &dyn StripeSubscriptionStore,
        selection: &Selection,
        body: &Request,
        remote: &Value,
        plan_item: Option<&Value>,
        current: Option<&StripeSubscription>,
        return_url: &str,
    ) -> AuthResult<String> {
        let stripe_id = remote["id"]
            .as_str()
            .ok_or_else(|| subscription_not_found(404))?;
        let mut local = store
            .find_subscription(StripeSubscriptionLookup::StripeId(stripe_id))
            .await?;
        if local.is_none() {
            if let Some(current) = current {
                store
                    .update_subscription(
                        &current.id,
                        subscription_patch(json!({"stripeSubscriptionId": stripe_id})),
                    )
                    .await?;
                local = Some(current.clone());
            }
        }

        let plan_item = plan_item.ok_or_else(|| subscription_not_found(404))?;
        if remote
            .get("schedule")
            .is_some_and(|schedule| !schedule.is_null())
        {
            let schedules = client
                .request(
                    HttpMethod::Get,
                    &["subscription_schedules"],
                    &[("customer", &selection.customer)],
                )
                .await
                .map_err(stripe_internal)?;
            let schedule = schedules["data"].as_array().and_then(|entries| {
                entries.iter().find(|schedule| {
                    schedule["status"] == "active"
                        && expandable_id(&schedule["subscription"]) == Some(stripe_id)
                })
            });
            if let Some(schedule) =
                schedule.filter(|schedule| schedule["metadata"]["source"] == SCHEDULE_SOURCE)
            {
                if let Some(id) = schedule["id"].as_str() {
                    let _ = client
                        .request(
                            HttpMethod::Post,
                            &["subscription_schedules", id, "release"],
                            &[],
                        )
                        .await
                        .map_err(stripe_internal)?;
                    Self::persist_upgrade(store, local.as_ref(), json!({"stripeScheduleId": null}))
                        .await?;
                }
            }
        }

        let plans = if current.is_some() {
            self.plans().await?
        } else {
            Vec::new()
        };
        let old_plan = current.and_then(|row| plan_by_name(&plans, &row.plan));
        let seat_replacement = old_plan.and_then(|old| {
            let old = old.seat_price_id.as_deref()?;
            let new = selection.plan.seat_price_id.as_deref()?;
            let count = selection.member_count?;
            (old != new).then_some((old, new, count))
        });
        let mut delta = PriceDelta::default();
        if let Some(old) = old_plan {
            delta.add_items(&old.line_items, -1);
        }
        delta.add_items(&selection.plan.line_items, 1);
        delta.0.retain(|_, change| *change != 0);
        let base = plan_item["price"]["id"]
            .as_str()
            .ok_or_else(|| subscription_not_found(404))?;
        let changes = ItemChanges {
            delta,
            seat_replacement,
            base,
            replacement: &selection.price_id,
            quantity: selection.base_quantity(body),
        };
        if body.schedule_at_period_end {
            let schedule_id = schedule_upgrade(client, stripe_id, changes).await?;
            Self::persist_upgrade(
                store,
                local.as_ref(),
                json!({"stripeScheduleId": schedule_id}),
            )
            .await?;
        } else if changes.seat_replacement.is_some() || !changes.delta.0.is_empty() {
            let items = remote["items"]["data"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            let items = changes.apply(items, ChangeTarget::Subscription)?;
            let _ = post(client, &["subscriptions", stripe_id], &json!({
                "items": items,
                "proration_behavior": selection.plan.proration_behavior.as_deref().unwrap_or("create_prorations"),
            })).await.map_err(stripe_bad_request)?;
            Self::persist_upgrade(
                store,
                local.as_ref(),
                json!({
                    "plan": selection.plan.name.to_lowercase(),
                    "seats": selection.member_count.unwrap_or(0),
                }),
            )
            .await?;
        } else {
            let quantity =
                (!selection.metered && selection.member_count.is_none()).then(|| body.seats());
            let mut item = price(&selection.price_id, quantity);
            item["id"] = plan_item["id"].clone();
            let result = post(
                client,
                &["billing_portal", "sessions"],
                &json!({
                    "customer": selection.customer,
                    "return_url": return_url,
                    "flow_data": {
                        "type": "subscription_update_confirm",
                        "after_completion": {
                            "type": "redirect", "redirect": {"return_url": return_url},
                        },
                        "subscription_update_confirm": {"subscription": stripe_id, "items": [item]},
                    },
                }),
            )
            .await
            .map_err(stripe_bad_request)?;
            return result["url"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| AuthError::internal("Stripe billing portal URL is missing"));
        }
        Ok(return_url.into())
    }

    async fn persist_upgrade(
        store: &dyn StripeSubscriptionStore,
        local: Option<&StripeSubscription>,
        fields: Value,
    ) -> AuthResult<()> {
        if let Some(local) = local {
            store
                .update_subscription(&local.id, subscription_patch(fields))
                .await?;
        }
        Ok(())
    }
}

async fn schedule_upgrade(
    client: &dyn StripeApi,
    stripe_id: &str,
    changes: ItemChanges<'_>,
) -> AuthResult<String> {
    let schedule = post(
        client,
        &["subscription_schedules"],
        &json!({"from_subscription": stripe_id}),
    )
    .await
    .map_err(stripe_bad_request)?;
    let phase = schedule["phases"]
        .as_array()
        .and_then(|phases| phases.first())
        .ok_or_else(|| bad_request("Subscription schedule has no phases"))?;
    let id = schedule["id"]
        .as_str()
        .ok_or_else(|| AuthError::internal("Stripe schedule ID is missing"))?;
    let items = phase["items"].as_array().map_or(&[][..], Vec::as_slice);
    let current = items
        .iter()
        .map(|item| {
            let id = expandable_id(&item["price"])
                .ok_or_else(|| AuthError::internal("Stripe item price ID is missing"))?;
            Ok(price(id, item.get("quantity").cloned()))
        })
        .collect::<AuthResult<Vec<_>>>()?;
    let next = changes.apply(items, ChangeTarget::Schedule)?;
    let _ = post(client, &["subscription_schedules", id], &json!({
        "metadata": { "source": SCHEDULE_SOURCE },
        "end_behavior": "release",
        "phases": [
            { "items": current, "start_date": phase["start_date"], "end_date": phase["end_date"] },
            { "items": next, "start_date": phase["end_date"], "proration_behavior": "none" },
        ],
    })).await.map_err(stripe_bad_request)?;
    Ok(id.into())
}

#[derive(Default)]
struct PriceDelta(IndexMap<String, i64>);

impl PriceDelta {
    fn add_items(&mut self, items: &[Value], amount: i64) {
        for id in items.iter().filter_map(|item| item["price"].as_str()) {
            *self.0.entry(id.into()).or_default() += amount;
        }
    }

    fn remove(&mut self, price: &str) -> bool {
        if let Some(delta) = self.0.get_mut(price).filter(|delta| **delta < 0) {
            *delta += 1;
            return true;
        }
        false
    }

    fn keep(&mut self, price: &str) {
        if let Some(delta) = self.0.get_mut(price).filter(|delta| **delta > 0) {
            *delta -= 1;
        }
    }
}

#[derive(Clone, Copy)]
enum ChangeTarget {
    Schedule,
    Subscription,
}

struct ItemChanges<'a> {
    delta: PriceDelta,
    seat_replacement: Option<(&'a str, &'a str, i64)>,
    base: &'a str,
    replacement: &'a str,
    quantity: Option<Value>,
}

impl ItemChanges<'_> {
    fn apply(mut self, items: &[Value], target: ChangeTarget) -> AuthResult<Vec<Value>> {
        let mut updates = Vec::new();
        for item in items {
            let id = expandable_id(&item["price"])
                .ok_or_else(|| AuthError::internal("Stripe item price ID is missing"))?;
            let update = if self.delta.remove(id) {
                match target {
                    ChangeTarget::Schedule => None,
                    ChangeTarget::Subscription => Some(json!({"deleted": true})),
                }
            } else if let Some((_, new, count)) =
                self.seat_replacement.filter(|(old, _, _)| *old == id)
            {
                Some(price(new, Some(json!(count))))
            } else if id == self.base {
                Some(price(self.replacement, self.quantity.clone()))
            } else {
                self.delta.keep(id);
                match target {
                    ChangeTarget::Schedule => Some(price(id, item.get("quantity").cloned())),
                    ChangeTarget::Subscription => None,
                }
            };
            if let Some(mut update) = update {
                if matches!(target, ChangeTarget::Subscription) {
                    update["id"] = item["id"].clone();
                }
                updates.push(update);
            }
        }
        for (id, delta) in self.delta.0 {
            for _ in 0..delta {
                updates.push(price(&id, None));
            }
        }
        Ok(updates)
    }
}

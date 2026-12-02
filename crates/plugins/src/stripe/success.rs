use super::billing::{absolute_url, check_callback_url};
use super::client::StripeApi;
use super::lifecycle::{cancel_fields, period_timestamp, timestamp};
use super::subscriptions::{
    StripeSubscriptionLookup, StripeSubscriptions, resolve_plan_item, subscription_items,
    subscription_quantity,
};
use crate::authentication_helpers::JsonField;
use alibi_core::endpoint::{EndpointCall, EndpointResponse, ServerEndpoint};
use alibi_core::{AuthContext, AuthResult, AuthSchema, HttpMethod};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(super) const PATH: &str = "/subscription/success";
pub(super) const NAME: &str = "subscriptionSuccess";
pub(super) const OPERATION: &str = "handleSubscriptionSuccess";
pub(super) const QUERY: &[JsonField] = &[
    JsonField::string("callbackURL", false),
    JsonField::string("checkoutSessionId", false),
];

#[derive(Default, Deserialize)]
struct Query {
    #[serde(rename = "callbackURL")]
    callback_url: Option<String>,
    #[serde(rename = "checkoutSessionId")]
    checkout_session_id: Option<String>,
}

impl StripeSubscriptions {
    pub(super) async fn success<S: AuthSchema>(
        &self,
        client: &dyn StripeApi,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let query: Query = if call.query().is_some() {
            call.query_as()?
        } else {
            Query::default()
        };
        let callback = query
            .callback_url
            .as_deref()
            .filter(|url| !url.is_empty())
            .unwrap_or("/");
        check_callback_url(call, ctx, callback)?;
        let checkout_id = query
            .checkout_session_id
            .as_deref()
            .filter(|id| !id.is_empty());
        let filled = checkout_id.map_or_else(
            || callback.to_owned(),
            |id| callback.replace("{CHECKOUT_SESSION_ID}", id),
        );
        check_callback_url(call, ctx, &filled)?;
        let authenticated = ctx.require_cached_session(call).await.is_ok();
        let Some(checkout_id) = checkout_id.filter(|_| authenticated) else {
            return Ok(EndpointResponse::redirect(absolute_url(ctx, callback)));
        };
        let redirect = EndpointResponse::redirect(absolute_url(ctx, &filled));
        let Ok(checkout) = client
            .request(HttpMethod::Get, &["checkout", "sessions", checkout_id], &[])
            .await
        else {
            return Ok(redirect);
        };
        let Some(subscription_id) = checkout["metadata"]["subscriptionId"]
            .as_str()
            .filter(|id| !id.is_empty())
        else {
            return Ok(redirect);
        };
        let store = self.store(ctx)?;
        let Some(local) = store
            .find_subscription(StripeSubscriptionLookup::LocalId(subscription_id))
            .await?
        else {
            return Ok(redirect);
        };
        if local.active() || checkout["payment_status"] == "unpaid" {
            return Ok(redirect);
        }
        let stripe_id = checkout["subscription"]
            .as_str()
            .or_else(|| checkout["subscription"]["id"].as_str());
        let Some(stripe_id) = stripe_id.filter(|id| !id.is_empty()) else {
            return Ok(redirect);
        };
        let Ok(subscription) = client
            .request(HttpMethod::Get, &["subscriptions", stripe_id], &[])
            .await
        else {
            return Ok(redirect);
        };
        let items = subscription_items(&subscription);
        if items.is_empty() {
            return Ok(redirect);
        }
        let plans = self.plans().await?;
        let Some((item, Some(plan))) = resolve_plan_item(items, &plans) else {
            return Ok(redirect);
        };

        let seats = subscription_quantity(items, item, plan);
        let seats = if seats.as_f64() == Some(0.0) {
            Value::from(1)
        } else {
            seats
        };
        let mut update = cancel_fields(&subscription);
        _ = update.insert("plan".into(), json!(plan.name.to_lowercase()));
        _ = update.insert("seats".into(), seats);
        for (key, value) in [
            ("status", subscription.get("status")),
            ("stripeSubscriptionId", subscription.get("id")),
            (
                "billingInterval",
                item["price"]["recurring"].get("interval"),
            ),
        ] {
            if let Some(value) = value {
                _ = update.insert(key.into(), value.clone());
            }
        }
        _ = update.insert(
            "periodStart".into(),
            period_timestamp(&item["current_period_start"]).unwrap_or(Value::Null),
        );
        _ = update.insert(
            "periodEnd".into(),
            period_timestamp(&item["current_period_end"]).unwrap_or(Value::Null),
        );
        if let (Some(start), Some(end)) = (
            timestamp(&subscription["trial_start"]),
            timestamp(&subscription["trial_end"]),
        ) {
            _ = update.insert("trialStart".into(), start);
            _ = update.insert("trialEnd".into(), end);
        }
        store.update_subscription(&local.id, update).await?;
        Ok(redirect)
    }
}

impl super::StripePlugin {
    /// Reconcile a completed Checkout session through the logical API.
    ///
    /// # Errors
    /// Returns an error if the query cannot be serialized.
    pub fn subscription_success_endpoint(
        query: &impl Serialize,
    ) -> AuthResult<ServerEndpoint<Value>> {
        ServerEndpoint::new("stripe", NAME).with_query(query)
    }
}

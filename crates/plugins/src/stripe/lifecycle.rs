use super::billing::{StripePortal, absolute_url, check_callback_url};
use super::client::{StripeApi, StripeApiError};
use super::stripe_error;
use super::subscriptions::{
    CUSTOMER_TYPE, StripeSubscription, StripeSubscriptionLookup, StripeSubscriptionStore,
    StripeSubscriptions,
};
use crate::authentication_helpers::{JsonField, JsonFieldKind};
use alibi_core::endpoint::{EndpointCall, EndpointResponse, ServerEndpoint};
use alibi_core::{AuthContext, AuthError, AuthResult, AuthSchema, HttpMethod};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub(super) const CANCEL_PATH: &str = "/subscription/cancel";
pub(super) const CANCEL: &str = "cancelSubscription";
pub(super) const RESTORE_PATH: &str = "/subscription/restore";
pub(super) const RESTORE: &str = "restoreSubscription";

pub(super) const CANCEL_BODY: &[JsonField] = &[
    JsonField::string("referenceId", false),
    JsonField::string("subscriptionId", false),
    CUSTOMER_TYPE,
    JsonField::string("returnUrl", true),
    JsonField {
        name: "disableRedirect",
        kind: JsonFieldKind::Boolean,
        required: false,
    },
];
pub(super) const RESTORE_BODY: &[JsonField] = &[
    JsonField::string("referenceId", false),
    JsonField::string("subscriptionId", false),
    CUSTOMER_TYPE,
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CancelRequest {
    subscription_id: Option<String>,
    return_url: String,
    #[serde(default)]
    disable_redirect: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreRequest {
    subscription_id: Option<String>,
}

impl StripeSubscriptions {
    async fn reference_subscription(
        store: &dyn StripeSubscriptionStore,
        reference_id: &str,
        subscription_id: Option<&str>,
    ) -> AuthResult<StripeSubscription> {
        let record =
            if let Some(subscription_id) = subscription_id.filter(|value| !value.is_empty()) {
                store
                    .find_subscription(StripeSubscriptionLookup::StripeId(subscription_id))
                    .await?
            } else {
                store
                    .list_active_subscriptions(reference_id, 1)
                    .await?
                    .into_iter()
                    .find(StripeSubscription::active)
            };
        record
            .filter(|record| {
                record.belongs_to(reference_id) && record.string("stripeCustomerId").is_some()
            })
            .ok_or_else(subscription_not_found)
    }

    pub(super) async fn cancel<S: AuthSchema>(
        &self,
        client: &dyn StripeApi,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let reference = self
            .reference(call, ctx, call.body(), "cancel-subscription")
            .await?;
        let body: CancelRequest = call.body_as()?;
        check_callback_url(call, ctx, &body.return_url)?;
        let store = self.store(ctx)?;
        let local =
            Self::reference_subscription(store, &reference.id, body.subscription_id.as_deref())
                .await?;
        let stripe_id = local
            .string("stripeSubscriptionId")
            .ok_or_else(subscription_not_found)?;
        let remote = subscription(client, stripe_id).await?;
        let Some(remote) = remote.filter(active) else {
            store.delete_subscription(&local.id).await?;
            return Err(subscription_not_found());
        };
        let stripe_id = remote["id"].as_str().ok_or_else(subscription_not_found)?;
        let customer = local
            .string("stripeCustomerId")
            .ok_or_else(subscription_not_found)?;
        let return_url = absolute_url(
            ctx,
            if body.return_url.is_empty() {
                "/"
            } else {
                &body.return_url
            },
        );
        let outcome = client
            .request(
                HttpMethod::Post,
                &["billing_portal", "sessions"],
                &[
                    ("customer", customer),
                    ("return_url", &return_url),
                    ("flow_data[type]", "subscription_cancel"),
                    ("flow_data[subscription_cancel][subscription]", stripe_id),
                ],
            )
            .await;
        let portal = match outcome {
            Ok(portal) => portal,
            Err(error) => {
                if error.message.contains("already set to be canceled") && !local.pending_cancel() {
                    let changed = client
                        .request(HttpMethod::Get, &["subscriptions", stripe_id], &[])
                        .await
                        .map_err(stripe_internal_error)?;
                    store
                        .update_subscription(&local.id, cancel_fields(&changed))
                        .await?;
                }
                return Err(stripe_bad_request(error));
            }
        };
        let url = portal["url"]
            .as_str()
            .ok_or_else(|| AuthError::internal("Stripe billing portal URL is missing"))?;
        EndpointResponse::json(&StripePortal {
            url: url.into(),
            redirect: !body.disable_redirect,
        })
    }

    pub(super) async fn restore<S: AuthSchema>(
        &self,
        client: &dyn StripeApi,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let reference = self
            .reference(call, ctx, call.body(), "restore-subscription")
            .await?;
        let body: RestoreRequest = call.body_as()?;
        let store = self.store(ctx)?;
        let local =
            Self::reference_subscription(store, &reference.id, body.subscription_id.as_deref())
                .await?;
        if !local.active() {
            return Err(stripe_error(
                400,
                "SUBSCRIPTION_NOT_ACTIVE",
                "Subscription is not active",
            ));
        }
        let schedule_id = local.string("stripeScheduleId");
        if schedule_id.is_none() && !local.pending_cancel() {
            return Err(stripe_error(
                400,
                "SUBSCRIPTION_NOT_PENDING_CHANGE",
                "Subscription has no pending cancellation or scheduled plan change",
            ));
        }
        let stripe_id = local
            .string("stripeSubscriptionId")
            .ok_or_else(subscription_not_found)?;
        if let Some(schedule_id) = schedule_id {
            let schedule = client
                .request(
                    HttpMethod::Get,
                    &["subscription_schedules", schedule_id],
                    &[],
                )
                .await
                .map_err(stripe_bad_request)?;
            if schedule["status"] == "active" {
                _ = client
                    .request(
                        HttpMethod::Post,
                        &["subscription_schedules", schedule_id, "release"],
                        &[],
                    )
                    .await
                    .map_err(stripe_bad_request)?;
            }
            store
                .update_subscription(
                    &local.id,
                    Map::from_iter([("stripeScheduleId".into(), Value::Null)]),
                )
                .await?;
            let restored = client
                .request(HttpMethod::Get, &["subscriptions", stripe_id], &[])
                .await
                .map_err(stripe_internal_error)?;
            return EndpointResponse::json(&restored);
        }

        let remote = subscription(client, stripe_id)
            .await?
            .filter(active)
            .ok_or_else(subscription_not_found)?;
        let stripe_id = remote["id"].as_str().ok_or_else(subscription_not_found)?;
        let parameters: &[(&str, &str)] = if timestamp(&remote["cancel_at"]).is_some() {
            &[("cancel_at", "")]
        } else if remote["cancel_at_period_end"] == true {
            &[("cancel_at_period_end", "false")]
        } else {
            &[]
        };
        let restored = client
            .request(HttpMethod::Post, &["subscriptions", stripe_id], parameters)
            .await
            .map_err(stripe_bad_request)?;
        store
            .update_subscription(
                &local.id,
                Map::from_iter([
                    ("cancelAtPeriodEnd".into(), Value::Bool(false)),
                    ("cancelAt".into(), Value::Null),
                    ("canceledAt".into(), Value::Null),
                ]),
            )
            .await?;
        EndpointResponse::json(&restored)
    }
}

async fn subscription(client: &dyn StripeApi, id: &str) -> AuthResult<Option<Value>> {
    match client
        .request(HttpMethod::Get, &["subscriptions", id], &[])
        .await
    {
        Ok(subscription) => Ok(Some(subscription)),
        Err(error) if error.code.as_deref() == Some("resource_missing") => Ok(None),
        Err(error) => Err(stripe_bad_request(error)),
    }
}

pub(super) fn stripe_bad_request(error: StripeApiError) -> AuthError {
    AuthError::Api {
        status: 400,
        code: error.code,
        message: error.message,
    }
}

fn stripe_internal_error(error: StripeApiError) -> AuthError {
    tracing::error!(code = error.code, "Stripe API request failed");
    AuthError::internal("Stripe API request failed")
}

fn subscription_not_found() -> AuthError {
    stripe_error(400, "SUBSCRIPTION_NOT_FOUND", "Subscription not found")
}

pub(super) fn active(subscription: &Value) -> bool {
    matches!(subscription["status"].as_str(), Some("active" | "trialing"))
}

pub(super) fn timestamp(value: &Value) -> Option<Value> {
    if value.as_i64()? == 0 {
        return None;
    }
    period_timestamp(value)
}

pub(super) fn period_timestamp(value: &Value) -> Option<Value> {
    let seconds = value.as_i64()?.checked_mul(1000)?;
    Some(json!(alibi_core::utils::datetime::json_date_millis(
        seconds
    )))
}

pub(super) fn cancel_fields(subscription: &Value) -> Map<String, Value> {
    let mut fields = Map::from_iter([
        (
            "cancelAt".into(),
            timestamp(&subscription["cancel_at"]).unwrap_or(Value::Null),
        ),
        (
            "canceledAt".into(),
            timestamp(&subscription["canceled_at"]).unwrap_or(Value::Null),
        ),
    ]);
    if let Some(period_end) = subscription.get("cancel_at_period_end") {
        _ = fields.insert("cancelAtPeriodEnd".into(), period_end.clone());
    }
    fields
}

impl super::StripePlugin {
    /// Create a cancellation portal for a subscription through the logical API.
    ///
    /// # Errors
    /// Returns an error if the body cannot be serialized.
    pub fn cancel_subscription_endpoint(
        body: &impl Serialize,
    ) -> AuthResult<ServerEndpoint<StripePortal>> {
        ServerEndpoint::new("stripe", CANCEL).with_body(body)
    }

    /// Clear a pending cancellation or plan change through the logical API.
    ///
    /// # Errors
    /// Returns an error if the body cannot be serialized.
    pub fn restore_subscription_endpoint(
        body: &impl Serialize,
    ) -> AuthResult<ServerEndpoint<Value>> {
        ServerEndpoint::new("stripe", RESTORE).with_body(body)
    }
}

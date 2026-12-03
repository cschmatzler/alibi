use super::client::{StripeApi, StripeApiError};
use super::customer::CUSTOMER_ID;
use super::lifecycle::active;
use super::params::post;
use super::stripe_error;
use super::subscriptions::StripeSubscriptions;
use alibi_core::{AuthContext, AuthError, AuthResult, AuthSchema, HttpMethod, Organization};
use serde_json::{Value, json};
use std::sync::Arc;

pub(super) struct OrganizationBilling {
    pub subscriptions: Option<StripeSubscriptions>,
    pub api: Arc<dyn StripeApi>,
}

pub(crate) async fn organization_renamed<S: AuthSchema>(
    ctx: &AuthContext<S>,
    organization: Option<&Organization>,
) {
    if let (Some(billing), Some(organization)) =
        (ctx.extensions.get::<OrganizationBilling>(), organization)
        && let Err(error) = billing.sync_name(ctx, organization).await
    {
        tracing::error!(
            "Failed to sync organization to Stripe: {}",
            diagnostic_reason(&error)
        );
    }
}

pub(crate) async fn before_organization_delete<S: AuthSchema>(
    ctx: &AuthContext<S>,
    organization: &Organization,
) -> AuthResult<()> {
    if let Some(billing) = ctx.extensions.get::<OrganizationBilling>() {
        billing.check_deletion(ctx, organization).await?;
    }
    Ok(())
}

pub(crate) async fn organization_members_changed<S: AuthSchema>(
    ctx: &AuthContext<S>,
    organization_id: &str,
) {
    if let Some(billing) = ctx.extensions.get::<OrganizationBilling>()
        && let Err(error) = billing.sync_seats(ctx, organization_id).await
    {
        tracing::error!(
            "Failed to sync seats to Stripe: {}",
            diagnostic_reason(&error)
        );
    }
}

impl OrganizationBilling {
    async fn customer<S: AuthSchema>(
        &self,
        ctx: &AuthContext<S>,
        organization: &Organization,
    ) -> AuthResult<Option<String>> {
        if let Some(id) = organization
            .additional_fields
            .get(CUSTOMER_ID)
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        {
            return Ok(Some(id.into()));
        }
        let store = match &self.subscriptions {
            Some(subscriptions) => Some(subscriptions.store(ctx)?),
            None => ctx.database.stripe_subscriptions(),
        };
        if let Some(store) = store.filter(|store| store.supports_stripe_customer_links()) {
            return Ok(store
                .stripe_customer_id(&organization.id, true)
                .await?
                .filter(|id| !id.is_empty()));
        }
        Ok(None)
    }

    async fn sync_name<S: AuthSchema>(
        &self,
        ctx: &AuthContext<S>,
        organization: &Organization,
    ) -> AuthResult<()> {
        let Some(id) = self.customer(ctx, organization).await? else {
            return Ok(());
        };
        let customer = self
            .api
            .request(HttpMethod::Get, &["customers", &id], &[])
            .await
            .map_err(stripe_sync_request_error)?;
        if customer["deleted"] == true {
            tracing::warn!("Stripe customer {id} was deleted");
            return Ok(());
        }
        if customer["name"] != organization.name {
            let _ = post(
                self.api.as_ref(),
                &["customers", &id],
                &json!({"name": organization.name}),
            )
            .await
            .map_err(stripe_sync_request_error)?;
            let previous_name = customer
                .get("name")
                .map_or("undefined", |name| name.as_str().unwrap_or("null"));
            tracing::info!(
                r#"Synced organization name to Stripe: "{previous_name}" → "{}""#,
                organization.name
            );
        }
        Ok(())
    }

    async fn check_deletion<S: AuthSchema>(
        &self,
        ctx: &AuthContext<S>,
        organization: &Organization,
    ) -> AuthResult<()> {
        let Some(customer) = self.customer(ctx, organization).await? else {
            return Ok(());
        };
        let mut cursor = None::<String>;
        loop {
            let mut parameters = vec![
                ("customer", customer.as_str()),
                ("status", "all"),
                ("limit", "100"),
            ];
            if let Some(cursor) = &cursor {
                parameters.push(("starting_after", cursor));
            }
            let response = self
                .api
                .request(HttpMethod::Get, &["subscriptions"], &parameters)
                .await
                .map_err(stripe_request_error)?;
            let rows = response["data"]
                .as_array()
                .ok_or_else(|| AuthError::internal("Invalid Stripe subscription list"))?;
            if rows.iter().any(|row| {
                !matches!(
                    row["status"].as_str(),
                    Some("canceled" | "incomplete" | "incomplete_expired")
                )
            }) {
                return Err(stripe_error(
                    400,
                    "ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION",
                    "Cannot delete organization with active subscription",
                ));
            }
            if response["has_more"] != true {
                return Ok(());
            }
            let next = rows.last().and_then(|row| row["id"].as_str());
            let Some(next) =
                next.filter(|next| !next.is_empty() && Some(*next) != cursor.as_deref())
            else {
                return Err(AuthError::internal(
                    "Stripe subscription list omitted its next cursor",
                ));
            };
            cursor = Some(next.into());
        }
    }

    async fn sync_seats<S: AuthSchema>(
        &self,
        ctx: &AuthContext<S>,
        organization_id: &str,
    ) -> AuthResult<()> {
        let Some(subscriptions) = &self.subscriptions else {
            return Ok(());
        };
        let Some(organization) = ctx.database.get_organization_by_id(organization_id).await? else {
            return Ok(());
        };
        if self.customer(ctx, &organization).await?.is_none() {
            return Ok(());
        }
        let count = ctx
            .database
            .count_organization_members(organization_id)
            .await?;
        let plans = subscriptions.plans().await?;
        if !plans.iter().any(|plan| plan.seat_price().is_some()) {
            return Ok(());
        }
        let store = subscriptions.store(ctx)?;
        let local = store.list_active_subscriptions(organization_id, 1).await?;
        let Some(local) = local
            .first()
            .filter(|row| row.belongs_to(organization_id) && row.active())
        else {
            return Ok(());
        };
        let Some(id) = local.string("stripeSubscriptionId") else {
            return Ok(());
        };
        let Some((plan, seat_price)) = plans.iter().find_map(|plan| {
            (plan.name.to_lowercase() == local.plan)
                .then(|| plan.seat_price().map(|price| (plan, price)))
                .flatten()
        }) else {
            return Ok(());
        };
        let remote = self
            .api
            .request(HttpMethod::Get, &["subscriptions", id], &[])
            .await
            .map_err(stripe_sync_request_error)?;
        if !active(&remote) {
            return Ok(());
        }
        let items = remote["items"]["data"]
            .as_array()
            .ok_or_else(|| AuthError::internal("Stripe subscription items are missing"))?;
        let seat_item = items.iter().find(|item| item["price"]["id"] == seat_price);
        #[expect(
            clippy::as_conversions,
            clippy::cast_precision_loss,
            reason = "Stripe compares quantities with a JavaScript number"
        )]
        let member_count = count as f64;
        if seat_item.and_then(|item| item["quantity"].as_f64()) == Some(member_count) {
            return Ok(());
        }
        let item = match seat_item {
            Some(item) => json!({"id": item["id"], "quantity": count}),
            None => json!({"price": seat_price, "quantity": count}),
        };
        let stripe_id = remote["id"]
            .as_str()
            .ok_or_else(|| AuthError::internal("Stripe subscription ID is missing"))?;
        let _ = post(self.api.as_ref(), &["subscriptions", stripe_id], &json!({
            "items": [item],
            "proration_behavior": plan.proration_behavior.as_deref().unwrap_or("create_prorations"),
        })).await.map_err(stripe_sync_request_error)?;
        store
            .update_subscription(
                &local.id,
                serde_json::Map::from_iter([("seats".into(), Value::from(count))]),
            )
            .await
    }
}

fn stripe_request_error(error: StripeApiError) -> AuthError {
    tracing::error!(code = error.code, "Stripe organization request failed");
    AuthError::internal("Stripe organization request failed")
}

fn stripe_sync_request_error(error: StripeApiError) -> AuthError {
    AuthError::internal(error.message)
}

fn diagnostic_reason(error: &AuthError) -> std::borrow::Cow<'_, str> {
    match error {
        AuthError::Internal(message) => std::borrow::Cow::Borrowed(message),
        _ => std::borrow::Cow::Owned(error.to_string()),
    }
}

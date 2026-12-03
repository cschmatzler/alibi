use crate::AuthResult;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// A local subscription, including fields stored by Stripe and application schema extensions.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StripeSubscription {
    pub id: String,
    pub plan: String,
    pub reference_id: String,
    pub status: String,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}

impl StripeSubscription {
    #[must_use]
    pub fn active(&self) -> bool {
        matches!(self.status.as_str(), "active" | "trialing")
    }

    #[must_use]
    pub fn belongs_to(&self, reference_id: &str) -> bool {
        self.reference_id == reference_id
    }

    #[must_use]
    pub fn string(&self, field: &str) -> Option<&str> {
        self.fields
            .get(field)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    }

    #[must_use]
    pub fn pending_cancel(&self) -> bool {
        self.fields
            .get("cancelAtPeriodEnd")
            .and_then(Value::as_bool)
            == Some(true)
            || self
                .fields
                .get("cancelAt")
                .is_some_and(|value| !value.is_null())
    }
}

/// The local or Stripe identifier used to look up a subscription.
pub enum StripeSubscriptionLookup<'a> {
    LocalId(&'a str),
    StripeId(&'a str),
}

/// A user or organization currently associated with a Stripe customer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeCustomerReference {
    pub reference_id: String,
    pub organization: bool,
}

/// The database view used by the Stripe subscription plugin.
#[async_trait::async_trait]
pub trait StripeSubscriptionStore: Send + Sync {
    /// Whether this store owns customer links in the underlying auth models.
    fn supports_stripe_customer_links(&self) -> bool {
        false
    }

    /// Whether the ordinary user update operation can persist the customer field.
    fn supports_stripe_customer_user_updates(&self) -> bool {
        false
    }

    async fn stripe_customer_id(
        &self,
        _reference_id: &str,
        _organization: bool,
    ) -> AuthResult<Option<String>> {
        Ok(None)
    }

    async fn link_stripe_customer(
        &self,
        _reference_id: &str,
        _organization: bool,
        _customer_id: &str,
    ) -> AuthResult<()> {
        Err(crate::AuthError::not_implemented(
            "Stripe customer persistence is unavailable",
        ))
    }

    /// Find at most `limit` records per model that hold the given customer id.
    async fn stripe_customer_references(
        &self,
        _customer_id: &str,
        _organizations: bool,
        _limit: usize,
    ) -> AuthResult<Vec<StripeCustomerReference>> {
        Ok(Vec::new())
    }

    /// Find subscriptions by customer id, including inactive status.
    async fn list_stripe_customer_subscriptions(
        &self,
        _customer_id: &str,
        _limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>> {
        Ok(Vec::new())
    }

    async fn list_stripe_customer_subscriptions_page(
        &self,
        customer_id: &str,
        limit: crate::config::FindManyLimit,
    ) -> AuthResult<Vec<StripeSubscription>> {
        if let crate::config::FindManyLimit::Integer(limit) = limit {
            return self
                .list_stripe_customer_subscriptions(customer_id, limit)
                .await;
        }
        let rows = self
            .list_stripe_customer_subscriptions(customer_id, usize::MAX)
            .await?;
        Ok(limit.collect(rows.into_iter()))
    }

    /// Find up to `limit` subscriptions whose reference matches and whose status
    /// is either active or trialing, in the store's normal query order.
    async fn list_active_subscriptions(
        &self,
        reference_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>>;

    async fn list_active_subscriptions_page(
        &self,
        reference_id: &str,
        limit: crate::config::FindManyLimit,
    ) -> AuthResult<Vec<StripeSubscription>> {
        if let crate::config::FindManyLimit::Integer(limit) = limit {
            return self.list_active_subscriptions(reference_id, limit).await;
        }
        let rows = self
            .list_active_subscriptions(reference_id, usize::MAX)
            .await?;
        Ok(limit.collect(rows.into_iter()))
    }

    async fn find_subscription(
        &self,
        lookup: StripeSubscriptionLookup<'_>,
    ) -> AuthResult<Option<StripeSubscription>>;

    /// Set the provided fields, preserving all other columns. A null value
    /// explicitly clears a field.
    async fn update_subscription(
        &self,
        id: &str,
        patch: serde_json::Map<String, Value>,
    ) -> AuthResult<()>;

    /// Set fields and return the resulting subscription. Stores with native
    /// postimages should return the row from the write itself.
    async fn update_subscription_returning(
        &self,
        id: &str,
        patch: serde_json::Map<String, Value>,
    ) -> AuthResult<Option<StripeSubscription>> {
        self.update_subscription(id, patch).await?;
        self.find_subscription(StripeSubscriptionLookup::LocalId(id))
            .await
    }

    async fn delete_subscription(&self, id: &str) -> AuthResult<()>;

    /// Find a pending checkout for the reference without applying a list limit.
    async fn find_incomplete_subscription(
        &self,
        _reference_id: &str,
    ) -> AuthResult<Option<StripeSubscription>> {
        Err(crate::AuthError::not_implemented(
            "Stripe checkout persistence is unavailable",
        ))
    }

    /// Save a new pending checkout and return the stored row with its local id.
    async fn create_subscription(
        &self,
        id: Option<&str>,
        reference_id: &str,
        plan: &str,
        customer: &str,
        seats: Value,
    ) -> AuthResult<StripeSubscription> {
        self.insert_subscription(StripeSubscription {
            id: id.unwrap_or_default().into(),
            plan: plan.into(),
            reference_id: reference_id.into(),
            status: "incomplete".into(),
            fields: BTreeMap::from([
                ("stripeCustomerId".into(), Value::String(customer.into())),
                ("seats".into(), seats),
                ("cancelAtPeriodEnd".into(), Value::Bool(false)),
            ]),
        })
        .await
    }

    /// Insert a subscription, assigning an identifier if its id is empty.
    async fn insert_subscription(
        &self,
        _row: StripeSubscription,
    ) -> AuthResult<StripeSubscription> {
        Err(crate::AuthError::not_implemented(
            "Stripe checkout persistence is unavailable",
        ))
    }

    /// Check whether the reference has ever had a trial, including canceled subscriptions.
    async fn has_trialed(&self, _reference_id: &str) -> AuthResult<bool> {
        Err(crate::AuthError::not_implemented(
            "Stripe trial history is unavailable",
        ))
    }
}

/// A validated column value, with its SQL type retained for nulls.
#[doc(hidden)]
pub enum StripeSubscriptionColumn {
    Text(Option<String>),
    Date(Option<chrono::DateTime<chrono::Utc>>),
    SeatCount(Option<f64>),
    Boolean(Option<bool>),
}

/// Decode patches against fields declared in Stripe's default subscription schema.
#[doc(hidden)]
pub fn stripe_subscription_columns(
    fields: impl IntoIterator<Item = (String, Value)>,
) -> AuthResult<Vec<(&'static str, StripeSubscriptionColumn)>> {
    use StripeSubscriptionColumn::{Boolean, Date, SeatCount, Text};
    let mut columns = Vec::new();
    for (name, value) in fields {
        let text = || value.as_str().map(str::to_owned);
        let date = || {
            let date = value.as_str()?;
            chrono::DateTime::parse_from_rfc3339(date)
                .ok()
                .map(|date| date.to_utc())
        };
        let (column, binding) = match name.as_str() {
            "plan" => ("plan", Text(text())),
            "status" => ("status", Text(text())),
            "stripeCustomerId" => ("stripeCustomerId", Text(text())),
            "stripeSubscriptionId" => ("stripeSubscriptionId", Text(text())),
            "stripeScheduleId" => ("stripeScheduleId", Text(text())),
            "billingInterval" => ("billingInterval", Text(text())),
            "cancelAtPeriodEnd" => ("cancelAtPeriodEnd", Boolean(value.as_bool())),
            "seats" => ("seats", SeatCount(value.as_f64())),
            "periodStart" => ("periodStart", Date(date())),
            "periodEnd" => ("periodEnd", Date(date())),
            "trialStart" => ("trialStart", Date(date())),
            "trialEnd" => ("trialEnd", Date(date())),
            "cancelAt" => ("cancelAt", Date(date())),
            "canceledAt" => ("canceledAt", Date(date())),
            "endedAt" => ("endedAt", Date(date())),
            // The default upstream model drops fields outside its schema.
            _ => continue,
        };
        let invalid = match &binding {
            Text(value) => value.is_none(),
            Date(value) => value.is_none(),
            SeatCount(value) => value.is_none(),
            Boolean(value) => value.is_none(),
        };
        if invalid && (!value.is_null() || matches!(column, "plan" | "status")) {
            return Err(crate::AuthError::internal(format!(
                "Invalid Stripe subscription field {column}"
            )));
        }
        columns.push((column, binding));
    }
    Ok(columns)
}

/// Serialize optional Stripe dates with JavaScript's millisecond precision.
#[doc(hidden)]
pub fn serialize_stripe_date<S: serde::Serializer>(
    date: &Option<chrono::DateTime<chrono::Utc>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    date.as_ref()
        .map(|date| crate::utils::datetime::json_date_millis(date.timestamp_millis()))
        .serialize(serializer)
}

use super::StatelessStore;
use crate::store::{
    StripeCustomerReference, StripeSubscription, StripeSubscriptionColumn,
    StripeSubscriptionLookup, StripeSubscriptionStore, stripe_subscription_columns,
};
use crate::utils::json::JsValue;
use crate::{AuthResult, DatabaseError};
use serde_json::{Map, Value, json};

const CUSTOMER_FIELD: &str = "stripeCustomerId";

#[async_trait::async_trait]
impl StripeSubscriptionStore for StatelessStore {
    fn supports_stripe_customer_links(&self) -> bool {
        true
    }

    fn supports_stripe_customer_user_updates(&self) -> bool {
        true
    }

    async fn stripe_customer_id(
        &self,
        reference_id: &str,
        organization: bool,
    ) -> AuthResult<Option<String>> {
        if organization {
            return Ok(self
                .organization_state()?
                .organizations
                .get(reference_id)
                .and_then(|row| row.additional_fields.get(CUSTOMER_FIELD))
                .and_then(Value::as_str)
                .map(str::to_owned));
        }
        let key = self.user_key(reference_id);
        Ok(self
            .lock()?
            .users
            .iter()
            .find(|(candidate, _)| *candidate == key)
            .and_then(|(_, row)| row.extension_fields.get(CUSTOMER_FIELD))
            .and_then(JsValue::as_str)
            .map(str::to_owned))
    }

    async fn link_stripe_customer(
        &self,
        reference_id: &str,
        organization: bool,
        customer_id: &str,
    ) -> AuthResult<()> {
        if organization {
            if let Some(row) = self
                .organization_state()?
                .organizations
                .get_mut(reference_id)
            {
                _ = row
                    .additional_fields
                    .insert(CUSTOMER_FIELD.into(), json!(customer_id));
            }
        } else {
            let key = self.user_key(reference_id);
            for (_, row) in self
                .lock()?
                .users
                .iter_mut()
                .filter(|(candidate, _)| *candidate == key)
            {
                _ = row.omitted_fields.remove(CUSTOMER_FIELD);
                _ = row
                    .extension_fields
                    .insert(CUSTOMER_FIELD.into(), JsValue::String(customer_id.into()));
            }
        }
        Ok(())
    }

    async fn stripe_customer_references(
        &self,
        customer_id: &str,
        organizations: bool,
        limit: usize,
    ) -> AuthResult<Vec<StripeCustomerReference>> {
        let mut references: Vec<_> = self
            .lock()?
            .users
            .iter()
            .filter(|(_, row)| {
                row.extension_fields
                    .get(CUSTOMER_FIELD)
                    .and_then(JsValue::as_str)
                    == Some(customer_id)
            })
            .take(limit)
            .map(|(_, row)| StripeCustomerReference {
                reference_id: row.id.clone(),
                organization: false,
            })
            .collect();
        if organizations {
            references.extend(
                self.organization_state()?
                    .organizations
                    .values()
                    .filter(|row| {
                        row.additional_fields
                            .get(CUSTOMER_FIELD)
                            .and_then(Value::as_str)
                            == Some(customer_id)
                    })
                    .take(limit)
                    .map(|row| StripeCustomerReference {
                        reference_id: row.id.clone(),
                        organization: true,
                    }),
            );
        }
        Ok(references)
    }

    async fn list_stripe_customer_subscriptions(
        &self,
        customer_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>> {
        Ok(self
            .lock()?
            .subscriptions
            .values()
            .filter(|row| {
                row.fields.get(CUSTOMER_FIELD).and_then(Value::as_str) == Some(customer_id)
            })
            .take(limit)
            .cloned()
            .collect())
    }

    async fn list_active_subscriptions(
        &self,
        reference_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>> {
        Ok(self
            .lock()?
            .subscriptions
            .values()
            .filter(|row| row.belongs_to(reference_id) && row.active())
            .take(limit)
            .cloned()
            .collect())
    }

    async fn find_subscription(
        &self,
        lookup: StripeSubscriptionLookup<'_>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let state = self.lock()?;
        Ok(match lookup {
            StripeSubscriptionLookup::LocalId(id) => state.subscriptions.get(id),
            StripeSubscriptionLookup::StripeId(id) => state.subscriptions.values().find(|row| {
                row.fields
                    .get("stripeSubscriptionId")
                    .and_then(Value::as_str)
                    == Some(id)
            }),
        }
        .cloned())
    }

    async fn update_subscription(&self, id: &str, patch: Map<String, Value>) -> AuthResult<()> {
        let fields = stripe_subscription_columns(patch)?;
        if let Some(row) = self.lock()?.subscriptions.get_mut(id) {
            apply_columns(row, fields);
        }
        Ok(())
    }

    async fn update_subscription_returning(
        &self,
        id: &str,
        patch: Map<String, Value>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let fields = stripe_subscription_columns(patch)?;
        Ok(self.lock()?.subscriptions.get_mut(id).map(|row| {
            apply_columns(row, fields);
            row.clone()
        }))
    }

    async fn delete_subscription(&self, id: &str) -> AuthResult<()> {
        _ = self.lock()?.subscriptions.shift_remove(id);
        Ok(())
    }

    async fn find_incomplete_subscription(
        &self,
        reference: &str,
    ) -> AuthResult<Option<StripeSubscription>> {
        Ok(self
            .lock()?
            .subscriptions
            .values()
            .find(|row| row.belongs_to(reference) && row.status == "incomplete")
            .cloned())
    }

    async fn insert_subscription(
        &self,
        mut row: StripeSubscription,
    ) -> AuthResult<StripeSubscription> {
        let fields = stripe_subscription_columns(std::mem::take(&mut row.fields))?;
        let plan = row.plan.clone();
        let status = row.status.clone();
        apply_columns(&mut row, fields);
        row.plan = plan;
        row.status = status;
        _ = row
            .fields
            .entry("cancelAtPeriodEnd".into())
            .or_insert(Value::Bool(false));
        if row.id.is_empty() {
            row.id = self.generate_model_id("subscription")?;
        }
        let mut state = self.lock()?;
        let indexmap::map::Entry::Vacant(slot) = state.subscriptions.entry(row.id.clone()) else {
            return Err(DatabaseError::Constraint("duplicate key for subscription".into()).into());
        };
        _ = slot.insert(row.clone());
        Ok(row)
    }

    async fn has_trialed(&self, reference: &str) -> AuthResult<bool> {
        Ok(self.lock()?.subscriptions.values().any(|row| {
            row.belongs_to(reference)
                && (row.status == "trialing"
                    || ["trialStart", "trialEnd"]
                        .into_iter()
                        .any(|field| row.fields.get(field).is_some_and(|value| !value.is_null())))
        }))
    }
}

fn apply_columns(
    row: &mut StripeSubscription,
    columns: Vec<(&'static str, StripeSubscriptionColumn)>,
) {
    for (column, field) in columns {
        let value = match (column, field) {
            ("plan", StripeSubscriptionColumn::Text(Some(value))) => {
                row.plan = value;
                continue;
            }
            ("status", StripeSubscriptionColumn::Text(Some(value))) => {
                row.status = value;
                continue;
            }
            (_, StripeSubscriptionColumn::Text(value)) => json!(value),
            (_, StripeSubscriptionColumn::Date(value)) => json!(
                value.map(|at| crate::utils::datetime::json_date_millis(at.timestamp_millis()))
            ),
            (_, StripeSubscriptionColumn::SeatCount(value)) => json!(value),
            (_, StripeSubscriptionColumn::Boolean(value)) => json!(value),
        };
        _ = row.fields.insert(column.into(), value);
    }
}

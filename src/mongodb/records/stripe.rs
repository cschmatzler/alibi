use super::{bson_date, compare, from_bson, optional_text, text};
use crate::mongodb::{MongoAdapter, MongoConnector, MongoOperator, MongoPredicate, MongoQuery};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::AuthResult;
use alibi_core::config::FindManyLimit;
use alibi_core::store::{
    StripeCustomerReference, StripeSubscription, StripeSubscriptionColumn,
    StripeSubscriptionLookup, StripeSubscriptionStore, stripe_subscription_columns,
};
use serde_json::{Map, Value};

const SUBSCRIPTION: &str = "subscription";
const CUSTOMER_ID: &str = "stripeCustomerId";

fn customer_model(organization: bool) -> &'static str {
    if organization { "organization" } else { "user" }
}

fn columns(patch: impl IntoIterator<Item = (String, Value)>) -> AuthResult<Document> {
    Ok(stripe_subscription_columns(patch)?
        .into_iter()
        .map(|(field, column)| {
            use StripeSubscriptionColumn::{Boolean, Date, SeatCount, Text};
            let value = match column {
                Text(value) => value.map_or(Bson::Null, Bson::String),
                Boolean(value) => value.map_or(Bson::Null, Bson::Boolean),
                Date(value) => value.map_or(Bson::Null, |value| Bson::DateTime(bson_date(value))),
                SeatCount(value) => value.map_or(Bson::Null, Bson::Double),
            };
            (field.to_owned(), value)
        })
        .collect())
}

fn subscription(mut row: Document) -> AuthResult<StripeSubscription> {
    let id = text(&row, "id")?;
    let reference_id = text(&row, "referenceId")?;
    let plan = text(&row, "plan")?;
    let status = text(&row, "status")?;
    for field in ["id", "referenceId", "plan", "status"] {
        _ = row.remove(field);
    }
    let fields = row
        .into_iter()
        .filter(|(_, value)| !matches!(value, Bson::Undefined))
        .map(|(name, value)| Ok((name, from_bson(value).to_json_value()?)))
        .collect::<AuthResult<_>>()?;
    Ok(StripeSubscription {
        id,
        reference_id,
        plan,
        status,
        fields,
    })
}

fn query_limit(limit: FindManyLimit) -> f64 {
    // Rust callers use usize::MAX for an unbounded page. MongoDB applies no
    // aggregation limit for zero, also the upstream numeric zero behavior.
    if matches!(limit, FindManyLimit::Integer(usize::MAX)) {
        0.0
    } else {
        limit.as_number()
    }
}

impl MongoAdapter {
    async fn stripe_page(
        &self,
        filter: &[MongoPredicate],
        limit: FindManyLimit,
    ) -> AuthResult<Vec<StripeSubscription>> {
        if matches!(limit, FindManyLimit::Integer(0)) {
            return Ok(Vec::new());
        }
        self.operations()
            .find_many(
                SUBSCRIPTION,
                MongoQuery {
                    filter,
                    limit: Some(query_limit(limit)),
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .map(subscription)
            .collect()
    }

    async fn stripe_row(
        &self,
        filter: &[MongoPredicate],
    ) -> AuthResult<Option<StripeSubscription>> {
        self.operations()
            .find_one(
                SUBSCRIPTION,
                MongoQuery {
                    filter,
                    ..MongoQuery::default()
                },
            )
            .await?
            .map(subscription)
            .transpose()
    }
}

#[async_trait::async_trait]
impl StripeSubscriptionStore for MongoAdapter {
    fn supports_stripe_customer_links(&self) -> bool {
        true
    }

    fn supports_stripe_customer_user_updates(&self) -> bool {
        true
    }

    async fn stripe_customer_id(&self, id: &str, organization: bool) -> AuthResult<Option<String>> {
        let filter = [MongoPredicate::equal("id", id)];
        let row = self
            .operations()
            .find_one(
                customer_model(organization),
                MongoQuery {
                    filter: &filter,
                    select: Some(&[CUSTOMER_ID]),
                    ..MongoQuery::default()
                },
            )
            .await?;
        Ok(row
            .as_ref()
            .map(|row| optional_text(row, CUSTOMER_ID))
            .transpose()?
            .flatten())
    }

    async fn link_stripe_customer(
        &self,
        id: &str,
        organization: bool,
        customer_id: &str,
    ) -> AuthResult<()> {
        _ = self
            .operations()
            .update(
                customer_model(organization),
                &[MongoPredicate::equal("id", id)],
                doc! {
                    CUSTOMER_ID: customer_id,
                },
            )
            .await?;
        Ok(())
    }

    async fn stripe_customer_references(
        &self,
        customer_id: &str,
        organizations: bool,
        limit: usize,
    ) -> AuthResult<Vec<StripeCustomerReference>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let filter = [MongoPredicate::equal(CUSTOMER_ID, customer_id)];
        let mut operations = self.operations();
        let mut references = Vec::new();
        for organization in [false, true]
            .into_iter()
            .take(if organizations { 2 } else { 1 })
        {
            let rows = operations
                .find_many(
                    customer_model(organization),
                    MongoQuery {
                        filter: &filter,
                        select: Some(&["id"]),
                        limit: Some(query_limit(FindManyLimit::Integer(limit))),
                        ..MongoQuery::default()
                    },
                )
                .await?;
            for row in rows {
                references.push(StripeCustomerReference {
                    reference_id: text(&row, "id")?,
                    organization,
                });
            }
        }
        Ok(references)
    }

    async fn list_stripe_customer_subscriptions(
        &self,
        customer: &str,
        limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>> {
        self.list_stripe_customer_subscriptions_page(customer, FindManyLimit::Integer(limit))
            .await
    }

    async fn list_stripe_customer_subscriptions_page(
        &self,
        customer: &str,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<StripeSubscription>> {
        self.stripe_page(&[MongoPredicate::equal(CUSTOMER_ID, customer)], limit)
            .await
    }

    async fn list_active_subscriptions(
        &self,
        reference: &str,
        limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>> {
        self.list_active_subscriptions_page(reference, FindManyLimit::Integer(limit))
            .await
    }

    async fn list_active_subscriptions_page(
        &self,
        reference: &str,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<StripeSubscription>> {
        self.stripe_page(
            &[
                MongoPredicate::equal("referenceId", reference),
                compare(
                    "status",
                    MongoOperator::In,
                    Bson::Array(vec!["active".into(), "trialing".into()]),
                ),
            ],
            limit,
        )
        .await
    }

    async fn find_subscription(
        &self,
        lookup: StripeSubscriptionLookup<'_>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let (field, id) = match lookup {
            StripeSubscriptionLookup::LocalId(id) => ("id", id),
            StripeSubscriptionLookup::StripeId(id) => ("stripeSubscriptionId", id),
        };
        self.stripe_row(&[MongoPredicate::equal(field, id)]).await
    }

    async fn update_subscription(&self, id: &str, patch: Map<String, Value>) -> AuthResult<()> {
        let set = columns(patch)?;
        if !set.is_empty() {
            _ = self
                .operations()
                .update(SUBSCRIPTION, &[MongoPredicate::equal("id", id)], set)
                .await?;
        }
        Ok(())
    }

    async fn update_subscription_returning(
        &self,
        id: &str,
        patch: Map<String, Value>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let set = columns(patch)?;
        let filter = [MongoPredicate::equal("id", id)];
        if set.is_empty() {
            return self.stripe_row(&filter).await;
        }
        self.operations()
            .update(SUBSCRIPTION, &filter, set)
            .await?
            .map(subscription)
            .transpose()
    }

    async fn delete_subscription(&self, id: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(SUBSCRIPTION, &[MongoPredicate::equal("id", id)])
            .await?)
    }

    async fn find_incomplete_subscription(
        &self,
        reference: &str,
    ) -> AuthResult<Option<StripeSubscription>> {
        self.stripe_row(&[
            MongoPredicate::equal("referenceId", reference),
            MongoPredicate::equal("status", "incomplete"),
        ])
        .await
    }

    async fn insert_subscription(&self, row: StripeSubscription) -> AuthResult<StripeSubscription> {
        let mut document = columns(row.fields)?;
        if !document.contains_key("cancelAtPeriodEnd") {
            _ = document.insert("cancelAtPeriodEnd", false);
        }
        document.extend(
            doc! { "referenceId": row.reference_id, "plan": row.plan, "status": row.status },
        );
        if !row.id.is_empty() {
            _ = document.insert("id", row.id);
        }
        subscription(self.operations().create(SUBSCRIPTION, document).await?)
    }

    async fn has_trialed(&self, reference: &str) -> AuthResult<bool> {
        let filter = [
            MongoPredicate::equal("referenceId", reference),
            MongoPredicate {
                connector: MongoConnector::Or,
                ..compare("trialStart", MongoOperator::NotEqual, Bson::Null)
            },
            MongoPredicate {
                connector: MongoConnector::Or,
                ..compare("trialEnd", MongoOperator::NotEqual, Bson::Null)
            },
            MongoPredicate {
                connector: MongoConnector::Or,
                ..MongoPredicate::equal("status", "trialing")
            },
        ];
        Ok(self
            .operations()
            .find_one(
                SUBSCRIPTION,
                MongoQuery {
                    filter: &filter,
                    select: Some(&["id"]),
                    ..MongoQuery::default()
                },
            )
            .await?
            .is_some())
    }
}

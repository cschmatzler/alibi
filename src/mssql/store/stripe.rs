use super::{
    MssqlStore, filter,
    values::{Bindings, additional_fields, id, iso, optional_text, required},
};
use crate::mssql::{MssqlComparison as Compare, MssqlFilter, MssqlRelation, Row, ToSql};
use crate::mssql::{
    migrations::{
        add_column_statement,
        mapping::{MigrationTable, valid_identifier},
        quote_identifier,
    },
    query_error,
};
use alibi_core::{
    AuthResult,
    config::FindManyLimit,
    store::{
        StripeCustomerReference, StripeSubscription, StripeSubscriptionColumn,
        StripeSubscriptionLookup, StripeSubscriptionStore, stripe_subscription_columns,
    },
    utils::json::JsValue,
};
use alibi_schema_registry::{MSSQL_STRIPE_SCHEMA, MSSQL_STRIPE_SERIAL_SCHEMA};
use async_trait::async_trait;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const MODEL: MssqlRelation<'_> = MssqlRelation {
    table: "subscription",
    schema: None,
    id: "id",
};
const CUSTOMER: &str = "stripeCustomerId";

fn decode(row: Row) -> AuthResult<StripeSubscription> {
    let extra = additional_fields(&row, &["id", "plan", "referenceId", "status"])?;
    let fields = extra
        .into_iter()
        .map(|(name, mut value)| {
            if name == "cancelAtPeriodEnd"
                && let JsValue::Number(number) = value
            {
                value = JsValue::Bool(number == 1.0);
            }
            Ok((name.to_utf8_binding(), value.to_json_value()?))
        })
        .collect::<AuthResult<BTreeMap<_, _>>>()?;
    Ok(StripeSubscription {
        id: id(&row, "id")?,
        plan: required::<&str>(&row, "plan")?.to_owned(),
        reference_id: required::<&str>(&row, "referenceId")?.to_owned(),
        status: required::<&str>(&row, "status")?.to_owned(),
        fields,
    })
}

fn bindings(fields: impl IntoIterator<Item = (String, Value)>) -> AuthResult<Bindings> {
    let mut bindings = Bindings::default();
    for (column, field) in stripe_subscription_columns(fields)? {
        match field {
            StripeSubscriptionColumn::Text(value) => bindings.text(column, value),
            StripeSubscriptionColumn::Date(value) => bindings.text(column, value.map(iso)),
            StripeSubscriptionColumn::SeatCount(value) => {
                bindings.native(column, &value.map_or(JsValue::Null, JsValue::Number))?;
            }
            StripeSubscriptionColumn::Boolean(value) => {
                bindings.native(column, &value.map_or(JsValue::Null, JsValue::Bool))?;
            }
        }
    }
    Ok(bindings)
}

impl MssqlStore {
    /// Install the SQL Server Stripe model and customer reference columns.
    pub async fn migrate_stripe(&self, organizations: bool) -> AuthResult<()> {
        self.migrate_stripe_schema(organizations, true).await
    }

    /// Install Stripe customer columns for a plugin without subscriptions.
    ///
    /// # Errors
    /// Returns a database error if the customer columns cannot be installed.
    pub async fn migrate_stripe_customer_columns(&self, organizations: bool) -> AuthResult<()> {
        self.migrate_stripe_schema(organizations, false).await
    }

    async fn migrate_stripe_schema(
        &self,
        organizations: bool,
        subscriptions: bool,
    ) -> AuthResult<()> {
        const USER_COLUMN: &str = r#"alter table "user" add "stripeCustomerId" varchar(8000);"#;
        let mut artifact = if !subscriptions {
            std::borrow::Cow::Owned(format!("-- Stripe customer columns.\n\n{USER_COLUMN}"))
        } else if self.config.advanced.database.serial_ids() {
            std::borrow::Cow::Borrowed(MSSQL_STRIPE_SERIAL_SCHEMA)
        } else {
            std::borrow::Cow::Borrowed(MSSQL_STRIPE_SCHEMA)
        };
        let column = self.physical_user_field(CUSTOMER);
        let mapped = column != CUSTOMER;
        if mapped && !valid_identifier(column) {
            return Err(alibi_core::AuthError::config(
                "Invalid SQL Server Stripe customer column",
            ));
        }
        if mapped {
            artifact = std::borrow::Cow::Owned(artifact.replacen(USER_COLUMN, "", 1));
        }
        if organizations {
            artifact.to_mut().push_str(
                "\n\nalter table \"organization\" add \"stripeCustomerId\" varchar(8000);",
            );
        }
        self.database
            .apply_schema_assets_after(&[&artifact], async |connection, schema| {
                if mapped {
                    let (table, _) = MigrationTable::adopt(connection, schema, "user", "user")
                        .await?
                        .ok_or_else(|| {
                            alibi_core::AuthError::config("Missing SQL Server user table")
                        })?;
                    let name = quote_identifier(column);
                    let ddl = format!("ALTER TABLE {} ADD {name} varchar(8000)", table.sql());
                    _ = add_column_statement(&ddl, &table.schema, &table.name, column)
                        .execute(connection)
                        .await
                        .map_err(query_error)?;
                }
                Ok(())
            })
            .await
    }

    fn stripe_model(&self, organizations: bool) -> (MssqlRelation<'_>, &str) {
        let table = if organizations {
            "organization"
        } else {
            "user"
        };
        let field = if organizations {
            CUSTOMER
        } else {
            self.physical_user_field(CUSTOMER)
        };
        (
            MssqlRelation {
                table,
                schema: None,
                id: "id",
            },
            field,
        )
    }

    async fn subscription_page(
        &self,
        scope: MssqlFilter<'_>,
        limit: f64,
    ) -> AuthResult<Vec<StripeSubscription>> {
        MODEL
            .find_many_source(
                &mut self.database.connect().await?,
                &[],
                scope,
                None,
                Some(limit),
                None,
            )
            .await?
            .into_iter()
            .map(decode)
            .collect()
    }

    async fn first_subscription(
        &self,
        scope: MssqlFilter<'_>,
    ) -> AuthResult<Option<StripeSubscription>> {
        MODEL
            .find_many(
                &mut self.database.connect().await?,
                &[],
                scope,
                None,
                Some(1),
                None,
            )
            .await?
            .pop()
            .map(decode)
            .transpose()
    }
}

#[async_trait]
impl StripeSubscriptionStore for MssqlStore {
    fn supports_stripe_customer_links(&self) -> bool {
        true
    }

    fn supports_stripe_customer_user_updates(&self) -> bool {
        true
    }

    async fn stripe_customer_id(
        &self,
        reference: &str,
        organization: bool,
    ) -> AuthResult<Option<String>> {
        let (relation, field) = self.stripe_model(organization);
        let scope = [(relation.id, Compare::Equal(&reference))];
        let row = relation
            .find_many(
                &mut self.database.connect().await?,
                &[field],
                filter(&scope),
                None,
                Some(1),
                None,
            )
            .await?
            .pop();
        Ok(row
            .as_ref()
            .map(|row| optional_text(row, field))
            .transpose()?
            .flatten())
    }

    async fn link_stripe_customer(
        &self,
        reference: &str,
        organization: bool,
        customer_id: &str,
    ) -> AuthResult<()> {
        let (relation, field) = self.stripe_model(organization);
        let scope = [(relation.id, Compare::Equal(&reference))];
        _ = relation
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &[(field, &customer_id)],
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
        let mut connection = self.database.connect().await?;
        let mut references = Vec::new();
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        for organization in [false, true]
            .into_iter()
            .take(if organizations { 2 } else { 1 })
        {
            let (relation, field) = self.stripe_model(organization);
            let scope = [(field, Compare::Equal(&customer_id))];
            for row in relation
                .find_many(
                    &mut connection,
                    &[relation.id],
                    filter(&scope),
                    None,
                    Some(limit),
                    None,
                )
                .await?
            {
                references.push(StripeCustomerReference {
                    reference_id: id(&row, relation.id)?,
                    organization,
                });
            }
        }
        Ok(references)
    }

    async fn list_stripe_customer_subscriptions(
        &self,
        customer_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>> {
        self.list_stripe_customer_subscriptions_page(customer_id, FindManyLimit::Integer(limit))
            .await
    }

    async fn list_stripe_customer_subscriptions_page(
        &self,
        customer_id: &str,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<StripeSubscription>> {
        let scope = [(CUSTOMER, Compare::Equal(&customer_id))];
        self.subscription_page(filter(&scope), limit.as_number())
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
        let statuses: [&dyn ToSql; 2] = [&"active", &"trialing"];
        let scope = [
            ("referenceId", Compare::Equal(&reference)),
            ("status", Compare::In(&statuses)),
        ];
        self.subscription_page(filter(&scope), limit.as_number())
            .await
    }

    async fn find_subscription(
        &self,
        lookup: StripeSubscriptionLookup<'_>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let (column, value) = match lookup {
            StripeSubscriptionLookup::LocalId(id) => (MODEL.id, id),
            StripeSubscriptionLookup::StripeId(id) => ("stripeSubscriptionId", id),
        };
        let scope = [(column, Compare::Equal(&value))];
        self.first_subscription(filter(&scope)).await
    }

    async fn find_incomplete_subscription(
        &self,
        reference: &str,
    ) -> AuthResult<Option<StripeSubscription>> {
        let scope = [
            ("referenceId", Compare::Equal(&reference)),
            ("status", Compare::Equal(&"incomplete")),
        ];
        self.first_subscription(filter(&scope)).await
    }

    async fn update_subscription(&self, id: &str, patch: Map<String, Value>) -> AuthResult<()> {
        let bindings = bindings(patch)?;
        let parameters = bindings.parameters();
        if parameters.is_empty() {
            return Ok(());
        }
        let scope = [(MODEL.id, Compare::Equal(&id))];
        _ = MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &parameters,
            )
            .await?;
        Ok(())
    }

    async fn update_subscription_returning(
        &self,
        id: &str,
        patch: Map<String, Value>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let bindings = bindings(patch)?;
        let parameters = bindings.parameters();
        let scope = [(MODEL.id, Compare::Equal(&id))];
        if parameters.is_empty() {
            return self.first_subscription(filter(&scope)).await;
        }
        MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &parameters,
            )
            .await?
            .map(decode)
            .transpose()
    }

    async fn insert_subscription(&self, row: StripeSubscription) -> AuthResult<StripeSubscription> {
        let mut bindings = bindings(row.fields)?;
        let id = if row.id.is_empty() {
            self.new_id(MODEL.table)?
        } else {
            Some(row.id)
        };
        if id.is_some() {
            bindings.text(MODEL.id, id);
        }
        bindings.text("plan", Some(row.plan));
        bindings.text("status", Some(row.status));
        bindings.text("referenceId", Some(row.reference_id));
        decode(
            MODEL
                .insert(&mut self.database.connect().await?, &bindings.parameters())
                .await?,
        )
    }

    async fn delete_subscription(&self, id: &str) -> AuthResult<()> {
        let scope = [(MODEL.id, Compare::Equal(&id))];
        _ = MODEL
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn has_trialed(&self, reference: &str) -> AuthResult<bool> {
        let all = [("referenceId", Compare::Equal(&reference))];
        let any = [
            ("trialStart", Compare::IsNotNull),
            ("trialEnd", Compare::IsNotNull),
            ("status", Compare::Equal(&"trialing")),
        ];
        Ok(self
            .first_subscription(MssqlFilter {
                all: &all,
                any: &any,
            })
            .await?
            .is_some())
    }
}

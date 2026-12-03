use super::{SqlxStore, entities::subscription::Model};
use crate::model::{self, ActiveRow, SqlxModel};
use crate::pool::{Engine, Exec};
use crate::schema::SqlxUserModel;
use crate::sql::Sql;
use crate::value::SqlxValue;
use alibi_core::store::{
    StripeCustomerReference, StripeSubscription, StripeSubscriptionColumn,
    StripeSubscriptionLookup, StripeSubscriptionStore, stripe_subscription_columns,
};
use alibi_core::{AuthResult, AuthSchema, AuthUser};
use serde_json::{Map, Value};

const TABLE: &str = Model::TABLE;
const CUSTOMER: &str = "stripeCustomerId";

impl<S: AuthSchema> SqlxStore<S> {
    /// Install Stripe customer columns and the subscription table after the auth schema.
    ///
    /// # Errors
    /// Returns database errors and leaves the transaction unapplied.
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
        let organization = &self.organization_models.organization;
        let targets = [
            (
                S::User::storage_table_name(),
                self.configured_customer_field(),
            ),
            (
                organization.table(),
                organization.physical(CUSTOMER).unwrap_or(CUSTOMER),
            ),
        ];
        let targets = &targets[..if organizations { 2 } else { 1 }];
        #[cfg(feature = "d1")]
        if let crate::SqlxPool::D1(pool) = self.pool() {
            let exec = self.exec();
            let statements = stripe_migration_statements(exec, targets, subscriptions).await?;
            if statements.is_empty() {
                return Ok(());
            }
            if let Err(error) = exec.execute_d1_batch(pool, statements).await {
                if !error
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("duplicate column name")
                {
                    return Err(error);
                }
                // Another installer may have added a column between introspection and the batch.
                let statements = stripe_migration_statements(exec, targets, subscriptions).await?;
                if !statements.is_empty() {
                    _ = exec.execute_d1_batch(pool, statements).await?;
                }
            }
            return Ok(());
        }
        self.in_transaction(true, async move |tx| {
            let exec = Exec::tx(tx);
            for statement in stripe_migration_statements(exec, targets, subscriptions).await? {
                _ = exec.execute(statement).await?;
            }
            Ok(())
        })
        .await
    }

    fn configured_customer_field(&self) -> &str {
        self.config
            .user
            .additional_fields
            .get(CUSTOMER)
            .and_then(|field| field.field_name.as_deref())
            .unwrap_or(CUSTOMER)
    }
}

async fn stripe_migration_statements(
    exec: Exec<'_>,
    targets: &[(&str, &str)],
    subscriptions: bool,
) -> AuthResult<Vec<Sql>> {
    let mut statements = Vec::new();
    for &(table, column) in targets {
        if !super::migrator::has_column(exec, table, column).await? {
            let mut sql = Sql::with(exec.engine(), "ALTER TABLE ");
            sql.ident(table);
            sql.push(" ADD COLUMN ");
            sql.ident(column);
            sql.push(" text");
            statements.push(sql);
        }
    }
    if subscriptions {
        let schema = match exec.engine() {
            Engine::Sqlite => alibi_schema_registry::SQLITE_STRIPE_SCHEMA,
            Engine::Postgres => alibi_schema_registry::POSTGRES_STRIPE_SCHEMA,
        };
        let schema = schema.replacen("create table ", "create table if not exists ", 1);
        statements.push(Sql::with(exec.engine(), &schema));
    }
    Ok(statements)
}

#[async_trait::async_trait]
impl<S: AuthSchema> StripeSubscriptionStore for SqlxStore<S>
where
    S::User: SqlxUserModel,
{
    fn supports_stripe_customer_links(&self) -> bool {
        true
    }

    fn supports_stripe_customer_user_updates(&self) -> bool {
        let (_, _, field) = self.stripe_customer_model(false);
        S::User::COLUMNS.iter().any(|column| column.name == field)
    }

    async fn stripe_customer_id(
        &self,
        reference: &str,
        organization: bool,
    ) -> AuthResult<Option<String>> {
        let (table, id, customer) = self.stripe_customer_model(organization);
        let mut sql = Sql::with(self.exec().engine(), "SELECT ");
        sql.column(table, customer);
        sql.push(" FROM ");
        sql.ident(table);
        sql.push(" WHERE ");
        self.stripe_reference_predicate(&mut sql, table, id, reference, organization)?;
        model::limit_one(&mut sql);
        Ok(self
            .exec()
            .fetch_scalar::<Option<String>>(sql)
            .await?
            .flatten())
    }

    async fn link_stripe_customer(
        &self,
        reference: &str,
        organization: bool,
        customer_id: &str,
    ) -> AuthResult<()> {
        let (table, id, customer) = self.stripe_customer_model(organization);
        let mut sql = Sql::with(self.exec().engine(), "UPDATE ");
        sql.ident(table);
        sql.push(" SET ");
        sql.ident(customer);
        sql.push(" = ");
        sql.bind(customer_id);
        sql.push(" WHERE ");
        self.stripe_reference_predicate(&mut sql, table, id, reference, organization)?;
        let _ = self.exec().execute(sql).await?;
        Ok(())
    }

    async fn stripe_customer_references(
        &self,
        customer_id: &str,
        organizations: bool,
        limit: usize,
    ) -> AuthResult<Vec<StripeCustomerReference>> {
        let mut references = Vec::new();
        for organization in [false, true]
            .into_iter()
            .take(if organizations { 2 } else { 1 })
        {
            let (table, id, customer) = self.stripe_customer_model(organization);
            let mut sql = Sql::with(self.exec().engine(), "SELECT CAST(");
            sql.column(table, id);
            sql.push(" AS TEXT) FROM ");
            sql.ident(table);
            sql.push(" WHERE ");
            sql.compare(table, customer, " = ", customer_id);
            sql.push(" LIMIT ");
            sql.bind(i64::try_from(limit).unwrap_or(i64::MAX));
            references.extend(
                self.exec()
                    .fetch_all_scalar::<String>(sql)
                    .await?
                    .into_iter()
                    .map(|reference_id| StripeCustomerReference {
                        reference_id,
                        organization,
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
        self.list_stripe_customer_subscriptions_page(
            customer_id,
            alibi_core::config::FindManyLimit::Integer(limit),
        )
        .await
    }

    async fn list_stripe_customer_subscriptions_page(
        &self,
        customer_id: &str,
        limit: alibi_core::config::FindManyLimit,
    ) -> AuthResult<Vec<StripeSubscription>> {
        let mut sql = select_by(self.exec(), "stripeCustomerId", customer_id);
        super::bind_limit(&mut sql, limit);
        self.exec()
            .fetch_all::<Model>(sql)
            .await?
            .into_iter()
            .map(subscription)
            .collect()
    }

    async fn list_active_subscriptions(
        &self,
        reference: &str,
        limit: usize,
    ) -> AuthResult<Vec<StripeSubscription>> {
        self.list_active_subscriptions_page(
            reference,
            alibi_core::config::FindManyLimit::Integer(limit),
        )
        .await
    }

    async fn list_active_subscriptions_page(
        &self,
        reference: &str,
        limit: alibi_core::config::FindManyLimit,
    ) -> AuthResult<Vec<StripeSubscription>> {
        if matches!(limit, alibi_core::config::FindManyLimit::Integer(0)) {
            return Ok(Vec::new());
        }
        let mut sql = select_by(self.exec(), "referenceId", reference);
        sql.push(" AND ");
        sql.column(TABLE, "status");
        sql.push(" IN ('active', 'trialing')");
        super::bind_limit(&mut sql, limit);
        self.exec()
            .fetch_all::<Model>(sql)
            .await?
            .into_iter()
            .map(subscription)
            .collect()
    }

    async fn find_subscription(
        &self,
        lookup: StripeSubscriptionLookup<'_>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let (column, value) = match lookup {
            StripeSubscriptionLookup::LocalId(id) => ("id", id),
            StripeSubscriptionLookup::StripeId(id) => ("stripeSubscriptionId", id),
        };
        let mut sql = select_by(self.exec(), column, value);
        model::limit_one(&mut sql);
        self.exec()
            .fetch_optional::<Model>(sql)
            .await?
            .map(subscription)
            .transpose()
    }

    async fn update_subscription(&self, id: &str, patch: Map<String, Value>) -> AuthResult<()> {
        let mut row = subscription_columns(patch)?;
        if row.changed().next().is_none() {
            return Ok(());
        }
        row.unchanged("id", id);
        let _ = model::update::<Model>(self.exec(), &row).await?;
        Ok(())
    }

    async fn update_subscription_returning(
        &self,
        id: &str,
        patch: Map<String, Value>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let mut row = subscription_columns(patch)?;
        row.unchanged("id", id);
        model::update::<Model>(self.exec(), &row)
            .await?
            .map(subscription)
            .transpose()
    }

    async fn delete_subscription(&self, id: &str) -> AuthResult<()> {
        let _ = self
            .exec()
            .execute(model::delete_by_id::<Model>(self.exec(), id))
            .await?;
        Ok(())
    }

    async fn find_incomplete_subscription(
        &self,
        reference: &str,
    ) -> AuthResult<Option<StripeSubscription>> {
        let mut sql = select_by(self.exec(), "referenceId", reference);
        sql.push(" AND ");
        sql.compare(TABLE, "status", " = ", "incomplete");
        model::limit_one(&mut sql);
        self.exec()
            .fetch_optional::<Model>(sql)
            .await?
            .map(subscription)
            .transpose()
    }

    async fn insert_subscription(&self, row: StripeSubscription) -> AuthResult<StripeSubscription> {
        let mut active = subscription_columns(row.fields)?;
        let id = if row.id.is_empty() {
            self.generated_id(self.exec(), TABLE, TABLE, "id")
                .await?
                .unwrap_or_else(|| alibi_core::utils::id::generate_id(32))
        } else {
            row.id
        };
        active.set("id", id);
        active.set("referenceId", row.reference_id);
        active.set("plan", row.plan);
        active.set("status", row.status);
        subscription(model::insert::<Model>(self.exec(), &active).await?)
    }

    async fn has_trialed(&self, reference: &str) -> AuthResult<bool> {
        let mut sql = select_by(self.exec(), "referenceId", reference);
        sql.push(" AND (");
        for column in ["trialStart", "trialEnd"] {
            sql.column(TABLE, column);
            sql.push(" IS NOT NULL OR ");
        }
        sql.compare(TABLE, "status", " = ", "trialing");
        sql.push(")");
        model::limit_one(&mut sql);
        Ok(self.exec().fetch_optional::<Model>(sql).await?.is_some())
    }
}

impl<S: AuthSchema> SqlxStore<S>
where
    S::User: SqlxUserModel,
{
    fn stripe_customer_model(&self, organization: bool) -> (&'static str, &'static str, &str) {
        if organization {
            let model = &self.organization_models.organization;
            return (
                model.table(),
                model.physical("id").unwrap_or("id"),
                model.physical(CUSTOMER).unwrap_or(CUSTOMER),
            );
        }
        let field = self.configured_customer_field();
        (
            S::User::TABLE,
            S::User::id_column(),
            S::User::list_users_column(field).unwrap_or(field),
        )
    }

    fn stripe_reference_predicate(
        &self,
        sql: &mut Sql,
        table: &str,
        id: &str,
        reference: &str,
        organization: bool,
    ) -> AuthResult<()> {
        if organization {
            return self
                .organization_models
                .organization
                .compare(sql, "id", " = ", reference);
        }
        sql.compare(table, id, " = ", S::User::parse_id(reference)?);
        Ok(())
    }
}

fn select_by(exec: Exec<'_>, column: &str, value: &str) -> Sql {
    let mut sql = model::select_model::<Model>(exec);
    sql.push(" WHERE ");
    sql.compare(TABLE, column, " = ", value);
    sql
}

fn subscription_columns(
    fields: impl IntoIterator<Item = (String, Value)>,
) -> AuthResult<ActiveRow> {
    let mut row = ActiveRow::new();
    for (column, value) in stripe_subscription_columns(fields)? {
        let value = match value {
            StripeSubscriptionColumn::Text(value) => value.into_sql_value(),
            StripeSubscriptionColumn::Date(value) => value.into_sql_value(),
            StripeSubscriptionColumn::SeatCount(value) => value.map(crate::Number).into_sql_value(),
            StripeSubscriptionColumn::Boolean(value) => value.into_sql_value(),
        };
        row.set(column, value);
    }
    Ok(row)
}

fn subscription(row: Model) -> AuthResult<StripeSubscription> {
    Ok(serde_json::from_value(serde_json::to_value(row)?)?)
}

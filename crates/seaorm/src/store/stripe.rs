use super::{
    SeaOrmStore,
    entities::subscription::{ActiveModel, Column, Entity, Model},
    map_db_err,
};
use crate::schema::SeaOrmUserModel;
use alibi_core::store::{
    StripeCustomerReference, StripeSubscription, StripeSubscriptionColumn,
    StripeSubscriptionLookup, StripeSubscriptionStore, stripe_subscription_columns,
};
use alibi_core::{AuthError, AuthResult, AuthSchema, AuthUser};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DbBackend, EntityName, EntityTrait,
    ExprTrait, FromQueryResult, IdenStatic, Iterable, QueryFilter, Set,
    sea_query::{Alias, Expr, Query},
};
use serde_json::{Map, Value};

const TABLE: &str = "subscription";
const CUSTOMER: &str = "stripeCustomerId";

impl<S: AuthSchema> SeaOrmStore<S> {
    /// Install Stripe customer columns and the subscription table after the auth schema.
    ///
    /// # Errors
    /// Returns migration or connection errors.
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
        let tx = self.scoped_connection().begin_immediate().await?;
        let (schema, quote) = match tx.get_database_backend() {
            DbBackend::Sqlite => (alibi_schema_registry::SQLITE_STRIPE_SCHEMA, '"'),
            DbBackend::Postgres => (alibi_schema_registry::POSTGRES_STRIPE_SCHEMA, '"'),
            DbBackend::MySql => (alibi_schema_registry::MYSQL_STRIPE_SCHEMA, '`'),
            _ => return Err(AuthError::config("Unsupported Stripe migration dialect")),
        };
        for (table, column) in [
            (
                S::User::storage_table_name(),
                self.configured_customer_field(),
            ),
            ("organization", CUSTOMER),
        ]
        .into_iter()
        .take(if organizations { 2 } else { 1 })
        {
            if !tx.has_column(table, column).await.map_err(map_db_err)? {
                let table = table.replace(quote, &format!("{quote}{quote}"));
                let column = column.replace(quote, &format!("{quote}{quote}"));
                let sql = format!(
                    "ALTER TABLE {quote}{table}{quote} ADD COLUMN {quote}{column}{quote} text"
                );
                let _ = tx.execute_unprepared(&sql).await.map_err(map_db_err)?;
            }
        }
        if subscriptions {
            let schema = schema.replacen("create table ", "create table if not exists ", 1);
            _ = tx.execute_unprepared(&schema).await.map_err(map_db_err)?;
        }
        tx.commit().await.map_err(map_db_err)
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

#[async_trait::async_trait]
impl<S: AuthSchema> StripeSubscriptionStore for SeaOrmStore<S>
where
    S::User: SeaOrmUserModel,
{
    fn supports_stripe_customer_links(&self) -> bool {
        true
    }

    fn supports_stripe_customer_user_updates(&self) -> bool {
        let field = self.configured_customer_field();
        S::User::list_users_column(field).is_some()
            || <S::User as SeaOrmUserModel>::Column::iter().any(|column| column.as_str() == field)
    }

    async fn stripe_customer_id(
        &self,
        reference: &str,
        organization: bool,
    ) -> AuthResult<Option<String>> {
        let (table, id, customer) = self.stripe_customer_model(organization);
        let db = self.scoped_connection();
        let mut query = Query::select();
        _ = query
            .column(Alias::new(customer))
            .from(Alias::new(table))
            .and_where(
                Expr::col(Alias::new(id))
                    .eq(Self::stripe_reference_value(reference, organization)?),
            )
            .limit(1);
        let row = db
            .query_one_raw(db.get_database_backend().build(&query))
            .await
            .map_err(map_db_err)?;
        row.map(|row| {
            row.try_get_by_index::<Option<String>>(0)
                .map_err(map_db_err)
        })
        .transpose()
        .map(Option::flatten)
    }

    async fn link_stripe_customer(
        &self,
        reference: &str,
        organization: bool,
        customer_id: &str,
    ) -> AuthResult<()> {
        let (table, id, customer) = self.stripe_customer_model(organization);
        let db = self.scoped_connection();
        let mut query = Query::update();
        _ = query
            .table(Alias::new(table))
            .value(Alias::new(customer), customer_id)
            .and_where(
                Expr::col(Alias::new(id))
                    .eq(Self::stripe_reference_value(reference, organization)?),
            );
        let _ = db
            .execute_raw(db.get_database_backend().build(&query))
            .await
            .map_err(map_db_err)?;
        Ok(())
    }

    async fn stripe_customer_references(
        &self,
        customer_id: &str,
        organizations: bool,
        limit: usize,
    ) -> AuthResult<Vec<StripeCustomerReference>> {
        let db = self.scoped_connection();
        let backend = db.get_database_backend();
        let mut references = Vec::new();
        for organization in [false, true]
            .into_iter()
            .take(if organizations { 2 } else { 1 })
        {
            let (table, id, customer) = self.stripe_customer_model(organization);
            let mut query = Query::select();
            let cast = if backend == DbBackend::MySql {
                "char"
            } else {
                "text"
            };
            _ = query
                .expr_as(
                    Expr::col(Alias::new(id)).cast_as(cast),
                    Alias::new("reference"),
                )
                .from(Alias::new(table))
                .and_where(Expr::col(Alias::new(customer)).eq(customer_id))
                .limit(u64::try_from(limit).unwrap_or(u64::MAX));
            for row in db
                .query_all_raw(backend.build(&query))
                .await
                .map_err(map_db_err)?
            {
                references.push(StripeCustomerReference {
                    reference_id: row.try_get("", "reference").map_err(map_db_err)?,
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
        super::select_limited(
            Entity::find().filter(Column::StripeCustomerId.eq(customer_id)),
            self.scoped_connection(),
            limit,
        )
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
        super::select_limited(
            Entity::find()
                .filter(Column::ReferenceId.eq(reference))
                .filter(Column::Status.is_in(["active", "trialing"])),
            self.scoped_connection(),
            limit,
        )
        .await?
        .into_iter()
        .map(subscription)
        .collect()
    }

    async fn find_subscription(
        &self,
        lookup: StripeSubscriptionLookup<'_>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let filter = match lookup {
            StripeSubscriptionLookup::LocalId(id) => Column::Id.eq(id),
            StripeSubscriptionLookup::StripeId(id) => Column::StripeSubscriptionId.eq(id),
        };
        Entity::find()
            .filter(filter)
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?
            .map(subscription)
            .transpose()
    }

    async fn update_subscription(&self, id: &str, patch: Map<String, Value>) -> AuthResult<()> {
        let fields = subscription_columns(patch)?;
        if fields.is_empty() {
            return Ok(());
        }
        let connection = self.scoped_connection();
        let _ = subscription_update(connection.get_database_backend(), id, fields)
            .exec(connection)
            .await
            .map_err(map_db_err)?;
        Ok(())
    }

    async fn update_subscription_returning(
        &self,
        id: &str,
        patch: Map<String, Value>,
    ) -> AuthResult<Option<StripeSubscription>> {
        let fields = subscription_columns(patch)?;
        if fields.is_empty() {
            return self
                .find_subscription(StripeSubscriptionLookup::LocalId(id))
                .await;
        }
        let connection = self.scoped_connection();
        let backend = connection.get_database_backend();
        let update = subscription_update(backend, id, fields);
        let row = if backend == DbBackend::MySql {
            let tx = connection.begin_immediate().await?;
            _ = update.exec(&tx).await.map_err(map_db_err)?;
            let row = Entity::find_by_id(id.to_owned())
                .one(&tx)
                .await
                .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;
            row
        } else {
            update
                .exec_with_returning(connection)
                .await
                .map_err(map_db_err)?
                .pop()
        };
        row.map(subscription).transpose()
    }

    async fn delete_subscription(&self, id: &str) -> AuthResult<()> {
        let _ = Entity::delete_by_id(id.to_owned())
            .exec(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
        Ok(())
    }

    async fn find_incomplete_subscription(
        &self,
        reference: &str,
    ) -> AuthResult<Option<StripeSubscription>> {
        Entity::find()
            .filter(Column::ReferenceId.eq(reference))
            .filter(Column::Status.eq("incomplete"))
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?
            .map(subscription)
            .transpose()
    }

    async fn insert_subscription(&self, row: StripeSubscription) -> AuthResult<StripeSubscription> {
        let db = self.scoped_connection();
        let id = if row.id.is_empty() {
            self.generated_id(db, TABLE, TABLE, "id")
                .await?
                .unwrap_or_else(|| alibi_core::utils::id::generate_id(32))
        } else {
            row.id
        };
        let mut fields = subscription_columns(row.fields)?;
        if db.get_database_backend() == DbBackend::Postgres {
            fields.retain(|(column, _)| !matches!(column, Column::Plan | Column::Status));
            fields.extend([
                (Column::Id, id.into()),
                (Column::ReferenceId, row.reference_id.into()),
                (Column::Plan, row.plan.into()),
                (Column::Status, row.status.into()),
            ]);
            let (columns, values): (Vec<_>, Vec<_>) = fields
                .into_iter()
                .map(|(column, value)| (column, postgres_subscription_value(column, value)))
                .unzip();
            let mut query = Query::insert();
            _ = query
                .into_table(Entity)
                .columns(columns)
                .values(values)
                .map_err(|error| AuthError::internal(error.to_string()))?
                .returning_all();
            let inserted = db
                .query_one_raw(DbBackend::Postgres.build(&query))
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| AuthError::internal("Stripe subscription insert returned no row"))?;
            return subscription(Model::from_query_result(&inserted, "").map_err(map_db_err)?);
        }
        let mut active = <ActiveModel as Default>::default();
        for (column, value) in fields {
            active.set(column, value);
        }
        active.id = Set(id);
        active.reference_id = Set(row.reference_id);
        active.plan = Set(row.plan);
        active.status = Set(row.status);
        subscription(active.insert(db).await.map_err(map_db_err)?)
    }

    async fn has_trialed(&self, reference: &str) -> AuthResult<bool> {
        Ok(Entity::find()
            .filter(Column::ReferenceId.eq(reference))
            .filter(
                Condition::any()
                    .add(Column::TrialStart.is_not_null())
                    .add(Column::TrialEnd.is_not_null())
                    .add(Column::Status.eq("trialing")),
            )
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?
            .is_some())
    }
}

impl<S: AuthSchema> SeaOrmStore<S>
where
    S::User: SeaOrmUserModel,
{
    fn stripe_customer_model(&self, organization: bool) -> (String, String, String) {
        if organization {
            return ("organization".into(), "id".into(), CUSTOMER.into());
        }
        let model = <S::User as SeaOrmUserModel>::Entity::default();
        let field = self.configured_customer_field();
        let column = S::User::list_users_column(field)
            .map_or_else(|| field.into(), |column| column.as_str().into());
        (
            model.table_name().into(),
            S::User::id_column().as_str().into(),
            column,
        )
    }

    fn stripe_reference_value(reference: &str, organization: bool) -> AuthResult<sea_orm::Value> {
        if organization {
            return Ok(reference.into());
        }
        S::User::parse_id(reference).map(Into::into)
    }
}

fn subscription_columns(
    fields: impl IntoIterator<Item = (String, Value)>,
) -> AuthResult<Vec<(Column, sea_orm::Value)>> {
    stripe_subscription_columns(fields)?
        .into_iter()
        .map(|(name, value)| {
            let column = Column::iter()
                .find(|col| col.as_str() == name)
                .ok_or_else(|| {
                    AuthError::internal(format!("Stripe subscription column {name} is unavailable"))
                })?;
            let value = match value {
                StripeSubscriptionColumn::Text(value) => value.into(),
                StripeSubscriptionColumn::Date(value) => value.into(),
                StripeSubscriptionColumn::SeatCount(value) => value.map(crate::Number).into(),
                StripeSubscriptionColumn::Boolean(value) => value.into(),
            };
            Ok((column, value))
        })
        .collect()
}

fn subscription_update(
    backend: DbBackend,
    id: &str,
    fields: Vec<(Column, sea_orm::Value)>,
) -> sea_orm::UpdateMany<Entity> {
    let mut update = Entity::update_many().filter(Column::Id.eq(id));
    for (column, value) in fields {
        let value = if backend == DbBackend::Postgres {
            postgres_subscription_value(column, value)
        } else {
            Expr::value(value)
        };
        update = update.col_expr(column, value);
    }
    update
}

fn postgres_subscription_value(column: Column, value: sea_orm::Value) -> Expr {
    if matches!(column, Column::Seats)
        && let sea_orm::Value::Double(seats) = value
    {
        // node-postgres sends numbers as text, so PostgreSQL applies integer input
        // validation instead of rounding an IEEE 754 value on assignment.
        let text = seats.map(|number| ryu_js::Buffer::new().format(number).to_owned());
        return Expr::value(text).cast_as(Alias::new("int4"));
    }
    Expr::value(value)
}

fn subscription(row: Model) -> AuthResult<StripeSubscription> {
    Ok(serde_json::from_value(serde_json::to_value(row)?)?)
}

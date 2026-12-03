use super::{
    SeaOrmStore,
    entities::sso_provider::{self, Column, Entity},
    map_db_err,
};
use crate::schema::AuthSchema;
use alibi_core::{
    AuthError, AuthResult,
    store::{SsoProvider, SsoProviderStore},
};
use async_trait::async_trait;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, ExprTrait, Iterable, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, QueryTrait, Select, Set, TransactionTrait,
};
#[async_trait]
impl<S: AuthSchema> SsoProviderStore for SeaOrmStore<S>
where
    S::Account: crate::schema::SeaOrmAccountModel,
{
    async fn mark_sso_domain_verified(&self, id: &str, domain: &str) -> AuthResult<bool> {
        let field = self
            .config
            .advanced
            .database
            .sso_provider
            .as_ref()
            .map_or("domain", |mapping| mapping.predicate_field("domain"));
        Entity::update_many()
            .col_expr(
                Column::DomainVerified,
                sea_orm::sea_query::Expr::value(true),
            )
            .filter(Column::Id.eq(id))
            .filter(
                sea_orm::sea_query::Expr::col((Entity, sea_orm::sea_query::Alias::new(field)))
                    .eq(domain),
            )
            .exec(self.scoped_connection())
            .await
            .map(|result| result.rows_affected > 0)
            .map_err(map_db_err)
    }
    async fn update_sso_provider(
        &self,
        id: &str,
        provider_id: &str,
        prepare: &alibi_core::store::SsoProviderUpdateWork,
    ) -> AuthResult<Option<SsoProvider>> {
        let tx = self.scoped_connection().begin().await.map_err(map_db_err)?;
        let outcome = async {
            let Some(row) = self.lock_sso_provider_with(&tx, id, provider_id).await? else {
                return Ok(None);
            };
            self.update_sso_provider_with(&tx, prepare(&row)?).await
        }
        .await;
        match outcome {
            Ok(row) => {
                tx.commit().await.map_err(map_db_err)?;
                Ok(row)
            }
            Err(error) => {
                tx.rollback().await.map_err(map_db_err)?;
                Err(error)
            }
        }
    }
    async fn delete_sso_provider_and_accounts(
        &self,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<bool> {
        let tx = self.scoped_connection().begin().await.map_err(map_db_err)?;
        let outcome = self.delete_sso_provider_with(&tx, id, provider_id).await;
        match outcome {
            Ok(value) => {
                tx.commit().await.map_err(map_db_err)?;
                Ok(value)
            }
            Err(error) => {
                tx.rollback().await.map_err(map_db_err)?;
                Err(error)
            }
        }
    }
    async fn list_sso_providers(&self) -> AuthResult<Vec<SsoProvider>> {
        let query = provider_select(
            &self.config.advanced.database.sso_provider_fields,
            self.scoped_connection().get_database_backend(),
        );
        let rows =
            super::select_models_limited(query, self.scoped_connection(), self.find_many_limit())
                .await?;
        project_rows(rows, &self.config.advanced.database.sso_provider_fields).await
    }
    async fn list_verified_sso_providers_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> AuthResult<Vec<SsoProvider>> {
        use sea_orm::sea_query::{Alias, Expr};
        let connection = self.scoped_connection();
        let database = &self.config.advanced.database;
        let field = database
            .sso_provider
            .as_ref()
            .map_or("domainVerified", |mapping| {
                mapping.predicate_field("domainVerified")
            });
        let rows = provider_select(
            &database.sso_provider_fields,
            connection.get_database_backend(),
        )
        .filter(Expr::col((Entity, Alias::new(field))).eq(true))
        .order_by_asc(Column::ProviderId)
        .limit(u64::try_from(limit).unwrap_or(u64::MAX))
        .offset(u64::try_from(offset).unwrap_or(u64::MAX))
        .into_model::<ProviderRow>()
        .all(connection)
        .await
        .map_err(map_db_err)?;
        project_rows(rows, &database.sso_provider_fields).await
    }
    async fn create_sso_provider(&self, row: SsoProvider) -> AuthResult<SsoProvider> {
        let extra = alibi_core::store::prepare_sso_fields(
            &self.config.advanced.database.sso_provider_fields,
            &row.additional_fields,
            true,
        )
        .await?;
        let connection = self.scoped_connection();
        let backend = connection.get_database_backend();
        let mysql_id = (backend == DbBackend::MySql).then(|| row.id.clone());
        let mut columns = Column::iter()
            .map(|column| sea_orm::sea_query::Alias::new(sea_orm::IdenStatic::as_str(&column)))
            .collect::<Vec<_>>();
        let mut values: Vec<sea_orm::Value> = vec![
            row.id.into(),
            row.issuer.into(),
            row.domain.into(),
            row.provider_id.into(),
            row.user_id.into(),
            row.organization_id.into(),
            row.oidc_config.into(),
            row.saml_config.into(),
            row.domain_verified.into(),
        ];
        let bindings = extra_bindings(
            &self.config.advanced.database.sso_provider_fields,
            &extra,
            backend,
        )?;
        for (column, value) in bindings {
            columns.push(sea_orm::sea_query::Alias::new(column));
            values.push(value);
        }
        let mut query = sea_orm::sea_query::Query::insert();
        _ = query
            .into_table(Entity)
            .columns(columns)
            .values_panic(values.into_iter().map(sea_orm::sea_query::Expr::value));
        let fields = &self.config.advanced.database.sso_provider_fields;
        if let Some(id) = mysql_id {
            let tx = connection.begin().await.map_err(map_db_err)?;
            _ = tx
                .execute_raw(backend.build(&query))
                .await
                .map_err(map_db_err)?;
            let row = provider_select(fields, backend)
                .filter(Column::Id.eq(id))
                .into_model::<ProviderRow>()
                .one(&tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| AuthError::internal("Provider was not inserted"))?
                .project(fields)
                .await?;
            tx.commit().await.map_err(map_db_err)?;
            return Ok(row);
        }
        _ = query.returning(provider_returning(fields, backend));
        Entity::find()
            .from_raw_sql(backend.build(&query))
            .into_model::<ProviderRow>()
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| alibi_core::AuthError::internal("Provider was not inserted"))?
            .project(&self.config.advanced.database.sso_provider_fields)
            .await
    }
    async fn get_sso_provider(&self, provider_id: &str) -> AuthResult<Option<SsoProvider>> {
        let row = provider_select(
            &self.config.advanced.database.sso_provider_fields,
            self.scoped_connection().get_database_backend(),
        )
        .filter(Column::ProviderId.eq(provider_id))
        .into_model::<ProviderRow>()
        .one(self.scoped_connection())
        .await
        .map_err(map_db_err)?;
        project_row(row, &self.config.advanced.database.sso_provider_fields).await
    }
    async fn list_sso_providers_by_user(&self, user_id: &str) -> AuthResult<Vec<SsoProvider>> {
        let query = provider_select(
            &self.config.advanced.database.sso_provider_fields,
            self.scoped_connection().get_database_backend(),
        )
        .filter(Column::UserId.eq(user_id));
        let rows =
            super::select_models_limited(query, self.scoped_connection(), self.find_many_limit())
                .await?;
        project_rows(rows, &self.config.advanced.database.sso_provider_fields).await
    }

    async fn count_sso_providers_by_user(&self, user_id: &str) -> AuthResult<usize> {
        let count = Entity::find()
            .filter(Column::UserId.eq(user_id))
            .count(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
        usize::try_from(count).map_err(|_| AuthError::internal("SSO provider count overflow"))
    }
}

impl<S: AuthSchema> SeaOrmStore<S>
where
    S::Account: crate::schema::SeaOrmAccountModel,
{
    pub(super) async fn lock_sso_provider_with<C: sea_orm::ConnectionTrait>(
        &self,
        connection: &C,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<Option<SsoProvider>> {
        let fields = &self.config.advanced.database.sso_provider_fields;
        let backend = connection.get_database_backend();
        let query = provider_select(fields, backend)
            .filter(Column::Id.eq(id))
            .filter(Column::ProviderId.eq(provider_id));
        if backend == DbBackend::MySql {
            let row = query
                .lock_exclusive()
                .into_model::<ProviderRow>()
                .one(connection)
                .await
                .map_err(map_db_err)?;
            return project_row(row, fields).await;
        }
        let locked = Entity::update_many()
            .col_expr(
                Column::ProviderId,
                sea_orm::sea_query::Expr::value(provider_id),
            )
            .filter(Column::Id.eq(id))
            .filter(Column::ProviderId.eq(provider_id))
            .exec(connection)
            .await
            .map_err(map_db_err)?;
        if locked.rows_affected == 0 {
            return Ok(None);
        }
        let row: SsoProvider = query
            .into_model::<ProviderRow>()
            .one(connection)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| AuthError::not_found("Provider not found"))?
            .project(fields)
            .await?;
        Ok(Some(row))
    }
    pub(super) async fn update_sso_provider_with<C: sea_orm::ConnectionTrait>(
        &self,
        connection: &C,
        update: alibi_core::store::SsoProviderUpdate,
    ) -> AuthResult<Option<SsoProvider>> {
        use crate::schema::SeaOrmAccountModel;
        let id = update.provider.id.clone();
        let id = id.as_str();
        let provider_id = update.provider.provider_id.clone();
        let provider_id = provider_id.as_str();
        if update.identity_changed
            && <S::Account as SeaOrmAccountModel>::Entity::find()
                .filter(S::Account::provider_id_column().eq(provider_id))
                .one(connection)
                .await
                .map_err(map_db_err)?
                .is_some()
        {
            return Err(alibi_core::AuthError::Api {
                status: 409,
                code: None,
                message: "Cannot change SSO provider identity fields while linked accounts exist"
                    .into(),
            });
        }
        let extra = alibi_core::store::prepare_sso_fields(
            &self.config.advanced.database.sso_provider_fields,
            &update.additional_field_changes,
            false,
        )
        .await?;
        let active = sso_provider::ActiveModel {
            id: Set(id.into()),
            issuer: Set(update.provider.issuer),
            domain: Set(update.provider.domain),
            oidc_config: Set(update.provider.oidc_config),
            saml_config: Set(update.provider.saml_config),
            domain_verified: Set(update.provider.domain_verified),
            ..Default::default()
        };
        let mut query = Entity::update_many().set(active).filter(Column::Id.eq(id));
        let backend = connection.get_database_backend();
        let bindings = extra_bindings(
            &self.config.advanced.database.sso_provider_fields,
            &extra,
            backend,
        )?;
        let statement = QueryTrait::query(&mut query);
        for (column, value) in bindings {
            _ = statement.value(sea_orm::sea_query::Alias::new(column), value);
        }
        let fields = &self.config.advanced.database.sso_provider_fields;
        if backend == DbBackend::MySql {
            _ = query.exec(connection).await.map_err(map_db_err)?;
            let row = provider_select(fields, backend)
                .filter(Column::Id.eq(id))
                .into_model::<ProviderRow>()
                .one(connection)
                .await
                .map_err(map_db_err)?;
            return project_row(row, fields).await;
        }
        _ = statement.returning(provider_returning(fields, backend));
        let row = Entity::find()
            .from_raw_sql(query.build(connection.get_database_backend()))
            .into_model::<ProviderRow>()
            .one(connection)
            .await
            .map_err(map_db_err)?;
        project_row(row, &self.config.advanced.database.sso_provider_fields).await
    }
    pub(super) async fn delete_sso_provider_with<C: sea_orm::ConnectionTrait>(
        &self,
        connection: &C,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<bool> {
        use crate::schema::SeaOrmAccountModel;
        if self
            .lock_sso_provider_with(connection, id, provider_id)
            .await?
            .is_none()
        {
            return Ok(false);
        }
        _ = <S::Account as SeaOrmAccountModel>::Entity::delete_many()
            .filter(S::Account::provider_id_column().eq(provider_id))
            .exec(connection)
            .await
            .map_err(map_db_err)?;
        _ = Entity::delete_many()
            .filter(Column::Id.eq(id))
            .filter(Column::ProviderId.eq(provider_id))
            .exec(connection)
            .await
            .map_err(map_db_err)?;
        Ok(true)
    }
}

#[derive(sea_orm::FromQueryResult)]
struct ProviderRow {
    #[sea_orm(nested)]
    model: sso_provider::Model,
    __alibi_sso_fields: String,
}
impl ProviderRow {
    async fn project(
        self,
        fields: &alibi_core::field_policy::SessionFields,
    ) -> AuthResult<SsoProvider> {
        alibi_core::store::project_sso_provider(fields, self.into_provider()?).await
    }
    fn into_provider(self) -> AuthResult<SsoProvider> {
        let mut provider: SsoProvider = self.model.into();
        provider.additional_fields = serde_json::from_str(&self.__alibi_sso_fields)?;
        Ok(provider)
    }
}
fn extra_projection(
    fields: &alibi_core::field_policy::SessionFields,
    backend: sea_orm::DbBackend,
    qualified: bool,
) -> sea_orm::sea_query::SimpleExpr {
    use alibi_core::store::{SsoFieldType, sso_field_column};
    let quote = |name: &str| match backend {
        DbBackend::MySql => format!("`{}`", name.replace('`', "``")),
        _ => format!("\"{}\"", name.replace('"', "\"\"")),
    };
    let mut args = Vec::new();
    for (name, field) in &fields.0 {
        if backend == DbBackend::MySql {
            args.push("?".into());
        } else {
            args.push(format!("'{}'", name.replace('\'', "''")));
        }
        let column = quote(sso_field_column(name, field));
        let column = if qualified {
            format!("{}.{column}", quote("ssoProvider"))
        } else {
            column
        };
        let value = match (backend, SsoFieldType::from_config(field)) {
            (DbBackend::Sqlite, SsoFieldType::Boolean) => format!(
                "json(CASE WHEN {column} IS NULL THEN 'null' WHEN {column} THEN 'true' ELSE 'false' END)"
            ),
            (DbBackend::Sqlite, SsoFieldType::Json) => format!("json({column})"),
            (DbBackend::MySql, SsoFieldType::Boolean) => format!(
                "CAST(CASE WHEN {column} IS NULL THEN 'null' WHEN {column} THEN 'true' ELSE 'false' END AS JSON)"
            ),
            (DbBackend::MySql, SsoFieldType::Json) => format!("CAST({column} AS JSON)"),
            (DbBackend::MySql, SsoFieldType::Date) => format!(
                "CONCAT(DATE_FORMAT({column}, '%Y-%m-%dT%H:%i:%s.'), LEFT(DATE_FORMAT({column}, '%f'), 3), 'Z')"
            ),
            _ => column,
        };
        args.push(value);
    }
    let (function, projection_type) = match backend {
        DbBackend::Postgres => ("jsonb_build_object", "TEXT"),
        DbBackend::MySql => ("json_object", "CHAR"),
        _ => ("json_object", "TEXT"),
    };
    let expression = format!("CAST({function}({}) AS {projection_type})", args.join(", "));
    if backend == DbBackend::MySql {
        return sea_orm::sea_query::Expr::cust_with_values(expression, fields.0.keys().cloned());
    }
    sea_orm::sea_query::Expr::cust(expression)
}
fn provider_select(
    fields: &alibi_core::field_policy::SessionFields,
    backend: sea_orm::DbBackend,
) -> Select<Entity> {
    use sea_orm::sea_query::Expr;
    let mut select = Entity::find().select_only();
    for column in Column::iter() {
        select = select.column_as(Expr::col((Entity, column)), column);
    }
    select.expr_as(
        extra_projection(fields, backend, true),
        "__alibi_sso_fields",
    )
}
fn provider_returning(
    fields: &alibi_core::field_policy::SessionFields,
    backend: sea_orm::DbBackend,
) -> sea_orm::sea_query::ReturningClause {
    use sea_orm::{
        IdenStatic,
        sea_query::{Expr, Query},
    };
    let mut expressions = Column::iter()
        .map(|column| {
            let name = column.as_str();
            Expr::cust(format!("\"{name}\" AS \"{name}\""))
        })
        .collect::<Vec<_>>();
    expressions.push(extra_projection(fields, backend, false).binary(
        sea_orm::sea_query::BinOper::As,
        Expr::cust("\"__alibi_sso_fields\""),
    ));
    Query::returning().exprs(expressions)
}
fn extra_bindings(
    fields: &alibi_core::field_policy::SessionFields,
    extra: &serde_json::Map<String, serde_json::Value>,
    backend: sea_orm::DbBackend,
) -> AuthResult<Vec<(String, sea_orm::Value)>> {
    use alibi_core::store::{SsoFieldType, sso_field_column};
    let mut bindings = Vec::new();
    for (name, field) in &fields.0 {
        if let Some(value) = extra.get(name) {
            let value = match SsoFieldType::from_config(field) {
                SsoFieldType::String => sea_orm::Value::String(value.as_str().map(str::to_owned)),
                SsoFieldType::Date => {
                    let date = value
                        .as_str()
                        .map(|value| {
                            chrono::DateTime::parse_from_rfc3339(value)
                                .map(|date| date.with_timezone(&chrono::Utc))
                        })
                        .transpose()
                        .map_err(|error| alibi_core::AuthError::internal(error.to_string()))?;
                    sea_orm::Value::ChronoDateTimeUtc(date)
                }
                SsoFieldType::Boolean => sea_orm::Value::Bool(value.as_bool()),
                SsoFieldType::Number => sea_orm::Value::Double(value.as_f64()),
                SsoFieldType::Json => {
                    if backend == sea_orm::DbBackend::Sqlite {
                        sea_orm::Value::String(Some(alibi_core::utils::json::to_string(value)?))
                    } else {
                        sea_orm::Value::Json(Some(Box::new(value.clone())))
                    }
                }
            };
            bindings.push((sso_field_column(name, field).to_owned(), value));
        }
    }
    Ok(bindings)
}

async fn project_row(
    row: Option<ProviderRow>,
    fields: &alibi_core::field_policy::SessionFields,
) -> AuthResult<Option<SsoProvider>> {
    match row {
        Some(row) => Ok(Some(row.project(fields).await?)),
        None => Ok(None),
    }
}
async fn project_rows(
    rows: Vec<ProviderRow>,
    fields: &alibi_core::field_policy::SessionFields,
) -> AuthResult<Vec<SsoProvider>> {
    let mut providers = Vec::with_capacity(rows.len());
    for row in rows {
        providers.push(row.project(fields).await?);
    }
    Ok(providers)
}

pub(super) async fn migrate_mysql_additional_fields(
    db: &super::ScopedConnection,
    table: &str,
    fields: &alibi_core::field_policy::SessionFields,
) -> AuthResult<()> {
    use alibi_core::store::{SsoFieldType, sso_field_column};
    let quoted_table = format!("`{}`", table.replace('`', "``"));
    let mut additions = Vec::new();
    let mut required_without_default = None;
    for (name, field) in &fields.0 {
        let kind = SsoFieldType::from_config(field);
        let column = sso_field_column(name, field);
        if db.has_column(table, column).await.map_err(map_db_err)? {
            continue;
        }
        let sql_type = match kind {
            SsoFieldType::String => "TEXT",
            SsoFieldType::Boolean => "BOOLEAN",
            SsoFieldType::Number => "INTEGER",
            SsoFieldType::Json => "JSON",
            SsoFieldType::Date => "TIMESTAMP(3)",
        };
        let quoted_column = format!("`{}`", column.replace('`', "``"));
        let default = mysql_sso_column_default(field, kind)?;
        let mut addition = format!("ADD COLUMN {quoted_column} {sql_type}");
        if let Some(default) = default {
            addition.push_str(" DEFAULT ");
            addition.push_str(&default);
        } else if field.required {
            _ = required_without_default.get_or_insert((column, kind));
        }
        addition.push_str(if field.required { " NOT NULL" } else { " NULL" });
        additions.push(addition);
    }
    if let Some((column, kind)) = required_without_default
        && db
            .query_one_raw(sea_orm::Statement::from_string(
                DbBackend::MySql,
                format!("SELECT 1 FROM {quoted_table} LIMIT 1"),
            ))
            .await
            .map_err(map_db_err)?
            .is_some()
    {
        let text_detail = if kind == SsoFieldType::String {
            " For a text column, every existing row ends up with the same empty string."
        } else {
            ""
        };
        return Err(AuthError::config(format!(
            "Cannot add required column \"{column}\" to populated table \"{table}\": the schema declares no default value, so existing rows have no value to backfill. MySQL accepts this statement instead of rejecting it and fills every existing row with an implicit default for the column type, reporting a successful migration over corrupted data.{text_detail} Add the column as nullable, backfill a correct value for every row, then make it NOT NULL."
        )));
    }
    if !additions.is_empty() {
        // MySQL commits DDL implicitly. Apply all validated additions together.
        _ = db
            .execute_unprepared(&format!(
                "ALTER TABLE {quoted_table} {}",
                additions.join(", ")
            ))
            .await
            .map_err(map_db_err)?;
    }
    Ok(())
}

fn mysql_sso_column_default(
    field: &alibi_core::field_policy::FieldConfig,
    kind: alibi_core::store::SsoFieldType,
) -> AuthResult<Option<String>> {
    use alibi_core::{field_policy::FieldDefault, store::SsoFieldType, utils::json::JsValue};
    use std::fmt::Write as _;
    Ok(match (field.default.as_ref(), kind) {
        (Some(FieldDefault::Callback(_)), SsoFieldType::Date) => {
            Some("CURRENT_TIMESTAMP(3)".into())
        }
        (Some(FieldDefault::Value(JsValue::Bool(value))), SsoFieldType::Boolean) => {
            Some(if *value { "TRUE" } else { "FALSE" }.into())
        }
        (Some(FieldDefault::Value(JsValue::Number(value))), SsoFieldType::Number)
            if value.is_finite() =>
        {
            Some(value.to_string())
        }
        (Some(FieldDefault::Value(JsValue::String(value))), SsoFieldType::String) => {
            let value = value
                .to_utf8()
                .map_err(|error| AuthError::config(error.to_string()))?;
            let mut hex = String::new();
            for byte in value.bytes() {
                _ = write!(hex, "{byte:02x}");
            }
            Some(format!("X'{hex}'"))
        }
        _ => None,
    })
}

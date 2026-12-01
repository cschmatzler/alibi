use super::{MongoSchema, apply_fields, bson_date, compare, js_object, to_bson};
use crate::mongodb::{
    MongoAdapter, MongoIndexType, MongoOperations, MongoOperator, MongoPredicate, MongoQuery,
    MongoResult, MongoSort,
};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::config::FindManyLimit;
use alibi_core::store::adapter::user_filter::{Column, adapter_operand};
use alibi_core::store::{NumericTextInput, PreparedUserUpdate, UserCreationDefaults, UserStore};
use alibi_core::user_validation::PreparedUserCreation;
use alibi_core::utils::json::{JsString, JsValue};
use alibi_core::utils::normalize_user_email;
use alibi_core::{
    AuthError, AuthResult, AuthUser, CreateUser, ListUsersParams, UpdateUser, UserView,
};
use async_trait::async_trait;
use chrono::Utc;
use std::collections::BTreeMap;

const MODEL: &str = "user";

fn decode(row: Document) -> AuthResult<UserView> {
    let mut snapshot = js_object(row);
    snapshot.retain(|_, value| !value.is_undefined());
    let metadata = snapshot.get("metadata").cloned().unwrap_or(JsValue::Null);
    let mut user = UserView::from_secondary_snapshot(JsValue::Object(snapshot))?;
    user.metadata = metadata;
    Ok(user)
}

fn set_text(row: &mut Document, fields: impl IntoIterator<Item = (&'static str, Option<String>)>) {
    for (name, value) in fields {
        if let Some(value) = value {
            _ = row.insert(name, value);
        }
    }
}

fn creation_document(input: CreateUser) -> Document {
    let now = Utc::now();
    let mut row = doc! {
        "createdAt": bson_date(input.created_at.unwrap_or(now)),
        "updatedAt": bson_date(input.updated_at.unwrap_or(now)),
        "emailVerified": input.email_verified.unwrap_or(false),
    };
    set_text(
        &mut row,
        [
            ("id", input.id.filter(|id| !id.is_empty())),
            ("name", input.name),
            ("email", input.email),
            ("image", input.image),
            ("username", input.username),
            ("displayUsername", input.display_username),
            ("role", input.role),
            ("phoneNumber", input.phone_number),
            ("lastLoginMethod", input.last_login_method),
        ],
    );
    for (name, value) in [
        ("twoFactorEnabled", input.two_factor_enabled),
        ("banned", input.banned),
        ("isAnonymous", input.is_anonymous),
        ("phoneNumberVerified", input.phone_number_verified),
    ] {
        if let Some(value) = value {
            _ = row.insert(name, value);
        }
    }
    for (name, value) in [
        ("name", input.provider_name),
        ("email", input.provider_email),
        ("image", input.provider_image),
        ("emailVerified", input.provider_email_verified),
        ("metadata", input.metadata.map(JsValue::from)),
    ] {
        if let Some(value) = value.filter(|value| !value.is_undefined()) {
            _ = row.insert(name, to_bson(&value));
        }
    }
    apply_fields(&mut row, &input.additional_fields);
    for (name, value) in input.adapter_native_fields {
        if !value.is_undefined() && (name != "id" || value.is_truthy()) {
            _ = row.insert(name, to_bson(&value));
        }
    }
    row
}

impl MongoOperations<'_> {
    pub(super) async fn insert_user(&mut self, mut input: CreateUser) -> AuthResult<UserView> {
        input.email = input.email.map(|email| normalize_user_email(&email));
        self.insert_user_with_defaults(input, UserCreationDefaults::default())
            .await
    }

    pub(super) async fn insert_prepared_user(
        &mut self,
        prepared: PreparedUserCreation,
    ) -> AuthResult<UserView> {
        let (input, defaults) = prepared.into_parts();
        self.insert_user_with_defaults(input, defaults).await
    }

    async fn insert_user_with_defaults(
        &mut self,
        input: CreateUser,
        defaults: UserCreationDefaults,
    ) -> AuthResult<UserView> {
        let mut input = defaults.apply(input)?;
        input
            .additional_fields
            .apply_adapter_transforms_with_json_text()
            .await?;
        decode(self.create(MODEL, creation_document(input)).await?)
    }

    pub(super) async fn read_user(
        &mut self,
        predicate: MongoPredicate,
    ) -> AuthResult<Option<UserView>> {
        self.find_one(
            MODEL,
            MongoQuery {
                filter: &[predicate],
                ..MongoQuery::default()
            },
        )
        .await?
        .map(decode)
        .transpose()
    }

    pub(super) async fn read_user_email(
        &mut self,
        email: &JsString,
    ) -> AuthResult<Option<UserView>> {
        let email = email.to_lowercase();
        let Some(normalized) = email.as_str() else {
            return Ok(None);
        };
        self.read_user(MongoPredicate::equal("email", normalized))
            .await
    }

    pub(super) async fn patch_user(
        &mut self,
        id: &str,
        mut update: PreparedUserUpdate,
    ) -> AuthResult<UserView> {
        update.apply_adapter_transforms_with_json_text().await?;
        let data = update
            .data
            .iter()
            .filter_map(|(name, value)| {
                let name = name.as_str()?;
                (!value.is_undefined()).then(|| {
                    (
                        update.physical_binding(name).unwrap_or(name).to_owned(),
                        to_bson(value),
                    )
                })
            })
            .collect();
        self.update(MODEL, &[MongoPredicate::equal("id", id)], data)
            .await?
            .map_or(Err(AuthError::UserNotFound), decode)
    }

    pub(super) async fn remove_user(&mut self, id: &str) -> MongoResult<()> {
        self.delete_user_and_wallets(id).await
    }

    async fn user_page(&mut self, query: MongoQuery<'_>) -> AuthResult<Vec<UserView>> {
        self.find_many(MODEL, query)
            .await?
            .into_iter()
            .map(decode)
            .collect()
    }

    async fn users_by_ids(
        &mut self,
        ids: &[String],
        limit: Option<f64>,
    ) -> AuthResult<Vec<UserView>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let values = Bson::Array(ids.iter().cloned().map(Bson::String).collect());
        self.user_page(MongoQuery {
            filter: &[compare("id", MongoOperator::In, values)],
            limit: Some(limit.unwrap_or(0.0)),
            ..MongoQuery::default()
        })
        .await
    }
}

fn filter_predicate(
    adapter: &MongoAdapter,
    field: Option<&str>,
    operator: &str,
    value: JsValue,
) -> AuthResult<MongoPredicate> {
    let field = alibi_core::store::adapter::user_filter::field(field);
    if operator == "in" && !matches!(value, JsValue::Array(_)) {
        return Err(AuthError::bad_request("Value must be an array"));
    }
    let operator = match operator.to_ascii_lowercase().as_str() {
        "eq" => MongoOperator::Equal,
        "ne" => MongoOperator::NotEqual,
        "in" => MongoOperator::In,
        "not_in" => MongoOperator::NotIn,
        "gt" => MongoOperator::GreaterThan,
        "gte" => MongoOperator::GreaterThanOrEqual,
        "lt" => MongoOperator::LessThan,
        "lte" => MongoOperator::LessThanOrEqual,
        "contains" => MongoOperator::Contains,
        "starts_with" => MongoOperator::StartsWith,
        "ends_with" => MongoOperator::EndsWith,
        _ => return Err(AuthError::bad_request("Unsupported user filter operator")),
    };
    let column = match adapter
        .model(MODEL)?
        .definition
        .field(field)
        .map(|field| field.index_type)
    {
        Some(MongoIndexType::Number) => Column::Number,
        Some(MongoIndexType::Boolean) => Column::Boolean,
        _ => Column::Other,
    };
    Ok(compare(
        field,
        operator,
        to_bson(&adapter_operand(value, column, true)),
    ))
}

pub(super) fn native_user_fields(user: &UserView) -> BTreeMap<String, JsValue> {
    user.extension_fields
        .iter()
        .filter_map(|(name, value)| Some((name.as_str()?.to_owned(), value.clone())))
        .chain(
            user.omitted_fields
                .iter()
                .cloned()
                .map(|name| (name, JsValue::Undefined)),
        )
        .collect()
}

#[async_trait]
impl UserStore<MongoSchema> for MongoAdapter {
    fn supports_native_json(&self) -> bool {
        false
    }

    async fn native_user_output_for(
        &self,
        user: &UserView,
    ) -> AuthResult<BTreeMap<String, JsValue>> {
        Ok(native_user_fields(user))
    }

    async fn native_user_output(&self, id: &str) -> AuthResult<BTreeMap<String, JsValue>> {
        Ok(self
            .get_user_by_id(id)
            .await?
            .as_ref()
            .map_or_else(BTreeMap::new, native_user_fields))
    }

    async fn provider_verification_output(
        &self,
        id: &str,
    ) -> AuthResult<Option<serde_json::Value>> {
        let Some(user) = self.get_user_by_id(id).await? else {
            return Ok(None);
        };
        user.extension_fields
            .get("emailVerified")
            .map(serde_json::to_value)
            .transpose()
            .map_err(Into::into)
    }

    async fn create_user(&self, input: CreateUser) -> AuthResult<UserView> {
        self.operations().insert_user(input).await
    }

    async fn create_user_prepared(&self, prepared: PreparedUserCreation) -> AuthResult<UserView> {
        self.operations().insert_prepared_user(prepared).await
    }

    async fn coerce_user_text_number(&self, input: NumericTextInput) -> AuthResult<String> {
        let number = match input {
            NumericTextInput::Integer(value) => JsValue::from(serde_json::Value::from(value)),
            NumericTextInput::Real(value) => JsValue::Number(value),
        };
        number.coerce_string().map_err(AuthError::internal)
    }

    async fn get_user_by_id(&self, id: &str) -> AuthResult<Option<UserView>> {
        self.operations()
            .read_user(MongoPredicate::equal("id", id))
            .await
    }

    async fn list_users_by_ids(&self, ids: &[String]) -> AuthResult<Vec<UserView>> {
        self.operations().users_by_ids(ids, None).await
    }

    async fn list_users_by_ids_page(
        &self,
        ids: &[String],
        limit: f64,
    ) -> AuthResult<Vec<UserView>> {
        self.operations().users_by_ids(ids, Some(limit)).await
    }

    async fn get_user_by_email(&self, email: &JsString) -> AuthResult<Option<UserView>> {
        self.operations().read_user_email(email).await
    }

    async fn get_user_by_username(&self, username: &str) -> AuthResult<Option<UserView>> {
        self.operations()
            .read_user(MongoPredicate::equal("username", username))
            .await
    }

    async fn get_user_by_username_value(&self, username: &JsValue) -> AuthResult<Option<UserView>> {
        self.operations()
            .read_user(MongoPredicate::equal("username", to_bson(username)))
            .await
    }

    async fn get_user_by_phone_number(&self, phone_number: &str) -> AuthResult<Option<UserView>> {
        self.operations()
            .read_user(MongoPredicate::equal("phoneNumber", phone_number))
            .await
    }

    async fn update_user(&self, id: &str, update: UpdateUser) -> AuthResult<UserView> {
        self.update_user_prepared(id, PreparedUserUpdate::from_typed(&update))
            .await
    }

    async fn update_user_prepared(
        &self,
        id: &str,
        update: PreparedUserUpdate,
    ) -> AuthResult<UserView> {
        self.operations().patch_user(id, update).await
    }

    async fn delete_user(&self, id: &str) -> AuthResult<()> {
        if self.options.transactions && self.models.contains_key(super::wallets::MODEL) {
            let id = id.to_owned();
            return Ok(self
                .transaction(move |mut operations| {
                    let id = id.clone();
                    Box::pin(async move { operations.remove_user(&id).await })
                })
                .await?);
        }
        Ok(self.operations().remove_user(id).await?)
    }

    fn supports_transactional_user_deletion(&self) -> bool {
        self.options.transactions
    }

    async fn list_users(&self, params: ListUsersParams) -> AuthResult<(Vec<UserView>, usize)> {
        let mut filter = Vec::new();
        if let Some(search) = params.search_value.filter(|value| !value.is_empty()) {
            filter.push(filter_predicate(
                self,
                params.search_field.as_deref(),
                params.search_operator.as_deref().unwrap_or("contains"),
                JsValue::String(search.into()),
            )?);
        }
        if let Some(value) = params.filter_value {
            filter.push(filter_predicate(
                self,
                params.filter_field.as_deref(),
                params.filter_operator.as_deref().unwrap_or("eq"),
                value.native(),
            )?);
        }
        let sort = params
            .sort_by
            .as_deref()
            .filter(|field| !field.is_empty())
            .map(|field| MongoSort {
                field,
                descending: params.sort_direction.as_deref() == Some("desc"),
            });
        let numeric = |value| FindManyLimit::Integer(value).as_number();
        let mut operations = self.operations();
        let users = operations
            .user_page(MongoQuery {
                filter: &filter,
                sort,
                limit: params.source_limit.or_else(|| params.limit.map(numeric)),
                offset: params.source_offset.or_else(|| params.offset.map(numeric)),
                ..MongoQuery::default()
            })
            .await?;
        let total = usize::try_from(operations.count(MODEL, &filter).await?)
            .map_err(|_| AuthError::internal("User count exceeds usize"))?;
        Ok((users, total))
    }
}

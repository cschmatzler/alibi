use super::{
    MssqlSchema, MssqlStore, filter,
    values::{Bindings, FIELD_STORAGE, Value, additional_fields, id, optional_text},
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlOrder, MssqlRelation, Row, ToSql, query_error,
};
use alibi_core::{
    AuthError, AuthResult, AuthUser, CreateUser, ListUsersParams, UpdateUser, UserView,
    config::FindManyLimit,
    store::{
        NumericTextInput, PreparedUserUpdate, UserCreationDefaults, UserStore,
        adapter::user_filter::{Column, adapter_operand, field as filter_field},
    },
    user_validation::PreparedUserCreation,
    utils::{
        json::{JsString, JsValue},
        normalize_user_email,
    },
};
use async_trait::async_trait;
use chrono::Utc;
use std::collections::BTreeMap;

pub(super) const MODEL: MssqlRelation<'_> = MssqlRelation {
    table: "user",
    schema: None,
    id: "id",
};
const BOOLEANS: &[&str] = &[
    "emailVerified",
    "twoFactorEnabled",
    "banned",
    "isAnonymous",
    "phoneNumberVerified",
];

pub(super) fn decode(row: Row) -> AuthResult<UserView> {
    let mut snapshot = additional_fields(&row, &[MODEL.id])?;
    _ = snapshot.insert(MODEL.id.into(), JsValue::String(id(&row, MODEL.id)?.into()));
    for field in BOOLEANS {
        if let Some(value @ JsValue::Number(_)) = snapshot.get_mut(*field) {
            *value = JsValue::Bool(matches!(value, JsValue::Number(number) if *number == 1.0));
        }
    }
    let metadata = snapshot.get("metadata").cloned().unwrap_or(JsValue::Null);
    let mut user = UserView::from_secondary_snapshot(JsValue::Object(snapshot))?;
    user.metadata = metadata;
    Ok(user)
}

pub(super) fn native_output(user: &UserView) -> BTreeMap<String, JsValue> {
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

impl MssqlStore {
    pub(super) async fn insert_user(
        &self,
        connection: &mut MssqlConnection,
        input: CreateUser,
        defaults: UserCreationDefaults,
    ) -> AuthResult<UserView> {
        let mut input = defaults.apply(input)?;
        let mut bindings = Bindings::default();
        let id = match input.id.filter(|id| !id.is_empty()) {
            Some(id) => Some(id),
            None => self.new_id(MODEL.table)?,
        };
        let now = Utc::now();
        bindings.date("createdAt", input.created_at.unwrap_or(now));
        bindings.date("updatedAt", input.updated_at.unwrap_or(now));
        bindings.boolean("emailVerified", input.email_verified.unwrap_or(false));
        for (column, value) in [
            (MODEL.id, id),
            ("name", input.name),
            ("email", input.email),
            ("image", input.image),
            ("username", input.username),
            ("displayUsername", input.display_username),
            ("role", input.role),
            ("phoneNumber", input.phone_number),
            ("lastLoginMethod", input.last_login_method),
        ] {
            if value.is_some() {
                bindings.text(column, value);
            }
        }
        for (column, value) in [
            ("twoFactorEnabled", input.two_factor_enabled),
            ("banned", input.banned),
            ("isAnonymous", input.is_anonymous),
            ("phoneNumberVerified", input.phone_number_verified),
        ] {
            if let Some(value) = value {
                bindings.boolean(column, value);
            }
        }
        if let Some(metadata) = input.metadata {
            bindings.text(
                "metadata",
                Some(alibi_core::utils::json::to_string(&metadata)?),
            );
        }
        for (column, value) in [
            ("name", input.provider_name),
            ("email", input.provider_email),
            ("image", input.provider_image),
            ("emailVerified", input.provider_email_verified),
        ] {
            if let Some(value) = value {
                bindings.native(column, &value)?;
            }
        }
        bindings.apply(&mut input.additional_fields).await?;
        for (column, value) in input.adapter_native_fields {
            if column != MODEL.id || value.is_truthy() {
                bindings.native(&column, &value)?;
            }
        }
        decode(MODEL.insert(connection, &bindings.parameters()).await?)
    }

    pub(super) async fn patch_user(
        &self,
        connection: &mut MssqlConnection,
        id: &str,
        mut input: PreparedUserUpdate,
    ) -> AuthResult<UserView> {
        input
            .apply_adapter_transforms_with_storage(FIELD_STORAGE)
            .await?;
        let mut bindings = Bindings::default();
        for (column, value) in &input.data {
            if let Some(column) = column.as_str() {
                bindings.native(input.physical_binding(column).unwrap_or(column), value)?;
            }
        }
        let params = bindings.parameters();
        if params.is_empty() {
            return self
                .read_user(connection, MODEL.id, Compare::Equal(&id))
                .await?
                .ok_or(AuthError::UserNotFound);
        }
        let scope = [(MODEL.id, Compare::Equal(&id))];
        MODEL
            .update(connection, filter(&scope), &params)
            .await?
            .map(decode)
            .transpose()?
            .ok_or(AuthError::UserNotFound)
    }

    pub(super) async fn read_user(
        &self,
        connection: &mut MssqlConnection,
        column: &str,
        comparison: Compare<'_>,
    ) -> AuthResult<Option<UserView>> {
        let scope = [(column, comparison)];
        MODEL
            .find_many(connection, &[], filter(&scope), None, Some(1), None)
            .await?
            .pop()
            .map(decode)
            .transpose()
    }

    async fn users_by_ids(&self, ids: &[String], limit: Option<f64>) -> AuthResult<Vec<UserView>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<&dyn ToSql> = ids.iter().map(|id| id as &dyn ToSql).collect();
        let scope = [(MODEL.id, Compare::In(&ids))];
        MODEL
            .find_many_source(
                &mut self.database.connect().await?,
                &[],
                filter(&scope),
                None,
                limit,
                None,
            )
            .await?
            .into_iter()
            .map(decode)
            .collect()
    }

    pub(super) async fn delete_user_on(
        &self,
        connection: &mut MssqlConnection,
        id: &str,
    ) -> AuthResult<()> {
        let scope = [(MODEL.id, Compare::Equal(&id))];
        MODEL.lock_for_delete(connection, filter(&scope)).await?;
        super::wallets::remove_owned_wallets(connection, id).await?;
        self.remove_user_team_memberships(connection, id).await?;
        super::oauth::lifecycle::retire_user(connection, id).await?;
        super::scim::resources::detach_user_grants(connection, id).await?;
        _ = MODEL.delete_many(connection, filter(&scope)).await?;
        if self
            .read_user(connection, MODEL.id, Compare::Equal(&id))
            .await?
            .is_some()
        {
            return Err(alibi_core::store::adapter::user_write::failed_to_delete_user());
        }
        Ok(())
    }

    pub(super) async fn lock_user_on(
        &self,
        connection: &mut MssqlConnection,
        id: &str,
    ) -> AuthResult<Option<UserView>> {
        let row = connection
            .query(
                "SELECT TOP (1) * FROM [user] WITH (UPDLOCK, HOLDLOCK) WHERE [id] = @P1",
                &[&id],
            )
            .await
            .map_err(query_error)?
            .into_row()
            .await
            .map_err(query_error)?;
        row.map(decode).transpose()
    }

    fn column(&self, field: &str) -> Column {
        if BOOLEANS.contains(&field) {
            return Column::Boolean;
        }
        match self
            .config
            .user
            .additional_fields
            .get(field)
            .and_then(|field| field.schema.get("type"))
            .and_then(serde_json::Value::as_str)
        {
            Some("number" | "integer") => Column::Number,
            Some("boolean") => Column::Boolean,
            _ => Column::Other,
        }
    }

    pub(super) fn physical_user_field<'a>(&'a self, field: &'a str) -> &'a str {
        self.config
            .user
            .additional_fields
            .get(field)
            .and_then(|field| field.field_name.as_deref())
            .unwrap_or(field)
    }
}

#[async_trait]
impl UserStore<MssqlSchema> for MssqlStore {
    fn supports_native_json(&self) -> bool {
        false
    }

    fn adapter_field_storage(&self) -> alibi_core::field_policy::AdapterFieldStorage {
        FIELD_STORAGE
    }

    async fn native_user_output_for(
        &self,
        user: &UserView,
    ) -> AuthResult<BTreeMap<String, JsValue>> {
        Ok(native_output(user))
    }

    async fn native_user_output(&self, id: &str) -> AuthResult<BTreeMap<String, JsValue>> {
        Ok(self
            .get_user_by_id(id)
            .await?
            .as_ref()
            .map_or_else(BTreeMap::new, native_output))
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

    async fn create_user(&self, mut input: CreateUser) -> AuthResult<UserView> {
        input.email = input.email.map(|email| normalize_user_email(&email));
        self.insert_user(
            &mut self.database.connect().await?,
            input,
            UserCreationDefaults::default(),
        )
        .await
    }

    async fn create_user_prepared(&self, prepared: PreparedUserCreation) -> AuthResult<UserView> {
        let (input, defaults) = prepared.into_parts();
        self.insert_user(&mut self.database.connect().await?, input, defaults)
            .await
    }

    async fn coerce_user_text_number(&self, input: NumericTextInput) -> AuthResult<String> {
        let value = match input {
            NumericTextInput::Integer(value) => {
                i32::try_from(value).map_or(Value::BigInt(value), Value::Int)
            }
            NumericTextInput::Real(value) => Value::number(value)?,
        };
        let mut connection = self.database.connect().await?;
        let row = connection
            .query("SELECT CONVERT(varchar(8000), @P1) AS [value]", &[&value])
            .await
            .map_err(query_error)?
            .into_row()
            .await
            .map_err(query_error)?
            .ok_or_else(|| AuthError::internal("SQL Server returned no numeric text value"))?;
        optional_text(&row, "value")?
            .ok_or_else(|| AuthError::internal("SQL Server returned null numeric text"))
    }

    async fn get_user_by_id(&self, id: &str) -> AuthResult<Option<UserView>> {
        self.read_user(
            &mut self.database.connect().await?,
            MODEL.id,
            Compare::Equal(&id),
        )
        .await
    }

    async fn list_users_by_ids(&self, ids: &[String]) -> AuthResult<Vec<UserView>> {
        self.users_by_ids(ids, None).await
    }

    async fn list_users_by_ids_page(
        &self,
        ids: &[String],
        limit: f64,
    ) -> AuthResult<Vec<UserView>> {
        self.users_by_ids(ids, Some(limit)).await
    }

    async fn get_user_by_email(&self, email: &JsString) -> AuthResult<Option<UserView>> {
        let email = email.to_lowercase().to_utf8_binding();
        self.read_user(
            &mut self.database.connect().await?,
            "email",
            Compare::Equal(&email),
        )
        .await
    }

    async fn get_user_by_username(&self, username: &str) -> AuthResult<Option<UserView>> {
        self.read_user(
            &mut self.database.connect().await?,
            self.physical_user_field("username"),
            Compare::Equal(&username),
        )
        .await
    }

    async fn get_user_by_username_value(&self, username: &JsValue) -> AuthResult<Option<UserView>> {
        let value = Value::from_js(username)?;
        let filter = match value.as_ref() {
            None => return Ok(None),
            Some(Value::Text(None)) => Compare::IsNull,
            Some(value) => Compare::Equal(value),
        };
        self.read_user(
            &mut self.database.connect().await?,
            self.physical_user_field("username"),
            filter,
        )
        .await
    }

    async fn get_user_by_phone_number(&self, number: &str) -> AuthResult<Option<UserView>> {
        self.read_user(
            &mut self.database.connect().await?,
            self.physical_user_field("phoneNumber"),
            Compare::Equal(&number),
        )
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
        self.patch_user(&mut self.database.connect().await?, id, update)
            .await
    }

    async fn delete_user(&self, id: &str) -> AuthResult<()> {
        self.database
            .transaction(async |connection| self.delete_user_on(connection, id).await)
            .await
    }

    fn supports_transactional_user_deletion(&self) -> bool {
        true
    }

    async fn list_users(&self, params: ListUsersParams) -> AuthResult<(Vec<UserView>, usize)> {
        let mut conditions = Vec::new();
        if let Some(search) = params.search_value.filter(|value| !value.is_empty()) {
            let field = filter_field(params.search_field.as_deref());
            conditions.push(Predicate::new(
                self.physical_user_field(field),
                self.column(field),
                params.search_operator.as_deref().unwrap_or("contains"),
                JsValue::String(search.into()),
            )?);
        }
        if let Some(value) = params.filter_value {
            let field = filter_field(params.filter_field.as_deref());
            conditions.push(Predicate::new(
                self.physical_user_field(field),
                self.column(field),
                params.filter_operator.as_deref().unwrap_or("eq"),
                value.native(),
            )?);
        }
        let lists: Vec<Vec<&dyn ToSql>> = conditions
            .iter()
            .map(|condition| {
                condition
                    .operands
                    .iter()
                    .map(|value| value as &dyn ToSql)
                    .collect()
            })
            .collect();
        let clauses = conditions
            .iter()
            .zip(&lists)
            .map(|(condition, values)| Ok((condition.column, condition.comparison(values)?)))
            .collect::<AuthResult<Vec<_>>>()?;
        let scope = filter(&clauses);
        let sort = params
            .sort_by
            .as_deref()
            .filter(|field| !field.is_empty())
            .map(|field| MssqlOrder {
                column: self.physical_user_field(field),
                descending: params.sort_direction.as_deref() == Some("desc"),
            });
        let number = |value| FindManyLimit::Integer(value).as_number();
        let limit = params
            .source_limit
            .or_else(|| params.limit.map(number))
            .unwrap_or_else(|| self.config.advanced.database.find_many_limit().as_number());
        let offset = params.source_offset.or_else(|| params.offset.map(number));
        let mut connection = self.database.connect().await?;
        let users = MODEL
            .find_many_source(&mut connection, &[], scope, sort, Some(limit), offset)
            .await?
            .into_iter()
            .map(decode)
            .collect::<AuthResult<Vec<_>>>()?;
        let count = usize::try_from(MODEL.count(&mut connection, scope).await?)
            .map_err(|_| AuthError::internal("User count exceeds usize"))?;
        Ok((users, count))
    }
}

struct Predicate<'a> {
    column: &'a str,
    operation: String,
    operands: Vec<Value>,
}

impl<'a> Predicate<'a> {
    fn new(column: &'a str, kind: Column, operation: &str, value: JsValue) -> AuthResult<Self> {
        if operation == "in" && !matches!(value, JsValue::Array(_)) {
            return Err(AuthError::bad_request("Value must be an array"));
        }
        let value = adapter_operand(value, kind, false);
        let values = match operation {
            "contains" | "starts_with" | "ends_with" => {
                let text = value.coerce_string().map_err(AuthError::internal)?;
                let pattern = match operation {
                    "starts_with" => format!("{text}%"),
                    "ends_with" => format!("%{text}"),
                    _ => format!("%{text}%"),
                };
                vec![JsValue::String(pattern.into())]
            }
            _ => match value {
                JsValue::Array(values) => values,
                value => vec![value],
            },
        };
        let operands = values
            .iter()
            .map(Value::from_js)
            .collect::<AuthResult<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect();
        Ok(Self {
            column,
            operation: operation.to_ascii_lowercase(),
            operands,
        })
    }

    fn comparison<'b>(&self, values: &'b [&'b dyn ToSql]) -> AuthResult<Compare<'b>> {
        let operation = self.operation.as_str();
        match operation {
            "in" => return Ok(Compare::In(values)),
            "not_in" => return Ok(Compare::NotIn(values)),
            _ => {}
        }
        if matches!(self.operands.as_slice(), [Value::Text(None)]) {
            match operation {
                "eq" => return Ok(Compare::IsNull),
                "ne" => return Ok(Compare::IsNotNull),
                _ => {}
            }
        }
        let [value] = values else {
            return Err(AuthError::bad_request(
                "Expected a single user filter value",
            ));
        };
        Ok(match operation {
            "eq" => Compare::Equal(*value),
            "ne" => Compare::NotEqual(*value),
            "gt" => Compare::Greater(*value),
            "gte" => Compare::GreaterOrEqual(*value),
            "lt" => Compare::Less(*value),
            "lte" => Compare::LessOrEqual(*value),
            "contains" | "starts_with" | "ends_with" => Compare::Like(*value),
            _ => return Err(AuthError::bad_request("Unsupported user filter operator")),
        })
    }
}

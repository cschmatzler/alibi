use super::{
    MongoSchema, apply_fields, bson_date, compare, date, js_object, optional_text, text, to_bson,
};
use crate::mongodb::{
    MongoAdapter, MongoError, MongoIdType, MongoOperations, MongoOperator, MongoPredicate,
    MongoQuery, MongoResult,
};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::config::FindManyLimit;
use alibi_core::field_policy::FieldValues;
use alibi_core::store::SessionStore;
use alibi_core::utils::{json::JsValue, sessions::generate_session_token};
use alibi_core::{AuthError, AuthResult, AuthSession, CreateSession, SessionView};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

const MODEL: &str = "session";
const CONTEXT_FIELDS: [&str; 3] = ["impersonatedBy", "activeOrganizationId", "activeTeamId"];

fn decode(mut row: Document) -> MongoResult<SessionView> {
    let mut session = SessionView {
        id: text(&row, "id")?,
        expires_at: date(&row, "expiresAt")?,
        token: text(&row, "token")?,
        created_at: date(&row, "createdAt")?,
        updated_at: date(&row, "updatedAt")?,
        user_id: text(&row, "userId")?,
        ip_address: optional_text(&row, "ipAddress")?,
        user_agent: optional_text(&row, "userAgent")?,
        impersonated_by: optional_text(&row, "impersonatedBy")?,
        active_organization_id: optional_text(&row, "activeOrganizationId")?,
        active_team_id: optional_text(&row, "activeTeamId")?,
        extension_fields: Default::default(),
        omitted_fields: ["ipAddress", "userAgent"]
            .into_iter()
            .filter(|field| !row.contains_key(field))
            .map(str::to_owned)
            .collect(),
    };
    for field in [
        "id",
        "expiresAt",
        "token",
        "createdAt",
        "updatedAt",
        "userId",
        "ipAddress",
        "userAgent",
    ] {
        _ = row.remove(field);
    }
    for field in CONTEXT_FIELDS {
        if !matches!(row.get(field), Some(Bson::Null)) {
            _ = row.remove(field);
        }
    }
    session.extension_fields = js_object(row);
    Ok(session)
}

fn initial_session(mut input: CreateSession) -> (Document, DateTime<Utc>, FieldValues) {
    let now = bson_date(Utc::now());
    let mut row = doc! {
        "token": input.token.unwrap_or_else(generate_session_token),
        "userId": input.user_id,
        "createdAt": now,
        "updatedAt": now,
        "ipAddress": input.ip_address.unwrap_or_default(),
        "userAgent": input.user_agent.unwrap_or_default(),
    };
    for (field, value) in [
        ("impersonatedBy", input.impersonated_by),
        ("activeOrganizationId", input.active_organization_id),
        ("activeTeamId", input.active_team_id),
    ] {
        if let Some(value) = value {
            _ = row.insert(field, value);
        }
    }
    _ = input.additional_fields.shift_remove("id");
    (row, input.expires_at, input.additional_fields)
}

fn session_patch(expiry: Option<DateTime<Utc>>, fields: &FieldValues, clock: bool) -> Document {
    let mut data = Document::new();
    if clock {
        _ = data.insert("updatedAt", bson_date(Utc::now()));
    }
    if let Some(expiry) = expiry {
        _ = data.insert("expiresAt", bson_date(expiry));
    }
    apply_fields(&mut data, fields);
    data
}

pub(super) fn active_at(at: DateTime<Utc>) -> MongoPredicate {
    compare("expiresAt", MongoOperator::GreaterThan, bson_date(at))
}

impl MongoOperations<'_> {
    pub(super) async fn insert_session(&mut self, input: CreateSession) -> AuthResult<SessionView> {
        let (mut row, expiry, mut fields) = initial_session(input);
        for field in CONTEXT_FIELDS {
            if let Some(Bson::String(value)) = row.get(field) {
                fields.preserve_creation_value(field, JsValue::String(value.as_str().into()));
            }
            if fields.contains_key(field) {
                _ = row.remove(field);
            }
        }
        let mut expiry = Some(expiry);
        fields.take_timestamp_input("expiresAt", &mut expiry);
        fields.prepare_session_creation();
        fields.apply_adapter_transforms_with_json_text().await?;
        _ = fields.shift_remove("id");
        row.extend(session_patch(expiry, &fields, false));
        Ok(decode(self.create(MODEL, row).await?)?)
    }

    pub(super) fn stage_cache_session(&self, input: CreateSession) -> MongoResult<SessionView> {
        let (mut row, expiry, fields) = initial_session(input);
        let id = self
            .adapter
            .options
            .id_type
            .generate()
            .map(MongoIdType::decode_value)
            .unwrap_or_else(|| Bson::String(generate_session_token()));
        _ = row.insert("id", id);
        _ = row.insert("expiresAt", bson_date(expiry));
        for (field, value) in &fields {
            if !value.is_undefined() {
                _ = row.insert(field, to_bson(value));
            }
        }
        decode(row)
    }

    async fn lookup_session(
        &mut self,
        field: &str,
        value: &str,
    ) -> AuthResult<Option<SessionView>> {
        let filter = [MongoPredicate::equal(field, value)];
        Ok(self
            .find_one(
                MODEL,
                MongoQuery {
                    filter: &filter,
                    ..Default::default()
                },
            )
            .await?
            .map(decode)
            .transpose()?)
    }

    pub(super) async fn list_sessions(
        &mut self,
        filter: &[MongoPredicate],
        limit: Option<f64>,
    ) -> AuthResult<Vec<SessionView>> {
        self.find_many(
            MODEL,
            MongoQuery {
                filter,
                limit,
                ..Default::default()
            },
        )
        .await?
        .into_iter()
        .map(|row| decode(row).map_err(AuthError::from))
        .collect()
    }

    pub(super) async fn patch_session(
        &mut self,
        token: &str,
        mut expiry: Option<DateTime<Utc>>,
        mut fields: FieldValues,
    ) -> AuthResult<Option<SessionView>> {
        fields.take_timestamp_input("expiresAt", &mut expiry);
        let clock = !fields.has_adapter_field("updatedAt");
        fields.apply_adapter_transforms_with_json_text().await?;
        let changes = session_patch(expiry, &fields, clock);
        let filter = [MongoPredicate::equal("token", token)];
        Ok(self
            .increment_one(MODEL, &filter, Document::new(), changes)
            .await?
            .map(decode)
            .transpose()?)
    }

    pub(super) async fn set_session_context(
        &mut self,
        token: &str,
        field: &str,
        value: Option<&str>,
    ) -> AuthResult<SessionView> {
        let value = value.map_or(Bson::Null, Bson::from);
        let model = self
            .update(
                MODEL,
                &[MongoPredicate::equal("token", token)],
                doc! { field: value, "updatedAt": bson_date(Utc::now()) },
            )
            .await?
            .ok_or(AuthError::SessionNotFound)?;
        Ok(decode(model)?)
    }

    pub(super) async fn expire_user_sessions(
        &mut self,
        user: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        _ = self
            .update_many(
                MODEL,
                &[MongoPredicate::equal("userId", user), active_at(at)],
                doc! { "expiresAt": bson_date(at) },
            )
            .await?;
        Ok(true)
    }
}

pub(super) fn stage_session_update(
    session: &SessionView,
    expiry: Option<DateTime<Utc>>,
    fields: &FieldValues,
) -> AuthResult<SessionView> {
    let mut snapshot = session.secondary_snapshot()?;
    if let Some(expiry) = expiry {
        snapshot["expiresAt"] = JsValue::Date(expiry);
    }
    for (name, value) in fields {
        if !value.is_undefined() {
            snapshot[name.as_str()] = value.clone();
        }
    }
    SessionView::from_secondary_snapshot(snapshot)
}

#[async_trait]
impl SessionStore<MongoSchema> for MongoAdapter {
    async fn create_session(&self, input: CreateSession) -> AuthResult<SessionView> {
        self.operations().insert_session(input).await
    }

    async fn prepare_secondary_session_creation(
        &self,
        input: CreateSession,
        persist: bool,
    ) -> AuthResult<SessionView> {
        if persist {
            return self.create_session(input).await;
        }
        Ok(self.operations().stage_cache_session(input)?)
    }

    async fn complete_secondary_session_creation(&self, _: &SessionView) -> AuthResult<()> {
        Ok(())
    }

    async fn prepare_secondary_session_update(
        &self,
        session: SessionView,
        expiry: Option<DateTime<Utc>>,
        fields: FieldValues,
    ) -> AuthResult<Option<(SessionView, FieldValues)>> {
        Ok(Some((
            stage_session_update(&session, expiry, &fields)?,
            fields,
        )))
    }

    async fn complete_secondary_session_update(
        &self,
        token: &str,
        session: SessionView,
        expiry: Option<DateTime<Utc>>,
        fields: FieldValues,
        persist: bool,
    ) -> AuthResult<Option<SessionView>> {
        if !persist {
            return Ok(Some(session));
        }
        self.operations().patch_session(token, expiry, fields).await
    }

    async fn get_session(&self, token: &str) -> AuthResult<Option<SessionView>> {
        self.operations().lookup_session("token", token).await
    }

    async fn get_session_by_id(&self, id: &str) -> AuthResult<Option<SessionView>> {
        self.operations().lookup_session("id", id).await
    }

    async fn get_sessions_by_tokens(&self, tokens: &[String]) -> AuthResult<Vec<SessionView>> {
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let tokens = Bson::Array(
            tokens
                .iter()
                .map(|token| Bson::from(token.as_str()))
                .collect(),
        );
        self.operations()
            .list_sessions(&[compare("token", MongoOperator::In, tokens)], Some(0.0))
            .await
    }

    async fn get_user_sessions(&self, user: &str) -> AuthResult<Vec<SessionView>> {
        self.operations()
            .list_sessions(&[MongoPredicate::equal("userId", user)], Some(0.0))
            .await
    }

    async fn find_user_sessions(
        &self,
        user: &str,
        expires_after: Option<DateTime<Utc>>,
        limit: usize,
    ) -> AuthResult<Vec<SessionView>> {
        self.find_user_sessions_page(user, expires_after, FindManyLimit::Integer(limit))
            .await
    }

    async fn find_user_sessions_page(
        &self,
        user: &str,
        expires_after: Option<DateTime<Utc>>,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<SessionView>> {
        let mut filter = vec![MongoPredicate::equal("userId", user)];
        if let Some(cutoff) = expires_after {
            filter.push(active_at(cutoff));
        }
        self.operations()
            .list_sessions(&filter, Some(limit.as_number()))
            .await
    }

    async fn update_session_fields(
        &self,
        token: &str,
        fields: FieldValues,
    ) -> AuthResult<Option<SessionView>> {
        self.operations().patch_session(token, None, fields).await
    }

    async fn update_session_expiry(&self, token: &str, expiry: DateTime<Utc>) -> AuthResult<()> {
        self.refresh_session(token, expiry)
            .await?
            .map(|_| ())
            .ok_or(AuthError::SessionNotFound)
    }

    async fn refresh_session(
        &self,
        token: &str,
        expiry: DateTime<Utc>,
    ) -> AuthResult<Option<SessionView>> {
        self.refresh_session_with_fields(token, expiry, FieldValues::default())
            .await
    }

    async fn refresh_session_with_fields(
        &self,
        token: &str,
        expiry: DateTime<Utc>,
        fields: FieldValues,
    ) -> AuthResult<Option<SessionView>> {
        self.operations()
            .patch_session(token, Some(expiry), fields)
            .await
    }

    async fn end_session_preserving(&self, token: &str) -> AuthResult<bool> {
        let now = Utc::now();
        let result = self
            .operations()
            .update(
                MODEL,
                &[MongoPredicate::equal("token", token), active_at(now)],
                doc! { "expiresAt": bson_date(now) },
            )
            .await?;
        Ok(result.is_some())
    }

    async fn end_user_sessions_preserving(&self, user: &str) -> AuthResult<bool> {
        self.operations()
            .expire_user_sessions(user, Utc::now())
            .await
    }

    async fn delete_session(&self, token: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(MODEL, &[MongoPredicate::equal("token", token)])
            .await?)
    }

    async fn delete_user_sessions(&self, user: &str) -> AuthResult<()> {
        _ = self
            .operations()
            .delete_many(MODEL, &[MongoPredicate::equal("userId", user)])
            .await?;
        Ok(())
    }

    async fn delete_expired_sessions(&self) -> AuthResult<usize> {
        let count = self
            .operations()
            .delete_many(
                MODEL,
                &[compare(
                    "expiresAt",
                    MongoOperator::LessThan,
                    bson_date(Utc::now()),
                )],
            )
            .await?;
        usize::try_from(count).map_err(|_| AuthError::internal("Affected row count exceeds usize"))
    }

    async fn update_session_active_organization(
        &self,
        token: &str,
        id: Option<&str>,
    ) -> AuthResult<SessionView> {
        self.operations()
            .set_session_context(token, "activeOrganizationId", id)
            .await
    }

    async fn update_session_active_team(
        &self,
        token: &str,
        id: Option<&str>,
    ) -> AuthResult<SessionView> {
        self.operations()
            .set_session_context(token, "activeTeamId", id)
            .await
    }
}

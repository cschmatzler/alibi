use super::{
    MssqlSchema, MssqlStore, filter,
    values::{Bindings, additional_fields, id, iso, optional_text, required, timestamp},
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlFilter, MssqlRelation, Row, ToSql,
    records::{JoinedColumns, ToOneJoin},
};
use alibi_core::{
    AuthError, AuthResult, AuthSession, CreateSession, SessionView,
    config::FindManyLimit,
    field_policy::FieldValues,
    store::SessionStore,
    utils::{json::JsValue, sessions::generate_session_token},
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::HashSet;

pub(super) const MODEL: MssqlRelation<'_> = MssqlRelation {
    table: "session",
    schema: None,
    id: "id",
};
const CONTEXT_FIELDS: &[&str] = &["impersonatedBy", "activeOrganizationId", "activeTeamId"];

pub(super) fn decode(row: Row) -> AuthResult<SessionView> {
    const CANONICAL: &[&str] = &[
        "id",
        "expiresAt",
        "token",
        "createdAt",
        "updatedAt",
        "ipAddress",
        "userAgent",
        "userId",
    ];
    let mut additional = additional_fields(&row, CANONICAL)?;
    let mut context = |name| -> AuthResult<Option<String>> {
        let value = match additional.get(name) {
            None | Some(JsValue::Null) => None,
            Some(_) => Some(id(&row, name)?),
        };
        if value.is_some() {
            _ = additional.shift_remove(name);
        }
        Ok(value)
    };
    Ok(SessionView {
        id: id(&row, "id")?,
        expires_at: timestamp(&row, "expiresAt")?,
        token: required::<&str>(&row, "token")?.to_owned(),
        created_at: timestamp(&row, "createdAt")?,
        updated_at: timestamp(&row, "updatedAt")?,
        user_id: id(&row, "userId")?,
        ip_address: optional_text(&row, "ipAddress")?,
        user_agent: optional_text(&row, "userAgent")?,
        impersonated_by: context("impersonatedBy")?,
        active_organization_id: context("activeOrganizationId")?,
        active_team_id: context("activeTeamId")?,
        extension_fields: additional,
        omitted_fields: Default::default(),
    })
}

pub(super) async fn find(
    connection: &mut MssqlConnection,
    filter: MssqlFilter<'_>,
    limit: Option<i64>,
) -> AuthResult<Vec<SessionView>> {
    MODEL
        .find_many(connection, &[], filter, None, limit, None)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

pub(super) fn stage(
    session: &SessionView,
    expiry: Option<DateTime<Utc>>,
    fields: &FieldValues,
) -> AuthResult<SessionView> {
    let mut snapshot = session.secondary_snapshot()?;
    if let Some(expiry) = expiry {
        snapshot["expiresAt"] = JsValue::Date(expiry);
    }
    for (field, value) in fields {
        if !value.is_undefined() {
            snapshot[field.as_str()] = value.clone();
        }
    }
    SessionView::from_secondary_snapshot(snapshot)
}

impl MssqlStore {
    pub(super) async fn insert_session(
        &self,
        connection: &mut MssqlConnection,
        input: CreateSession,
    ) -> AuthResult<SessionView> {
        let now = Utc::now();
        let mut bindings = Bindings::default();
        if let Some(id) = self.new_id(MODEL.table)? {
            bindings.text(MODEL.id, Some(id));
        }
        bindings.text(
            "token",
            Some(input.token.unwrap_or_else(generate_session_token)),
        );
        bindings.text("userId", Some(input.user_id));
        bindings.text("ipAddress", Some(input.ip_address.unwrap_or_default()));
        bindings.text("userAgent", Some(input.user_agent.unwrap_or_default()));
        bindings.date("createdAt", now);
        bindings.date("updatedAt", now);
        let mut fields = input.additional_fields;
        _ = fields.shift_remove("id");
        for (field, value) in CONTEXT_FIELDS.iter().zip([
            input.impersonated_by,
            input.active_organization_id,
            input.active_team_id,
        ]) {
            if let Some(value) = value.as_deref() {
                fields.preserve_creation_value(field, JsValue::String(value.into()));
            }
            if value.is_some() && !fields.contains_key(*field) {
                bindings.text(field, value);
            }
        }
        let mut expiry = Some(input.expires_at);
        fields.take_timestamp_input("expiresAt", &mut expiry);
        if let Some(expiry) = expiry {
            bindings.date("expiresAt", expiry);
        }
        fields.prepare_session_creation();
        bindings.apply(&mut fields).await?;
        decode(MODEL.insert(connection, &bindings.parameters()).await?)
    }

    pub(super) fn stage_cache_session(&self, input: CreateSession) -> AuthResult<SessionView> {
        let now = Utc::now();
        let session = SessionView {
            id: self
                .new_id(MODEL.table)?
                .unwrap_or_else(generate_session_token),
            expires_at: input.expires_at,
            token: input.token.unwrap_or_else(generate_session_token),
            created_at: now,
            updated_at: now,
            user_id: input.user_id,
            ip_address: Some(input.ip_address.unwrap_or_default()),
            user_agent: Some(input.user_agent.unwrap_or_default()),
            impersonated_by: input.impersonated_by,
            active_organization_id: input.active_organization_id,
            active_team_id: input.active_team_id,
            extension_fields: Default::default(),
            omitted_fields: Default::default(),
        };
        let mut fields = input.additional_fields;
        _ = fields.shift_remove("id");
        stage(&session, None, &fields)
    }

    async fn lookup_session(&self, column: &str, value: &str) -> AuthResult<Option<SessionView>> {
        let scope = [(column, Compare::Equal(&value))];
        Ok(
            find(&mut self.database.connect().await?, filter(&scope), Some(1))
                .await?
                .pop(),
        )
    }

    pub(super) async fn patch_session_on(
        &self,
        connection: &mut MssqlConnection,
        token: &str,
        mut expiry: Option<DateTime<Utc>>,
        mut fields: FieldValues,
    ) -> AuthResult<Option<SessionView>> {
        fields.take_timestamp_input("expiresAt", &mut expiry);
        let mut bindings = Bindings::default();
        if !fields.has_adapter_field("updatedAt") {
            bindings.date("updatedAt", Utc::now());
        }
        if let Some(expiry) = expiry {
            bindings.date("expiresAt", expiry);
        }
        bindings.apply(&mut fields).await?;
        let scope = [("token", Compare::Equal(&token))];
        let params = bindings.parameters();
        if params.is_empty() {
            return Ok(find(connection, filter(&scope), Some(1)).await?.pop());
        }
        MODEL
            .update(connection, filter(&scope), &params)
            .await?
            .map(decode)
            .transpose()
    }

    pub(super) async fn update_session_context_on(
        &self,
        connection: &mut MssqlConnection,
        token: &str,
        field: &str,
        value: Option<&str>,
    ) -> AuthResult<SessionView> {
        let value = value.map(str::to_owned);
        let updated_at = iso(Utc::now());
        let scope = [("token", Compare::Equal(&token))];
        MODEL
            .update(
                connection,
                filter(&scope),
                &[(field, &value), ("updatedAt", &updated_at)],
            )
            .await?
            .map(decode)
            .transpose()?
            .ok_or(AuthError::SessionNotFound)
    }

    pub(super) async fn expire_sessions_on(
        &self,
        connection: &mut MssqlConnection,
        column: &str,
        value: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let now = iso(at);
        let scope = [
            (column, Compare::Equal(&value)),
            ("expiresAt", Compare::Greater(&now)),
        ];
        Ok(MODEL
            .update(connection, filter(&scope), &[("expiresAt", &now)])
            .await?
            .is_some())
    }

    async fn remove_sessions(&self, column: &str, value: &str) -> AuthResult<()> {
        let scope = [(column, Compare::Equal(&value))];
        self.database
            .transaction(async |connection| {
                self.remove_sessions_on(connection, filter(&scope)).await
            })
            .await?;
        Ok(())
    }

    pub(super) async fn remove_sessions_on(
        &self,
        connection: &mut MssqlConnection,
        scope: MssqlFilter<'_>,
    ) -> AuthResult<u64> {
        super::oauth::lifecycle::detach_sessions(connection, scope).await?;
        MODEL.delete_many(connection, scope).await
    }
}

#[async_trait]
impl SessionStore<MssqlSchema> for MssqlStore {
    async fn create_session(&self, input: CreateSession) -> AuthResult<SessionView> {
        self.insert_session(&mut self.database.connect().await?, input)
            .await
    }

    async fn prepare_secondary_session_creation(
        &self,
        input: CreateSession,
        persist: bool,
    ) -> AuthResult<SessionView> {
        if persist {
            self.create_session(input).await
        } else {
            self.stage_cache_session(input)
        }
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
        Ok(Some((stage(&session, expiry, &fields)?, fields)))
    }

    async fn complete_secondary_session_update(
        &self,
        token: &str,
        session: SessionView,
        expiry: Option<DateTime<Utc>>,
        fields: FieldValues,
        persist: bool,
    ) -> AuthResult<Option<SessionView>> {
        if persist {
            self.patch_session_on(&mut self.database.connect().await?, token, expiry, fields)
                .await
        } else {
            Ok(Some(session))
        }
    }

    async fn get_session(&self, token: &str) -> AuthResult<Option<SessionView>> {
        self.lookup_session("token", token).await
    }

    async fn get_session_by_id(&self, id: &str) -> AuthResult<Option<SessionView>> {
        self.lookup_session(MODEL.id, id).await
    }

    async fn get_sessions_by_tokens(&self, tokens: &[String]) -> AuthResult<Vec<SessionView>> {
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let mut requested = HashSet::new();
        let list: Vec<&dyn ToSql> = tokens
            .iter()
            .filter(|token| requested.insert(token.as_str()))
            .map(|token| token as &dyn ToSql)
            .collect();
        let scope = [("token", Compare::In(&list))];
        let rows = MODEL
            .join_page(
                &mut self.database.connect().await?,
                filter(&scope),
                FindManyLimit::Integer(list.len()),
                ToOneJoin {
                    related: super::users::MODEL,
                    foreign_key: "userId",
                    columns: JoinedColumns::BaseRow,
                },
            )
            .await?;
        let mut sessions = Vec::new();
        for row in rows {
            if requested.remove(required::<&str>(&row, "token")?) {
                sessions.push(decode(row)?);
            }
        }
        Ok(sessions)
    }

    async fn get_user_sessions(&self, user: &str) -> AuthResult<Vec<SessionView>> {
        let scope = [("userId", Compare::Equal(&user))];
        find(&mut self.database.connect().await?, filter(&scope), None).await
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
        let cutoff = expires_after.map(iso);
        let mut scope = vec![("userId", Compare::Equal(&user))];
        if let Some(cutoff) = &cutoff {
            scope.push(("expiresAt", Compare::Greater(cutoff)));
        }
        let mut connection = self.database.connect().await?;
        match limit {
            FindManyLimit::Integer(limit) => {
                find(
                    &mut connection,
                    filter(&scope),
                    Some(i64::try_from(limit).unwrap_or(i64::MAX)),
                )
                .await
            }
            FindManyLimit::Number(limit) => MODEL
                .find_many_source(
                    &mut connection,
                    &[],
                    filter(&scope),
                    None,
                    Some(limit),
                    None,
                )
                .await?
                .into_iter()
                .map(decode)
                .collect(),
        }
    }

    async fn update_session_fields(
        &self,
        token: &str,
        fields: FieldValues,
    ) -> AuthResult<Option<SessionView>> {
        self.patch_session_on(&mut self.database.connect().await?, token, None, fields)
            .await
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
        self.patch_session_on(
            &mut self.database.connect().await?,
            token,
            Some(expiry),
            FieldValues::default(),
        )
        .await
    }

    async fn refresh_session_with_fields(
        &self,
        token: &str,
        expiry: DateTime<Utc>,
        fields: FieldValues,
    ) -> AuthResult<Option<SessionView>> {
        self.patch_session_on(
            &mut self.database.connect().await?,
            token,
            Some(expiry),
            fields,
        )
        .await
    }

    async fn end_session_preserving(&self, token: &str) -> AuthResult<bool> {
        self.database
            .transaction(async |connection| {
                let scope = [("token", Compare::Equal(&token))];
                if MODEL
                    .first_for_update(connection, filter(&scope))
                    .await?
                    .is_none()
                {
                    return Ok(false);
                }
                // A waiting claimant must compare against a clock sampled after the row lock.
                self.expire_sessions_on(connection, "token", token, Utc::now())
                    .await
            })
            .await
    }

    async fn end_user_sessions_preserving(&self, user: &str) -> AuthResult<bool> {
        _ = self
            .expire_sessions_on(
                &mut self.database.connect().await?,
                "userId",
                user,
                Utc::now(),
            )
            .await?;
        Ok(true)
    }

    async fn delete_session(&self, token: &str) -> AuthResult<()> {
        self.remove_sessions("token", token).await
    }

    async fn delete_user_sessions(&self, user: &str) -> AuthResult<()> {
        self.remove_sessions("userId", user).await
    }

    async fn delete_expired_sessions(&self) -> AuthResult<usize> {
        let cutoff = iso(Utc::now());
        let scope = [("expiresAt", Compare::Less(&cutoff))];
        let count = self
            .database
            .transaction(async |connection| {
                self.remove_sessions_on(connection, filter(&scope)).await
            })
            .await?;
        usize::try_from(count).map_err(|_| AuthError::internal("Affected row count exceeds usize"))
    }

    async fn update_session_active_organization(
        &self,
        token: &str,
        id: Option<&str>,
    ) -> AuthResult<SessionView> {
        self.update_session_context_on(
            &mut self.database.connect().await?,
            token,
            "activeOrganizationId",
            id,
        )
        .await
    }

    async fn update_session_active_team(
        &self,
        token: &str,
        id: Option<&str>,
    ) -> AuthResult<SessionView> {
        self.update_session_context_on(
            &mut self.database.connect().await?,
            token,
            "activeTeamId",
            id,
        )
        .await
    }
}

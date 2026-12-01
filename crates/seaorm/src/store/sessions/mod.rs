use super::{ScopedTransaction, SeaOrmStore, map_db_err};
use crate::schema::{AuthSchema, SeaOrmSessionModel};
use alibi_core::error::{AuthError, AuthResult};
use alibi_core::field_policy::FieldValues;
use alibi_core::store::SessionStore;
use alibi_core::types::CreateSession;
use alibi_core::utils::json::JsValue;
use async_trait::async_trait;
use chrono::{DateTime, SubsecRound, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, IntoActiveModel, QueryFilter,
    QueryOrder, QuerySelect,
};

mod native;

impl<S> SeaOrmStore<S>
where
    S: AuthSchema,
    S::Session: SeaOrmSessionModel,
{
    fn normalize_session_client_field(value: Option<String>) -> Option<String> {
        value.map_or_else(|| Some(String::new()), Some)
    }

    async fn create_session_with_connection<C>(
        &self,
        db: &C,
        tx: Option<&ScopedTransaction>,
        mut create_session: CreateSession,
        persist: bool,
        complete: bool,
    ) -> AuthResult<S::Session>
    where
        C: ConnectionTrait,
    {
        if create_session.token.is_none() {
            create_session.token = Some(alibi_core::utils::sessions::generate_session_token());
        }
        let now = Utc::now().trunc_subsecs(3);
        for name in ["createdAt", "updatedAt"] {
            _ = create_session
                .additional_fields
                .entry(name.to_owned())
                .or_insert(JsValue::Date(now));
        }
        let hook_context = self.hook_context(tx);
        for hook in self.hooks() {
            if hook
                .before_create_session(&mut create_session, &hook_context)
                .await
                .map_err(alibi_core::store::adapter::callback_error)?
                .is_cancelled()
            {
                return Err(AuthError::SessionCreationCancelled);
            }
        }
        create_session.ip_address = Self::normalize_session_client_field(create_session.ip_address);
        create_session.user_agent = Self::normalize_session_client_field(create_session.user_agent);
        let token = create_session
            .token
            .take()
            .unwrap_or_else(alibi_core::utils::sessions::generate_session_token);
        let mut fields = std::mem::take(&mut create_session.additional_fields);
        if persist {
            fields.prepare_session_creation();
        }
        let owns_created_at = persist && fields.has_adapter_field("createdAt");
        let owns_updated_at = persist && fields.has_adapter_field("updatedAt");
        let created_at = fields.take_unconfigured_timestamp("createdAt");
        let updated_at = fields.take_unconfigured_timestamp("updatedAt");
        let mut expiry = Some(create_session.expires_at);
        if persist {
            fields.take_timestamp_input("expiresAt", &mut expiry);
        }
        let mut typed_fields = [
            (
                "activeOrganizationId",
                &mut create_session.active_organization_id,
            ),
            ("activeTeamId", &mut create_session.active_team_id),
            ("impersonatedBy", &mut create_session.impersonated_by),
        ];
        for (name, destination) in &mut typed_fields {
            if let Some(value) = destination.as_ref() {
                fields.preserve_creation_value(name, JsValue::String(value.clone().into()));
            }
            // Configured values now belong to the adapter input. A transform
            // that omits one must also omit its original typed creation value.
            if fields.contains_key(*name) {
                **destination = None;
            }
        }
        if persist {
            fields.apply_adapter_transforms_async().await?;
        }
        // These fields are persisted by new_active, including on handwritten
        // schemas with renamed columns and no generic additional-field bindings.
        for (name, destination) in typed_fields {
            if let Some(value) = fields.shift_remove(name) {
                *destination = crate::additional_fields::prepare_string_value(
                    db,
                    crate::additional_fields::raw_value(&value)?,
                )
                .await?;
            }
        }
        let generated_id = self
            .generated_entity_id::<<S::Session as SeaOrmSessionModel>::Entity, _>(
                db,
                "session",
                S::Session::id_column(),
            )
            .await?;
        let id = generated_id
            .as_deref()
            .map(S::Session::parse_id)
            .transpose()?;
        let mut active =
            S::Session::new_active(id, token, create_session, created_at.unwrap_or(now));
        if !owns_updated_at {
            S::Session::set_updated_at(&mut active, updated_at.unwrap_or(now));
        }
        let updated_column = if owns_updated_at {
            Some(S::Session::updated_at_column().ok_or_else(|| {
                AuthError::config("Session model does not expose its update-clock column")
            })?)
        } else {
            None
        };
        for physical in [
            owns_created_at.then(S::Session::created_at_column),
            updated_column,
            expiry.is_none().then(S::Session::expires_at_column),
        ]
        .into_iter()
        .flatten()
        {
            use sea_orm::{Iden, Iterable};
            let column =
                <<S::Session as SeaOrmSessionModel>::Entity as EntityTrait>::Column::iter()
                    .find(|column| column.to_string() == physical.to_string())
                    .ok_or_else(|| {
                        AuthError::config(format!(
                            "Session entity does not expose column {}",
                            physical.to_string()
                        ))
                    })?;
            _ = active.take(column);
        }
        let native = if fields.is_empty() {
            Vec::new()
        } else if persist {
            native::stage::<S::Session, _>(db, &mut active, &fields).await?
        } else {
            stage_additional_fields::<S::Session, _>(db, &mut active, &fields).await?;
            Vec::new()
        };
        let session = if persist {
            native::save::<S::Session, _>(active, db, None, native)
                .await?
                .ok_or_else(|| map_db_err(sea_orm::DbErr::RecordNotInserted))?
        } else {
            S::Session::materialize_secondary(active)?
        };
        if tx.is_none() && complete {
            for hook in self.hooks() {
                hook.after_create_session(&session, &hook_context)
                    .await
                    .map_err(alibi_core::store::adapter::callback_error)?;
            }
        }
        Ok(session)
    }

    pub(crate) async fn prepare_secondary_update_with_connection<C: ConnectionTrait>(
        &self,
        db: &C,
        tx: Option<&ScopedTransaction>,
        session: S::Session,
        mut expires_at: Option<DateTime<Utc>>,
        mut fields: FieldValues,
    ) -> AuthResult<Option<(S::Session, FieldValues)>> {
        use alibi_core::AuthSession;
        fields.take_timestamp_input("expiresAt", &mut expires_at);
        let hook_context = self.hook_context(tx);
        for hook in self.hooks() {
            if hook
                .before_update_session(session.token(), &mut fields, &hook_context)
                .await?
                .is_cancelled()
            {
                return Ok(None);
            }
        }
        // The cache stores hook output before SQL adapter input transformations.
        let mut active = session.into_active_model();
        stage_additional_fields::<S::Session, _>(db, &mut active, &fields).await?;
        if let Some(expiry) = expires_at {
            S::Session::set_expires_at(&mut active, expiry);
        }
        let session = S::Session::materialize_secondary(active)?;
        Ok(Some((session, fields)))
    }

    pub(crate) async fn complete_secondary_update_with_connection<C: ConnectionTrait>(
        &self,
        db: &C,
        tx: Option<&ScopedTransaction>,
        token: &str,
        session: S::Session,
        mut expires_at: Option<DateTime<Utc>>,
        mut fields: FieldValues,
        persist: bool,
    ) -> AuthResult<Option<S::Session>> {
        let context = self.hook_context(tx);
        let session = if persist {
            fields.take_timestamp_input("expiresAt", &mut expires_at);
            let owns_updated_at = fields.has_adapter_field("updatedAt");
            fields.apply_adapter_transforms_async().await?;
            let current = <S::Session as SeaOrmSessionModel>::Entity::find()
                .filter(S::Session::token_column().eq(token))
                .one(db)
                .await
                .map_err(map_db_err)?;
            match native::update::<S::Session, _>(
                db,
                current,
                token,
                expires_at,
                &fields,
                owns_updated_at,
            )
            .await?
            {
                Some(model) => model,
                None => return Ok(None),
            }
        } else {
            session
        };
        for hook in self.hooks().iter().filter(|_| tx.is_none()) {
            hook.after_update_session(&session, &context).await?;
        }
        Ok(Some(session))
    }

    pub(crate) async fn prepare_secondary_session_in_tx(
        &self,
        tx: &ScopedTransaction,
        input: CreateSession,
        persist: bool,
    ) -> AuthResult<S::Session> {
        self.create_session_with_connection(tx, Some(tx), input, persist, false)
            .await
    }

    pub(crate) async fn create_session_in_tx(
        &self,
        tx: &ScopedTransaction,
        create_session: CreateSession,
    ) -> AuthResult<S::Session> {
        self.create_session_with_connection(tx, Some(tx), create_session, true, true)
            .await
    }

    pub(super) async fn live_user_sessions_on<C: ConnectionTrait>(
        &self,
        connection: &C,
        user_id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<S::Session>> {
        Self::find_user_sessions_on(connection, user_id, Some(now), self.find_many_limit()).await
    }

    pub(super) async fn find_user_sessions_on(
        connection: &impl ConnectionTrait,
        user_id: &str,
        expires_after: Option<DateTime<Utc>>,
        limit: alibi_core::config::FindManyLimit,
    ) -> AuthResult<Vec<S::Session>> {
        let user_id = S::Session::parse_user_id(user_id)?;
        let mut query = <S::Session as SeaOrmSessionModel>::Entity::find()
            .filter(S::Session::user_id_column().eq(user_id));
        if let Some(at) = expires_after {
            let column = S::Session::expires_at_column();
            query = query.filter(column.gt(crate::schema::timestamp_value(column, at)));
        }
        super::select_limited(query, connection, limit).await
    }

    pub(super) async fn end_user_sessions_preserving_on<C: ConnectionTrait>(
        &self,
        connection: &C,
        tx: Option<&ScopedTransaction>,
        user_id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<Vec<S::Session>>> {
        let sessions = self.live_user_sessions_on(connection, user_id, now).await?;
        let user_id = S::Session::parse_user_id(user_id)?;
        let context = self.hook_context(tx);
        for session in &sessions {
            for hook in self.hooks() {
                if hook
                    .before_delete_session(session, &context)
                    .await?
                    .is_cancelled()
                {
                    return Ok(None);
                }
            }
        }
        _ = <S::Session as SeaOrmSessionModel>::Entity::update_many()
            .col_expr(
                S::Session::expires_at_column(),
                sea_orm::sea_query::Expr::value(crate::schema::timestamp_value(
                    S::Session::expires_at_column(),
                    now,
                )),
            )
            .filter(S::Session::user_id_column().eq(user_id))
            .filter(
                S::Session::expires_at_column().gt(crate::schema::timestamp_value(
                    S::Session::expires_at_column(),
                    now,
                )),
            )
            .exec(connection)
            .await
            .map_err(map_db_err)?;
        Ok(Some(sessions))
    }
}

/// Stage the configured additional fields on the row, coerced to their columns.
async fn stage_additional_fields<M: SeaOrmSessionModel, C: ConnectionTrait>(
    db: &C,
    active: &mut M::ActiveModel,
    fields: &FieldValues,
) -> AuthResult<()> {
    let backend = db.get_database_backend();
    for (column, value) in M::additional_field_bindings(fields, backend)? {
        let value = crate::additional_fields::prepare_value(db, &column, value).await?;
        M::set_additional_field(active, column, value, backend)?;
    }
    Ok(())
}

pub(super) enum SessionScope<'a> {
    Team(Option<&'a str>),
    Organization(Option<&'a str>),
}

impl<S> SeaOrmStore<S>
where
    S: AuthSchema,
    S::Session: SeaOrmSessionModel,
{
    async fn update_session_with_fields(
        &self,
        token: &str,
        mut expires_at: Option<DateTime<Utc>>,
        mut fields: FieldValues,
    ) -> AuthResult<Option<S::Session>> {
        fields.take_timestamp_input("expiresAt", &mut expires_at);
        let hook_context = self.hook_context(None);
        for hook in self.hooks() {
            if hook
                .before_update_session(token, &mut fields, &hook_context)
                .await?
                .is_cancelled()
            {
                return Ok(None);
            }
        }
        let owns_updated_at = fields.has_adapter_field("updatedAt");
        fields.apply_adapter_transforms_async().await?;
        let query = <S::Session as SeaOrmSessionModel>::Entity::find()
            .filter(S::Session::token_column().eq(token));
        let current = query
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
        let session = match native::update::<S::Session, _>(
            self.scoped_connection(),
            current,
            token,
            expires_at,
            &fields,
            owns_updated_at,
        )
        .await?
        {
            Some(session) => session,
            None => return Ok(None),
        };
        for hook in self.hooks() {
            hook.after_update_session(&session, &hook_context).await?;
        }
        Ok(Some(session))
    }

    pub(super) async fn update_session_scope_with_connection<C: ConnectionTrait>(
        &self,
        connection: &C,
        token: &str,
        scope: SessionScope<'_>,
    ) -> AuthResult<S::Session> {
        let model = <S::Session as SeaOrmSessionModel>::Entity::find()
            .filter(S::Session::token_column().eq(token))
            .one(connection)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthError::SessionNotFound)?;
        let mut active = model.into_active_model();
        match scope {
            SessionScope::Team(team) => {
                S::Session::set_active_team_id(&mut active, team.map(str::to_owned))?;
            }
            SessionScope::Organization(organization) => {
                S::Session::set_active_organization_id(
                    &mut active,
                    organization.map(str::to_owned),
                );
            }
        }
        S::Session::set_updated_at(&mut active, Utc::now());
        active.update(connection).await.map_err(map_db_err)
    }
}

#[async_trait]
impl<S> SessionStore<S> for SeaOrmStore<S>
where
    S: AuthSchema + Send + Sync,
    S::Session: SeaOrmSessionModel,
{
    async fn prepare_secondary_session_creation(
        &self,
        input: CreateSession,
        persist: bool,
    ) -> AuthResult<S::Session> {
        self.create_session_with_connection(self.scoped_connection(), None, input, persist, false)
            .await
    }
    async fn complete_secondary_session_creation(&self, session: &S::Session) -> AuthResult<()> {
        let context = self.hook_context(None);
        for hook in self.hooks() {
            hook.after_create_session(session, &context)
                .await
                .map_err(alibi_core::store::adapter::callback_error)?;
        }
        Ok(())
    }

    async fn prepare_secondary_session_update(
        &self,
        session: S::Session,
        expires_at: Option<DateTime<Utc>>,
        fields: FieldValues,
    ) -> AuthResult<Option<(S::Session, FieldValues)>> {
        self.prepare_secondary_update_with_connection(
            self.scoped_connection(),
            None,
            session,
            expires_at,
            fields,
        )
        .await
    }
    async fn complete_secondary_session_update(
        &self,
        token: &str,
        session: S::Session,
        expires_at: Option<DateTime<Utc>>,
        fields: FieldValues,
        persist: bool,
    ) -> AuthResult<Option<S::Session>> {
        self.complete_secondary_update_with_connection(
            self.scoped_connection(),
            None,
            token,
            session,
            expires_at,
            fields,
            persist,
        )
        .await
    }

    async fn end_session_preserving(&self, token: &str) -> AuthResult<bool> {
        use alibi_core::AuthSession;
        let now = Utc::now();
        let Some(session) = self
            .get_session(token)
            .await?
            .filter(|session| session.expires_at() > now)
        else {
            return Ok(false);
        };
        let context = self.hook_context(None);
        for hook in self.hooks() {
            if hook
                .before_delete_session(&session, &context)
                .await?
                .is_cancelled()
            {
                return Ok(false);
            }
        }
        _ = <S::Session as SeaOrmSessionModel>::Entity::update_many()
            .col_expr(
                S::Session::expires_at_column(),
                sea_orm::sea_query::Expr::value(crate::schema::timestamp_value(
                    S::Session::expires_at_column(),
                    now,
                )),
            )
            .filter(S::Session::token_column().eq(token))
            .filter(
                S::Session::expires_at_column().gt(crate::schema::timestamp_value(
                    S::Session::expires_at_column(),
                    now,
                )),
            )
            .exec(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
        for hook in self.hooks() {
            hook.after_delete_session(&session, &context).await?;
        }
        Ok(true)
    }
    async fn end_user_sessions_preserving(&self, user_id: &str) -> AuthResult<bool> {
        self.end_user_sessions_preserving_with_revocation(user_id, None)
            .await
    }
    async fn end_user_sessions_preserving_with_revocation(
        &self,
        user_id: &str,
        revocation: Option<&dyn alibi_core::store::SessionRevocation>,
    ) -> AuthResult<bool> {
        let Some(sessions) = self
            .end_user_sessions_preserving_on(self.scoped_connection(), None, user_id, Utc::now())
            .await?
        else {
            return Ok(false);
        };
        let context = self.hook_context(None);
        if let Some(revocation) = revocation {
            revocation.revoke().await?;
        }
        for session in &sessions {
            for hook in self.hooks() {
                hook.after_delete_session(session, &context).await?;
            }
        }
        Ok(true)
    }

    async fn create_session(&self, create_session: CreateSession) -> AuthResult<S::Session> {
        self.create_session_with_connection(
            self.scoped_connection(),
            None,
            create_session,
            true,
            true,
        )
        .await
    }

    async fn get_session_by_id(&self, id: &str) -> AuthResult<Option<S::Session>> {
        <S::Session as SeaOrmSessionModel>::Entity::find()
            .filter(
                <S::Session as SeaOrmSessionModel>::id_column()
                    .eq(<S::Session as SeaOrmSessionModel>::parse_id(id)?),
            )
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)
    }
    async fn get_session(&self, token: &str) -> AuthResult<Option<S::Session>> {
        <S::Session as SeaOrmSessionModel>::Entity::find()
            .filter(<S::Session as SeaOrmSessionModel>::token_column().eq(token))
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)
    }

    async fn get_sessions_by_tokens(&self, tokens: &[String]) -> AuthResult<Vec<S::Session>> {
        <S::Session as SeaOrmSessionModel>::Entity::find()
            .filter(
                <S::Session as SeaOrmSessionModel>::token_column().is_in(tokens.iter().cloned()),
            )
            .limit(tokens.len() as u64)
            .all(self.scoped_connection())
            .await
            .map_err(map_db_err)
    }

    async fn get_user_sessions(&self, user_id: &str) -> AuthResult<Vec<S::Session>> {
        let user_id = <S::Session as SeaOrmSessionModel>::parse_user_id(user_id)?;
        <S::Session as SeaOrmSessionModel>::Entity::find()
            .filter(<S::Session as SeaOrmSessionModel>::user_id_column().eq(user_id))
            .order_by_asc(<S::Session as SeaOrmSessionModel>::created_at_column())
            .all(self.scoped_connection())
            .await
            .map_err(map_db_err)
    }

    async fn find_user_sessions(
        &self,
        user_id: &str,
        expires_after: Option<DateTime<Utc>>,
        limit: usize,
    ) -> AuthResult<Vec<S::Session>> {
        self.find_user_sessions_page(
            user_id,
            expires_after,
            alibi_core::config::FindManyLimit::Integer(limit),
        )
        .await
    }

    async fn find_user_sessions_page(
        &self,
        user_id: &str,
        expires_after: Option<DateTime<Utc>>,
        limit: alibi_core::config::FindManyLimit,
    ) -> AuthResult<Vec<S::Session>> {
        Self::find_user_sessions_on(self.scoped_connection(), user_id, expires_after, limit).await
    }

    async fn update_session_fields(
        &self,
        token: &str,
        fields: FieldValues,
    ) -> AuthResult<Option<S::Session>> {
        self.update_session_with_fields(token, None, fields).await
    }

    async fn update_session_expiry(
        &self,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> AuthResult<()> {
        self.refresh_session(token, expires_at)
            .await?
            .map(|_| ())
            .ok_or(AuthError::SessionNotFound)
    }

    async fn refresh_session(
        &self,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> AuthResult<Option<S::Session>> {
        self.update_session_with_fields(token, Some(expires_at), FieldValues::default())
            .await
    }

    async fn refresh_session_with_fields(
        &self,
        token: &str,
        expires_at: DateTime<Utc>,
        fields: FieldValues,
    ) -> AuthResult<Option<S::Session>> {
        self.update_session_with_fields(token, Some(expires_at), fields)
            .await
    }

    async fn delete_session(&self, token: &str) -> AuthResult<()> {
        let session = self.get_session(token).await?;
        let hook_context = self.hook_context(None);
        if let Some(session) = &session {
            for hook in self.hooks() {
                if hook
                    .before_delete_session(session, &hook_context)
                    .await?
                    .is_cancelled()
                {
                    return Ok(());
                }
            }
        }
        _ = <S::Session as SeaOrmSessionModel>::Entity::delete_many()
            .filter(<S::Session as SeaOrmSessionModel>::token_column().eq(token))
            .exec(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
        if let Some(session) = &session {
            for hook in self.hooks() {
                hook.after_delete_session(session, &hook_context).await?;
            }
        }
        Ok(())
    }

    async fn delete_user_sessions(&self, user_id: &str) -> AuthResult<()> {
        self.delete_user_sessions_with_revocation(user_id, None)
            .await
    }
    async fn delete_user_sessions_with_revocation(
        &self,
        user_id: &str,
        revocation: Option<&dyn alibi_core::store::SessionRevocation>,
    ) -> AuthResult<()> {
        let user_id = <S::Session as SeaOrmSessionModel>::parse_user_id(user_id)?;
        let sessions = if self.hooks().is_empty() {
            Vec::new()
        } else {
            <S::Session as SeaOrmSessionModel>::Entity::find()
                .filter(S::Session::user_id_column().eq(user_id.clone()))
                .all(self.scoped_connection())
                .await
                .map_err(map_db_err)?
        };
        let hook_context = self.hook_context(None);
        for session in &sessions {
            for hook in self.hooks() {
                if hook
                    .before_delete_session(session, &hook_context)
                    .await?
                    .is_cancelled()
                {
                    return Ok(());
                }
            }
        }
        _ = <S::Session as SeaOrmSessionModel>::Entity::delete_many()
            .filter(<S::Session as SeaOrmSessionModel>::user_id_column().eq(user_id))
            .exec(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
        if let Some(revocation) = revocation {
            revocation.revoke().await?;
        }
        for session in &sessions {
            for hook in self.hooks() {
                hook.after_delete_session(session, &hook_context).await?;
            }
        }
        Ok(())
    }

    async fn delete_expired_sessions(&self) -> AuthResult<usize> {
        <S::Session as SeaOrmSessionModel>::Entity::delete_many()
            .filter(
                S::Session::expires_at_column().lt(crate::schema::timestamp_value(
                    S::Session::expires_at_column(),
                    Utc::now(),
                )),
            )
            .exec(self.scoped_connection())
            .await
            .map_err(map_db_err)
            .and_then(|result| {
                usize::try_from(result.rows_affected)
                    .map_err(|_error| AuthError::internal("Affected row count exceeds usize"))
            })
    }

    async fn update_session_active_organization(
        &self,
        token: &str,
        organization_id: Option<&str>,
    ) -> AuthResult<S::Session> {
        let Some(model) = <S::Session as SeaOrmSessionModel>::Entity::find()
            .filter(<S::Session as SeaOrmSessionModel>::token_column().eq(token))
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?
        else {
            return Err(AuthError::SessionNotFound);
        };

        let mut active = model.into_active_model();
        S::Session::set_active_organization_id(&mut active, organization_id.map(str::to_owned));
        S::Session::set_updated_at(&mut active, Utc::now());
        active
            .update(self.scoped_connection())
            .await
            .map_err(map_db_err)
    }

    async fn update_session_active_team(
        &self,
        token: &str,
        team_id: Option<&str>,
    ) -> AuthResult<S::Session> {
        let model = self
            .get_session(token)
            .await?
            .ok_or(AuthError::SessionNotFound)?;
        let mut active = model.into_active_model();
        S::Session::set_active_team_id(&mut active, team_id.map(str::to_owned))?;
        S::Session::set_updated_at(&mut active, Utc::now());
        active
            .update(self.scoped_connection())
            .await
            .map_err(map_db_err)
    }
}

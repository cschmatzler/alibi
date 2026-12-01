use crate::field_policy::FieldValues;
use crate::store::SessionStore;
use crate::store::stateless::{StatelessSchema, StatelessStore};
use crate::{AuthError, AuthResult, CreateSession, SessionView};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::HashSet;

async fn build_session(mut input: CreateSession, id: String) -> AuthResult<SessionView> {
    input
        .additional_fields
        .apply_adapter_transforms_async()
        .await?;
    let now = Utc::now();
    Ok(SessionView {
        id,
        token: input
            .token
            .unwrap_or_else(crate::utils::sessions::generate_session_token),
        user_id: input.user_id,
        expires_at: input.expires_at,
        created_at: now,
        updated_at: now,
        ip_address: input.ip_address.or_else(|| Some(String::new())),
        user_agent: input.user_agent.or_else(|| Some(String::new())),
        active_organization_id: input.active_organization_id,
        active_team_id: input.active_team_id,
        impersonated_by: input.impersonated_by,
        extension_fields: input
            .additional_fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
        omitted_fields: std::collections::BTreeSet::default(),
    })
}

fn apply_session_fields(
    session: &mut SessionView,
    expires_at: Option<DateTime<Utc>>,
    fields: &FieldValues,
) {
    for (key, value) in fields {
        let destination = match key.as_str() {
            "activeOrganizationId" => Some(&mut session.active_organization_id),
            "activeTeamId" => Some(&mut session.active_team_id),
            "impersonatedBy" => Some(&mut session.impersonated_by),
            _ => None,
        };
        if let Some(destination) = destination {
            *destination = value.as_str().map(str::to_owned);
            _ = session.omitted_fields.remove(key);
            _ = session.extension_fields.shift_remove(key);
            if !value.is_null() {
                continue;
            }
        }
        _ = session
            .extension_fields
            .insert(key.clone().into(), value.clone());
    }
    if let Some(expires_at) = expires_at {
        session.expires_at = expires_at;
    }
    session.updated_at = Utc::now();
}

#[async_trait]
impl SessionStore<StatelessSchema> for StatelessStore {
    async fn prepare_secondary_session_creation(
        &self,
        input: CreateSession,
        persist: bool,
    ) -> AuthResult<SessionView> {
        if !persist {
            return build_session(input, self.generate_model_id("session")?).await;
        }
        if !self.retain_sessions {
            return Err(AuthError::config("StatelessStore cannot persist sessions"));
        }
        SessionStore::<StatelessSchema>::create_session(self, input).await
    }
    async fn complete_secondary_session_creation(&self, _session: &SessionView) -> AuthResult<()> {
        Ok(())
    }
    async fn create_session(&self, input: CreateSession) -> AuthResult<SessionView> {
        let session = build_session(input, self.generate_model_id("session")?).await?;
        if self.retain_sessions {
            use indexmap::map::Entry;
            match self.lock()?.sessions.entry(session.token.clone()) {
                Entry::Vacant(slot) => {
                    _ = slot.insert(session.clone());
                }
                Entry::Occupied(_) => {
                    return Err(AuthError::Conflict("session token already exists".into()));
                }
            }
        }
        Ok(session)
    }
    async fn prepare_secondary_session_update(
        &self,
        mut session: SessionView,
        expires_at: Option<DateTime<Utc>>,
        mut fields: FieldValues,
    ) -> AuthResult<Option<(SessionView, FieldValues)>> {
        fields.apply_adapter_transforms_async().await?;
        apply_session_fields(&mut session, expires_at, &fields);
        Ok(Some((session, fields)))
    }
    async fn complete_secondary_session_update(
        &self,
        token: &str,
        session: SessionView,
        expires_at: Option<DateTime<Utc>>,
        fields: FieldValues,
        persist: bool,
    ) -> AuthResult<Option<SessionView>> {
        if !persist {
            return Ok(Some(session));
        }
        if !self.retain_sessions {
            return Err(AuthError::config(
                "No-database store cannot persist sessions",
            ));
        }
        let mut state = self.lock()?;
        let Some(stored) = state.sessions.get_mut(token) else {
            return Ok(None);
        };
        apply_session_fields(stored, expires_at, &fields);
        stored.updated_at = session.updated_at;
        Ok(Some(stored.clone()))
    }
    async fn get_session(&self, token: &str) -> AuthResult<Option<SessionView>> {
        Ok(self.lock()?.sessions.get(token).cloned())
    }
    async fn get_session_by_id(&self, id: &str) -> AuthResult<Option<SessionView>> {
        if !self.retain_sessions {
            return Err(AuthError::not_implemented(
                "Session ID lookup is unsupported",
            ));
        }
        Ok(self
            .lock()?
            .sessions
            .values()
            .find(|session| session.id == id)
            .cloned())
    }
    async fn get_sessions_by_tokens(&self, tokens: &[String]) -> AuthResult<Vec<SessionView>> {
        let tokens: HashSet<_> = tokens.iter().collect();
        Ok(self
            .lock()?
            .sessions
            .values()
            .filter(|session| tokens.contains(&session.token))
            .cloned()
            .collect())
    }
    async fn get_user_sessions(&self, user_id: &str) -> AuthResult<Vec<SessionView>> {
        Ok(self
            .lock()?
            .sessions
            .values()
            .filter(|session| session.user_id == user_id)
            .cloned()
            .collect())
    }
    async fn update_session_expiry(
        &self,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut state = self.lock()?;
        let session = state
            .sessions
            .get_mut(token)
            .ok_or(AuthError::SessionNotFound)?;
        session.expires_at = expires_at;
        session.updated_at = Utc::now();
        Ok(())
    }
    async fn update_session_fields(
        &self,
        token: &str,
        fields: FieldValues,
    ) -> AuthResult<Option<SessionView>> {
        if !self.retain_sessions {
            return Err(AuthError::internal(
                "the store does not support session field updates",
            ));
        }
        self.update_memory_session(token, None, fields).await
    }
    async fn refresh_session_with_fields(
        &self,
        token: &str,
        expires_at: DateTime<Utc>,
        fields: FieldValues,
    ) -> AuthResult<Option<SessionView>> {
        if !self.retain_sessions {
            let mut fields = fields;
            fields.apply_adapter_transforms_async().await?;
            if !fields.is_empty() {
                return Err(AuthError::not_implemented(
                    "The store does not support refresh field updates",
                ));
            }
            return Ok(None);
        }
        self.update_memory_session(token, Some(expires_at), fields)
            .await
    }
    async fn update_session_active_organization(
        &self,
        token: &str,
        id: Option<&str>,
    ) -> AuthResult<SessionView> {
        let mut state = self.lock()?;
        let session = state
            .sessions
            .get_mut(token)
            .ok_or(AuthError::SessionNotFound)?;
        session.active_organization_id = id.map(str::to_owned);
        session.updated_at = Utc::now();
        Ok(session.clone())
    }
    async fn update_session_active_team(
        &self,
        token: &str,
        team_id: Option<&str>,
    ) -> AuthResult<SessionView> {
        if !self.retain_sessions {
            return Err(AuthError::internal(
                "active-team updates are not supported by this store",
            ));
        }
        let mut state = self.lock()?;
        let session = state
            .sessions
            .get_mut(token)
            .ok_or(AuthError::SessionNotFound)?;
        session.active_team_id = team_id.map(str::to_owned);
        session.updated_at = Utc::now();
        Ok(session.clone())
    }
    async fn end_session_preserving(&self, token: &str) -> AuthResult<bool> {
        if !self.retain_sessions {
            return Err(AuthError::not_implemented(
                "Preserving ended session rows is unsupported",
            ));
        }
        let now = Utc::now();
        let mut state = self.lock()?;
        let Some(session) = state
            .sessions
            .get_mut(token)
            .filter(|session| session.expires_at > now)
        else {
            return Ok(false);
        };
        session.expires_at = now;
        Ok(true)
    }
    async fn end_user_sessions_preserving(&self, user_id: &str) -> AuthResult<bool> {
        self.end_memory_user_sessions(user_id, Utc::now())
    }
    async fn delete_session(&self, token: &str) -> AuthResult<()> {
        _ = self.lock()?.sessions.shift_remove(token);
        Ok(())
    }
    async fn delete_user_sessions(&self, user_id: &str) -> AuthResult<()> {
        self.lock()?
            .sessions
            .retain(|_, session| session.user_id != user_id);
        Ok(())
    }
    async fn delete_expired_sessions(&self) -> AuthResult<usize> {
        let mut state = self.lock()?;
        let previous = state.sessions.len();
        let now = Utc::now();
        state
            .sessions
            .retain(|_, session| session.expires_at >= now);
        Ok(previous - state.sessions.len())
    }
}

impl StatelessStore {
    pub(super) fn end_memory_user_sessions(
        &self,
        user_id: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        if !self.retain_sessions {
            return Err(AuthError::not_implemented(
                "Preserving ended session rows is unsupported",
            ));
        }
        for session in self
            .lock()?
            .sessions
            .values_mut()
            .filter(|session| session.user_id == user_id && session.expires_at > at)
        {
            session.expires_at = at;
        }
        Ok(true)
    }

    async fn update_memory_session(
        &self,
        token: &str,
        expires_at: Option<DateTime<Utc>>,
        mut fields: FieldValues,
    ) -> AuthResult<Option<SessionView>> {
        fields.apply_adapter_transforms_async().await?;
        let mut state = self.lock()?;
        let Some(session) = state.sessions.get_mut(token) else {
            return Ok(None);
        };
        apply_session_fields(session, expires_at, &fields);
        Ok(Some(session.clone()))
    }
}

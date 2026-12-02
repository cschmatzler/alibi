use crate::field_policy::FieldValues;
use crate::store::secondary_sessions::SessionScope;
use crate::store::{
    AdapterEvent, BoxedTransactionValue, PluginStore, RetryableTransactionWork, TransactionStore,
    TransactionWork, UserCreateStep, UserCreationDefaults, create_user_data,
};
use crate::types::AddTeamMemberResult;
use crate::user_validation::{PreparedUserCreation, UserValidationSource, prepare_creation};
use crate::utils::json::JsValue;
use crate::verification::{VerificationCreation, VerificationPublication, VerificationSnapshot};
use crate::{AdapterRecord, AuthUser};
use crate::{
    AuthError, AuthResult, AuthSchema, AuthSession, AuthTransaction, CreateAccount, CreateJwk,
    CreateMember, CreatePasskey, CreateSession, CreateUser, CreateVerification, Jwk, Member,
    Passkey, Team,
};
use async_trait::async_trait;
use std::sync::Arc;
pub(in crate::store) struct PluginTransaction<'a, S: AuthSchema> {
    pub(in crate::store) inner: &'a dyn AuthTransaction<S>,
    pub(in crate::store) creates: Vec<UserCreateStep<S>>,
    pub(in crate::store) adapter_defaults: UserCreationDefaults,
    pub(in crate::store) pending_sessions: Arc<std::sync::Mutex<Vec<S::Session>>>,
    pub(in crate::store) pending_scopes:
        Arc<std::sync::Mutex<std::collections::HashMap<String, S::Session>>>,
    pub(in crate::store) record_store: PluginStore<S>,
    pub(in crate::store) pending_records: Arc<std::sync::Mutex<Vec<AdapterEvent<S>>>>,
}

struct TransactionPublications<S: AuthSchema> {
    sessions: Arc<std::sync::Mutex<Vec<S::Session>>>,
    scopes: Arc<std::sync::Mutex<std::collections::HashMap<String, S::Session>>>,
    records: Arc<std::sync::Mutex<Vec<AdapterEvent<S>>>>,
}

impl<S: AuthSchema> Default for TransactionPublications<S> {
    fn default() -> Self {
        Self {
            sessions: Arc::default(),
            scopes: Arc::default(),
            records: Arc::default(),
        }
    }
}

impl<S: AuthSchema> TransactionPublications<S> {
    fn transaction<'tx>(
        &self,
        store: PluginStore<S>,
        inner: &'tx dyn AuthTransaction<S>,
    ) -> PluginTransaction<'tx, S> {
        PluginTransaction {
            inner,
            creates: store.transforms.creates.clone(),
            adapter_defaults: store.transforms.adapter_defaults.clone(),
            pending_sessions: self.sessions.clone(),
            pending_scopes: self.scopes.clone(),
            record_store: store,
            pending_records: self.records.clone(),
        }
    }
}

struct DeletedUserSessions<S: AuthSchema> {
    store: PluginStore<S>,
    user_id: String,
    tokens: Vec<String>,
}

#[async_trait]
impl<S: AuthSchema> crate::store::SessionRevocation for DeletedUserSessions<S> {
    async fn revoke(&self) -> AuthResult<()> {
        if self.store.config.session.stateless {
            self.store
                .ephemeral()?
                .retain(|_, session| session.user_id().as_ref() != self.user_id);
        } else {
            self.store
                .cached_user_revocation(&self.user_id, self.tokens.clone())
                .await?
                .revoke()
                .await?;
        }
        Ok(())
    }
}

impl<S: AuthSchema> PluginTransaction<'_, S> {
    pub(in crate::store) fn observe(&self, event: AdapterEvent<S>) -> AuthResult<()> {
        self.pending_records
            .lock()
            .map_err(|_| AuthError::internal("Adapter callback queue poisoned"))?
            .push(event);
        Ok(())
    }
    pub(in crate::store) async fn update_ephemeral_scope(
        &self,
        token: &str,
        mut fields: FieldValues,
    ) -> AuthResult<S::Session> {
        if self.record_store.session_uses_database() {
            self.record_store.adapter_fields.attach(&mut fields, false);
        }
        let staged = self
            .pending_scopes
            .lock()
            .map_err(|_| AuthError::internal("Ephemeral scope queue poisoned"))?
            .get(token)
            .cloned();
        let session = match staged {
            Some(session) => session,
            None => self
                .record_store
                .ephemeral()?
                .get(token)
                .cloned()
                .ok_or(AuthError::SessionNotFound)?,
        };
        let (updated, fields) = self
            .inner
            .prepare_secondary_session_update(session, None, fields)
            .await?
            .ok_or(AuthError::SessionNotFound)?;
        let updated = self
            .inner
            .complete_secondary_session_update(token, updated, None, fields, false)
            .await?
            .ok_or(AuthError::SessionNotFound)?;
        _ = self
            .pending_scopes
            .lock()
            .map_err(|_| AuthError::internal("Ephemeral scope queue poisoned"))?
            .insert(token.to_owned(), updated.clone());
        Ok(updated)
    }
    pub(in crate::store) async fn update_secondary_scope(
        &self,
        token: &str,
        mut fields: FieldValues,
    ) -> AuthResult<S::Session> {
        if self.record_store.session_uses_database() {
            self.record_store.adapter_fields.attach(&mut fields, false);
        }
        let (session, user) = self
            .record_store
            .secondary_session_for_update(token)
            .await?
            .ok_or(AuthError::SessionNotFound)?;
        let (updated, fields) = self
            .inner
            .prepare_secondary_session_update(session, None, fields)
            .await?
            .ok_or(AuthError::SessionNotFound)?;
        self.record_store
            .mirror_session_fields(token, &updated, user, Some(&fields))
            .await?;
        self.inner
            .complete_secondary_session_update(
                token,
                updated,
                None,
                fields,
                self.record_store.session_uses_database(),
            )
            .await?
            .ok_or(AuthError::SessionNotFound)
    }
}

impl<S: AuthSchema> PluginTransaction<'_, S> {
    pub(in crate::store) async fn transaction_user_record(
        &self,
        user: S::User,
    ) -> AuthResult<AdapterRecord<S::User>> {
        let scalars = self.inner.native_user_output_for(&user).await?;
        self.record_store
            .user_record_with_native_output(
                user,
                crate::AdapterOutput::from_js_values(
                    scalars
                        .into_iter()
                        .map(|(name, value)| (name.into(), value))
                        .collect(),
                ),
            )
            .await
    }
}

#[async_trait]
impl<S: AuthSchema> AuthTransaction<S> for PluginTransaction<'_, S> {
    async fn get_scim_connection_binding(
        &self,
        id: &str,
    ) -> AuthResult<Option<crate::store::ScimConnectionBinding>> {
        self.inner.get_scim_connection_binding(id).await
    }
    async fn scim_projection_candidates(
        &self,
        domain: &str,
        cursor: Option<&str>,
    ) -> AuthResult<Vec<crate::store::ScimProjectionCandidate>> {
        self.inner.scim_projection_candidates(domain, cursor).await
    }
    async fn renew_scim_decommission_lease(
        &self,
        binding: &crate::store::ScimConnectionBinding,
        lease: &str,
    ) -> AuthResult<bool> {
        self.inner
            .renew_scim_decommission_lease(binding, lease)
            .await
    }
    async fn advance_scim_decommission(
        &self,
        binding: &crate::store::ScimConnectionBinding,
        lease: &str,
        cursor: Option<&str>,
        count: usize,
        more: bool,
    ) -> AuthResult<Option<crate::store::ScimConnectionBinding>> {
        self.inner
            .advance_scim_decommission(binding, lease, cursor, count, more)
            .await
    }
    async fn reconcile_scim_identity(
        &self,
        user_id: &str,
    ) -> AuthResult<crate::store::ScimIdentityState> {
        self.inner.reconcile_scim_identity(user_id).await
    }
    async fn delete_user_sessions(&self, user_id: &str) -> AuthResult<()> {
        if self.record_store.config.session.stateless {
            self.record_store
                .ephemeral()?
                .retain(|_, session| session.user_id().as_ref() != user_id);
            return Ok(());
        }
        let tokens = self.record_store.cached_user_tokens(user_id).await?;
        if let Some(session_ids) = self
            .record_store
            .retire_user_sessions(self.inner, user_id)
            .await?
            && self.record_store.secondary().is_some()
        {
            let revocation = self
                .record_store
                .cached_user_revocation(user_id, tokens)
                .await?;
            self.inner
                .queue_session_revocation(&session_ids, revocation)
                .await?;
        }
        Ok(())
    }
    async fn get_user_sessions(&self, user_id: &str) -> AuthResult<Vec<S::Session>> {
        self.inner.get_user_sessions(user_id).await
    }

    async fn find_user_sessions_page(
        &self,
        user_id: &str,
        expires_after: Option<chrono::DateTime<chrono::Utc>>,
        limit: crate::config::FindManyLimit,
    ) -> AuthResult<Vec<S::Session>> {
        self.inner
            .find_user_sessions_page(user_id, expires_after, limit)
            .await
    }
    async fn consume_verification_snapshot(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        self.inner.consume_verification_snapshot(identifier).await
    }

    async fn consume_verification_record(
        &self,
        identifier: &str,
        config: &crate::config::VerificationConfig,
        storage: Option<crate::field_policy::AdapterFieldStorage>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.inner
            .consume_verification_record(identifier, config, storage)
            .await
    }
    async fn list_oauth_tokens_for_session(
        &self,
        kind: crate::store::OAuthTokenKind,
        session_id: &str,
    ) -> AuthResult<Vec<crate::store::OAuthToken>> {
        self.inner
            .list_oauth_tokens_for_session(kind, session_id)
            .await
    }
    async fn get_oauth_client(
        &self,
        client_id: &str,
    ) -> AuthResult<Option<crate::store::OAuthClient>> {
        self.inner.get_oauth_client(client_id).await
    }
    async fn queue_session_deletion_work(
        &self,
        session_id: &str,
        works: Vec<Box<dyn crate::store::SessionDeletionWork<S>>>,
        context: Arc<crate::AuthContext<S>>,
    ) -> AuthResult<()> {
        self.inner
            .queue_session_deletion_work(session_id, works, context)
            .await
    }

    async fn check_scim_user_attributes(
        &self,
        id: &str,
        connection: &str,
        attributes: &crate::store::ScimUserAttributes,
    ) -> AuthResult<()> {
        self.inner
            .check_scim_user_attributes(id, connection, attributes)
            .await
    }
    async fn lock_scim_user(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        attributes: Option<&crate::store::ScimUserAttributes>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> AuthResult<crate::store::ScimUserMutationContext> {
        self.inner
            .lock_scim_user(id, connection, domain, attributes, now)
            .await
    }
    async fn replace_scim_user(
        &self,
        id: &str,
        data: crate::store::ReplaceScimUser,
        roles: bool,
    ) -> AuthResult<(
        crate::store::ScimUserRecord,
        Vec<crate::store::ScimProjectionPreparedUser>,
    )> {
        self.inner.replace_scim_user(id, data, roles).await
    }
    async fn create_scim_user(
        &self,
        data: crate::store::CreateScimUser,
        roles: bool,
    ) -> AuthResult<(
        crate::store::ScimUserRecord,
        Vec<crate::store::ScimProjectionPreparedUser>,
    )> {
        self.inner.create_scim_user(data, roles).await
    }
    async fn delete_scim_user(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<(String, Vec<crate::store::ScimProjectionPreparedUser>)> {
        self.inner
            .delete_scim_user(id, connection, domain, roles)
            .await
    }
    async fn patch_scim_group(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        patch: crate::store::ScimGroupPatch,
        roles: bool,
    ) -> AuthResult<(
        crate::store::ScimGroupRecord,
        Vec<crate::store::ScimProjectionPreparedUser>,
    )> {
        self.inner
            .patch_scim_group(id, connection, domain, patch, roles)
            .await
    }
    async fn patch_scim_group_recording_claims(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        patch: crate::store::ScimGroupPatch,
        roles: bool,
        claims: &mut Option<crate::store::ScimGroupKeyClaims>,
    ) -> AuthResult<(
        crate::store::ScimGroupRecord,
        Vec<crate::store::ScimProjectionPreparedUser>,
    )> {
        self.inner
            .patch_scim_group_recording_claims(id, connection, domain, patch, roles, claims)
            .await
    }
    async fn replace_scim_group(
        &self,
        id: &str,
        data: crate::store::ReplaceScimGroup,
        roles: bool,
    ) -> AuthResult<(
        crate::store::ScimGroupRecord,
        Vec<crate::store::ScimProjectionPreparedUser>,
    )> {
        self.inner.replace_scim_group(id, data, roles).await
    }
    async fn delete_scim_group(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<Vec<crate::store::ScimProjectionPreparedUser>> {
        self.inner
            .delete_scim_group(id, connection, domain, roles)
            .await
    }
    async fn create_scim_group(
        &self,
        data: crate::store::CreateScimGroup,
        roles: bool,
    ) -> AuthResult<(
        crate::store::ScimGroupRecord,
        Vec<crate::store::ScimProjectionPreparedUser>,
    )> {
        self.inner.create_scim_group(data, roles).await
    }
    async fn fence_scim_connection(&self, id: &str, key: &str) -> AuthResult<()> {
        self.inner.fence_scim_connection(id, key).await
    }
    async fn prepare_scim_projection(
        &self,
        domain: &str,
        ids: &[String],
        roles: bool,
    ) -> AuthResult<Vec<crate::store::ScimProjectionPreparedUser>> {
        self.inner.prepare_scim_projection(domain, ids, roles).await
    }
    async fn create_scim_projection_grant(
        &self,
        data: crate::store::CreateScimProjectionGrant,
    ) -> AuthResult<()> {
        self.inner.create_scim_projection_grant(data).await
    }
    async fn remove_scim_projection_grants(
        &self,
        domain: &str,
        user_id: &str,
        ids: &[String],
    ) -> AuthResult<()> {
        self.inner
            .remove_scim_projection_grants(domain, user_id, ids)
            .await
    }

    async fn get_user_by_email(
        &self,
        email: &crate::utils::json::JsString,
    ) -> AuthResult<Option<S::User>> {
        Ok(self
            .inner
            .get_user_by_email(&crate::utils::json::JsString::from(email))
            .await?
            .filter(|user| {
                user.email()
                    .is_some_and(|stored| super::user::same_email(stored, email))
            }))
    }
    async fn get_account(
        &self,
        provider: &str,
        account_id: &crate::utils::json::JsString,
    ) -> AuthResult<Option<S::Account>> {
        self.inner
            .get_account(provider, &crate::utils::json::JsString::from(account_id))
            .await
    }
    async fn get_user_by_email_record(
        &self,
        email: &crate::utils::json::JsString,
    ) -> AuthResult<Option<AdapterRecord<S::User>>> {
        let Some(model) = self
            .get_user_by_email(&crate::utils::json::JsString::from(email))
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(self.transaction_user_record(model).await?))
    }
    async fn get_account_record(
        &self,
        provider: &str,
        account_id: &crate::utils::json::JsString,
    ) -> AuthResult<Option<AdapterRecord<S::Account>>> {
        let Some(model) = self
            .get_account(provider, &crate::utils::json::JsString::from(account_id))
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(self.record_store.account_record(model).await?))
    }
    async fn update_user(&self, id: &str, mut update: crate::UpdateUser) -> AuthResult<S::User> {
        self.record_store
            .field_policies()
            .user
            .attach(&mut update.additional_fields, false);
        let mut prepared = crate::store::PreparedUserUpdate::from_internal_adapter(&update);
        prepared.data = crate::store::contracts::update_user_data(
            id,
            &prepared.data,
            &update,
            &self.record_store.transforms.updates,
            &self.record_store.projection_context,
            Some(self.inner),
        )
        .await?
        .ok_or_else(|| crate::store::adapter::cancelled_by_hook("user update"))?;
        self.update_user_prepared(id, prepared).await
    }
    async fn update_user_prepared(
        &self,
        id: &str,
        mut update: crate::store::PreparedUserUpdate,
    ) -> AuthResult<S::User> {
        self.record_store
            .field_policies()
            .user
            .attach_user_update(&mut update);
        update.include_installed_fields(&self.record_store.projection_context);
        self.inner.update_user_prepared(id, update).await
    }
    async fn update_account(
        &self,
        id: &str,
        mut update: crate::UpdateAccount,
    ) -> AuthResult<S::Account> {
        self.record_store
            .field_policies()
            .account
            .attach(&mut update.additional_fields, false);
        self.inner.update_account(id, update).await
    }
    async fn update_user_record(
        &self,
        id: &str,
        update: crate::UpdateUser,
    ) -> AuthResult<AdapterRecord<S::User>> {
        let model = self.update_user(id, update).await?;
        let record = self.transaction_user_record(model).await?;
        self.observe(AdapterEvent::UserUpdated(record.clone()))?;
        Ok(record)
    }
    async fn update_account_record(
        &self,
        id: &str,
        update: crate::UpdateAccount,
    ) -> AuthResult<AdapterRecord<S::Account>> {
        let model = self.update_account(id, update).await?;
        let record = self.record_store.account_record(model).await?;
        self.observe(AdapterEvent::AccountUpdated(record.clone()))?;
        Ok(record)
    }
    async fn lock_sso_provider(
        &self,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<Option<crate::store::SsoProvider>> {
        self.inner.lock_sso_provider(id, provider_id).await
    }
    async fn update_sso_provider(
        &self,
        update: crate::store::SsoProviderUpdate,
    ) -> AuthResult<Option<crate::store::SsoProvider>> {
        self.inner.update_sso_provider(update).await
    }
    async fn delete_sso_provider_and_accounts(
        &self,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<bool> {
        self.inner
            .delete_sso_provider_and_accounts(id, provider_id)
            .await
    }
    async fn native_user_output_for(
        &self,
        user: &S::User,
    ) -> AuthResult<std::collections::BTreeMap<String, crate::utils::json::JsValue>> {
        self.inner.native_user_output_for(user).await
    }

    async fn native_user_output(
        &self,
        id: &str,
    ) -> AuthResult<std::collections::BTreeMap<String, crate::utils::json::JsValue>> {
        self.inner.native_user_output(id).await
    }

    async fn provider_verification_output(
        &self,
        id: &str,
    ) -> AuthResult<Option<serde_json::Value>> {
        self.inner.provider_verification_output(id).await
    }

    async fn list_jwks(&self) -> AuthResult<Vec<Jwk>> {
        self.inner.list_jwks().await
    }
    async fn get_jwk_by_id(&self, id: &str) -> AuthResult<Option<Jwk>> {
        self.inner.get_jwk_by_id(id).await
    }
    async fn create_jwk(&self, data: CreateJwk) -> AuthResult<Jwk> {
        self.inner.create_jwk(data).await
    }
    async fn create_wallet_address(
        &self,
        data: crate::CreateWalletAddress,
    ) -> AuthResult<crate::WalletAddress> {
        self.inner.create_wallet_address(data).await
    }

    async fn create_user_record(
        &self,
        create_user: CreateUser,
    ) -> AuthResult<AdapterRecord<S::User>> {
        let model = self.create_user(create_user).await?;
        let record = self.transaction_user_record(model).await?;
        self.observe(AdapterEvent::UserCreated(record.clone()))?;
        Ok(record)
    }

    async fn create_user_with_source_record(
        &self,
        create_user: CreateUser,
        source: UserValidationSource,
    ) -> AuthResult<AdapterRecord<S::User>> {
        let model = self.create_user_with_source(create_user, source).await?;
        let record = self.transaction_user_record(model).await?;
        self.observe(AdapterEvent::UserCreated(record.clone()))?;
        Ok(record)
    }

    async fn create_user_prepared_record(
        &self,
        prepared: PreparedUserCreation,
    ) -> AuthResult<AdapterRecord<S::User>> {
        let model = self.create_user_prepared(prepared).await?;
        let record = self.transaction_user_record(model).await?;
        self.observe(AdapterEvent::UserCreated(record.clone()))?;
        Ok(record)
    }

    async fn get_user_by_id_record(&self, id: &str) -> AuthResult<Option<AdapterRecord<S::User>>> {
        let Some(model) = self.get_user_by_id(id).await? else {
            return Ok(None);
        };
        let record = self.transaction_user_record(model).await?;
        Ok(Some(record))
    }

    async fn create_account_record(
        &self,
        create_account: CreateAccount,
    ) -> AuthResult<AdapterRecord<S::Account>> {
        let model = self.create_account(create_account).await?;
        let record = self.record_store.account_record(model).await?;
        self.observe(AdapterEvent::AccountCreated(record.clone()))?;
        Ok(record)
    }

    async fn create_session_record(
        &self,
        create_session: CreateSession,
    ) -> AuthResult<AdapterRecord<S::Session>> {
        self.create_session_record_with_policy(
            create_session,
            crate::session::SessionCreationPolicy::Inline,
        )
        .await
    }

    async fn create_session_record_with_policy(
        &self,
        create_session: CreateSession,
        policy: crate::session::SessionCreationPolicy,
    ) -> AuthResult<AdapterRecord<S::Session>> {
        let record = self
            .create_session_with_policy(create_session, policy)
            .await?;
        self.observe(AdapterEvent::SessionCreated(record.clone()))?;
        Ok(record)
    }

    async fn update_session_active_organization_record(
        &self,
        token: &str,
        organization_id: Option<&str>,
    ) -> AuthResult<AdapterRecord<S::Session>> {
        let model = self
            .update_session_active_organization(token, organization_id)
            .await?;
        let record = self.record_store.session_write_record(token, model).await?;
        self.observe(AdapterEvent::SessionUpdated(record.clone()))?;
        Ok(record)
    }

    async fn update_session_active_team_record(
        &self,
        token: &str,
        team_id: Option<&str>,
    ) -> AuthResult<AdapterRecord<S::Session>> {
        let model = self.update_session_active_team(token, team_id).await?;
        let record = self.record_store.session_write_record(token, model).await?;
        self.observe(AdapterEvent::SessionUpdated(record.clone()))?;
        Ok(record)
    }

    async fn get_team(&self, organization_id: &str, team_id: &str) -> AuthResult<Option<Team>> {
        self.inner.get_team(organization_id, team_id).await
    }

    async fn add_team_member(
        &self,
        team_id: &str,
        user_id: &str,
        maximum: Option<f64>,
    ) -> AuthResult<AddTeamMemberResult> {
        self.inner.add_team_member(team_id, user_id, maximum).await
    }

    async fn create_member(&self, member: CreateMember) -> AuthResult<Member> {
        self.inner.create_member(member).await
    }

    async fn update_session_active_team(
        &self,
        token: &str,
        team_id: Option<&str>,
    ) -> AuthResult<S::Session> {
        self.update_session_scope(token, SessionScope::Team, team_id)
            .await
    }

    async fn update_session_active_organization(
        &self,
        token: &str,
        organization_id: Option<&str>,
    ) -> AuthResult<S::Session> {
        self.update_session_scope(token, SessionScope::Organization, organization_id)
            .await
    }

    async fn get_user_by_username_value(&self, username: &JsValue) -> AuthResult<Option<S::User>> {
        self.inner.get_user_by_username_value(username).await
    }

    async fn get_user_by_id(&self, id: &str) -> AuthResult<Option<S::User>> {
        self.inner.get_user_by_id(id).await
    }

    async fn create_passkey(&self, data: CreatePasskey) -> AuthResult<Passkey> {
        self.inner.create_passkey(data).await
    }

    async fn create_user(&self, mut create_user: CreateUser) -> AuthResult<S::User> {
        self.record_store
            .field_policies()
            .user
            .attach(&mut create_user.additional_fields, true);
        if self.record_store.config.user_validation.is_some() {
            let prepared = prepare_creation(&self.record_store.config, create_user, None).await?;
            return self.create_user_prepared(prepared).await;
        }
        self.inner
            .create_user(
                create_user_data(
                    create_user,
                    &self.creates,
                    &self.record_store.projection_context,
                    Some(self.inner),
                )
                .await?,
            )
            .await
    }
    async fn create_user_with_source(
        &self,
        create_user: CreateUser,
        source: UserValidationSource,
    ) -> AuthResult<S::User> {
        if self.record_store.config.user_validation.is_none() {
            return self.create_user(create_user).await;
        }
        let prepared =
            prepare_creation(&self.record_store.config, create_user, Some(source)).await?;
        self.create_user_prepared(prepared).await
    }
    async fn create_user_prepared(&self, prepared: PreparedUserCreation) -> AuthResult<S::User> {
        let mut data = create_user_data(
            prepared.into_data(),
            &self.creates,
            &self.record_store.projection_context,
            Some(self.inner),
        )
        .await?;
        self.record_store
            .field_policies()
            .user
            .attach(&mut data.additional_fields, true);
        self.inner
            .create_user_prepared(
                PreparedUserCreation::from_data(data).with_defaults(self.adapter_defaults.clone()),
            )
            .await
    }

    async fn create_account(&self, mut create_account: CreateAccount) -> AuthResult<S::Account> {
        self.record_store
            .field_policies()
            .account
            .attach(&mut create_account.additional_fields, true);
        self.inner.create_account(create_account).await
    }

    async fn create_session(&self, create_session: CreateSession) -> AuthResult<S::Session> {
        Ok(self
            .create_session_with_policy(
                create_session,
                crate::session::SessionCreationPolicy::Inline,
            )
            .await?
            .into_stored())
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.inner
            .create_verification_record(data, publication)
            .await
    }
    async fn create_verification(&self, data: CreateVerification) -> AuthResult<S::Verification> {
        self.inner.create_verification(data).await
    }
}

impl<S: AuthSchema> PluginTransaction<'_, S> {
    async fn update_session_scope(
        &self,
        token: &str,
        scope: SessionScope,
        value: Option<&str>,
    ) -> AuthResult<S::Session> {
        if self.record_store.config.session.stateless {
            return self
                .update_ephemeral_scope(token, scope.fields(value))
                .await;
        }
        if self.record_store.secondary().is_some()
            && (!self.record_store.session_uses_database()
                || self
                    .record_store
                    .secondary_session_for_update(token)
                    .await?
                    .is_some())
        {
            return self
                .update_secondary_scope(token, scope.fields(value))
                .await;
        }
        match scope {
            SessionScope::Organization => {
                self.inner
                    .update_session_active_organization(token, value)
                    .await
            }
            SessionScope::Team => self.inner.update_session_active_team(token, value).await,
        }
    }

    async fn create_session_with_policy(
        &self,
        create_session: CreateSession,
        policy: crate::session::SessionCreationPolicy,
    ) -> AuthResult<AdapterRecord<S::Session>> {
        let super::session::PreparedCreation {
            session: create_session,
            created_at,
            fields: creation_fields,
        } = self
            .record_store
            .prepare_session_creation_input(create_session, Some(self.inner))
            .await?;
        let session = if self.record_store.config.session.stateless {
            self.inner
                .prepare_secondary_session_creation(create_session, false)
                .await?
        } else if self.record_store.secondary().is_some() {
            self.inner
                .prepare_secondary_session_creation(
                    create_session,
                    self.record_store.session_uses_database(),
                )
                .await?
        } else {
            self.inner.create_session(create_session).await?
        };
        let record = self.record_store.session_creation_record(session).await?;
        let session = record.stored();
        if self.record_store.secondary().is_some() {
            if policy == crate::session::SessionCreationPolicy::DeferSecondaryStorageWrites
                && self.record_store.database_session_fallback()
            {
                self.inner
                    .queue_session_publication(
                        session.id().as_ref(),
                        self.record_store.deferred_session_publication(
                            session.clone(),
                            created_at,
                            creation_fields,
                            record.raw_snapshot().clone(),
                        ),
                    )
                    .await?;
            } else {
                let user_id = session.user_id();
                if let Err(error) = self
                    .record_store
                    .mirror_session_creation(
                        session,
                        created_at,
                        &creation_fields,
                        record.raw_snapshot(),
                        self.inner.get_user_by_id_record(user_id.as_ref()),
                    )
                    .await
                {
                    self.inner
                        .discard_session_creation_after_hook(session.id().as_ref())
                        .await?;
                    return Err(error);
                }
            }
        }
        self.pending_sessions
            .lock()
            .map_err(|_| AuthError::internal("Session callback queue poisoned"))?
            .push(session.clone());
        Ok(record)
    }
}

#[async_trait]
impl<S: AuthSchema> TransactionStore<S> for PluginStore<S> {
    fn supports_native_transactions(&self) -> bool {
        self.inner.supports_native_transactions()
    }

    fn schema_adapter_id(&self) -> &'static str {
        self.inner.schema_adapter_id()
    }

    fn supports_schema_check(&self) -> bool {
        self.inner.supports_schema_check()
    }

    async fn check_schema(&self) -> AuthResult<()> {
        self.inner.check_schema().await
    }

    async fn check_schema_tables(
        &self,
        tables: &[crate::store::schema_validation::ExpectedTable],
    ) -> AuthResult<()> {
        self.inner.check_schema_tables(tables).await
    }

    fn stripe_subscriptions(&self) -> Option<&dyn crate::store::StripeSubscriptionStore> {
        self.inner.stripe_subscriptions()
    }

    async fn transaction_boxed(
        &self,
        work: Box<TransactionWork<S>>,
    ) -> AuthResult<BoxedTransactionValue> {
        self.transaction_boxed_with_policy(work, crate::store::AfterCommitErrorPolicy::Propagate)
            .await
    }
    async fn transaction_boxed_with_policy(
        &self,
        work: Box<TransactionWork<S>>,
        policy: crate::store::AfterCommitErrorPolicy,
    ) -> AuthResult<BoxedTransactionValue> {
        self.decorated_transaction(work, policy, false).await
    }
    async fn retryable_transaction_boxed(
        &self,
        work: Box<RetryableTransactionWork<S>>,
    ) -> AuthResult<BoxedTransactionValue> {
        let work: Arc<RetryableTransactionWork<S>> = Arc::from(work);
        let store = self.clone();
        let latest_attempt = Arc::new(std::sync::Mutex::new(None));
        let attempt_slot = latest_attempt.clone();
        let outcome = self
            .inner
            .retryable_transaction_boxed(Box::new(move |inner| {
                let publications = TransactionPublications::default();
                let transaction = publications.transaction(store.clone(), inner);
                let work = work.clone();
                let attempt_slot = attempt_slot.clone();
                Box::pin(async move {
                    *attempt_slot.lock().map_err(|_| {
                        AuthError::internal("Transaction publication queue poisoned")
                    })? = Some(publications);
                    work(&transaction).await
                })
            }))
            .await;
        let latest = latest_attempt
            .lock()
            .map_err(|_| AuthError::internal("Transaction publication queue poisoned"))?
            .take();
        match latest {
            Some(publications) => {
                self.finish_transaction_publication(
                    outcome,
                    crate::store::AfterCommitErrorPolicy::Propagate,
                    &publications,
                )
                .await
            }
            None => outcome,
        }
    }

    async fn write_transaction_boxed(
        &self,
        work: Box<TransactionWork<S>>,
    ) -> AuthResult<BoxedTransactionValue> {
        self.decorated_transaction(work, crate::store::AfterCommitErrorPolicy::Propagate, true)
            .await
    }
}

impl<S: AuthSchema> PluginStore<S> {
    pub(super) async fn delete_user_transactionally(&self, id: &str) -> AuthResult<()> {
        let tokens = self.cached_user_tokens(id).await?;
        let id = id.to_owned();
        let store = self.clone();
        crate::store::write_transaction(self.inner.as_ref(), move |tx| {
            Box::pin(async move { store.delete_user_in_transaction(tx, &id, tokens).await })
        })
        .await
    }

    async fn retire_user_sessions(
        &self,
        tx: &dyn AuthTransaction<S>,
        user_id: &str,
    ) -> AuthResult<Option<Vec<String>>> {
        let mut session_ids = Vec::new();
        if self.session_uses_database() {
            let preserve_at = self.preserves_session_rows().then(chrono::Utc::now);
            let sessions = match preserve_at {
                Some(at) => tx.get_live_user_sessions(user_id, at).await?,
                None => tx.get_user_sessions(user_id).await?,
            };
            // The adapter projects the deletion snapshot before any rows are changed.
            let limit = self.config.advanced.database.find_many_limit();
            let snapshot = match limit {
                crate::config::FindManyLimit::Integer(value) => {
                    sessions.iter().take(value).cloned().collect()
                }
                crate::config::FindManyLimit::Number(_) => {
                    tx.find_user_sessions_page(user_id, preserve_at, limit)
                        .await?
                }
            };
            _ = self.session_records(snapshot).await?;
            session_ids = sessions
                .iter()
                .map(|session| session.id().into_owned())
                .collect();
            let mut pending = Vec::new();
            if let Some(hooks) = self
                .projection_context
                .extensions
                .get::<crate::store::SessionDeletionHooks<S>>()
            {
                for session in sessions {
                    let mut works = Vec::new();
                    for hook in &hooks.0 {
                        if let Some(work) = hook
                            .prepare_in_transaction(&session, &self.projection_context, tx)
                            .await?
                        {
                            works.push(work);
                        }
                    }
                    pending.push((session.id().as_ref().to_owned(), works));
                }
            }
            let ended = if let Some(at) = preserve_at {
                tx.end_user_sessions_preserving(user_id, at).await?
            } else {
                tx.delete_user_sessions(user_id).await?;
                tx.get_user_sessions(user_id).await?.is_empty()
            };
            if !ended {
                return Ok(None);
            }
            for (id, works) in pending {
                if !works.is_empty() {
                    tx.queue_session_deletion_work(&id, works, self.projection_context.clone())
                        .await?;
                }
            }
        }
        Ok(Some(session_ids))
    }

    async fn delete_user_in_transaction(
        &self,
        tx: &dyn AuthTransaction<S>,
        user_id: &str,
        tokens: Vec<String>,
    ) -> AuthResult<()> {
        let user = tx.prepare_user_deletion(user_id).await?;
        // Queue revocation before the deletion callbacks, so a failed after hook
        // cannot leave a committed deletion with live cached sessions.
        if self.config.session.stateless || self.secondary().is_some() {
            let revocation = Arc::new(DeletedUserSessions {
                store: self.clone(),
                user_id: user_id.to_owned(),
                tokens,
            });
            tx.queue_session_revocation(&[], revocation).await?;
        }
        if !self.config.session.stateless {
            _ = self.retire_user_sessions(tx, user_id).await?;
        }
        tx.delete_user_accounts(user_id).await?;
        if let Some(user) = user {
            tx.delete_prepared_user(user).await?;
        }
        Ok(())
    }

    async fn decorated_transaction(
        &self,
        work: Box<TransactionWork<S>>,
        policy: crate::store::AfterCommitErrorPolicy,
        write: bool,
    ) -> AuthResult<BoxedTransactionValue> {
        let publications = Arc::new(TransactionPublications::default());
        let attempt = publications.clone();
        let store = self.clone();
        let work: Box<TransactionWork<S>> = Box::new(move |inner| {
            Box::pin(async move {
                let transaction = attempt.transaction(store, inner);
                work(&transaction).await
            })
        });
        let outcome = if write {
            self.inner.write_transaction_boxed(work).await
        } else {
            self.inner.transaction_boxed_with_policy(work, policy).await
        };
        self.finish_transaction_publication(outcome, policy, &publications)
            .await
    }

    async fn finish_transaction_publication(
        &self,
        outcome: AuthResult<BoxedTransactionValue>,
        policy: crate::store::AfterCommitErrorPolicy,
        publications: &TransactionPublications<S>,
    ) -> AuthResult<BoxedTransactionValue> {
        if outcome.is_err() && self.inner.supports_native_transactions() {
            return outcome;
        }
        // Transaction-disabled adapters retain successful writes even when a
        // later operation fails. Their completed writes still publish hooks.
        let policy = if outcome.is_err() {
            crate::store::AfterCommitErrorPolicy::Report
        } else {
            policy
        };
        let publication = async {
            // Publish scope updates only after adapter success. Concurrent logout wins.
            {
                let scopes = std::mem::take(
                    &mut *publications
                        .scopes
                        .lock()
                        .map_err(|_| AuthError::internal("Ephemeral scope queue poisoned"))?,
                );
                let mut sessions = self.ephemeral()?;
                for (token, session) in scopes {
                    if let Some(destination) = sessions.get_mut(&token) {
                        *destination = session;
                    }
                }
            }
            // The adapter owns commit/rollback. Callbacks observe only committed
            // sessions and run against the ordinary store, never a closed transaction.
            let sessions = std::mem::take(
                &mut *publications
                    .sessions
                    .lock()
                    .map_err(|_| AuthError::internal("Session callback queue poisoned"))?,
            );
            for session in sessions {
                self.remember_ephemeral_session(&session)?;
                for callback in &self.session_callbacks.callbacks {
                    if let Err(error) = callback.after_create(&session, self).await {
                        if policy == crate::store::AfterCommitErrorPolicy::Propagate {
                            return Err(error);
                        }
                        tracing::error!("Committed session after-hook failed");
                    }
                }
            }
            let records = std::mem::take(
                &mut *publications
                    .records
                    .lock()
                    .map_err(|_| AuthError::internal("Adapter callback queue poisoned"))?,
            );
            for record in records {
                if let AdapterEvent::UserUpdated(user) = &record
                    && self.refresh_cached_user(user.stored()).await.is_err()
                {
                    tracing::error!("Failed to refresh committed user sessions in secondary storage");
                }
                if let Err(error) = self.observe(record).await {
                    if policy == crate::store::AfterCommitErrorPolicy::Propagate {
                        return Err(error);
                    }
                    tracing::error!("Committed adapter after-hook failed");
                }
            }
            Ok::<_, AuthError>(())
        }.await;
        match outcome {
            Ok(value) => publication.map(|()| value),
            Err(error) => {
                if let Err(failure) = publication {
                    tracing::error!(%failure, "Failed to publish completed nontransactional writes");
                }
                Err(error)
            }
        }
    }
}

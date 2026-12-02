use crate::field_policy::FieldValues;
use crate::store::ScimGroupPatch;
use crate::store::memory_transaction::{merge_indexed, merge_rows};
use crate::store::scim::{
    CreateScimGroup, CreateScimProjectionGrant, CreateScimUser, ReplaceScimGroup, ReplaceScimUser,
    ScimConnectionBinding, ScimGroupKeyClaims, ScimGroupRecord, ScimIdentityState,
    ScimProjectionCandidate, ScimProjectionPreparedUser, ScimUserAttributes,
    ScimUserMutationContext, ScimUserRecord,
};
use crate::store::stateless::{StatelessSchema, StatelessStore};
use crate::store::{
    AccountStore, AfterCommitErrorPolicy, BoxedTransactionValue, JwkStore, MemberStore,
    OAuthClient, OAuthToken, OAuthTokenKind, PasskeyStore, SessionDeletionWork, SessionRevocation,
    SessionStore, SsoProvider, SsoProviderStore, SsoProviderUpdate, TeamStore, TransactionStore,
    TransactionWork, UserStore, VerificationStore, WalletAddressStore, project_sso_provider,
};
use crate::types::AddTeamMemberResult;
use crate::user_validation::PreparedUserCreation;
use crate::verification::{VerificationCreation, VerificationPublication, VerificationSnapshot};
use crate::{
    AccountView, AuthContext, AuthError, AuthResult, AuthTransaction, CreateAccount, CreateMember,
    CreatePasskey, CreateSession, CreateUser, CreateVerification, Member, Passkey, SessionView,
    Team, UpdateAccount, UserView, VerificationView,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

struct StatelessTransaction {
    snapshot: StatelessStore,
    revocations: tokio::sync::Mutex<Vec<Arc<dyn SessionRevocation>>>,
    retirements: tokio::sync::Mutex<Vec<SessionRetirement>>,
    sso_writes: Mutex<BTreeMap<String, SsoWrite>>,
}

struct SessionRetirement {
    works: Vec<Box<dyn SessionDeletionWork<StatelessSchema>>>,
    context: Arc<AuthContext<StatelessSchema>>,
}

enum SsoWrite {
    Update { identity_changed: bool },
    Delete,
}

#[async_trait]
impl TransactionStore<StatelessSchema> for StatelessStore {
    fn schema_adapter_id(&self) -> &'static str {
        "memory"
    }

    fn stripe_subscriptions(&self) -> Option<&dyn crate::store::StripeSubscriptionStore> {
        Some(self)
    }

    async fn transaction_boxed(
        &self,
        work: Box<TransactionWork<StatelessSchema>>,
    ) -> AuthResult<BoxedTransactionValue> {
        self.transaction_boxed_with_policy(work, AfterCommitErrorPolicy::Propagate)
            .await
    }

    async fn transaction_boxed_with_policy(
        &self,
        work: Box<TransactionWork<StatelessSchema>>,
        policy: AfterCommitErrorPolicy,
    ) -> AuthResult<BoxedTransactionValue> {
        let (base, organizations) = {
            let state = self.lock()?;
            let organizations = self.organization_state()?;
            (state.clone(), organizations.clone())
        };
        let tx = StatelessTransaction {
            snapshot: Self {
                state: std::sync::Mutex::new(base.clone()),
                organizations: std::sync::Mutex::new(organizations.clone()),
                find_many_limit: self.find_many_limit,
                retain_sessions: self.retain_sessions,
                preserve_undefined_user_fields: self.preserve_undefined_user_fields,
                instrument_database: self.instrument_database,
                database_ids: self.database_ids.clone(),
                sso_fields: self.sso_fields.clone(),
                verification: self.verification.clone(),
                serial_ids: self.serial_ids.clone(),
                scim_managed: self.scim_managed.clone(),
            },
            revocations: tokio::sync::Mutex::new(Vec::new()),
            retirements: tokio::sync::Mutex::new(Vec::new()),
            sso_writes: Mutex::default(),
        };
        let result = work(&tx).await?;
        let changed = tx
            .snapshot
            .state
            .into_inner()
            .map_err(|_| AuthError::internal("No-database identity state poisoned"))?;
        let changed_organizations = tx
            .snapshot
            .organizations
            .into_inner()
            .map_err(|_| AuthError::internal("No-database organization state poisoned"))?;
        let sso_writes = tx
            .sso_writes
            .into_inner()
            .map_err(|_| AuthError::internal("SSO transaction state poisoned"))?;
        self.merge_transaction(
            &base,
            &organizations,
            &changed,
            &changed_organizations,
            &sso_writes,
        )?;
        finish_sessions(
            tx.revocations.into_inner(),
            tx.retirements.into_inner(),
            policy,
        )
        .await?;
        Ok(result)
    }
}

async fn finish_sessions(
    revocations: Vec<Arc<dyn SessionRevocation>>,
    retirements: Vec<SessionRetirement>,
    policy: AfterCommitErrorPolicy,
) -> AuthResult<()> {
    let mut first_error = None;
    for revocation in revocations {
        if let Err(error) = revocation.revoke().await {
            if policy == AfterCommitErrorPolicy::Propagate && first_error.is_none() {
                first_error = Some(error);
            } else {
                tracing::error!("Committed in-memory session revocation failed");
            }
        }
    }
    for retirement in retirements {
        for work in retirement.works {
            if let Err(error) = work.complete(&retirement.context).await {
                if policy == AfterCommitErrorPolicy::Propagate {
                    return Err(first_error.unwrap_or(error));
                }
                tracing::error!("Committed in-memory session retirement failed");
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn check_created_ids<T>(
    live: &IndexMap<String, T>,
    base: &IndexMap<String, T>,
    changed: &IndexMap<String, T>,
    model: &str,
) -> AuthResult<()> {
    if changed
        .keys()
        .any(|id| !base.contains_key(id) && live.contains_key(id))
    {
        return Err(crate::DatabaseError::Constraint(format!("duplicate key for {model}")).into());
    }
    Ok(())
}

impl StatelessStore {
    fn merge_transaction(
        &self,
        base: &super::IdentityState,
        organizations: &super::OrganizationState,
        changed: &super::IdentityState,
        changed_organizations: &super::OrganizationState,
        sso_writes: &BTreeMap<String, SsoWrite>,
    ) -> AuthResult<()> {
        let mut live = self.lock()?;
        let mut live_organizations = self.organization_state()?;
        let mut merged = live.clone();
        let mut merged_organizations = live_organizations.clone();
        if let Some(scim) = live.scim.commit(&base.scim, &changed.scim)? {
            merged.scim = scim;
        }
        merged.users = merge_rows(
            live.users.iter().map(|(id, row)| (id, row)),
            base.users.iter().map(|(id, row)| (id, row)),
            changed.users.iter().map(|(id, row)| (id, row)),
        )?;
        merged.oauth.remove_deleted_users(base, changed);
        merge_indexed(&mut merged.accounts, &base.accounts, &changed.accounts)?;
        for (provider_id, operation) in sso_writes {
            if live.sso_providers.get(provider_id) != base.sso_providers.get(provider_id) {
                return Err(super::sso::stale_provider());
            }
            match operation {
                SsoWrite::Update {
                    identity_changed: true,
                } => {
                    if super::sso::has_linked_accounts(&merged, provider_id) {
                        return Err(super::sso::linked_accounts());
                    }
                }
                SsoWrite::Delete => {
                    merged
                        .accounts
                        .retain(|_, account| &account.provider_id != provider_id);
                }
                SsoWrite::Update {
                    identity_changed: false,
                } => {}
            }
        }
        if !sso_writes.is_empty() {
            merge_indexed(
                &mut merged.sso_providers,
                &base.sso_providers,
                &changed.sso_providers,
            )?;
        }
        merge_indexed(&mut merged.sessions, &base.sessions, &changed.sessions)?;
        merge_indexed(
            &mut merged.verifications,
            &base.verifications,
            &changed.verifications,
        )?;
        merge_indexed(
            &mut merged.two_factors,
            &base.two_factors,
            &changed.two_factors,
        )?;
        check_created_ids(&live.passkeys, &base.passkeys, &changed.passkeys, "passkey")?;
        merge_indexed(&mut merged.passkeys, &base.passkeys, &changed.passkeys)?;
        merge_indexed(&mut merged.api_keys, &base.api_keys, &changed.api_keys)?;
        merge_indexed(
            &mut merged.device_codes,
            &base.device_codes,
            &changed.device_codes,
        )?;
        merge_indexed(
            &mut merged.device_code_fields,
            &base.device_code_fields,
            &changed.device_code_fields,
        )?;
        // JWKs are append-only. Merge new keys without serializing their private material.
        for (id, key) in &changed.jwks {
            if !base.jwks.contains_key(id) {
                super::jwks::insert_key(&mut merged.jwks, key.clone())?;
            }
        }
        if !merged.wallets.is_empty() || !changed.wallets.is_empty() {
            let owners: std::collections::HashSet<_> = merged
                .users
                .iter()
                .map(|(_, user)| user.id.as_str())
                .collect();
            for (id, wallet) in &changed.wallets {
                if base.wallets.contains_key(id) {
                    continue;
                }
                if !owners.contains(wallet.user_id.as_str()) {
                    return Err(AuthError::UserNotFound);
                }
                if merged.wallets.contains_key(id) {
                    return Err(crate::DatabaseError::Constraint(
                        "duplicate key for wallet primary ID".into(),
                    )
                    .into());
                }
            }
            merge_indexed(&mut merged.wallets, &base.wallets, &changed.wallets)?;
            // A concurrent wallet insertion cannot outlive an owner deleted by this transaction.
            merged
                .wallets
                .retain(|_, wallet| owners.contains(wallet.user_id.as_str()));
        }
        merge_indexed(
            &mut merged_organizations.organizations,
            &organizations.organizations,
            &changed_organizations.organizations,
        )?;
        check_created_ids(
            &live_organizations.members,
            &organizations.members,
            &changed_organizations.members,
            "member",
        )?;
        merge_indexed(
            &mut merged_organizations.members,
            &organizations.members,
            &changed_organizations.members,
        )?;
        merge_indexed(
            &mut merged_organizations.invitations,
            &organizations.invitations,
            &changed_organizations.invitations,
        )?;
        merge_indexed(
            &mut merged_organizations.teams,
            &organizations.teams,
            &changed_organizations.teams,
        )?;
        check_created_ids(
            &live_organizations.team_members,
            &organizations.team_members,
            &changed_organizations.team_members,
            "teamMember",
        )?;
        merge_indexed(
            &mut merged_organizations.team_members,
            &organizations.team_members,
            &changed_organizations.team_members,
        )?;
        merge_indexed(
            &mut merged_organizations.roles,
            &organizations.roles,
            &changed_organizations.roles,
        )?;
        *live = merged;
        *live_organizations = merged_organizations;
        Ok(())
    }
}

#[async_trait]
impl AuthTransaction<StatelessSchema> for StatelessTransaction {
    async fn check_scim_user_attributes(
        &self,
        id: &str,
        connection: &str,
        attributes: &ScimUserAttributes,
    ) -> AuthResult<()> {
        self.snapshot
            .lock()?
            .scim
            .check_user_keys(Some(id), connection, attributes, None)
    }

    async fn lock_scim_user(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        attributes: Option<&ScimUserAttributes>,
        _now: DateTime<Utc>,
    ) -> AuthResult<ScimUserMutationContext> {
        self.snapshot
            .lock_scim_user_row(id, connection, domain, attributes)
    }

    async fn replace_scim_user(
        &self,
        id: &str,
        data: ReplaceScimUser,
        roles: bool,
    ) -> AuthResult<(ScimUserRecord, Vec<ScimProjectionPreparedUser>)> {
        self.snapshot.replace_scim_user_row(id, data, roles)
    }

    async fn create_scim_user(
        &self,
        data: CreateScimUser,
        roles: bool,
    ) -> AuthResult<(ScimUserRecord, Vec<ScimProjectionPreparedUser>)> {
        self.snapshot.create_scim_user_row(data, roles)
    }

    async fn delete_scim_user(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<(String, Vec<ScimProjectionPreparedUser>)> {
        self.snapshot
            .delete_scim_user_row(id, connection, domain, roles)
    }

    async fn patch_scim_group(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        patch: ScimGroupPatch,
        roles: bool,
    ) -> AuthResult<(ScimGroupRecord, Vec<ScimProjectionPreparedUser>)> {
        self.snapshot
            .patch_scim_group_row(id, connection, domain, patch, roles, &mut None)
    }

    async fn patch_scim_group_recording_claims(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        patch: ScimGroupPatch,
        roles: bool,
        claims: &mut Option<ScimGroupKeyClaims>,
    ) -> AuthResult<(ScimGroupRecord, Vec<ScimProjectionPreparedUser>)> {
        self.snapshot
            .patch_scim_group_row(id, connection, domain, patch, roles, claims)
    }

    async fn replace_scim_group(
        &self,
        id: &str,
        data: ReplaceScimGroup,
        roles: bool,
    ) -> AuthResult<(ScimGroupRecord, Vec<ScimProjectionPreparedUser>)> {
        self.snapshot.replace_scim_group_row(id, data, roles)
    }

    async fn delete_scim_group(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        self.snapshot
            .delete_scim_group_row(id, connection, domain, roles)
    }

    async fn create_scim_group(
        &self,
        data: CreateScimGroup,
        roles: bool,
    ) -> AuthResult<(ScimGroupRecord, Vec<ScimProjectionPreparedUser>)> {
        self.snapshot.create_scim_group_row(data, roles)
    }

    async fn fence_scim_connection(&self, id: &str, key: &str) -> AuthResult<()> {
        self.snapshot.lock()?.scim.fence(id, key)
    }

    async fn get_scim_connection_binding(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        Ok(self.snapshot.lock()?.scim.binding_by_id(id).cloned())
    }

    async fn scim_projection_candidates(
        &self,
        domain: &str,
        cursor: Option<&str>,
    ) -> AuthResult<Vec<ScimProjectionCandidate>> {
        Ok(self.snapshot.lock()?.scim.candidates(domain, cursor))
    }

    async fn renew_scim_decommission_lease(
        &self,
        binding: &ScimConnectionBinding,
        lease: &str,
    ) -> AuthResult<bool> {
        Ok(self.snapshot.lock()?.scim.renew_lease(binding, lease))
    }

    async fn advance_scim_decommission(
        &self,
        binding: &ScimConnectionBinding,
        lease: &str,
        cursor: Option<&str>,
        count: usize,
        more: bool,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        self.snapshot
            .lock()?
            .scim
            .advance_decommission(binding, lease, cursor, count, more)
    }

    async fn reconcile_scim_identity(&self, user: &str) -> AuthResult<ScimIdentityState> {
        self.snapshot.lock()?.scim.reconcile_identity(user)
    }

    async fn prepare_scim_projection(
        &self,
        domain: &str,
        ids: &[String],
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        self.snapshot
            .lock()?
            .scim
            .prepare_projection(domain, ids, roles)
    }

    async fn create_scim_projection_grant(
        &self,
        data: CreateScimProjectionGrant,
    ) -> AuthResult<()> {
        self.snapshot.insert_scim_projection_grant(data)
    }

    async fn remove_scim_projection_grants(
        &self,
        domain: &str,
        user_id: &str,
        ids: &[String],
    ) -> AuthResult<()> {
        self.snapshot
            .delete_scim_projection_grants(domain, user_id, ids)
    }

    async fn get_user_by_id(&self, id: &str) -> AuthResult<Option<UserView>> {
        UserStore::<StatelessSchema>::get_user_by_id(&self.snapshot, id).await
    }

    async fn get_user_by_email(
        &self,
        email: &crate::utils::json::JsString,
    ) -> AuthResult<Option<UserView>> {
        UserStore::<StatelessSchema>::get_user_by_email(&self.snapshot, email).await
    }

    async fn get_account(
        &self,
        provider: &str,
        id: &crate::utils::json::JsString,
    ) -> AuthResult<Option<AccountView>> {
        AccountStore::<StatelessSchema>::get_account(&self.snapshot, provider, id).await
    }

    async fn create_wallet_address(
        &self,
        data: crate::CreateWalletAddress,
    ) -> AuthResult<crate::WalletAddress> {
        self.snapshot.create_wallet_address(data).await
    }

    async fn list_jwks(&self) -> AuthResult<Vec<crate::Jwk>> {
        self.snapshot.list_jwks().await
    }

    async fn get_jwk_by_id(&self, id: &str) -> AuthResult<Option<crate::Jwk>> {
        self.snapshot.get_jwk_by_id(id).await
    }

    async fn create_jwk(&self, data: crate::CreateJwk) -> AuthResult<crate::Jwk> {
        self.snapshot.create_jwk(data).await
    }

    async fn lock_sso_provider(
        &self,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<Option<SsoProvider>> {
        let stored = self.snapshot.stored_sso_provider(id, provider_id)?;
        match stored {
            Some(row) => project_sso_provider(&self.snapshot.sso_fields, row)
                .await
                .map(Some),
            None => Ok(None),
        }
    }

    async fn update_sso_provider(
        &self,
        update: SsoProviderUpdate,
    ) -> AuthResult<Option<SsoProvider>> {
        let provider_id = update.provider.provider_id.clone();
        let Some(stored) = self
            .snapshot
            .stored_sso_provider(&update.provider.id, &provider_id)?
        else {
            return Ok(None);
        };
        let identity_changed = update.identity_changed;
        let updated = self.snapshot.replace_sso_provider(stored, update).await?;
        let mut writes = self
            .sso_writes
            .lock()
            .map_err(|_| AuthError::internal("SSO transaction state poisoned"))?;
        let write = writes
            .entry(provider_id)
            .or_insert(SsoWrite::Update { identity_changed });
        if let SsoWrite::Update {
            identity_changed: previous,
        } = write
        {
            *previous |= identity_changed;
        }
        Ok(updated)
    }

    async fn delete_sso_provider_and_accounts(
        &self,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<bool> {
        let deleted = self
            .snapshot
            .delete_sso_provider_and_accounts(id, provider_id)
            .await?;
        if deleted {
            _ = self
                .sso_writes
                .lock()
                .map_err(|_| AuthError::internal("SSO transaction state poisoned"))?
                .insert(provider_id.into(), SsoWrite::Delete);
        }
        Ok(deleted)
    }

    async fn create_verification(&self, data: CreateVerification) -> AuthResult<VerificationView> {
        VerificationStore::<StatelessSchema>::create_verification(&self.snapshot, data).await
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.snapshot
            .create_verification_record(data, publication)
            .await
    }

    async fn create_passkey(&self, data: CreatePasskey) -> AuthResult<Passkey> {
        PasskeyStore::create_passkey(&self.snapshot, data).await
    }

    async fn update_user_prepared(
        &self,
        id: &str,
        update: crate::store::PreparedUserUpdate,
    ) -> AuthResult<UserView> {
        UserStore::<StatelessSchema>::update_user_prepared(&self.snapshot, id, update).await
    }
    async fn update_user(&self, id: &str, update: crate::UpdateUser) -> AuthResult<UserView> {
        self.update_user_prepared(id, crate::store::PreparedUserUpdate::from_typed(&update))
            .await
    }

    async fn native_user_output_for(
        &self,
        user: &crate::UserView,
    ) -> AuthResult<std::collections::BTreeMap<String, crate::utils::json::JsValue>> {
        UserStore::<StatelessSchema>::native_user_output_for(&self.snapshot, user).await
    }

    async fn get_team(&self, org: &str, id: &str) -> AuthResult<Option<Team>> {
        TeamStore::get_team(&self.snapshot, Some(org), id).await
    }
    async fn add_team_member(
        &self,
        team: &str,
        user: &str,
        maximum: Option<f64>,
    ) -> AuthResult<AddTeamMemberResult> {
        TeamStore::add_team_member(&self.snapshot, team, user, maximum).await
    }
    async fn create_member(&self, data: CreateMember) -> AuthResult<Member> {
        MemberStore::create_member(&self.snapshot, data).await
    }
    async fn prepare_secondary_session_creation(
        &self,
        input: CreateSession,
        persist: bool,
    ) -> AuthResult<SessionView> {
        SessionStore::<StatelessSchema>::prepare_secondary_session_creation(
            &self.snapshot,
            input,
            persist,
        )
        .await
    }
    async fn prepare_secondary_session_update(
        &self,
        session: SessionView,
        expires_at: Option<DateTime<Utc>>,
        fields: FieldValues,
    ) -> AuthResult<Option<(SessionView, FieldValues)>> {
        SessionStore::<StatelessSchema>::prepare_secondary_session_update(
            &self.snapshot,
            session,
            expires_at,
            fields,
        )
        .await
    }
    async fn complete_secondary_session_update(
        &self,
        token: &str,
        session: SessionView,
        expires_at: Option<DateTime<Utc>>,
        fields: FieldValues,
        persist: bool,
    ) -> AuthResult<Option<SessionView>> {
        SessionStore::<StatelessSchema>::complete_secondary_session_update(
            &self.snapshot,
            token,
            session,
            expires_at,
            fields,
            persist,
        )
        .await
    }
    async fn create_user(&self, data: CreateUser) -> AuthResult<UserView> {
        UserStore::<StatelessSchema>::create_user(&self.snapshot, data).await
    }
    async fn get_user_by_username_value(
        &self,
        username: &crate::utils::json::JsValue,
    ) -> AuthResult<Option<UserView>> {
        UserStore::<StatelessSchema>::get_user_by_username_value(&self.snapshot, username).await
    }
    async fn create_user_prepared(&self, data: PreparedUserCreation) -> AuthResult<UserView> {
        UserStore::<StatelessSchema>::create_user_prepared(&self.snapshot, data).await
    }
    async fn create_account(&self, data: CreateAccount) -> AuthResult<AccountView> {
        AccountStore::<StatelessSchema>::create_account(&self.snapshot, data).await
    }
    async fn create_session(&self, data: CreateSession) -> AuthResult<SessionView> {
        SessionStore::<StatelessSchema>::create_session(&self.snapshot, data).await
    }
    async fn prepare_user_deletion(&self, id: &str) -> AuthResult<Option<UserView>> {
        self.get_user_by_id(id).await
    }
    async fn delete_user_accounts(&self, user_id: &str) -> AuthResult<()> {
        self.snapshot
            .lock()?
            .accounts
            .retain(|_, account| account.user_id != user_id);
        Ok(())
    }
    async fn delete_prepared_user(&self, user: UserView) -> AuthResult<()> {
        UserStore::<StatelessSchema>::delete_user(&self.snapshot, &user.id).await
    }
    async fn queue_session_revocation(
        &self,
        _session_ids: &[String],
        revocation: Arc<dyn SessionRevocation>,
    ) -> AuthResult<()> {
        self.revocations.lock().await.push(revocation);
        Ok(())
    }
    async fn delete_user_sessions(&self, user_id: &str) -> AuthResult<()> {
        SessionStore::<StatelessSchema>::delete_user_sessions(&self.snapshot, user_id).await
    }
    async fn get_user_sessions(&self, user_id: &str) -> AuthResult<Vec<SessionView>> {
        if !self.snapshot.retain_sessions {
            return Err(AuthError::not_implemented(
                "Transactional session reads are unsupported",
            ));
        }
        SessionStore::<StatelessSchema>::get_user_sessions(&self.snapshot, user_id).await
    }
    async fn list_oauth_tokens_for_session(
        &self,
        kind: OAuthTokenKind,
        session_id: &str,
    ) -> AuthResult<Vec<OAuthToken>> {
        self.snapshot
            .oauth_session_tokens_snapshot(kind, session_id)
    }
    async fn get_oauth_client(&self, client_id: &str) -> AuthResult<Option<OAuthClient>> {
        self.snapshot.oauth_client_snapshot(client_id)
    }
    async fn queue_session_deletion_work(
        &self,
        _session_id: &str,
        works: Vec<Box<dyn SessionDeletionWork<StatelessSchema>>>,
        context: Arc<AuthContext<StatelessSchema>>,
    ) -> AuthResult<()> {
        self.retirements
            .lock()
            .await
            .push(SessionRetirement { works, context });
        Ok(())
    }
    async fn end_user_sessions_preserving(
        &self,
        user_id: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        if !self.snapshot.retain_sessions {
            return Err(AuthError::not_implemented(
                "Transactional session audit retention is unsupported",
            ));
        }
        self.snapshot.end_memory_user_sessions(user_id, at)
    }
    async fn update_account(&self, id: &str, update: UpdateAccount) -> AuthResult<AccountView> {
        AccountStore::<StatelessSchema>::update_account(&self.snapshot, id, update).await
    }
    async fn consume_verification_snapshot(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        VerificationStore::<StatelessSchema>::consume_verification_snapshot(
            &self.snapshot,
            identifier,
        )
        .await
    }

    async fn consume_verification_record(
        &self,
        identifier: &str,
        config: &crate::config::VerificationConfig,
        _storage: Option<crate::field_policy::AdapterFieldStorage>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.snapshot
            .consume_verification_record(identifier, config)
            .await
    }
}

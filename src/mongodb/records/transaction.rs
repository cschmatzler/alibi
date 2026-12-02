use super::{MongoAccount, MongoSchema, server_failure, sessions, to_bson, users};
use crate::mongodb::{
    MongoAdapter, MongoError, MongoOperations, MongoPredicate, release_failed_commit,
};
use ::mongodb::{ClientSession, error::UNKNOWN_TRANSACTION_COMMIT_RESULT};
use alibi_core::config::FindManyLimit;
use alibi_core::field_policy::FieldValues;
use alibi_core::session::SessionPublication;
use alibi_core::store::{
    AfterCommitErrorPolicy, AuthTransaction, BoxedTransactionValue, OAuthClient, OAuthToken,
    OAuthTokenKind, PreparedUserUpdate, RetryableTransactionWork, ScimConnectionBinding,
    ScimProjectionCandidate, SessionDeletionWork, SessionRevocation, SsoProvider,
    SsoProviderUpdate, TransactionStore, TransactionWork,
};
use alibi_core::store::{
    CreateScimGroup, CreateScimProjectionGrant, CreateScimUser, ReplaceScimGroup, ReplaceScimUser,
    ScimGroupKeyClaims, ScimGroupPatch, ScimGroupRecord, ScimIdentityState,
    ScimProjectionPreparedUser, ScimUserAttributes, ScimUserMutationContext, ScimUserRecord,
};
use alibi_core::types::{AddTeamMemberResult, Team};
use alibi_core::user_validation::PreparedUserCreation;
use alibi_core::utils::json::{JsString, JsValue};
use alibi_core::verification::{
    VerificationCreation, VerificationPublication, VerificationSnapshot,
};
use alibi_core::{
    AuthContext, AuthError, AuthResult, CreateAccount, CreateJwk, CreateMember, CreatePasskey,
    CreateSession, CreateUser, CreateVerification, CreateWalletAddress, DatabaseError, Jwk, Member,
    Passkey, SessionView, UpdateAccount, UpdateUser, UserView, VerificationView, WalletAddress,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

struct MongoTransaction<'a> {
    operations: Mutex<MongoOperations<'a>>,
    after_commit: Mutex<AfterCommit>,
}

#[derive(Default)]
struct AfterCommit {
    publications: Vec<Arc<dyn SessionPublication>>,
    revocations: Vec<Arc<dyn SessionRevocation>>,
    retirements: Vec<SessionRetirement>,
}

/// Driver custom errors are shared. Take the original callback error out once
/// the driver returns so it keeps its Rust and HTTP representation.
struct TypedCallbackError(std::sync::Mutex<Option<AuthError>>);

pub(super) fn into_driver_error(error: AuthError) -> ::mongodb::error::Error {
    let error = match error {
        AuthError::Database(DatabaseError::RetryableTransaction { error, driver }) => {
            match driver.downcast::<::mongodb::error::Error>() {
                Ok(driver) => return *driver,
                Err(driver) => {
                    AuthError::Database(DatabaseError::RetryableTransaction { error, driver })
                }
            }
        }
        error => error,
    };
    ::mongodb::error::Error::custom(TypedCallbackError(std::sync::Mutex::new(Some(error))))
}

pub(super) fn replay_error(error: MongoError) -> AuthError {
    if let MongoError::Driver(driver) = &error
        && let Some(original) = driver.get_custom::<TypedCallbackError>()
        && let Ok(mut original) = original.0.lock()
        && let Some(error) = original.take()
    {
        return error;
    }
    error.into()
}

struct SessionRetirement {
    work: Vec<Box<dyn SessionDeletionWork<MongoSchema>>>,
    context: Arc<AuthContext<MongoSchema>>,
}

impl AfterCommit {
    async fn publish(self, policy: AfterCommitErrorPolicy) -> AuthResult<()> {
        for publication in self.publications {
            publication.publish().await;
        }
        let mut first_error = None;
        for revocation in self.revocations {
            if let Err(error) = revocation.revoke().await {
                if policy == AfterCommitErrorPolicy::Propagate && first_error.is_none() {
                    first_error = Some(error);
                } else {
                    tracing::error!("Committed MongoDB session revocation failed");
                }
            }
        }
        for retirement in self.retirements {
            for work in retirement.work {
                if let Err(error) = work.complete(&retirement.context).await {
                    if policy == AfterCommitErrorPolicy::Propagate {
                        return Err(first_error.unwrap_or(error));
                    }
                    tracing::error!("Committed MongoDB session retirement failed");
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

async fn commit(session: &mut ClientSession, started: Instant) -> AuthResult<()> {
    loop {
        match session.commit_transaction().await {
            Ok(()) => return Ok(()),
            Err(error)
                if error.contains_label(UNKNOWN_TRANSACTION_COMMIT_RESULT)
                    && server_failure(&error).is_none_or(|(code, _)| code != 50)
                    && started.elapsed() < Duration::from_secs(120) => {}
            Err(error) => return Err(MongoError::from(error).into()),
        }
    }
}

impl MongoAdapter {
    pub(super) async fn begin_typed_session(&self) -> AuthResult<Option<ClientSession>> {
        self.start_field_indexes();
        if !self.options.transactions {
            return Ok(None);
        }
        // Declared indexes have to exist before the transaction can write to
        // their collections. Field indexes still start in the background.
        self.initialize_indexes().await?;
        let mut session = self
            .database
            .client()
            .start_session()
            .await
            .map_err(MongoError::from)?;
        session
            .start_transaction()
            .await
            .map_err(MongoError::from)?;
        Ok(Some(session))
    }
}

pub(super) async fn finish_typed_session<T, E: From<AuthError>>(
    mut session: Option<ClientSession>,
    started: Instant,
    result: Result<T, E>,
) -> Result<T, E> {
    let Some(session) = session.as_mut() else {
        return result;
    };
    match result {
        Ok(result) => {
            if let Err(error) = commit(session, started).await {
                release_failed_commit(session).await;
                return Err(error.into());
            }
            Ok(result)
        }
        Err(error) => {
            _ = session.abort_transaction().await;
            Err(error)
        }
    }
}

#[async_trait]
impl TransactionStore<MongoSchema> for MongoAdapter {
    fn supports_native_transactions(&self) -> bool {
        self.options.transactions
    }

    fn schema_adapter_id(&self) -> &'static str {
        "mongodb-adapter"
    }

    fn stripe_subscriptions(&self) -> Option<&dyn alibi_core::store::StripeSubscriptionStore> {
        Some(self)
    }

    async fn transaction_boxed(
        &self,
        work: Box<TransactionWork<MongoSchema>>,
    ) -> AuthResult<BoxedTransactionValue> {
        self.transaction_boxed_with_policy(work, AfterCommitErrorPolicy::Propagate)
            .await
    }

    async fn retryable_transaction_boxed(
        &self,
        work: Box<RetryableTransactionWork<MongoSchema>>,
    ) -> AuthResult<BoxedTransactionValue> {
        if !self.options.transactions {
            return self.transaction_boxed(Box::new(move |tx| work(tx))).await;
        }
        let work: Arc<RetryableTransactionWork<MongoSchema>> = Arc::from(work);
        let (value, after_commit) = self
            .transaction(move |operations| {
                let work = work.clone();
                Box::pin(async move {
                    let transaction = MongoTransaction {
                        operations: Mutex::new(operations),
                        after_commit: Mutex::default(),
                    };
                    let value = work(&transaction)
                        .await
                        .map_err(|error| MongoError::Driver(into_driver_error(error)))?;
                    Ok((value, transaction.after_commit.into_inner()))
                })
            })
            .await
            .map_err(replay_error)?;
        after_commit
            .publish(AfterCommitErrorPolicy::Propagate)
            .await?;
        Ok(value)
    }

    async fn transaction_boxed_with_policy(
        &self,
        work: Box<TransactionWork<MongoSchema>>,
        policy: AfterCommitErrorPolicy,
    ) -> AuthResult<BoxedTransactionValue> {
        let started = Instant::now();
        let mut session = self.begin_typed_session().await?;
        let transaction = MongoTransaction {
            operations: Mutex::new(match session.as_mut() {
                Some(session) => self.in_session(session),
                None => self.operations(),
            }),
            after_commit: Mutex::default(),
        };
        let result = work(&transaction).await;
        let MongoTransaction {
            operations,
            after_commit,
        } = transaction;
        drop(operations);
        // TransactionWork is FnOnce. Only retry a commit of this same transaction;
        // the model-level transaction API can also replay its callback.
        let native = session.is_some();
        let result = finish_typed_session(session, started, result).await;
        match result {
            Ok(result) => {
                after_commit.into_inner().publish(policy).await?;
                Ok(result)
            }
            Err(error) => {
                if !native
                    && let Err(callback) = after_commit
                        .into_inner()
                        .publish(AfterCommitErrorPolicy::Report)
                        .await
                {
                    tracing::error!(%callback, "Failed to publish completed MongoDB writes");
                }
                Err(error)
            }
        }
    }
}

#[async_trait]
impl AuthTransaction<MongoSchema> for MongoTransaction<'_> {
    async fn create_scim_group(
        &self,
        data: CreateScimGroup,
        roles: bool,
    ) -> AuthResult<(ScimGroupRecord, Vec<ScimProjectionPreparedUser>)> {
        self.operations
            .lock()
            .await
            .create_scim_group_row(data, roles)
            .await
    }

    async fn replace_scim_group(
        &self,
        id: &str,
        data: ReplaceScimGroup,
        roles: bool,
    ) -> AuthResult<(ScimGroupRecord, Vec<ScimProjectionPreparedUser>)> {
        self.operations
            .lock()
            .await
            .replace_scim_group_row(id, data, roles)
            .await
    }

    async fn patch_scim_group(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        patch: ScimGroupPatch,
        roles: bool,
    ) -> AuthResult<(ScimGroupRecord, Vec<ScimProjectionPreparedUser>)> {
        self.operations
            .lock()
            .await
            .patch_scim_group_row(id, connection, domain, patch, roles, &mut None)
            .await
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
        self.operations
            .lock()
            .await
            .patch_scim_group_row(id, connection, domain, patch, roles, claims)
            .await
    }

    async fn delete_scim_group(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        self.operations
            .lock()
            .await
            .delete_scim_group_row(id, connection, domain, roles)
            .await
    }

    async fn check_scim_user_attributes(
        &self,
        id: &str,
        connection: &str,
        attributes: &ScimUserAttributes,
    ) -> AuthResult<()> {
        self.operations
            .lock()
            .await
            .check_scim_user_keys(Some(id), connection, attributes, None)
            .await
    }

    async fn lock_scim_user(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        attributes: Option<&ScimUserAttributes>,
        now: DateTime<Utc>,
    ) -> AuthResult<ScimUserMutationContext> {
        self.operations
            .lock()
            .await
            .lock_scim_user_row(id, connection, domain, attributes, now)
            .await
    }

    async fn create_scim_user(
        &self,
        data: CreateScimUser,
        roles: bool,
    ) -> AuthResult<(ScimUserRecord, Vec<ScimProjectionPreparedUser>)> {
        self.operations
            .lock()
            .await
            .create_scim_user_row(data, roles)
            .await
    }

    async fn replace_scim_user(
        &self,
        id: &str,
        data: ReplaceScimUser,
        roles: bool,
    ) -> AuthResult<(ScimUserRecord, Vec<ScimProjectionPreparedUser>)> {
        self.operations
            .lock()
            .await
            .replace_scim_user_row(id, data, roles)
            .await
    }

    async fn delete_scim_user(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<(String, Vec<ScimProjectionPreparedUser>)> {
        self.operations
            .lock()
            .await
            .delete_scim_user_row(id, connection, domain, roles)
            .await
    }

    async fn prepare_scim_projection(
        &self,
        domain: &str,
        ids: &[String],
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        self.operations
            .lock()
            .await
            .prepare_scim_projection_rows(domain, ids, roles)
            .await
    }

    async fn create_scim_projection_grant(
        &self,
        data: CreateScimProjectionGrant,
    ) -> AuthResult<()> {
        self.operations
            .lock()
            .await
            .insert_scim_projection_grant(data)
            .await
    }

    async fn remove_scim_projection_grants(
        &self,
        domain: &str,
        user: &str,
        ids: &[String],
    ) -> AuthResult<()> {
        self.operations
            .lock()
            .await
            .delete_scim_projection_grants(domain, user, ids)
            .await
    }

    async fn reconcile_scim_identity(&self, user: &str) -> AuthResult<ScimIdentityState> {
        self.operations
            .lock()
            .await
            .reconcile_scim_identity_rows(user)
            .await
    }

    async fn fence_scim_connection(&self, id: &str, key: &str) -> AuthResult<()> {
        self.operations
            .lock()
            .await
            .fence_scim_binding(id, key)
            .await
    }

    async fn get_scim_connection_binding(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        self.operations.lock().await.scim_binding(id).await
    }

    async fn scim_projection_candidates(
        &self,
        domain: &str,
        cursor: Option<&str>,
    ) -> AuthResult<Vec<ScimProjectionCandidate>> {
        self.operations
            .lock()
            .await
            .read_scim_projection_candidates(domain, cursor)
            .await
    }

    async fn renew_scim_decommission_lease(
        &self,
        binding: &ScimConnectionBinding,
        lease: &str,
    ) -> AuthResult<bool> {
        self.operations
            .lock()
            .await
            .renew_scim_lease(binding, lease)
            .await
    }

    async fn advance_scim_decommission(
        &self,
        binding: &ScimConnectionBinding,
        lease: &str,
        cursor: Option<&str>,
        count: usize,
        more: bool,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        self.operations
            .lock()
            .await
            .advance_scim_lease(binding, lease, cursor, count, more)
            .await
    }

    async fn native_user_output_for(
        &self,
        user: &UserView,
    ) -> AuthResult<BTreeMap<String, JsValue>> {
        Ok(users::native_user_fields(user))
    }

    async fn create_user(&self, data: CreateUser) -> AuthResult<UserView> {
        self.operations.lock().await.insert_user(data).await
    }

    async fn create_user_prepared(&self, data: PreparedUserCreation) -> AuthResult<UserView> {
        self.operations
            .lock()
            .await
            .insert_prepared_user(data)
            .await
    }

    async fn get_user_by_id(&self, id: &str) -> AuthResult<Option<UserView>> {
        self.operations
            .lock()
            .await
            .read_user(MongoPredicate::equal("id", id))
            .await
    }

    async fn get_user_by_email(&self, email: &JsString) -> AuthResult<Option<UserView>> {
        self.operations.lock().await.read_user_email(email).await
    }

    async fn get_user_by_username_value(&self, username: &JsValue) -> AuthResult<Option<UserView>> {
        self.operations
            .lock()
            .await
            .read_user(MongoPredicate::equal("username", to_bson(username)))
            .await
    }

    async fn update_user(&self, id: &str, data: UpdateUser) -> AuthResult<UserView> {
        self.update_user_prepared(id, PreparedUserUpdate::from_typed(&data))
            .await
    }

    async fn update_user_prepared(
        &self,
        id: &str,
        data: PreparedUserUpdate,
    ) -> AuthResult<UserView> {
        self.operations.lock().await.patch_user(id, data).await
    }

    async fn prepare_user_deletion(&self, id: &str) -> AuthResult<Option<UserView>> {
        self.get_user_by_id(id).await
    }

    async fn delete_prepared_user(&self, user: UserView) -> AuthResult<()> {
        Ok(self.operations.lock().await.remove_user(&user.id).await?)
    }

    async fn create_account(&self, account: CreateAccount) -> AuthResult<MongoAccount> {
        self.operations
            .lock()
            .await
            .create_account_record(account)
            .await
    }

    async fn get_account(
        &self,
        provider: &str,
        account_id: &JsString,
    ) -> AuthResult<Option<MongoAccount>> {
        self.operations
            .lock()
            .await
            .lookup_account(provider, account_id)
            .await
    }

    async fn update_account(&self, id: &str, data: UpdateAccount) -> AuthResult<MongoAccount> {
        self.operations
            .lock()
            .await
            .update_account_record(id, data)
            .await
    }

    async fn delete_user_accounts(&self, id: &str) -> AuthResult<()> {
        _ = self
            .operations
            .lock()
            .await
            .delete_many("account", &[MongoPredicate::equal("userId", id)])
            .await?;
        Ok(())
    }

    async fn create_session(&self, data: CreateSession) -> AuthResult<SessionView> {
        self.operations.lock().await.insert_session(data).await
    }

    async fn get_user_sessions(&self, user_id: &str) -> AuthResult<Vec<SessionView>> {
        self.find_user_sessions_page(user_id, None, FindManyLimit::Number(0.0))
            .await
    }

    async fn get_live_user_sessions(
        &self,
        user_id: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<Vec<SessionView>> {
        self.find_user_sessions_page(user_id, Some(at), FindManyLimit::Number(0.0))
            .await
    }

    async fn find_user_sessions_page(
        &self,
        user_id: &str,
        expires_after: Option<DateTime<Utc>>,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<SessionView>> {
        let mut filter = vec![MongoPredicate::equal("userId", user_id)];
        if let Some(cutoff) = expires_after {
            filter.push(sessions::active_at(cutoff));
        }
        self.operations
            .lock()
            .await
            .list_sessions(&filter, Some(limit.as_number()))
            .await
    }

    async fn delete_user_sessions(&self, user_id: &str) -> AuthResult<()> {
        _ = self
            .operations
            .lock()
            .await
            .delete_many("session", &[MongoPredicate::equal("userId", user_id)])
            .await?;
        Ok(())
    }

    async fn end_user_sessions_preserving(
        &self,
        user_id: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        self.operations
            .lock()
            .await
            .expire_user_sessions(user_id, at)
            .await
    }

    async fn queue_session_revocation(
        &self,
        _: &[String],
        revocation: Arc<dyn SessionRevocation>,
    ) -> AuthResult<()> {
        self.after_commit.lock().await.revocations.push(revocation);
        Ok(())
    }

    async fn queue_session_deletion_work(
        &self,
        _: &str,
        work: Vec<Box<dyn SessionDeletionWork<MongoSchema>>>,
        context: Arc<AuthContext<MongoSchema>>,
    ) -> AuthResult<()> {
        self.after_commit
            .lock()
            .await
            .retirements
            .push(SessionRetirement { work, context });
        Ok(())
    }

    async fn update_session_active_organization(
        &self,
        token: &str,
        organization_id: Option<&str>,
    ) -> AuthResult<SessionView> {
        self.operations
            .lock()
            .await
            .set_session_context(token, "activeOrganizationId", organization_id)
            .await
    }

    async fn update_session_active_team(
        &self,
        token: &str,
        team_id: Option<&str>,
    ) -> AuthResult<SessionView> {
        self.operations
            .lock()
            .await
            .set_session_context(token, "activeTeamId", team_id)
            .await
    }

    async fn prepare_secondary_session_creation(
        &self,
        input: CreateSession,
        persist: bool,
    ) -> AuthResult<SessionView> {
        let mut operations = self.operations.lock().await;
        if persist {
            operations.insert_session(input).await
        } else {
            Ok(operations.stage_cache_session(input)?)
        }
    }

    async fn queue_session_publication(
        &self,
        _: &str,
        publication: Arc<dyn SessionPublication>,
    ) -> AuthResult<()> {
        self.after_commit
            .lock()
            .await
            .publications
            .push(publication);
        Ok(())
    }

    async fn discard_session_creation_after_hook(&self, _: &str) -> AuthResult<()> {
        Ok(())
    }

    async fn prepare_secondary_session_update(
        &self,
        session: SessionView,
        expires_at: Option<DateTime<Utc>>,
        fields: FieldValues,
    ) -> AuthResult<Option<(SessionView, FieldValues)>> {
        Ok(Some((
            sessions::stage_session_update(&session, expires_at, &fields)?,
            fields,
        )))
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
        self.operations
            .lock()
            .await
            .patch_session(token, expires_at, fields)
            .await
    }

    async fn create_verification(&self, data: CreateVerification) -> AuthResult<VerificationView> {
        self.operations
            .lock()
            .await
            .insert_verification(data.into())
            .await
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let snapshot = if publication.store_in_database {
            self.operations
                .lock()
                .await
                .insert_verification_snapshot(data)
                .await?
        } else {
            data.snapshot()
        };
        publication.publish(&snapshot).await?;
        Ok(Some(snapshot))
    }

    async fn consume_verification_snapshot(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        self.operations
            .lock()
            .await
            .consume_verification_generation(identifier, None)
            .await
    }

    async fn consume_verification_record(
        &self,
        identifier: &str,
        config: &alibi_core::config::VerificationConfig,
        _storage: Option<alibi_core::field_policy::AdapterFieldStorage>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        Ok(self
            .operations
            .lock()
            .await
            .claim_verification(identifier, None, Some(config))
            .await?
            .and_then(|(_, snapshot)| snapshot))
    }

    async fn create_passkey(&self, data: CreatePasskey) -> AuthResult<Passkey> {
        self.operations.lock().await.insert_passkey(data).await
    }

    async fn list_jwks(&self) -> AuthResult<Vec<Jwk>> {
        Ok(self.operations.lock().await.read_jwks().await?)
    }

    async fn get_jwk_by_id(&self, id: &str) -> AuthResult<Option<Jwk>> {
        Ok(self.operations.lock().await.read_jwk(id).await?)
    }

    async fn create_jwk(&self, data: CreateJwk) -> AuthResult<Jwk> {
        Ok(self.operations.lock().await.insert_jwk(data).await?)
    }

    async fn create_wallet_address(&self, data: CreateWalletAddress) -> AuthResult<WalletAddress> {
        super::wallets::validate_chain(data.chain_id)?;
        self.operations
            .lock()
            .await
            .insert_wallet(data)
            .await?
            .ok_or(alibi_core::AuthError::UserNotFound)
    }

    async fn create_member(&self, data: CreateMember) -> AuthResult<Member> {
        self.operations.lock().await.insert_member(data, None).await
    }

    async fn get_oauth_client(&self, client_id: &str) -> AuthResult<Option<OAuthClient>> {
        self.operations.lock().await.oauth_client(client_id).await
    }

    async fn list_oauth_tokens_for_session(
        &self,
        kind: OAuthTokenKind,
        session_id: &str,
    ) -> AuthResult<Vec<OAuthToken>> {
        self.operations
            .lock()
            .await
            .oauth_session_tokens(kind, session_id)
            .await
    }

    async fn lock_sso_provider(
        &self,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<Option<SsoProvider>> {
        self.operations
            .lock()
            .await
            .lock_sso_row(id, provider_id)
            .await
    }

    async fn update_sso_provider(
        &self,
        update: SsoProviderUpdate,
    ) -> AuthResult<Option<SsoProvider>> {
        self.operations.lock().await.update_sso_row(update).await
    }

    async fn delete_sso_provider_and_accounts(
        &self,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<bool> {
        Ok(self
            .operations
            .lock()
            .await
            .delete_sso_row(id, provider_id)
            .await?)
    }

    async fn get_team(&self, organization_id: &str, team_id: &str) -> AuthResult<Option<Team>> {
        self.operations
            .lock()
            .await
            .read_team(Some(organization_id), team_id)
            .await
    }

    async fn add_team_member(
        &self,
        team_id: &str,
        user_id: &str,
        maximum: Option<f64>,
    ) -> AuthResult<AddTeamMemberResult> {
        let key = alibi_core::store::team_membership_key(team_id, user_id)?;
        self.operations
            .lock()
            .await
            .admit_team_member(team_id, user_id, &key, maximum)
            .await?
            .ok_or_else(|| alibi_core::AuthError::bad_request("Team not found"))
    }
}

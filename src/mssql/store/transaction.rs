use super::{
    MssqlAccount, MssqlSchema, MssqlStore, accounts, filter,
    scim::{groups as scim_groups, projection as scim_projection, users as scim_users},
    sessions, users,
    values::{Value, iso},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlExpectedTable};
use alibi_core::{
    AuthContext, AuthResult, CreateAccount, CreateJwk, CreateMember, CreatePasskey, CreateSession,
    CreateUser, CreateVerification, CreateWalletAddress, Jwk, Member, Passkey, SessionView,
    UpdateAccount, UpdateUser, UserView, VerificationView, WalletAddress,
    config::FindManyLimit,
    field_policy::{FieldConfigs, FieldValues},
    session::SessionPublication,
    store::{
        AfterCommitErrorPolicy, AuthTransaction, BoxedTransactionValue, CreateScimGroup,
        CreateScimProjectionGrant, CreateScimUser, PreparedUserUpdate, ReplaceScimGroup,
        ReplaceScimUser, ScimGroupKeyClaims, ScimGroupPatch, ScimIdentityState,
        ScimProjectionPreparedUser, ScimUserAttributes, ScimUserMutationContext,
        SessionDeletionWork, SessionRevocation, SsoProvider, SsoProviderUpdate, TransactionStore,
        TransactionWork, UserCreationDefaults,
        schema_validation::{ExpectedTable, merge_expected_tables},
    },
    types::{AddTeamMemberResult, Team},
    user_validation::PreparedUserCreation,
    utils::{
        json::{JsString, JsValue},
        normalize_user_email,
    },
    verification::{VerificationCreation, VerificationPublication, VerificationSnapshot},
};
use alibi_schema_registry::{EntityRole, core_fields};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::Mutex;

struct MssqlTransaction<'a> {
    store: &'a MssqlStore,
    connection: Mutex<&'a mut MssqlConnection>,
    after: Mutex<Vec<AfterCommit>>,
}

enum AfterCommit {
    Publish(Arc<dyn SessionPublication>),
    Revoke(Arc<dyn SessionRevocation>),
    Retire(
        Vec<Box<dyn SessionDeletionWork<MssqlSchema>>>,
        Arc<AuthContext<MssqlSchema>>,
    ),
}

async fn run_after_commit(
    events: Vec<AfterCommit>,
    policy: AfterCommitErrorPolicy,
) -> AuthResult<()> {
    let mut revocations = Vec::new();
    let mut retirements = Vec::new();
    for event in events {
        match event {
            AfterCommit::Publish(work) => work.publish().await,
            AfterCommit::Revoke(work) => revocations.push(work),
            AfterCommit::Retire(work, context) => retirements.push((work, context)),
        }
    }
    let mut first_error = None;
    for work in revocations {
        if let Err(error) = work.revoke().await {
            if policy == AfterCommitErrorPolicy::Propagate && first_error.is_none() {
                first_error = Some(error);
            } else {
                tracing::error!("Committed SQL Server session revocation failed");
            }
        }
    }
    for (work, context) in retirements {
        for work in work {
            if let Err(error) = work.complete(&context).await {
                if policy == AfterCommitErrorPolicy::Propagate {
                    return Err(first_error.unwrap_or(error));
                }
                tracing::error!("Committed SQL Server session retirement failed");
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn expected_table(role: EntityRole, fields: Option<&FieldConfigs>) -> ExpectedTable {
    let columns = core_fields(role)
        .iter()
        .map(|field| field.column_name.unwrap_or(field.name))
        .chain(fields.into_iter().flat_map(|fields| {
            fields
                .iter()
                .map(|(name, field)| field.field_name.as_deref().unwrap_or(name))
        }))
        .map(str::to_owned)
        .collect();
    ExpectedTable {
        name: role.as_str().to_owned(),
        columns,
    }
}

#[async_trait]
impl TransactionStore<MssqlSchema> for MssqlStore {
    fn schema_adapter_id(&self) -> &'static str {
        "kysely"
    }

    fn supports_schema_check(&self) -> bool {
        true
    }

    fn stripe_subscriptions(&self) -> Option<&dyn alibi_core::store::StripeSubscriptionStore> {
        Some(self)
    }

    async fn check_schema(&self) -> AuthResult<()> {
        self.check_schema_tables(&[]).await
    }

    async fn check_schema_tables(&self, plugin_tables: &[ExpectedTable]) -> AuthResult<()> {
        let mut expected = vec![
            expected_table(EntityRole::User, Some(&self.config.user.additional_fields)),
            expected_table(
                EntityRole::Session,
                Some(&self.config.session.additional_fields),
            ),
            expected_table(
                EntityRole::Account,
                Some(&self.config.account.additional_fields),
            ),
        ];
        if self.config.verification.uses_database() {
            expected.push(self.verification_layout().expected_table());
        }
        expected.extend(plugin_tables.iter().cloned());
        let expected = merge_expected_tables(expected);
        let physical: Vec<_> = expected
            .iter()
            .cloned()
            .map(|table| MssqlExpectedTable {
                table,
                schema: None,
            })
            .collect();
        self.schema_validation
            .check(&expected, || self.database.schema_findings(&physical))
            .await
    }

    async fn transaction_boxed(
        &self,
        work: Box<TransactionWork<MssqlSchema>>,
    ) -> AuthResult<BoxedTransactionValue> {
        self.transaction_boxed_with_policy(work, AfterCommitErrorPolicy::Propagate)
            .await
    }

    async fn transaction_boxed_with_policy(
        &self,
        work: Box<TransactionWork<MssqlSchema>>,
        policy: AfterCommitErrorPolicy,
    ) -> AuthResult<BoxedTransactionValue> {
        let (value, events) = self
            .database
            .transaction(async move |connection| {
                let transaction = MssqlTransaction {
                    store: self,
                    connection: Mutex::new(connection),
                    after: Mutex::default(),
                };
                let result = work(&transaction).await?;
                Ok((result, transaction.after.into_inner()))
            })
            .await?;
        run_after_commit(events, policy).await?;
        Ok(value)
    }
}

#[async_trait]
impl AuthTransaction<MssqlSchema> for MssqlTransaction<'_> {
    async fn check_scim_user_attributes(
        &self,
        id: &str,
        connection: &str,
        attributes: &ScimUserAttributes,
    ) -> AuthResult<()> {
        scim_users::check_user_keys(
            &mut **self.connection.lock().await,
            connection,
            Some(id),
            attributes,
            None,
        )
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
        self.store
            .lock_scim_user_on(
                &mut **self.connection.lock().await,
                id,
                connection,
                domain,
                attributes,
                now,
            )
            .await
    }

    async fn create_scim_user(
        &self,
        data: CreateScimUser,
        roles: bool,
    ) -> AuthResult<scim_users::UserWrite> {
        self.store
            .create_scim_user_on(&mut **self.connection.lock().await, data, roles)
            .await
    }

    async fn replace_scim_user(
        &self,
        id: &str,
        data: ReplaceScimUser,
        roles: bool,
    ) -> AuthResult<scim_users::UserWrite> {
        scim_users::replace_user(&mut **self.connection.lock().await, id, data, roles).await
    }

    async fn delete_scim_user(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<(String, Vec<ScimProjectionPreparedUser>)> {
        self.store
            .delete_scim_user_on(
                &mut **self.connection.lock().await,
                id,
                connection,
                domain,
                roles,
            )
            .await
    }

    async fn create_scim_group(
        &self,
        data: CreateScimGroup,
        roles: bool,
    ) -> AuthResult<scim_groups::GroupWrite> {
        self.store
            .create_scim_group_on(&mut **self.connection.lock().await, data, roles)
            .await
    }

    async fn replace_scim_group(
        &self,
        id: &str,
        data: ReplaceScimGroup,
        roles: bool,
    ) -> AuthResult<scim_groups::GroupWrite> {
        self.store
            .replace_scim_group_on(&mut **self.connection.lock().await, id, data, roles)
            .await
    }

    async fn patch_scim_group(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        patch: ScimGroupPatch,
        roles: bool,
    ) -> AuthResult<scim_groups::GroupWrite> {
        self.patch_scim_group_recording_claims(id, connection, domain, patch, roles, &mut None)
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
    ) -> AuthResult<scim_groups::GroupWrite> {
        self.store
            .patch_scim_group_on(
                &mut **self.connection.lock().await,
                id,
                connection,
                domain,
                patch,
                roles,
                claims,
            )
            .await
    }

    async fn delete_scim_group(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        scim_groups::delete_group(
            &mut **self.connection.lock().await,
            id,
            connection,
            domain,
            roles,
        )
        .await
    }

    async fn prepare_scim_projection(
        &self,
        domain: &str,
        ids: &[String],
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        scim_projection::prepare_projection(
            &mut **self.connection.lock().await,
            domain,
            ids,
            roles,
            false,
        )
        .await
    }

    async fn create_scim_projection_grant(
        &self,
        data: CreateScimProjectionGrant,
    ) -> AuthResult<()> {
        self.store
            .insert_scim_grant(&mut **self.connection.lock().await, data)
            .await
    }

    async fn remove_scim_projection_grants(
        &self,
        domain: &str,
        user: &str,
        ids: &[String],
    ) -> AuthResult<()> {
        scim_projection::remove_grants(&mut **self.connection.lock().await, domain, user, ids).await
    }

    async fn reconcile_scim_identity(&self, user: &str) -> AuthResult<ScimIdentityState> {
        scim_projection::reconcile_identity(&mut **self.connection.lock().await, user).await
    }

    async fn get_scim_connection_binding(
        &self,
        id: &str,
    ) -> AuthResult<Option<alibi_core::store::ScimConnectionBinding>> {
        super::scim::bindings::binding_on(&mut **self.connection.lock().await, id).await
    }

    async fn fence_scim_connection(&self, id: &str, key: &str) -> AuthResult<()> {
        super::scim::bindings::fence_binding(&mut **self.connection.lock().await, id, key).await
    }

    async fn renew_scim_decommission_lease(
        &self,
        binding: &alibi_core::store::ScimConnectionBinding,
        lease: &str,
    ) -> AuthResult<bool> {
        super::scim::bindings::renew_lease(&mut **self.connection.lock().await, binding, lease)
            .await
    }

    async fn advance_scim_decommission(
        &self,
        binding: &alibi_core::store::ScimConnectionBinding,
        lease: &str,
        cursor: Option<&str>,
        count: usize,
        more: bool,
    ) -> AuthResult<Option<alibi_core::store::ScimConnectionBinding>> {
        super::scim::bindings::advance_lease(
            &mut **self.connection.lock().await,
            binding,
            lease,
            cursor,
            count,
            more,
        )
        .await
    }

    async fn scim_projection_candidates(
        &self,
        domain: &str,
        cursor: Option<&str>,
    ) -> AuthResult<Vec<alibi_core::store::ScimProjectionCandidate>> {
        super::scim::resources::candidates(&mut **self.connection.lock().await, domain, cursor)
            .await
    }

    async fn get_oauth_client(
        &self,
        client: &str,
    ) -> AuthResult<Option<alibi_core::store::OAuthClient>> {
        self.store
            .oauth_client_on(&mut **self.connection.lock().await, client)
            .await
    }

    async fn list_oauth_tokens_for_session(
        &self,
        kind: alibi_core::store::OAuthTokenKind,
        session: &str,
    ) -> AuthResult<Vec<alibi_core::store::OAuthToken>> {
        self.store
            .oauth_session_tokens_on(&mut **self.connection.lock().await, kind, session)
            .await
    }

    async fn create_user(&self, mut input: CreateUser) -> AuthResult<UserView> {
        input.email = input.email.map(|email| normalize_user_email(&email));
        self.store
            .insert_user(
                &mut **self.connection.lock().await,
                input,
                UserCreationDefaults::default(),
            )
            .await
    }

    async fn create_user_prepared(&self, prepared: PreparedUserCreation) -> AuthResult<UserView> {
        let (input, defaults) = prepared.into_parts();
        self.store
            .insert_user(&mut **self.connection.lock().await, input, defaults)
            .await
    }

    async fn create_account(&self, input: CreateAccount) -> AuthResult<MssqlAccount> {
        self.store
            .insert_account(&mut **self.connection.lock().await, input)
            .await
    }

    async fn create_session(&self, input: CreateSession) -> AuthResult<SessionView> {
        self.store
            .insert_session(&mut **self.connection.lock().await, input)
            .await
    }

    async fn create_member(&self, input: CreateMember) -> AuthResult<Member> {
        self.store
            .insert_member(&mut **self.connection.lock().await, input, None)
            .await
    }

    async fn get_team(&self, organization_id: &str, team_id: &str) -> AuthResult<Option<Team>> {
        self.store
            .team_on(
                &mut **self.connection.lock().await,
                Some(organization_id),
                team_id,
            )
            .await
    }

    async fn add_team_member(
        &self,
        team_id: &str,
        user_id: &str,
        maximum: Option<f64>,
    ) -> AuthResult<AddTeamMemberResult> {
        self.store
            .admit_team_member_on(
                &mut **self.connection.lock().await,
                team_id,
                user_id,
                maximum,
            )
            .await
    }

    async fn create_passkey(&self, data: CreatePasskey) -> AuthResult<Passkey> {
        self.store
            .insert_passkey(&mut **self.connection.lock().await, data)
            .await
    }

    async fn list_jwks(&self) -> AuthResult<Vec<Jwk>> {
        self.store
            .list_jwks_on(&mut **self.connection.lock().await)
            .await
    }

    async fn get_jwk_by_id(&self, id: &str) -> AuthResult<Option<Jwk>> {
        self.store
            .jwk_on(&mut **self.connection.lock().await, id)
            .await
    }

    async fn create_jwk(&self, data: CreateJwk) -> AuthResult<Jwk> {
        self.store
            .insert_jwk(&mut **self.connection.lock().await, data)
            .await
    }

    async fn create_verification(&self, data: CreateVerification) -> AuthResult<VerificationView> {
        self.store
            .insert_verification(&mut **self.connection.lock().await, data.into())
            .await
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let snapshot = if publication.store_in_database {
            let layout = self.store.verification_layout();
            let config = layout.0.adapter_config_for(&data.additional_fields);
            let row = self
                .store
                .insert_verification_row(&mut **self.connection.lock().await, data)
                .await?;
            layout.project(&row, &config).await?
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
        self.store
            .consume_generation_on(&mut **self.connection.lock().await, identifier, None)
            .await
    }

    async fn consume_verification_record(
        &self,
        identifier: &str,
        config: &alibi_core::config::VerificationConfig,
        _storage: Option<alibi_core::field_policy::AdapterFieldStorage>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        Ok(self
            .store
            .claim_verification_on(
                &mut **self.connection.lock().await,
                identifier,
                None,
                Some(config),
            )
            .await?
            .and_then(|(_, snapshot)| snapshot))
    }

    async fn get_user_by_id(&self, id: &str) -> AuthResult<Option<UserView>> {
        self.store
            .read_user(
                &mut **self.connection.lock().await,
                "id",
                Compare::Equal(&id),
            )
            .await
    }

    async fn get_user_by_email(&self, email: &JsString) -> AuthResult<Option<UserView>> {
        let email = email.to_lowercase().to_utf8_binding();
        self.store
            .read_user(
                &mut **self.connection.lock().await,
                "email",
                Compare::Equal(&email),
            )
            .await
    }

    async fn get_user_by_username_value(&self, username: &JsValue) -> AuthResult<Option<UserView>> {
        let value = Value::from_js(username)?;
        let comparison = match value.as_ref() {
            None => return Ok(None),
            Some(Value::Text(None)) => Compare::IsNull,
            Some(value) => Compare::Equal(value),
        };
        self.store
            .read_user(
                &mut **self.connection.lock().await,
                self.store.physical_user_field("username"),
                comparison,
            )
            .await
    }

    async fn get_account(&self, provider: &str, id: &JsString) -> AuthResult<Option<MssqlAccount>> {
        accounts::account_on(&mut **self.connection.lock().await, provider, id).await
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
        self.store
            .patch_user(&mut **self.connection.lock().await, id, update)
            .await
    }

    async fn update_account(&self, id: &str, update: UpdateAccount) -> AuthResult<MssqlAccount> {
        self.store
            .update_account_on(&mut **self.connection.lock().await, id, update)
            .await
    }

    async fn lock_sso_provider(&self, id: &str, provider: &str) -> AuthResult<Option<SsoProvider>> {
        self.store
            .lock_sso_on(&mut **self.connection.lock().await, id, provider)
            .await
    }

    async fn update_sso_provider(
        &self,
        update: SsoProviderUpdate,
    ) -> AuthResult<Option<SsoProvider>> {
        self.store
            .update_sso_on(&mut **self.connection.lock().await, update)
            .await
    }

    async fn delete_sso_provider_and_accounts(&self, id: &str, provider: &str) -> AuthResult<bool> {
        self.store
            .delete_sso_on(&mut **self.connection.lock().await, id, provider)
            .await
    }

    async fn native_user_output_for(
        &self,
        user: &UserView,
    ) -> AuthResult<BTreeMap<String, JsValue>> {
        Ok(users::native_output(user))
    }

    async fn native_user_output(&self, id: &str) -> AuthResult<BTreeMap<String, JsValue>> {
        Ok(self
            .get_user_by_id(id)
            .await?
            .as_ref()
            .map_or_else(BTreeMap::new, users::native_output))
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

    async fn prepare_user_deletion(&self, id: &str) -> AuthResult<Option<UserView>> {
        self.store
            .lock_user_on(&mut **self.connection.lock().await, id)
            .await
    }

    async fn create_wallet_address(&self, data: CreateWalletAddress) -> AuthResult<WalletAddress> {
        self.store
            .insert_wallet(&mut **self.connection.lock().await, data)
            .await
    }

    async fn delete_user_accounts(&self, id: &str) -> AuthResult<()> {
        let scope = [("userId", Compare::Equal(&id))];
        _ = accounts::MODEL
            .delete_many(&mut **self.connection.lock().await, filter(&scope))
            .await?;
        Ok(())
    }

    async fn delete_prepared_user(&self, user: UserView) -> AuthResult<()> {
        self.store
            .delete_user_on(&mut **self.connection.lock().await, &user.id)
            .await
    }

    async fn get_user_sessions(&self, id: &str) -> AuthResult<Vec<SessionView>> {
        let scope = [("userId", Compare::Equal(&id))];
        sessions::find(&mut **self.connection.lock().await, filter(&scope), None).await
    }

    async fn get_live_user_sessions(
        &self,
        id: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<Vec<SessionView>> {
        let at = iso(at);
        let scope = [
            ("userId", Compare::Equal(&id)),
            ("expiresAt", Compare::Greater(&at)),
        ];
        sessions::find(&mut **self.connection.lock().await, filter(&scope), None).await
    }

    async fn find_user_sessions_page(
        &self,
        id: &str,
        after: Option<DateTime<Utc>>,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<SessionView>> {
        let after = after.map(iso);
        let mut conditions = vec![("userId", Compare::Equal(&id))];
        if let Some(after) = &after {
            conditions.push(("expiresAt", Compare::Greater(after)));
        }
        let mut connection = self.connection.lock().await;
        match limit {
            FindManyLimit::Integer(limit) => {
                sessions::find(
                    &mut connection,
                    filter(&conditions),
                    Some(i64::try_from(limit).unwrap_or(i64::MAX)),
                )
                .await
            }
            FindManyLimit::Number(limit) => sessions::MODEL
                .find_many_source(
                    &mut connection,
                    &[],
                    filter(&conditions),
                    None,
                    Some(limit),
                    None,
                )
                .await?
                .into_iter()
                .map(sessions::decode)
                .collect(),
        }
    }

    async fn delete_user_sessions(&self, id: &str) -> AuthResult<()> {
        let scope = [("userId", Compare::Equal(&id))];
        _ = self
            .store
            .remove_sessions_on(&mut **self.connection.lock().await, filter(&scope))
            .await?;
        Ok(())
    }

    async fn end_user_sessions_preserving(&self, id: &str, at: DateTime<Utc>) -> AuthResult<bool> {
        _ = self
            .store
            .expire_sessions_on(&mut **self.connection.lock().await, "userId", id, at)
            .await?;
        Ok(true)
    }

    async fn update_session_active_organization(
        &self,
        token: &str,
        id: Option<&str>,
    ) -> AuthResult<SessionView> {
        self.store
            .update_session_context_on(
                &mut **self.connection.lock().await,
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
        self.store
            .update_session_context_on(
                &mut **self.connection.lock().await,
                token,
                "activeTeamId",
                id,
            )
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
            self.store.stage_cache_session(input)
        }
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
            sessions::stage(&session, expires_at, &fields)?,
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
        if persist {
            self.store
                .patch_session_on(
                    &mut **self.connection.lock().await,
                    token,
                    expires_at,
                    fields,
                )
                .await
        } else {
            Ok(Some(session))
        }
    }

    async fn queue_session_publication(
        &self,
        _: &str,
        publication: Arc<dyn SessionPublication>,
    ) -> AuthResult<()> {
        self.after
            .lock()
            .await
            .push(AfterCommit::Publish(publication));
        Ok(())
    }

    async fn queue_session_revocation(
        &self,
        _: &[String],
        revocation: Arc<dyn SessionRevocation>,
    ) -> AuthResult<()> {
        self.after
            .lock()
            .await
            .push(AfterCommit::Revoke(revocation));
        Ok(())
    }

    async fn queue_session_deletion_work(
        &self,
        _: &str,
        works: Vec<Box<dyn SessionDeletionWork<MssqlSchema>>>,
        context: Arc<AuthContext<MssqlSchema>>,
    ) -> AuthResult<()> {
        self.after
            .lock()
            .await
            .push(AfterCommit::Retire(works, context));
        Ok(())
    }
}

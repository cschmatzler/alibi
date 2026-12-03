use super::StatelessStore;
use crate::store::sso::{prepare_sso_fields, project_sso_provider};
use crate::store::{SsoProvider, SsoProviderStore, SsoProviderUpdate, SsoProviderUpdateWork};
use crate::{AuthError, AuthResult, DatabaseError};
use async_trait::async_trait;

#[async_trait]
impl SsoProviderStore for StatelessStore {
    fn omits_unset_sso_create_fields(&self) -> bool {
        true
    }

    async fn mark_sso_domain_verified(&self, id: &str, domain: &str) -> AuthResult<bool> {
        let mut state = self.lock()?;
        let Some(row) = state
            .sso_providers
            .values_mut()
            .find(|row| row.id == id && row.domain == domain)
        else {
            return Ok(false);
        };
        row.domain_verified = Some(true);
        Ok(true)
    }

    async fn update_sso_provider(
        &self,
        id: &str,
        provider_id: &str,
        prepare: &SsoProviderUpdateWork,
    ) -> AuthResult<Option<SsoProvider>> {
        let Some(stored) = self.stored_sso_provider(id, provider_id)? else {
            return Ok(None);
        };
        let projected = project_sso_provider(&self.sso_fields, stored.clone()).await?;
        self.replace_sso_provider(stored, prepare(&projected)?)
            .await
    }

    async fn delete_sso_provider_and_accounts(
        &self,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<bool> {
        let mut state = self.lock()?;
        match state.sso_providers.get(provider_id) {
            Some(provider) if provider.id == id => {
                _ = state.sso_providers.shift_remove(provider_id);
                state
                    .accounts
                    .retain(|_, account| account.provider_id != provider_id);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn list_sso_providers(&self) -> AuthResult<Vec<SsoProvider>> {
        self.list_sso_rows(None).await
    }

    async fn list_verified_sso_providers_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> AuthResult<Vec<SsoProvider>> {
        let page = {
            let state = self.lock()?;
            let mut rows: Vec<_> = state
                .sso_providers
                .values()
                .filter(|row| row.domain_verified == Some(true))
                .collect();
            rows.sort_by(|left, right| left.provider_id.cmp(&right.provider_id));
            rows.into_iter().skip(offset).take(limit).cloned().collect()
        };
        self.project_sso_rows(page).await
    }

    async fn create_sso_provider(&self, mut row: SsoProvider) -> AuthResult<SsoProvider> {
        row.additional_fields =
            prepare_sso_fields(&self.sso_fields, &row.additional_fields, true).await?;
        let projected = project_sso_provider(&self.sso_fields, row.clone()).await?;
        let mut state = self.lock()?;
        if state.sso_providers.contains_key(&row.provider_id)
            || state
                .sso_providers
                .values()
                .any(|provider| provider.id == row.id)
        {
            return Err(DatabaseError::Constraint(
                "duplicate key for SSO provider identity".into(),
            )
            .into());
        }
        _ = state.sso_providers.insert(row.provider_id.clone(), row);
        Ok(projected)
    }

    async fn get_sso_provider(&self, provider_id: &str) -> AuthResult<Option<SsoProvider>> {
        let stored = self.lock()?.sso_providers.get(provider_id).cloned();
        match stored {
            Some(row) => project_sso_provider(&self.sso_fields, row).await.map(Some),
            None => Ok(None),
        }
    }

    async fn list_sso_providers_by_user(&self, user_id: &str) -> AuthResult<Vec<SsoProvider>> {
        self.list_sso_rows(Some(user_id)).await
    }

    async fn count_sso_providers_by_user(&self, user_id: &str) -> AuthResult<usize> {
        Ok(self
            .lock()?
            .sso_providers
            .values()
            .filter(|row| row.user_id.as_deref() == Some(user_id))
            .count())
    }
}

impl StatelessStore {
    async fn list_sso_rows(&self, user_id: Option<&str>) -> AuthResult<Vec<SsoProvider>> {
        let rows = self.find_many_limit.collect(
            self.lock()?
                .sso_providers
                .values()
                .filter(|row| user_id.is_none_or(|id| row.user_id.as_deref() == Some(id)))
                .cloned(),
        );
        self.project_sso_rows(rows).await
    }

    async fn project_sso_rows(&self, rows: Vec<SsoProvider>) -> AuthResult<Vec<SsoProvider>> {
        let mut projected = Vec::with_capacity(rows.len());
        for row in rows {
            projected.push(project_sso_provider(&self.sso_fields, row).await?);
        }
        Ok(projected)
    }

    pub(super) fn stored_sso_provider(
        &self,
        id: &str,
        provider_id: &str,
    ) -> AuthResult<Option<SsoProvider>> {
        Ok(self
            .lock()?
            .sso_providers
            .get(provider_id)
            .filter(|row| row.id == id)
            .cloned())
    }

    pub(super) async fn replace_sso_provider(
        &self,
        stored: SsoProvider,
        update: SsoProviderUpdate,
    ) -> AuthResult<Option<SsoProvider>> {
        if update.identity_changed {
            let state = self.lock()?;
            if has_linked_accounts(&state, &stored.provider_id) {
                return Err(linked_accounts());
            }
        }
        let extra =
            prepare_sso_fields(&self.sso_fields, &update.additional_field_changes, false).await?;
        let provider_id = stored.provider_id.clone();
        let mut next = stored.clone();
        next.issuer = update.provider.issuer;
        next.domain = update.provider.domain;
        next.oidc_config = update.provider.oidc_config;
        next.saml_config = update.provider.saml_config;
        next.domain_verified = update.provider.domain_verified;
        next.additional_fields.extend(extra);
        let projected = project_sso_provider(&self.sso_fields, next.clone()).await?;
        let mut state = self.lock()?;
        if state.sso_providers.get(&provider_id) != Some(&stored) {
            return Err(stale_provider());
        }
        if update.identity_changed && has_linked_accounts(&state, &provider_id) {
            return Err(linked_accounts());
        }
        _ = state.sso_providers.insert(provider_id, next);
        Ok(Some(projected))
    }
}

pub(super) fn has_linked_accounts(state: &super::IdentityState, provider_id: &str) -> bool {
    state
        .accounts
        .values()
        .any(|account| account.provider_id == provider_id)
}

pub(super) fn stale_provider() -> AuthError {
    DatabaseError::Transaction("SSO provider changed during the transaction".into()).into()
}

pub(super) fn linked_accounts() -> AuthError {
    AuthError::Api {
        status: 409,
        code: None,
        message: "Cannot change SSO provider identity fields while linked accounts exist".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::stateless::StatelessSchema;
    use crate::store::{AccountStore, UserStore, transaction};
    use crate::{CreateAccount, CreateUser};
    use std::sync::Arc;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn concurrent_account_creation_prevents_a_stale_identity_change() {
        let store = Arc::new(StatelessStore::with_in_memory_sessions(100));
        let user = store
            .create_user(CreateUser::new().with_email("sso-owner@example.test"))
            .await
            .unwrap();
        let provider = SsoProvider {
            id: "provider-row".into(),
            provider_id: "enterprise".into(),
            issuer: "https://idp.example.test".into(),
            domain: "example.test".into(),
            user_id: Some(user.id.clone()),
            organization_id: None,
            oidc_config: None,
            saml_config: None,
            domain_verified: None,
            additional_fields: Default::default(),
        };
        store.create_sso_provider(provider.clone()).await.unwrap();
        let (staged, entered) = oneshot::channel();
        let (release, blocked) = oneshot::channel();
        let snapshot_store = store.clone();
        let update = tokio::spawn(async move {
            transaction::<StatelessSchema, _, _>(snapshot_store.as_ref(), move |tx| {
                Box::pin(async move {
                    let mut row = tx
                        .lock_sso_provider("provider-row", "enterprise")
                        .await?
                        .unwrap();
                    row.domain = "new.example.test".into();
                    tx.update_sso_provider(SsoProviderUpdate {
                        provider: row,
                        identity_changed: true,
                        authentication_boundary_changed: true,
                        additional_field_changes: Default::default(),
                    })
                    .await?;
                    staged.send(()).unwrap();
                    blocked.await.unwrap();
                    Ok(())
                })
            })
            .await
        });
        entered.await.unwrap();
        store
            .create_account(CreateAccount {
                additional_fields: Default::default(),
                user_id: user.id.clone(),
                provider_id: "enterprise".into(),
                account_id: "ident".into(),
                access_token: None,
                refresh_token: None,
                id_token: None,
                access_token_expires_at: None,
                refresh_token_expires_at: None,
                scope: None,
                password: None,
            })
            .await
            .unwrap();
        release.send(()).unwrap();
        assert!(matches!(
            update.await.unwrap(),
            Err(AuthError::Api { status: 409, .. })
        ));
        assert_eq!(
            store.get_sso_provider("enterprise").await.unwrap(),
            Some(provider)
        );
        assert_eq!(store.get_user_accounts(&user.id).await.unwrap().len(), 1);
    }
}

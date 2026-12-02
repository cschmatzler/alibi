use crate::instrumentation::AuthSpan;
use crate::store::UserStore;
use crate::store::memory_user_id::MemoryUserId;
use crate::store::stateless::{StatelessSchema, StatelessStore};
use crate::utils::javascript::slice_index;
use crate::{AuthResult, CreateUser, ListUsersParams, UpdateUser, UserView};
use async_trait::async_trait;
use chrono::Utc;

impl StatelessStore {
    pub(super) fn user_key(&self, id: &str) -> MemoryUserId {
        if self.uses_serial_ids() {
            MemoryUserId::serial(id)
        } else {
            MemoryUserId::string(id)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serial_ids_remain_reserved_across_overlapping_transactions_and_rollback() {
        let store = StatelessStore::with_in_memory_sessions(100);
        store
            .create_user(CreateUser {
                id: Some("18".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        store.lock().unwrap().users[0].0 = MemoryUserId::serial("18");
        let store = std::sync::Arc::new(store.with_database_id_policy(
            crate::config::AdvancedDatabaseConfig {
                generate_id: Some(crate::config::DatabaseIdStrategy::Serial),
                ..Default::default()
            },
        ));
        let (staged, entered) = tokio::sync::oneshot::channel();
        let (release, blocked) = tokio::sync::oneshot::channel();
        let transaction_store = store.clone();
        let first = tokio::spawn(async move {
            crate::store::transaction::<StatelessSchema, (), _>(transaction_store.as_ref(), |tx| {
                Box::pin(async move {
                    let user = tx.create_user(CreateUser::default()).await?;
                    staged.send(user.id).unwrap();
                    blocked.await.unwrap();
                    Err(crate::AuthError::internal("intentional rollback"))
                })
            })
            .await
        });
        assert_eq!(entered.await.unwrap(), "19");
        assert!(store.get_user_by_id("19").await.unwrap().is_none());
        let second =
            crate::store::transaction::<StatelessSchema, UserView, _>(store.as_ref(), |tx| {
                Box::pin(async move {
                    tx.create_user(CreateUser {
                        id: Some("90".into()),
                        ..Default::default()
                    })
                    .await
                })
            })
            .await
            .unwrap();
        assert_eq!(second.id, "20");
        release.send(()).unwrap();
        assert!(first.await.unwrap().is_err());
        assert!(store.get_user_by_id("19").await.unwrap().is_none());
        assert!(store.get_user_by_id("20").await.unwrap().is_some());
        store.delete_user("20").await.unwrap();
        assert_eq!(
            store.create_user(CreateUser::default()).await.unwrap().id,
            "21"
        );
    }

    #[tokio::test]
    async fn utf16_email_queries_do_not_match_absent_emails() {
        async fn check<S: crate::AuthSchema>(store: &impl UserStore<S>) {
            use crate::AuthUser as _;
            store.create_user(CreateUser::new()).await.unwrap();
            let user = store
                .create_user(CreateUser::new().with_email("person@example.test"))
                .await
                .unwrap();
            for units in [vec![0xd800], vec![0xdc00], vec![0x61, 0xd800]] {
                let email = crate::utils::json::JsString::from_code_units(units);
                assert!(store.get_user_by_email(&email).await.unwrap().is_none());
            }
            let found = store
                .get_user_by_email(&"PERSON@EXAMPLE.TEST".into())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(found.id(), user.id());
        }
        check::<StatelessSchema>(&StatelessStore::default()).await;
        check::<crate::test_store::BundledSchema>(&crate::test_store::MemoryStore::default()).await;
    }

    #[tokio::test]
    async fn false_ban_patch_keeps_omissions_and_applies_explicit_values() {
        let store = StatelessStore::default();
        let user = store
            .create_user(CreateUser::new().with_email("false-ban@example.test"))
            .await
            .unwrap();
        let expiry = chrono::DateTime::from_timestamp_millis(
            (Utc::now() + chrono::Duration::hours(1)).timestamp_millis(),
        )
        .unwrap();
        store
            .update_user(
                &user.id,
                UpdateUser {
                    banned: Some(true),
                    ban_reason: Some("preserved".into()),
                    ban_expires: Some(Some(expiry)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        for (update, reason, expected_expiry) in [
            (
                UpdateUser {
                    banned: Some(false),
                    ..Default::default()
                },
                Some("preserved"),
                Some(expiry),
            ),
            (
                UpdateUser {
                    banned: Some(false),
                    ban_reason: Some("replacement".into()),
                    ban_expires: Some(Some(expiry + chrono::Duration::hours(1))),
                    ..Default::default()
                },
                Some("replacement"),
                Some(expiry + chrono::Duration::hours(1)),
            ),
            (
                UpdateUser {
                    banned: Some(false),
                    clear_ban_reason: true,
                    ban_expires: Some(None),
                    ..Default::default()
                },
                None,
                None,
            ),
        ] {
            store.update_user(&user.id, update).await.unwrap();
            let stored = store.get_user_by_id(&user.id).await.unwrap().unwrap();
            assert_eq!(stored.banned, Some(false));
            assert_eq!(stored.ban_reason.as_deref(), reason);
            assert_eq!(stored.ban_expires, expected_expiry);
        }
    }

    #[tokio::test]
    async fn clear_ban_reason_keeps_stateless_ban_and_expiry() {
        let store = StatelessStore::default();
        let user = store
            .create_user(CreateUser::new().with_email("banned@example.test"))
            .await
            .unwrap();
        let expiry = chrono::DateTime::from_timestamp_millis(
            (Utc::now() + chrono::Duration::hours(1)).timestamp_millis(),
        )
        .unwrap();
        store
            .update_user(
                &user.id,
                UpdateUser {
                    banned: Some(true),
                    ban_reason: Some("remove".into()),
                    ban_expires: Some(Some(expiry)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        store
            .update_user(
                &user.id,
                UpdateUser {
                    clear_ban_reason: true,
                    ban_reason: Some("must not win".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let stored = store.get_user_by_id(&user.id).await.unwrap().unwrap();
        assert_eq!(stored.banned, Some(true));
        assert_eq!(stored.ban_reason, None);
        assert_eq!(stored.ban_expires, Some(expiry));
    }
}
#[async_trait]
impl UserStore<StatelessSchema> for StatelessStore {
    async fn create_user(&self, mut create_user: CreateUser) -> AuthResult<UserView> {
        create_user.email = create_user.email.map(|email| email.to_lowercase());
        UserStore::<StatelessSchema>::create_user_prepared(
            self,
            crate::user_validation::PreparedUserCreation::from_data(create_user),
        )
        .await
    }

    async fn create_user_prepared(
        &self,
        prepared: crate::user_validation::PreparedUserCreation,
    ) -> AuthResult<UserView> {
        let (create_user, defaults) = prepared.into_parts();
        let mut create_user = defaults.apply(create_user)?;
        create_user
            .additional_fields
            .apply_adapter_transforms_async()
            .await?;
        let now = Utc::now();
        let (physical_id, id) = if self.uses_serial_ids() {
            let id = self.generate_model_id("user")?;
            (MemoryUserId::serial(&id), id)
        } else if let Some(identity) =
            MemoryUserId::supplied(create_user.adapter_native_fields.get("id"))?
        {
            identity
        } else {
            let id = match create_user.id {
                Some(id) => id,
                None => self.generate_model_id("user")?,
            };
            (MemoryUserId::string(&id), id)
        };
        let mut omitted_fields = std::collections::BTreeSet::new();
        for (name, absent) in [
            ("name", create_user.name.is_none()),
            ("email", create_user.email.is_none()),
            ("image", create_user.image.is_none()),
            ("username", create_user.username.is_none()),
            ("displayUsername", create_user.display_username.is_none()),
        ] {
            if absent && !create_user.additional_fields.contains_key(name) {
                _ = omitted_fields.insert(name.to_owned());
            }
        }
        let username = create_user.username;
        let native_fields = create_user.adapter_native_fields;
        let mut user = UserView {
            omitted_fields,
            id: id.clone(),
            name: create_user.name,
            email: create_user.email,
            email_verified: create_user.email_verified.unwrap_or(false),
            image: create_user.image,
            created_at: create_user.created_at.unwrap_or(now),
            updated_at: create_user.updated_at.unwrap_or(now),
            username,
            display_username: create_user.display_username,
            two_factor_enabled: create_user.two_factor_enabled,
            role: create_user.role,
            banned: create_user.banned,
            ban_reason: None,
            ban_expires: None,
            metadata: create_user
                .metadata
                .unwrap_or_else(|| serde_json::json!({}))
                .into(),
            is_anonymous: create_user.is_anonymous,
            phone_number: create_user.phone_number,
            phone_number_verified: create_user.phone_number_verified,
            last_login_method: create_user.last_login_method,
            extension_fields: create_user
                .additional_fields
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect(),
        };
        user.retain_native_user_fields(native_fields);
        AuthSpan::database_operation(self.instrument_database, "create", "user")
            .run_result(async {
                self.lock()?.users.push((physical_id, user.clone()));
                Ok(user)
            })
            .await
    }

    async fn native_user_output_for(
        &self,
        user: &UserView,
    ) -> AuthResult<std::collections::BTreeMap<String, crate::utils::json::JsValue>> {
        let mut fields = user.native_user_fields();
        if self.preserve_undefined_user_fields {
            for name in &user.omitted_fields {
                _ = fields
                    .entry(name.clone())
                    .or_insert(crate::utils::json::JsValue::Undefined);
            }
        }
        Ok(fields)
    }

    async fn native_user_output(
        &self,
        id: &str,
    ) -> AuthResult<std::collections::BTreeMap<String, crate::utils::json::JsValue>> {
        let Some(user) = self.get_user_by_id(id).await? else {
            return Ok(Default::default());
        };
        self.native_user_output_for(&user).await
    }

    async fn get_user_by_id(&self, id: &str) -> AuthResult<Option<UserView>> {
        AuthSpan::database_operation(self.instrument_database, "findOne", "user")
            .run_result(async {
                let expected = self.user_key(id);
                Ok(self
                    .lock()?
                    .users
                    .iter()
                    .find(|(key, _)| *key == expected)
                    .map(|(_, user)| user.clone()))
            })
            .await
    }

    async fn list_users_by_ids(&self, ids: &[String]) -> AuthResult<Vec<UserView>> {
        let state = self.lock()?;
        Ok(state
            .users
            .iter()
            .filter(|(key, _)| ids.iter().any(|id| *key == self.user_key(id)))
            .map(|(_, user)| user.clone())
            .collect())
    }

    async fn list_users_by_ids_page(
        &self,
        ids: &[String],
        limit: f64,
    ) -> AuthResult<Vec<UserView>> {
        let mut users: Vec<_> = self
            .lock()?
            .users
            .iter()
            .filter(|(key, _)| ids.iter().any(|id| *key == self.user_key(id)))
            .map(|(_, user)| user.clone())
            .collect();
        users.truncate(slice_index(limit, users.len()));
        Ok(users)
    }

    async fn get_user_by_email(
        &self,
        email: &crate::utils::json::JsString,
    ) -> AuthResult<Option<UserView>> {
        let normalized = email.to_lowercase();
        let Some(normalized) = normalized.as_str() else {
            return Ok(None);
        };
        Ok(self
            .lock()?
            .users
            .iter()
            .map(|(_, user)| user)
            .find(|user| user.email.as_deref() == Some(normalized))
            .cloned())
    }

    async fn get_user_by_username(&self, username: &str) -> AuthResult<Option<UserView>> {
        let normalized = username.to_lowercase();
        Ok(self
            .lock()?
            .users
            .iter()
            .map(|(_, user)| user)
            .find(|user| user.username.as_deref() == Some(&normalized))
            .cloned())
    }

    async fn get_user_by_username_value(
        &self,
        username: &crate::utils::json::JsValue,
    ) -> AuthResult<Option<UserView>> {
        Ok(self
            .lock()?
            .users
            .iter()
            .map(|(_, user)| user)
            .find(|user| {
                user.extension_fields
                    .get("username")
                    .cloned()
                    .or_else(|| {
                        user.username
                            .clone()
                            .map(|value| crate::utils::json::JsValue::String(value.into()))
                    })
                    .map(crate::utils::json::JsValue::from)
                    .as_ref()
                    == Some(username)
            })
            .cloned())
    }

    async fn get_user_by_phone_number(&self, phone_number: &str) -> AuthResult<Option<UserView>> {
        Ok(self
            .lock()?
            .users
            .iter()
            .map(|(_, user)| user)
            .find(|user| user.phone_number.as_deref() == Some(phone_number))
            .cloned())
    }

    async fn update_user(&self, id: &str, update: UpdateUser) -> AuthResult<UserView> {
        self.update_user_prepared(id, crate::store::PreparedUserUpdate::from_typed(&update))
            .await
    }

    async fn update_user_prepared(
        &self,
        id: &str,
        mut update: crate::store::PreparedUserUpdate,
    ) -> AuthResult<UserView> {
        update.apply_adapter_transforms().await?;
        let data = update
            .data
            .iter()
            .filter(|(key, _)| key.as_str().is_some_and(|key| update.declares(key)))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        AuthSpan::database_operation(self.instrument_database, "update", "user")
            .run_result(async {
                MemoryUserId::update_rows(
                    &mut self.lock()?.users,
                    self.user_key(id),
                    self.uses_serial_ids(),
                    data,
                )
            })
            .await
    }

    fn supports_transactional_user_deletion(&self) -> bool {
        true
    }

    async fn delete_user(&self, id: &str) -> AuthResult<()> {
        let key = self.user_key(id);
        let mut state = self.lock()?;
        if let Some((_, user)) = state.users.iter().find(|(candidate, _)| *candidate == key) {
            let user_id = user.id.clone();
            state.oauth.remove_user(&user_id);
        }
        state
            .wallets
            .retain(|_, wallet| self.user_key(&wallet.user_id) != key);
        state.users.retain(|(candidate, _)| *candidate != key);
        Ok(())
    }

    async fn list_users(&self, params: ListUsersParams) -> AuthResult<(Vec<UserView>, usize)> {
        let state = self.lock()?;
        crate::store::memory_user_id::MemoryUserId::apply_list(
            state.users.iter().map(|(id, user)| (id, user)),
            &params,
            self.find_many_limit,
        )
    }
}

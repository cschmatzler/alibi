//! Application storage hooks observe admitted mutations and committed snapshots.
use super::{Backend, Db, TestResult, backend_tests, postgres_tests};
use alibi::AuthSchema;
use alibi::field_policy::FieldValues;
use alibi::store::{
    AccountStore, CacheAdapter, DatabaseHookContext, DatabaseHooks, HookBackend, HookControl,
    MemoryCacheAdapter, SessionStore, UserStore,
};
use alibi::utils::json::JsValue;
use alibi::verification::{VerificationCreation, VerificationSnapshot};
use alibi::{
    AuthAccount, AuthBuilder, AuthConfig, AuthError, AuthResult, AuthSession, AuthUser,
    CreateAccount, CreateSession, CreateUser, CreateVerification, UpdateAccount,
    UpdateVerification,
};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

backend_tests!(
    bulk_session_delete_hooks,
    failed_user_deletion_rolls_back_dependents_and_cache,
    database_callback_veto_mutation_missing_and_after_error_effects
);
postgres_tests!(
    bulk_session_delete_hooks,
    failed_user_deletion_rolls_back_dependents_and_cache,
    database_callback_veto_mutation_missing_and_after_error_effects
);
#[derive(Clone, Default)]
struct Application {
    mode: Arc<Mutex<&'static str>>,
    events: Arc<Mutex<Vec<Value>>>,
}
impl Application {
    fn set(&self, mode: &'static str) {
        *self.mode.lock().unwrap() = mode;
        self.events.lock().unwrap().clear();
    }
    fn before(&self, phase: &'static str, value: Value) -> AuthResult<HookControl> {
        self.events.lock().unwrap().push(json!([phase, value]));
        Ok(if *self.mode.lock().unwrap() == phase {
            HookControl::Cancel
        } else {
            HookControl::Continue
        })
    }
    fn after(&self, phase: &'static str, value: Value) -> AuthResult<()> {
        self.events.lock().unwrap().push(json!([phase, value]));
        if *self.mode.lock().unwrap() == phase {
            Err(AuthError::forbidden("application after hook failed"))
        } else {
            Ok(())
        }
    }
}
#[async_trait]
impl<S: AuthSchema, H: HookBackend> DatabaseHooks<S, H> for Application {
    async fn before_create_account(
        &self,
        input: &mut CreateAccount,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<HookControl> {
        let result = self.before("account-create", json!(input.user_id))?;
        input.scope = Some("hook-created".into());
        Ok(result)
    }
    async fn before_update_account(
        &self,
        id: &str,
        input: &mut UpdateAccount,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<HookControl> {
        let result = self.before("account-update", json!(id))?;
        input.scope = Some("hook-updated".into());
        Ok(result)
    }
    async fn after_update_account(
        &self,
        input: &S::Account,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<()> {
        self.after("account-updated", json!([input.id(), input.scope()]))
    }
    async fn before_delete_account(
        &self,
        input: &S::Account,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<HookControl> {
        self.before("account-delete", json!([input.id(), input.scope()]))
    }
    async fn after_delete_account(
        &self,
        input: &S::Account,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<()> {
        self.after("account-deleted", json!([input.id(), input.scope()]))
    }
    async fn before_update_session(
        &self,
        token: &str,
        fields: &mut FieldValues,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<HookControl> {
        let result = self.before("session-update", json!(token))?;
        drop(fields.insert("ipAddress".into(), JsValue::String("198.51.100.77".into())));
        Ok(result)
    }
    async fn after_update_session_missing(
        &self,
        token: &str,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<()> {
        self.after("session-missing", json!(token))
    }
    async fn after_update_session(
        &self,
        session: &S::Session,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<()> {
        self.after(
            "session-updated",
            json!([session.token(), session.ip_address()]),
        )
    }
    async fn before_delete_session(
        &self,
        session: &S::Session,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<HookControl> {
        let control = self.before(
            "session-delete",
            json!([session.token(), session.ip_address()]),
        )?;
        if *self.mode.lock().unwrap() == "session-delete-second" && session.token() == "second" {
            return Ok(HookControl::Cancel);
        }
        Ok(control)
    }
    async fn after_delete_session(
        &self,
        session: &S::Session,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<()> {
        self.after(
            "session-deleted",
            json!([session.token(), session.ip_address()]),
        )
    }
    async fn after_delete_user(
        &self,
        user: &S::User,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<()> {
        self.after("user-deleted", json!([user.id(), user.email()]))
    }
    async fn before_create_verification(
        &self,
        input: &mut CreateVerification,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<HookControl> {
        let result = self.before("verification-create", json!(input.identifier))?;
        input.value = "legacy-value".into();
        Ok(result)
    }
}
struct RecordVerification(Application);
#[async_trait]
impl<S: AuthSchema, H: HookBackend> DatabaseHooks<S, H> for RecordVerification {
    async fn before_create_verification_record(
        &self,
        input: &mut VerificationCreation,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<HookControl> {
        assert_eq!(input.created_at, input.updated_at);
        assert_eq!(input.value, "legacy-value");
        let result = self
            .0
            .before("verification-record", json!(input.identifier))?;
        input.identifier = format!("mapped-{}", input.identifier);
        input.value = "record-value".into();
        Ok(result)
    }
    async fn after_update_verification_record(
        &self,
        snapshot: Option<&VerificationSnapshot>,
        _: &DatabaseHookContext<'_, H>,
    ) -> AuthResult<()> {
        self.0.after(
            "verification-updated",
            match snapshot {
                Some(value) => json!([value.identifier()?, value.value()?]),
                None => Value::Null,
            },
        )
    }
}
fn account(user: &str) -> CreateAccount {
    CreateAccount {
        user_id: user.into(),
        provider_id: "application".into(),
        account_id: "subject".into(),
        scope: Some("submitted".into()),
        additional_fields: Default::default(),
        access_token: None,
        refresh_token: None,
        id_token: None,
        access_token_expires_at: None,
        refresh_token_expires_at: None,
        password: None,
    }
}
async fn database_callback_veto_mutation_missing_and_after_error_effects<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, raw) = db
        .migrated::<B>("database-callback-contract-secret-32-characters")
        .await?;
    let hooks = Application::default();
    let store = B::hook(
        B::hook(raw, hooks.clone()),
        RecordVerification(hooks.clone()),
    );
    let user = store
        .create_user(CreateUser::new().with_email("callback@example.test"))
        .await?;
    let user_id = user.id().into_owned();
    hooks.set("account-create");
    assert!(store.create_account(account(&user_id)).await.is_err());
    assert_eq!(db.count("account").await?, 0);
    hooks.set("");
    let created = store.create_account(account(&user_id)).await?;
    let id = created.id().into_owned();
    assert_eq!(
        db.text("SELECT \"scope\" FROM \"account\" WHERE id=$1", &[&id])
            .await?
            .as_deref(),
        Some("hook-created")
    );
    hooks.set("account-update");
    let original = db.table("account").await?;
    assert!(
        store
            .update_account(&id, UpdateAccount::default())
            .await
            .is_err()
    );
    assert_eq!(db.table("account").await?, original);
    assert_eq!(
        *hooks.events.lock().unwrap(),
        json!([["account-update", id]]).as_array().unwrap().clone()
    );
    hooks.set("account-updated");
    assert!(
        store
            .update_account(&id, UpdateAccount::default())
            .await
            .is_err()
    );
    assert_eq!(
        db.text("SELECT \"scope\" FROM \"account\" WHERE id=$1", &[&id])
            .await?
            .as_deref(),
        Some("hook-updated")
    );
    assert_eq!(
        hooks.events.lock().unwrap().last(),
        Some(&json!(["account-updated", [id, "hook-updated"]]))
    );
    hooks.set("account-delete");
    let retained = db.table("account").await?;
    store.delete_account(&id).await?;
    assert_eq!(db.table("account").await?, retained);
    assert_eq!(
        *hooks.events.lock().unwrap(),
        vec![json!(["account-delete", [id, "hook-updated"]])]
    );
    hooks.set("account-deleted");
    assert!(store.delete_account(&id).await.is_err());
    assert_eq!(db.count("account").await?, 0);
    assert_eq!(
        *hooks.events.lock().unwrap(),
        vec![
            json!(["account-delete", [id, "hook-updated"]]),
            json!(["account-deleted", [id, "hook-updated"]])
        ]
    );
    hooks.set("");
    let session = store
        .create_session(CreateSession {
            user_id: user_id.clone(),
            token: Some("callback-session".into()),
            expires_at: Utc::now() + Duration::hours(1),
            additional_fields: Default::default(),
            ip_address: None,
            user_agent: None,
            impersonated_by: None,
            active_organization_id: None,
            active_team_id: None,
        })
        .await?;
    let before_session_update = db.table("session").await?;
    hooks.set("session-update");
    assert!(
        store
            .update_session_fields(session.token(), FieldValues::new())
            .await?
            .is_none()
    );
    assert_eq!(db.table("session").await?, before_session_update);
    assert_eq!(
        *hooks.events.lock().unwrap(),
        vec![json!(["session-update", session.token()])]
    );
    hooks.set("session-updated");
    assert!(
        store
            .update_session_fields(session.token(), FieldValues::new())
            .await
            .is_err()
    );
    assert_eq!(
        db.text("SELECT \"ipAddress\" FROM \"session\"", &[])
            .await?
            .as_deref(),
        Some("198.51.100.77")
    );
    assert_eq!(
        hooks.events.lock().unwrap().last(),
        Some(&json!([
            "session-updated",
            [session.token(), "198.51.100.77"]
        ]))
    );
    hooks.set("");
    assert!(
        store
            .update_session_fields("absent", FieldValues::new())
            .await?
            .is_none()
    );
    assert_eq!(
        *hooks.events.lock().unwrap(),
        vec![json!(["session-update", "absent"])]
    );
    hooks.set("");
    assert!(
        store
            .complete_secondary_session_update(
                "absent",
                session.clone(),
                None,
                FieldValues::new(),
                true,
            )
            .await?
            .is_none()
    );
    let session_snapshot = session.clone();
    alibi::store::transaction(&store, move |tx| {
        Box::pin(async move {
            assert!(
                tx.complete_secondary_session_update(
                    "absent",
                    session_snapshot,
                    None,
                    FieldValues::new(),
                    true,
                )
                .await?
                .is_none()
            );
            Ok(())
        })
    })
    .await?;
    assert!(hooks.events.lock().unwrap().is_empty());
    hooks.set("session-delete");
    let retained = db.table("session").await?;
    store.delete_session(session.token()).await?;
    assert_eq!(db.table("session").await?, retained);
    assert_eq!(
        *hooks.events.lock().unwrap(),
        vec![json!([
            "session-delete",
            [session.token(), "198.51.100.77"]
        ])]
    );
    hooks.set("session-deleted");
    assert!(store.delete_session(session.token()).await.is_err());
    assert_eq!(db.count("session").await?, 0);
    assert_eq!(
        *hooks.events.lock().unwrap(),
        vec![
            json!(["session-delete", [session.token(), "198.51.100.77"]]),
            json!(["session-deleted", [session.token(), "198.51.100.77"]])
        ]
    );
    let auth = alibi::AuthBuilder::new(alibi::AuthConfig::new(
        "database-callback-contract-secret-32-characters",
    ))
    .store(store)
    .build()
    .await?;
    let store = auth.store();
    let proof = || CreateVerification {
        identifier: "proof".into(),
        value: "submitted".into(),
        expires_at: Utc::now() + Duration::minutes(10),
    };
    for veto in ["verification-create", "verification-record"] {
        hooks.set(veto);
        assert!(
            auth.context()
                .verifications()
                .create(proof())
                .await?
                .is_none()
        );
        assert_eq!(db.count("verification").await?, 0);
        assert_eq!(
            hooks.events.lock().unwrap().len(),
            if veto == "verification-create" { 1 } else { 2 }
        );
    }
    hooks.set("");
    assert!(
        auth.context()
            .verifications()
            .create(proof())
            .await?
            .is_some()
    );
    assert_eq!(db.count_where("SELECT COUNT(*) FROM \"verification\" WHERE \"identifier\"='mapped-proof' AND \"value\"='record-value'",&[]).await?,1);
    hooks.set("verification-updated");
    assert!(
        store
            .update_verification_by_identifier(
                "mapped-proof",
                UpdateVerification {
                    additional_fields: Default::default(),
                    value: Some("updated-value".into()),
                    ..Default::default()
                }
            )
            .await
            .is_err()
    );
    assert_eq!(
        db.text("SELECT \"value\" FROM \"verification\"", &[])
            .await?
            .as_deref(),
        Some("updated-value")
    );
    assert_eq!(
        *hooks.events.lock().unwrap(),
        vec![json!([
            "verification-updated",
            ["mapped-proof", "updated-value"]
        ])]
    );
    hooks.set("");
    assert!(
        store
            .update_verification_by_identifier(
                "absent",
                UpdateVerification {
                    additional_fields: Default::default(),
                    value: Some("unwritten".into()),
                    ..Default::default()
                }
            )
            .await?
            .is_none()
    );
    assert!(hooks.events.lock().unwrap().is_empty());
    hooks.set("user-deleted");
    assert!(store.delete_user(&user_id).await.is_err());
    assert_eq!(db.count("user").await?, 0);
    assert_eq!(
        *hooks.events.lock().unwrap(),
        vec![json!(["user-deleted", [user_id, "callback@example.test"]])]
    );
    B::close(connection).await
}

async fn bulk_session_delete_hooks<B: Backend>(db: Db) -> TestResult {
    let (connection, raw) = db
        .migrated::<B>("bulk-session-hook-secret-32-characters")
        .await?;
    let hooks = Application::default();
    let store = B::hook(raw, hooks.clone());
    let user = store
        .create_user(CreateUser::new().with_email("bulk@example.test"))
        .await?;
    let other = store
        .create_user(CreateUser::new().with_email("other@example.test"))
        .await?;
    for (token, owner) in [
        ("first", user.id()),
        ("second", user.id()),
        ("other", other.id()),
    ] {
        _ = store
            .create_session(CreateSession {
                user_id: owner.into_owned(),
                token: Some(token.into()),
                expires_at: Utc::now() + Duration::hours(if token == "second" { -1 } else { 1 }),
                additional_fields: Default::default(),
                ip_address: None,
                user_agent: None,
                impersonated_by: None,
                active_organization_id: None,
                active_team_id: None,
            })
            .await?;
    }
    // Bulk hooks must also see expired rows, which are deleted too.
    _ = db
        .raw
        .execute(
            "UPDATE \"session\" SET \"expiresAt\"='2000-01-01T00:00:00Z' WHERE \"token\"='second'",
            &[],
        )
        .await?;
    hooks.set("session-delete-second");
    let retained = db.table("session").await?;
    store.delete_user_sessions(&user.id()).await?;
    assert_eq!(db.table("session").await?, retained);
    let veto_events = hooks.events.lock().unwrap().clone();
    assert!(veto_events.iter().all(|event| event[0] == "session-delete"));
    assert_eq!(veto_events.last().unwrap()[1][0], "second");
    hooks.set("");
    store.delete_user_sessions(&user.id()).await?;
    assert_eq!(db.count("session").await?, 1);
    assert!(store.get_session("other").await?.is_some());
    let events = hooks.events.lock().unwrap().clone();
    assert_eq!(events.len(), 4);
    assert!(events[..2].iter().all(|event| event[0] == "session-delete"));
    assert!(
        events[2..]
            .iter()
            .all(|event| event[0] == "session-deleted")
    );
    let mut before: Vec<_> = events[..2].iter().map(|event| event[1].clone()).collect();
    let mut after: Vec<_> = events[2..].iter().map(|event| event[1].clone()).collect();
    before.sort_by_key(Value::to_string);
    after.sort_by_key(Value::to_string);
    assert_eq!(before, vec![json!(["first", ""]), json!(["second", ""])]);
    assert_eq!(after, before);
    hooks.set("");
    store.delete_user_sessions(&user.id()).await?;
    assert!(hooks.events.lock().unwrap().is_empty());
    B::close(connection).await
}

async fn failed_user_deletion_rolls_back_dependents_and_cache<B: Backend>(db: Db) -> TestResult {
    let cache = Arc::new(MemoryCacheAdapter::new());
    let secret = "user-delete-transaction-secret-32-characters";
    let (connection, _) = db.migrated::<B>(secret).await?;
    let mut config = AuthConfig::new(secret);
    config.session.secondary_storage = Some(cache.clone());
    config.session.store_in_database = true;
    let hooks = Application::default();
    let raw = B::hook(
        B::store(Arc::new(config.clone()), &connection),
        hooks.clone(),
    );
    let auth = AuthBuilder::new(config).store(raw).build().await?;
    let store = auth.store();
    let user = store
        .create_user(CreateUser::new().with_email("delete@example.test"))
        .await?;
    let user_id = user.id();
    let credential = store
        .create_account(CreateAccount {
            provider_id: "credential".into(),
            account_id: user_id.as_ref().into(),
            password: Some("credential-hash".into()),
            ..account(&user_id)
        })
        .await?;
    let session = store
        .create_session(CreateSession {
            user_id: user_id.to_string(),
            token: Some("delete-rollback".into()),
            expires_at: Utc::now() + Duration::hours(1),
            additional_fields: Default::default(),
            ip_address: None,
            user_agent: None,
            impersonated_by: None,
            active_organization_id: None,
            active_team_id: None,
        })
        .await?;
    let token = session.token();
    let cache_index = format!("active-sessions-{user_id}");
    let cached_session = cache.get(token).await?.unwrap();
    let cached_index = cache.get(&cache_index).await?.unwrap();
    let before = if db.is_postgres() {
        _ = db.raw.execute(
            "CREATE FUNCTION skip_user_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$",
            &[],
        ).await?;
        r#"CREATE TRIGGER skip_user_delete BEFORE DELETE ON "user" FOR EACH ROW EXECUTE FUNCTION skip_user_delete()"#
    } else {
        r#"CREATE TRIGGER skip_user_delete BEFORE DELETE ON "user" BEGIN SELECT RAISE(IGNORE); END"#
    };
    _ = db.raw.execute(before, &[]).await?;

    hooks.set("");
    let error = store.delete_user(&user_id).await.unwrap_err();
    assert_eq!(error.status_code(), 400);
    assert!(matches!(
        error,
        AuthError::Upstream {
            code: "FAILED_TO_DELETE_USER",
            ..
        }
    ));
    assert_eq!(db.count("user").await?, 1);
    assert_eq!(db.count("session").await?, 1);
    assert_eq!(db.count("account").await?, 1);
    assert_eq!(
        store.get_user_accounts(&user_id).await?[0].id(),
        credential.id()
    );
    assert_eq!(
        cache.get(token).await?.as_deref(),
        Some(cached_session.as_str())
    );
    assert_eq!(
        cache.get(&cache_index).await?.as_deref(),
        Some(cached_index.as_str())
    );
    assert!(
        cache
            .get(&format!("revoked-sessions-before-{user_id}"))
            .await?
            .is_none()
    );
    let phases = || {
        hooks
            .events
            .lock()
            .unwrap()
            .iter()
            .map(|event| event[0].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(phases(), ["session-delete", "account-delete"]);

    let after = if db.is_postgres() {
        r#"DROP TRIGGER skip_user_delete ON "user""#
    } else {
        "DROP TRIGGER skip_user_delete"
    };
    _ = db.raw.execute(after, &[]).await?;
    hooks.set("");
    store.delete_user(&user_id).await?;
    assert_eq!(db.count("user").await?, 0);
    assert_eq!(db.count("session").await?, 0);
    assert_eq!(db.count("account").await?, 0);
    assert!(cache.get(token).await?.is_none());
    assert!(cache.get(&cache_index).await?.is_none());
    assert_eq!(
        phases(),
        [
            "session-delete",
            "account-delete",
            "session-deleted",
            "account-deleted",
            "user-deleted"
        ]
    );
    drop(auth);
    B::close(connection).await
}

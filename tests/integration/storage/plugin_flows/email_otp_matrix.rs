//! Email OTP issuance limits, request validation, reset and change-email policy.
use super::auth_probe::{fast_builder, fast_password, raw};
use super::*;
use crate::snapshot::Trace;
use alibi::plugins::email_otp::{
    EmailOtpConfig, EmailOtpDelivery, EmailOtpPlugin, OtpResendStrategy,
};
use alibi::plugins::{EmailVerificationConfig, EmailVerificationPlugin};
use alibi::{AuthError, AuthResult, CallbackContext};

backend_tests!(
    server_email_otp_change_lifecycle_preserves_proof_and_caller_authority,
    server_email_otp_reset_request_aliases_preserve_delivery_and_hidden_mailboxes,
    server_email_otp_sending_preserves_scope_and_delivery_admission,
    email_otp_issuance_and_request_validation,
    email_otp_change_email_policy,
    email_otp_hooks_and_reset_edges,
    email_otp_configured_quota_blocks_delivery_and_resets_at_configured_window,
    disabled_email_change_preserves_live_proofs_for_enabled_instance,
    after_email_change_rejection_retains_verified_owner_and_consumed_proof,
    verification_otp_transformed_owner,
    verification_otp_creation_retry,
    verification_otp_cache_set_failure,
    verification_otp_creation_veto,
    email_otp_returning_owner_ignores_creation_only_username_inputs,
    email_otp_new_owner_malformed_username_consumes_proof_before_hook_failure,
    email_otp_raw_username_creation_preserves_hook_admission_and_scalar_storage
);

#[derive(Default)]
struct Mailbox(Mutex<Vec<EmailOtpDelivery>>);
impl Mailbox {
    fn take(&self) -> EmailOtpDelivery {
        self.0.lock().unwrap().pop().unwrap()
    }
    fn drain(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .drain(..)
            .map(|sent| sent.otp)
            .collect()
    }
}
#[async_trait::async_trait]
impl alibi::plugins::email_otp::SendEmailOtp for Mailbox {
    async fn send(&self, delivery: &EmailOtpDelivery, _: &CallbackContext) -> AuthResult<()> {
        self.0.lock().unwrap().push(delivery.clone());
        Ok(())
    }
}

fn plugin(mailbox: &Arc<Mailbox>, config: EmailOtpConfig) -> EmailOtpPlugin {
    EmailOtpPlugin::new(EmailOtpConfig {
        send_verification_otp: Some(mailbox.clone()),
        ..config
    })
}

async fn email_otp_issuance_and_request_validation<B: Backend>(db: Db) -> TestResult {
    let mut trace = Trace::default();
    let paths = [
        "/email-otp/send-verification-otp",
        "/email-otp/check-verification-otp",
        "/email-otp/verify-email",
        "/sign-in/email-otp",
        "/email-otp/request-password-reset",
        "/forget-password/email-otp",
        "/email-otp/reset-password",
        "/email-otp/request-email-change",
        "/email-otp/change-email",
    ];
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let mailbox = Arc::new(Mailbox::default());
    let auth = fast_builder::<B>(&connection)
        .plugin(plugin(
            &mailbox,
            EmailOtpConfig {
                change_email_enabled: true,
                ..Default::default()
            },
        ))
        .build()
        .await?;
    let owner = cookies(&signup(&auth, "owner@example.test").await);
    for path in paths {
        for text in [
            "[]",
            "null",
            "{}",
            r#"{"email":5,"otp":5,"type":5,"newEmail":5,"password":5}"#,
            r#"{"email":"not-an-email","otp":"123456","type":"sign-in","newEmail":"x","password":"a-native-password-123"}"#,
            r#"{"email":"nobody@example.test","otp":"123456","type":"sign-in","newEmail":"other@example.test","password":"a-native-password-123"}"#,
            r#"{"email":"owner@example.test","otp":"123456","type":"change-email","newEmail":"owner@example.test","password":"short"}"#,
        ] {
            for (who, cookie) in [("anonymous", ""), ("owner", owner.as_str())] {
                trace.response(
                    &format!("{path} {who} {text}"),
                    &Box::pin(auth.handle_request(raw(path, text, cookie))).await?,
                );
            }
        }
    }
    B::close(connection).await?;

    for (mode, config) in [
        (
            "reuse",
            EmailOtpConfig {
                resend_strategy: OtpResendStrategy::Reuse,
                ..Default::default()
            },
        ),
        (
            "invalid expiry",
            EmailOtpConfig {
                expires_in: f64::INFINITY,
                ..Default::default()
            },
        ),
        (
            "nonpositive length",
            EmailOtpConfig {
                otp_length: 0.0,
                ..Default::default()
            },
        ),
        (
            "zero attempts",
            EmailOtpConfig {
                allowed_attempts: 0.0,
                ..Default::default()
            },
        ),
        (
            "sign-up disabled",
            EmailOtpConfig {
                disable_sign_up: true,
                ..Default::default()
            },
        ),
    ] {
        let db = db.fresh().await?;
        let (connection, _) = db.migrated::<B>(SECRET).await?;
        let mailbox = Arc::new(Mailbox::default());
        let auth = fast_builder::<B>(&connection)
            .plugin(plugin(&mailbox, config))
            .build()
            .await?;
        let send = r#"{"email":"Fresh@Example.test","type":"sign-in"}"#;
        for label in ["first", "second"] {
            trace.response(
                &format!("{mode}: send {label}"),
                &Box::pin(auth.handle_request(raw("/email-otp/send-verification-otp", send, "")))
                    .await?,
            );
        }
        let delivered = mailbox.drain();
        trace.value(&format!("{mode}: deliveries"), json!(delivered.len()));
        if mode == "reuse" {
            assert_eq!(delivered.len(), 2);
            assert_eq!(delivered[0], delivered[1]);
        }
        trace.value(
            &format!("{mode}: verifications"),
            json!(db.count("verification").await?),
        );
        if let Some(otp) = delivered.first() {
            for wrong in ["wrong-1", "wrong-2", "wrong-3", "wrong-4"] {
                trace.response(
                    &format!("{mode}: sign in {wrong}"),
                    &Box::pin(auth.handle_request(raw(
                        "/sign-in/email-otp",
                        &json!({"email":"fresh@example.test","otp":wrong}).to_string(),
                        "",
                    )))
                    .await?,
                );
            }
            trace.response(
                &format!("{mode}: sign in after budget"),
                &Box::pin(auth.handle_request(raw(
                    "/sign-in/email-otp",
                    &json!({"email":"fresh@example.test","otp":otp}).to_string(),
                    "",
                )))
                .await?,
            );
        }
        B::close(connection).await?;
    }
    trace.assert("email-otp/issuance-and-validation");
    Ok(())
}

async fn email_otp_change_email_policy<B: Backend>(db: Db) -> TestResult {
    let mut trace = Trace::default();
    for mode in ["disabled", "enabled", "verify-current"] {
        let db = db.fresh().await?;
        let (connection, _) = db.migrated::<B>(SECRET).await?;
        let mailbox = Arc::new(Mailbox::default());
        let auth = fast_builder::<B>(&connection)
            .plugin(plugin(
                &mailbox,
                EmailOtpConfig {
                    change_email_enabled: mode != "disabled",
                    verify_current_email: mode == "verify-current",
                    ..Default::default()
                },
            ))
            .build()
            .await?;
        let owner = cookies(&signup(&auth, "owner@example.test").await);
        let _ = signup(&auth, "taken@example.test").await;
        let mut send = async |label: &str, path: &str, input: Value| {
            let response = Box::pin(auth.handle_request(raw(path, &input.to_string(), &owner)))
                .await
                .unwrap();
            trace.response(&format!("{mode}: {label}"), &response);
        };
        send(
            "request same",
            "/email-otp/request-email-change",
            json!({"newEmail":"owner@example.test"}),
        )
        .await;
        send(
            "request missing current proof",
            "/email-otp/request-email-change",
            json!({"newEmail":"next@example.test"}),
        )
        .await;
        send(
            "request to taken",
            "/email-otp/request-email-change",
            json!({"newEmail":"taken@example.test","otp":"000000"}),
        )
        .await;
        send(
            "confirm same",
            "/email-otp/change-email",
            json!({"newEmail":"owner@example.test","otp":"123456"}),
        )
        .await;
        send(
            "confirm unknown",
            "/email-otp/change-email",
            json!({"newEmail":"next@example.test","otp":"123456"}),
        )
        .await;
        trace.value(
            &format!("{mode}: verifications"),
            json!(db.count("verification").await?),
        );
        B::close(connection).await?;
    }
    trace.assert("email-otp/change-email-policy");
    Ok(())
}

async fn email_otp_hooks_and_reset_edges<B: Backend>(db: Db) -> TestResult {
    use alibi::wire::UserView;
    let mut trace = Trace::default();
    for mode in ["passes", "api error", "internal"] {
        let db = db.fresh().await?;
        let (connection, _) = db.migrated::<B>(SECRET).await?;
        let mailbox = Arc::new(Mailbox::default());
        let hook =
            |kind: &'static str| -> alibi::plugins::email_verification::EmailVerificationHook {
                Arc::new(move |_: &UserView| {
                    Box::pin(async move {
                        match kind {
                            "api error" => Err(AuthError::forbidden("hook says no")),
                            "internal" => Err(AuthError::internal("hook crashed")),
                            _ => Ok(()),
                        }
                    })
                })
            };
        let auth = fast_builder::<B>(&connection)
            .plugin(plugin(
                &mailbox,
                EmailOtpConfig {
                    change_email_enabled: true,
                    before_email_verification: (mode != "passes").then(|| hook(mode)),
                    after_email_verification: (mode == "passes").then(|| hook(mode)),
                    ..Default::default()
                },
            ))
            .plugin(EmailVerificationPlugin::with_config(
                EmailVerificationConfig::default(),
            ))
            .build()
            .await?;
        let owner = cookies(&signup(&auth, "owner@example.test").await);
        let issue = async |kind: &str, input: Value| -> AuthResult<String> {
            let _ = Box::pin(auth.handle_request(raw(
                "/email-otp/send-verification-otp",
                &input.to_string(),
                "",
            )))
            .await?;
            let _ = kind;
            Ok(mailbox.take().otp)
        };
        let otp = issue(
            "verify",
            json!({"email":"owner@example.test","type":"email-verification"}),
        )
        .await?;
        trace.response(
            &format!("{mode}: verify email"),
            &Box::pin(auth.handle_request(raw(
                "/email-otp/verify-email",
                &json!({"email":"owner@example.test","otp":otp}).to_string(),
                "",
            )))
            .await?,
        );
        let _ = Box::pin(auth.handle_request(raw(
            "/email-otp/request-email-change",
            r#"{"newEmail":"moved@example.test"}"#,
            &owner,
        )))
        .await?;
        let otp = mailbox.take().otp;
        trace.response(
            &format!("{mode}: change email"),
            &Box::pin(auth.handle_request(raw(
                "/email-otp/change-email",
                &json!({"newEmail":"moved@example.test","otp":otp}).to_string(),
                &owner,
            )))
            .await?,
        );
        trace.value(
            &format!("{mode}: email"),
            json!(db.text("SELECT \"email\" FROM \"user\"", &[]).await?),
        );
        B::close(connection).await?;
    }
    trace.assert("email-otp/hooks-and-edges");
    Ok(())
}

async fn email_otp_configured_quota_blocks_delivery_and_resets_at_configured_window<B: Backend>(
    db: Db,
) -> TestResult {
    use alibi::store::SchemaMigrator;
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let ledger = B::rate_limit(&connection);
    ledger.migrate().await?;
    let outbox = Arc::new(Mailbox::default());
    let auth = fast_builder::<B>(&connection)
        .rate_limit(
            alibi::middleware::RateLimitConfig::new()
                .enabled(true)
                .storage(Arc::new(ledger)),
        )
        .plugin(plugin(
            &outbox,
            EmailOtpConfig {
                rate_limit: alibi::EndpointRateLimit {
                    window_seconds: 120.0,
                    max_requests: 2.0,
                },
                ..Default::default()
            },
        ))
        .build()
        .await?;
    for index in 0..2 {
        _ = call(
            &auth,
            request(
                "/email-otp/send-verification-otp",
                Some(json!({"email":format!("quota-{index}@example.test"),"type":"sign-in"})),
                "",
            ),
            200,
        )
        .await;
    }
    let before = db
        .tables(&["user", "account", "session", "verification"])
        .await?;
    assert_eq!(outbox.0.lock().unwrap().len(), 2);
    // Crossing the default window must still respect this plugin's longer window.
    _ = db
        .execute(
            "UPDATE \"rateLimit\" SET \"lastRequest\" = \"lastRequest\" - 61000",
            &[],
        )
        .await?;
    let index = 2;
    let denied = call(
        &auth,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":format!("quota-{index}@example.test"),"type":"sign-in"})),
            "",
        ),
        429,
    )
    .await;
    assert_eq!(denied.status, 429);
    assert_eq!(outbox.0.lock().unwrap().len(), 2);
    assert_eq!(
        db.tables(&["user", "account", "session", "verification"])
            .await?,
        before
    );
    _ = db
        .execute(
            "UPDATE \"rateLimit\" SET \"lastRequest\" = \"lastRequest\" - 61000",
            &[],
        )
        .await?;
    _ = call(
        &auth,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":format!("quota-{index}@example.test"),"type":"sign-in"})),
            "",
        ),
        200,
    )
    .await;
    assert_eq!(outbox.0.lock().unwrap().len(), 3);
    assert_eq!(db.count("verification").await?, 3);
    assert_eq!(db.count("session").await?, 0);
    B::close(connection).await
}

async fn disabled_email_change_preserves_live_proofs_for_enabled_instance<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let mailbox = Arc::new(Mailbox::default());
    let enabled = fast_builder::<B>(&connection)
        .plugin(plugin(
            &mailbox,
            EmailOtpConfig {
                change_email_enabled: true,
                ..Default::default()
            },
        ))
        .build()
        .await?;
    let disabled = fast_builder::<B>(&connection)
        .plugin(plugin(
            &mailbox,
            EmailOtpConfig {
                change_email_enabled: false,
                verify_current_email: true,
                ..Default::default()
            },
        ))
        .build()
        .await?;
    let owner = signup(&enabled, "disabled-owner@example.test").await;
    _ = call(
        &enabled,
        request(
            "/email-otp/request-email-change",
            Some(json!({"newEmail":"disabled-target@example.test"})),
            &cookies(&owner),
        ),
        200,
    )
    .await;
    let target = mailbox.take();
    _ = call(
        &enabled,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":"disabled-owner@example.test","type":"email-verification"})),
            "",
        ),
        200,
    )
    .await;
    let current = mailbox.take();
    let before = db
        .tables(&["user", "account", "session", "verification"])
        .await?;
    let deliveries = mailbox.0.lock().unwrap().len();
    for (path, otp) in [
        ("/email-otp/request-email-change", current.otp.as_str()),
        ("/email-otp/change-email", target.otp.as_str()),
    ] {
        let input = json!({"newEmail":"disabled-target@example.test","otp":otp});
        let denied = call(
            &disabled,
            request(path, Some(input.clone()), &cookies(&owner)),
            400,
        )
        .await;
        assert_eq!(
            body(&denied)["message"],
            "Change email with OTP is disabled"
        );
        assert!(body(&denied).get("code").is_none());
        assert_eq!(
            body(&call(&disabled, request(path, Some(input), ""), 401).await)["code"],
            "UNAUTHORIZED"
        );
        _ = call(
            &disabled,
            request(path, Some(json!({"newEmail":55,"otp":otp})), ""),
            400,
        )
        .await;
        assert_eq!(
            db.tables(&["user", "account", "session", "verification"])
                .await?,
            before
        );
        assert_eq!(mailbox.0.lock().unwrap().len(), deliveries);
    }
    _ = call(
        &enabled,
        request(
            "/email-otp/change-email",
            Some(json!({"newEmail":"disabled-target@example.test","otp":target.otp})),
            &cookies(&owner),
        ),
        200,
    )
    .await;
    assert_eq!(db.count_where("SELECT COUNT(*) FROM \"verification\" WHERE \"identifier\"='email-verification-otp-disabled-owner@example.test'",&[]).await?,1);
    assert_eq!(db.count("verification").await?, 1);
    authenticated(&disabled, &cookies(&owner), "disabled-target@example.test").await;
    let stable = db.tables(&["user", "account", "session"]).await?;
    _ = call(
        &enabled,
        request(
            "/email-otp/change-email",
            Some(json!({"newEmail":"disabled-target@example.test","otp":target.otp})),
            &cookies(&owner),
        ),
        400,
    )
    .await;
    assert_eq!(db.tables(&["user", "account", "session"]).await?, stable);
    B::close(connection).await
}

async fn after_email_change_rejection_retains_verified_owner_and_consumed_proof<B: Backend>(
    db: Db,
) -> TestResult {
    for coded in [false, true] {
        let db = db.fresh().await?;
        let (connection, _) = db.migrated::<B>(SECRET).await?;
        let mailbox = Arc::new(Mailbox::default());
        let failure = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let hook: alibi::plugins::email_verification::EmailVerificationHook = {
            let failure = failure.clone();
            let seen = seen.clone();
            Arc::new(move |user| {
                let context = alibi::hooks::current_request_hook_context().unwrap();
                seen.lock()
                    .unwrap()
                    .push((serde_json::to_value(user).unwrap(), context.request));
                let failure = failure.clone();
                Box::pin(async move {
                    if !failure.load(std::sync::atomic::Ordering::SeqCst) {
                        return Ok(());
                    }
                    if coded {
                        Err(AuthError::Upstream {
                            status: 403,
                            code: "EMAIL_CHANGE_HOOK_VETO",
                            message: "Application verification hook rejected",
                        })
                    } else {
                        Err(AuthError::internal("Private after hook failure"))
                    }
                })
            })
        };
        let auth = fast_builder::<B>(&connection)
            .plugin(plugin(
                &mailbox,
                EmailOtpConfig {
                    change_email_enabled: true,
                    after_email_verification: Some(hook),
                    ..Default::default()
                },
            ))
            .build()
            .await?;
        let owner = signup(&auth, "after-change-owner@example.test").await;
        let foreign = signup(&auth, "after-change-foreign@example.test").await;
        let id = body(&owner)["user"]["id"].clone();
        _ = call(
            &auth,
            request(
                "/email-otp/request-email-change",
                Some(json!({"newEmail":"after-change-target@example.test"})),
                &cookies(&owner),
            ),
            200,
        )
        .await;
        let proof = mailbox.take();
        let protected = db.tables(&["account", "session"]).await?;
        let mut input = request(
            "/email-otp/change-email",
            Some(json!({"newEmail":proof.email,"otp":proof.otp})),
            &cookies(&owner),
        );
        _ = input
            .headers
            .insert("x-email-change-marker".into(), "actual-change".into());
        let denied = call(&auth, input.clone(), if coded { 403 } else { 500 }).await;
        assert!(!denied.headers.contains_key("set-cookie"));
        if coded {
            assert_eq!(body(&denied)["code"], "EMAIL_CHANGE_HOOK_VETO");
        } else {
            assert!(denied.body.is_empty());
        }
        assert_eq!(db.count("verification").await?, 0);
        assert_eq!(db.tables(&["account", "session"]).await?, protected);
        let events = seen.lock().unwrap().clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0["id"], id);
        assert_eq!(events[0].0["email"], "after-change-target@example.test");
        assert_eq!(events[0].0["emailVerified"], true);
        assert_eq!(events[0].1.path, "/api/auth/email-otp/change-email");
        assert_eq!(
            events[0].1.headers["x-email-change-marker"],
            "actual-change"
        );
        authenticated(&auth, &cookies(&owner), "after-change-target@example.test").await;
        authenticated(
            &auth,
            &cookies(&foreign),
            "after-change-foreign@example.test",
        )
        .await;
        let stable = db.tables(&["user", "account", "session"]).await?;
        _ = call(&auth, input, 400).await;
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(db.tables(&["user", "account", "session"]).await?, stable);
        failure.store(false, std::sync::atomic::Ordering::SeqCst);
        _ = call(
            &auth,
            request(
                "/email-otp/request-email-change",
                Some(json!({"newEmail":"after-change-recovered@example.test"})),
                &cookies(&owner),
            ),
            200,
        )
        .await;
        let fresh = mailbox.take();
        _ = call(
            &auth,
            request(
                "/email-otp/change-email",
                Some(json!({"newEmail":fresh.email,"otp":fresh.otp})),
                &cookies(&owner),
            ),
            200,
        )
        .await;
        authenticated(
            &auth,
            &cookies(&owner),
            "after-change-recovered@example.test",
        )
        .await;
        assert_eq!(db.tables(&["account", "session"]).await?, protected);
        B::close(connection).await?;
    }
    Ok(())
}

async fn verification_otp_transformed_owner<B: Backend>(db: Db) -> TestResult {
    use alibi::store::{CacheAdapter, MemoryCacheAdapter};
    use alibi::verification::{VerificationIdentifierHasher, VerificationIdentifierStrategy};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest as _, Sha256};
    struct Transform;
    #[async_trait::async_trait]
    impl VerificationIdentifierHasher for Transform {
        async fn hash(&self, s: &str) -> AuthResult<String> {
            Ok(format!("application:{s}"))
        }
    }
    for (custom, physical) in [(false, false), (false, true), (true, false), (true, true)] {
        let db = db.fresh().await?;
        let (connection, _) = db.migrated::<B>(SECRET).await?;
        let cache = Arc::new(MemoryCacheAdapter::new());
        let mailbox = Arc::new(Mailbox::default());
        let mut config = AuthConfig::new(SECRET).base_url(ORIGIN);
        config.verification.store_identifier.default = if custom {
            VerificationIdentifierStrategy::Custom(Arc::new(Transform))
        } else {
            VerificationIdentifierStrategy::Hashed
        };
        config.verification.secondary_storage = Some(cache.clone());
        config.verification.store_in_database = physical;
        let auth = AuthBuilder::new(config.clone())
            .store(B::store(Arc::new(config), &connection))
            .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false))
            .plugin(super::auth_probe::fast_password())
            .plugin(SessionManagementPlugin::new())
            .plugin(plugin(&mailbox, EmailOtpConfig::default()))
            .build()
            .await?;
        let foreign = signup(&auth, "foreign@example.test").await;
        let baseline = db.tables(&["user", "account", "session"]).await?;
        let email = "new@example.test";
        let logical = format!("sign-in-otp-{email}");
        let stored = if custom {
            format!("application:{logical}")
        } else {
            URL_SAFE_NO_PAD.encode(Sha256::digest(logical.as_bytes()))
        };
        let key = format!("verification:{stored}");
        _ = call(
            &auth,
            request(
                "/email-otp/send-verification-otp",
                Some(json!({"email":email,"type":"sign-in"})),
                "",
            ),
            200,
        )
        .await;
        let delivered = mailbox.take();
        assert_eq!(delivered.email, email);
        let initial: Value = serde_json::from_str(&cache.get(&key).await?.unwrap())?;
        assert_eq!(initial["identifier"], stored);
        assert_eq!(initial["value"], format!("{}:0", delivered.otp));
        assert_eq!(db.count("verification").await?, i64::from(physical));
        for (route, target) in [
            ("/sign-in/email-otp", "foreign-mailbox@example.test"),
            ("/email-otp/verify-email", email),
        ] {
            let denied = call(
                &auth,
                request(route, Some(json!({"email":target,"otp":delivered.otp})), ""),
                400,
            )
            .await;
            assert_eq!(body(&denied)["code"], "INVALID_OTP");
            assert_eq!(
                serde_json::from_str::<Value>(&cache.get(&key).await?.unwrap())?,
                initial
            );
        }
        let wrong = call(
            &auth,
            request(
                "/sign-in/email-otp",
                Some(json!({"email":email,"otp":"wrong"})),
                "",
            ),
            400,
        )
        .await;
        assert_eq!(body(&wrong)["code"], "INVALID_OTP");
        let retry: Value = serde_json::from_str(&cache.get(&key).await?.unwrap())?;
        assert_eq!(retry["value"], format!("{}:1", delivered.otp));
        assert_eq!(retry["expiresAt"], initial["expiresAt"]);
        let done = call(
            &auth,
            request(
                "/sign-in/email-otp",
                Some(json!({"email":email,"otp":delivered.otp,"name":"Actual Proof Owner"})),
                "",
            ),
            200,
        )
        .await;
        assert_eq!(body(&done)["user"]["emailVerified"], true);
        let current = body(&call(&auth, request("/get-session", None, &cookies(&done)), 200).await);
        assert_eq!(current["user"]["id"], body(&done)["user"]["id"]);
        assert_eq!(current["session"]["token"], body(&done)["token"]);
        assert!(cache.get(&key).await?.is_none());
        assert_eq!(db.count("verification").await?, 0);
        let after = db.tables(&["user", "account", "session"]).await?;
        let replay = call(
            &auth,
            request(
                "/sign-in/email-otp",
                Some(json!({"email":email,"otp":delivered.otp})),
                "",
            ),
            400,
        )
        .await;
        assert_eq!(body(&replay)["code"], "INVALID_OTP");
        assert_eq!(db.tables(&["user", "account", "session"]).await?, after);
        for (before, now) in baseline.iter().zip(after.iter()) {
            let before: Vec<Value> = serde_json::from_str(before)?;
            let now: Vec<Value> = serde_json::from_str(now)?;
            assert!(before.iter().all(|r| now.contains(r)));
        }
        authenticated(&auth, &cookies(&foreign), "foreign@example.test").await;
        B::close(connection).await?;
    }
    Ok(())
}

async fn verification_otp_creation_retry<B: Backend>(db: Db) -> TestResult {
    use alibi::store::{DatabaseHookContext, DatabaseHooks, HookControl};
    use alibi::verification::{
        VerificationCreation, VerificationIdentifierStrategy, VerificationSnapshot,
    };

    #[derive(Clone)]
    struct Hook {
        events: Arc<Mutex<Vec<Value>>>,
        mailbox: Arc<Mailbox>,
    }
    #[async_trait::async_trait]
    impl<S: AuthSchema, H: alibi::store::HookBackend> DatabaseHooks<S, H> for Hook {
        async fn before_create_verification_record(
            &self,
            c: &mut VerificationCreation,
            _: &DatabaseHookContext<'_, H>,
        ) -> AuthResult<HookControl> {
            assert!(self.mailbox.0.lock().unwrap().is_empty());
            let mut events = self.events.lock().unwrap();
            events.push(json!({"stage":"before","identifier":c.identifier,"value":c.value,"expiresAt":c.expires_at}));
            if events.len() == 1 {
                Err(AuthError::internal("first creation rejected"))
            } else {
                Ok(HookControl::Continue)
            }
        }
        async fn after_create_verification_record(
            &self,
            c: &VerificationSnapshot,
            _: &DatabaseHookContext<'_, H>,
        ) -> AuthResult<()> {
            assert!(self.mailbox.0.lock().unwrap().is_empty());
            self.events
                .lock()
                .unwrap()
                .push(json!({"stage":"after","identifier":c.identifier()?,"value":c.value()?}));
            Ok(())
        }
    }
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let mailbox = Arc::new(Mailbox::default());
    let hook = Hook {
        events: Arc::new(Mutex::new(Vec::new())),
        mailbox: mailbox.clone(),
    };
    let mut config = AuthConfig::new(SECRET).base_url(ORIGIN);
    config.verification.store_identifier.default = VerificationIdentifierStrategy::Hashed;
    let auth = AuthBuilder::new(config.clone())
        .store(B::hook(
            B::store(Arc::new(config), &connection),
            hook.clone(),
        ))
        .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false))
        .plugin(super::auth_probe::fast_password())
        .plugin(SessionManagementPlugin::new())
        .plugin(plugin(&mailbox, EmailOtpConfig::default()))
        .build()
        .await?;
    let foreign = signup(&auth, "foreign@example.test").await;
    let baseline = db.tables(&["user", "account", "session"]).await?;
    let email = "retry@example.test";
    _ = call(
        &auth,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":email,"type":"sign-in"})),
            "",
        ),
        500,
    )
    .await;
    assert!(mailbox.0.lock().unwrap().is_empty());
    assert_eq!(hook.events.lock().unwrap().len(), 1);
    assert_eq!(db.count("verification").await?, 0);

    _ = call(
        &auth,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":email,"type":"sign-in"})),
            "",
        ),
        200,
    )
    .await;
    assert_eq!(mailbox.0.lock().unwrap().len(), 1);
    let delivery = mailbox.take();
    let events = hook.events.lock().unwrap().clone();
    assert_eq!(events.len(), 3);
    assert_eq!(
        events
            .iter()
            .map(|e| e["stage"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["before", "before", "after"]
    );
    assert_eq!(events[1]["value"], format!("{}:0", delivery.otp));
    assert_eq!(events[0]["identifier"], events[1]["identifier"]);
    assert!(events[1]["expiresAt"].as_str().unwrap() >= events[0]["expiresAt"].as_str().unwrap());
    assert_eq!(db.count("verification").await?, 1);
    let proof = auth
        .context()
        .verifications()
        .find(&format!("sign-in-otp-{email}"))
        .await?
        .unwrap();
    assert_eq!(proof.value()?, format!("{}:0", delivery.otp));
    let done = call(
        &auth,
        request(
            "/sign-in/email-otp",
            Some(json!({"email":email,"otp":delivery.otp})),
            "",
        ),
        200,
    )
    .await;
    assert_eq!(body(&done)["user"]["emailVerified"], true);
    authenticated(&auth, &cookies(&done), email).await;
    assert_eq!(db.count("verification").await?, 0);
    let after = db.tables(&["user", "account", "session"]).await?;
    _ = call(
        &auth,
        request(
            "/sign-in/email-otp",
            Some(json!({"email":email,"otp":delivery.otp})),
            "",
        ),
        400,
    )
    .await;
    assert_eq!(db.tables(&["user", "account", "session"]).await?, after);
    for (before, now) in baseline.iter().zip(after.iter()) {
        let before: Vec<Value> = serde_json::from_str(before)?;
        let now: Vec<Value> = serde_json::from_str(now)?;
        assert!(before.iter().all(|r| now.contains(r)));
    }
    authenticated(&auth, &cookies(&foreign), "foreign@example.test").await;
    B::close(connection).await
}

async fn verification_otp_cache_set_failure<B: Backend>(db: Db) -> TestResult {
    use alibi::store::{
        CacheAdapter, DatabaseHookContext, DatabaseHooks, HookControl, MemoryCacheAdapter,
    };
    use alibi::verification::{
        VerificationCreation, VerificationIdentifierStrategy, VerificationSnapshot,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Cache {
        memory: MemoryCacheAdapter,
        fail_set: AtomicBool,
        fail_get: AtomicBool,
    }
    #[async_trait::async_trait]
    impl CacheAdapter for Cache {
        async fn set(&self, k: &str, v: &str, t: chrono::Duration) -> AuthResult<()> {
            if self.fail_set.load(Ordering::SeqCst) {
                return Err(AuthError::internal("configured cache outage"));
            }
            self.memory.set(k, v, t).await
        }
        async fn get(&self, k: &str) -> AuthResult<Option<String>> {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(AuthError::internal("configured cache outage"));
            }
            self.memory.get(k).await
        }
        async fn get_and_delete(&self, k: &str) -> AuthResult<Option<String>> {
            self.memory.get_and_delete(k).await
        }
        async fn delete(&self, k: &str) -> AuthResult<()> {
            self.memory.delete(k).await
        }
        async fn exists(&self, k: &str) -> AuthResult<bool> {
            self.memory.exists(k).await
        }
        async fn expire(&self, k: &str, t: chrono::Duration) -> AuthResult<()> {
            self.memory.expire(k, t).await
        }
        async fn clear(&self) -> AuthResult<()> {
            self.memory.clear().await
        }
    }

    #[derive(Clone)]
    struct Hook(Arc<Mutex<Vec<&'static str>>>);
    #[async_trait::async_trait]
    impl<S: AuthSchema, H: alibi::store::HookBackend> DatabaseHooks<S, H> for Hook {
        async fn before_create_verification_record(
            &self,
            _: &mut VerificationCreation,
            _: &DatabaseHookContext<'_, H>,
        ) -> AuthResult<HookControl> {
            self.0.lock().unwrap().push("before");
            Ok(HookControl::Continue)
        }
        async fn after_create_verification_record(
            &self,
            _: &VerificationSnapshot,
            _: &DatabaseHookContext<'_, H>,
        ) -> AuthResult<()> {
            self.0.lock().unwrap().push("after");
            Ok(())
        }
    }
    for physical in [false, true] {
        let db = db.fresh().await?;
        let (connection, _) = db.migrated::<B>(SECRET).await?;
        let cache = Arc::new(Cache {
            memory: MemoryCacheAdapter::new(),
            fail_set: AtomicBool::new(true),
            fail_get: AtomicBool::new(false),
        });
        let hook = Hook(Arc::new(Mutex::new(Vec::new())));
        let mailbox = Arc::new(Mailbox::default());
        let mut config = AuthConfig::new(SECRET).base_url(ORIGIN);
        config.verification.secondary_storage = Some(cache.clone());
        config.verification.store_in_database = physical;
        config.verification.store_identifier.default = VerificationIdentifierStrategy::Hashed;
        let auth = AuthBuilder::new(config.clone())
            .store(B::hook(
                B::store(Arc::new(config), &connection),
                hook.clone(),
            ))
            .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false))
            .plugin(super::auth_probe::fast_password())
            .plugin(SessionManagementPlugin::new())
            .plugin(plugin(&mailbox, EmailOtpConfig::default()))
            .build()
            .await?;
        let foreign = signup(&auth, "foreign@example.test").await;
        let baseline = db.tables(&["user", "account", "session"]).await?;
        let failed = call(
            &auth,
            request(
                "/email-otp/send-verification-otp",
                Some(json!({"email":"undelivered@example.test","type":"sign-in"})),
                "",
            ),
            500,
        )
        .await;
        assert!(failed.headers.get_all("set-cookie").next().is_none());
        assert!(mailbox.0.lock().unwrap().is_empty());
        assert_eq!(*hook.0.lock().unwrap(), ["before"]);
        assert_eq!(db.count("verification").await?, i64::from(physical));
        assert_eq!(db.tables(&["user", "account", "session"]).await?, baseline);
        cache.fail_set.store(false, Ordering::SeqCst);
        let denied = call(
            &auth,
            request(
                "/sign-in/email-otp",
                Some(json!({"email":"undelivered@example.test","otp":"undelivered-proof"})),
                "",
            ),
            400,
        )
        .await;
        assert_eq!(body(&denied)["code"], "INVALID_OTP");
        assert_eq!(db.tables(&["user", "account", "session"]).await?, baseline);
        assert!(mailbox.0.lock().unwrap().is_empty());
        authenticated(&auth, &cookies(&foreign), "foreign@example.test").await;
        B::close(connection).await?;
    }
    Ok(())
}

async fn verification_otp_creation_veto<B: Backend>(db: Db) -> TestResult {
    use alibi::store::{
        CacheAdapter, DatabaseHookContext, DatabaseHooks, HookControl, MemoryCacheAdapter,
    };
    use alibi::verification::{
        VerificationCreation, VerificationIdentifierStrategy, VerificationSnapshot,
    };

    #[derive(Clone)]
    struct Hook(Arc<Mutex<Vec<Value>>>);
    #[async_trait::async_trait]
    impl<S: AuthSchema, H: alibi::store::HookBackend> DatabaseHooks<S, H> for Hook {
        async fn before_create_verification_record(
            &self,
            c: &mut VerificationCreation,
            _: &DatabaseHookContext<'_, H>,
        ) -> AuthResult<HookControl> {
            self.0
                .lock()
                .unwrap()
                .push(json!({"stage":"before","value":c.value,"identifier":c.identifier}));
            Ok(HookControl::Cancel)
        }
        async fn after_create_verification_record(
            &self,
            _: &VerificationSnapshot,
            _: &DatabaseHookContext<'_, H>,
        ) -> AuthResult<()> {
            panic!("vetoed creation must not run after hook")
        }
    }
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let cache = Arc::new(MemoryCacheAdapter::new());
    let hook = Hook(Arc::new(Mutex::new(Vec::new())));
    let mailbox = Arc::new(Mailbox::default());
    let mut config = AuthConfig::new(SECRET).base_url(ORIGIN);
    config.verification.secondary_storage = Some(cache.clone());
    config.verification.store_in_database = false;
    config.verification.store_identifier.default = VerificationIdentifierStrategy::Hashed;
    let auth = AuthBuilder::new(config.clone())
        .store(B::hook(
            B::store(Arc::new(config), &connection),
            hook.clone(),
        ))
        .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false))
        .plugin(super::auth_probe::fast_password())
        .plugin(SessionManagementPlugin::new())
        .plugin(plugin(&mailbox, EmailOtpConfig::default()))
        .build()
        .await?;
    let foreign = signup(&auth, "foreign@example.test").await;
    let before = db
        .tables(&["user", "account", "session", "verification"])
        .await?;
    let failed = call(
        &auth,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":"veto@example.test","type":"sign-in"})),
            "",
        ),
        500,
    )
    .await;
    assert_eq!(body(&failed)["code"], "FAILED_TO_CREATE_VERIFICATION");
    assert!(mailbox.0.lock().unwrap().is_empty());
    let events = hook.0.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    let attempted = events[0]["value"]
        .as_str()
        .unwrap()
        .strip_suffix(":0")
        .unwrap();
    let key = format!("verification:{}", events[0]["identifier"].as_str().unwrap());
    assert!(cache.get(&key).await?.is_none());
    assert_eq!(
        db.tables(&["user", "account", "session", "verification"])
            .await?,
        before
    );
    for _ in 0..2 {
        let denied = call(
            &auth,
            request(
                "/sign-in/email-otp",
                Some(json!({"email":"veto@example.test","otp":attempted})),
                "",
            ),
            400,
        )
        .await;
        assert_eq!(body(&denied)["code"], "INVALID_OTP");
        assert!(denied.headers.get_all("set-cookie").next().is_none());
        assert_eq!(
            db.tables(&["user", "account", "session", "verification"])
                .await?,
            before
        );
    }
    assert_eq!(hook.0.lock().unwrap().len(), 1);
    authenticated(&auth, &cookies(&foreign), "foreign@example.test").await;
    B::close(connection).await
}

// Passwordless creation must exercise the same enabled username policy as compat.
fn username_builder<B: Backend>(connection: &B::Connection) -> alibi::AuthBuilder<B::Schema> {
    let config = AuthConfig::new(SECRET).base_url(ORIGIN);
    alibi::AuthBuilder::new(config.clone())
        .store(B::store(Arc::new(config), connection))
        .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false))
        .plugin(fast_password().enable_username(true))
        .plugin(SessionManagementPlugin::new())
}

// Compat owner: email-otp/returning-owner-inputs.test.ts. Existing verified
// identities ignore signup-only username fields after consuming a real OTP.
async fn email_otp_returning_owner_ignores_creation_only_username_inputs<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let mailbox = Arc::new(Mailbox::default());
    let auth = username_builder::<B>(&connection)
        .plugin(plugin(&mailbox, EmailOtpConfig::default()))
        .build()
        .await?;
    let email = "otp-returning-input-owner@example.test";
    let owner = call(
        &auth,
        request(
            "/sign-up/email",
            Some(json!({
                "email":email,"name":"Established Owner","password":PASSWORD,
                "username":"established_owner","displayUsername":"Established Owner"
            })),
            "",
        ),
        200,
    )
    .await;
    let foreign = signup(&auth, "otp-returning-input-foreign@example.test").await;
    let _ = call(
        &auth,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":email,"type":"email-verification"})),
            "",
        ),
        200,
    )
    .await;
    let verification = mailbox.take();
    let _ = call(
        &auth,
        request(
            "/email-otp/verify-email",
            Some(json!({"email":email,"otp":verification.otp})),
            &cookies(&owner),
        ),
        200,
    )
    .await;
    let original_user =
        body(&call(&auth, request("/get-session", None, &cookies(&owner)), 200).await)["user"]
            .clone();
    assert_eq!(original_user["emailVerified"], true);
    let _ = call(
        &auth,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":email,"type":"sign-in"})),
            "",
        ),
        200,
    )
    .await;
    let proof = mailbox.take();
    let before = db
        .tables(&["user", "account", "session", "verification"])
        .await?;
    let accepted = call(
        &auth,
        request(
            "/sign-in/email-otp",
            Some(json!({
                "email":email,"otp":proof.otp,"username":5,"displayUsername":{"unexpected":true},
                "name":"Ignored New Name","image":"https://ignored.example.test/image.png"
            })),
            "",
        ),
        200,
    )
    .await;
    assert_eq!(body(&accepted)["user"], original_user);
    let current = body(
        &call(
            &auth,
            request("/get-session", None, &cookies(&accepted)),
            200,
        )
        .await,
    );
    assert_eq!(current["user"], original_user);
    assert_eq!(current["session"]["token"], body(&accepted)["token"]);
    let after = db
        .tables(&["user", "account", "session", "verification"])
        .await?;
    assert_eq!(after[0], before[0]);
    assert_eq!(after[1], before[1]);
    let prior_sessions: Vec<Value> = serde_json::from_str(&before[2])?;
    let sessions: Vec<Value> = serde_json::from_str(&after[2])?;
    assert_eq!(sessions.len(), prior_sessions.len() + 1);
    assert!(prior_sessions.iter().all(|row| sessions.contains(row)));
    assert_eq!(db.count("verification").await?, 0);
    assert!(mailbox.0.lock().unwrap().is_empty());
    let replay = call(
        &auth,
        request(
            "/sign-in/email-otp",
            Some(json!({"email":email,"otp":proof.otp})),
            "",
        ),
        400,
    )
    .await;
    assert_eq!(body(&replay)["code"], "INVALID_OTP");
    assert!(cookies(&replay).is_empty());
    assert_eq!(
        db.tables(&["user", "account", "session", "verification"])
            .await?,
        after
    );
    authenticated(&auth, &cookies(&owner), email).await;
    authenticated(
        &auth,
        &cookies(&foreign),
        "otp-returning-input-foreign@example.test",
    )
    .await;
    let credentials = call(
        &auth,
        request(
            "/sign-in/email",
            Some(json!({"email":email,"password":PASSWORD})),
            "",
        ),
        200,
    )
    .await;
    assert_eq!(body(&credentials)["user"]["id"], original_user["id"]);
    B::close(connection).await
}

// Compat owner: email-otp/new-owner-malformed-username.test.ts. A real proof is
// consumed before the username create hook attempts default normalization.
async fn email_otp_new_owner_malformed_username_consumes_proof_before_hook_failure<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let mailbox = Arc::new(Mailbox::default());
    let auth = username_builder::<B>(&connection)
        .plugin(plugin(&mailbox, EmailOtpConfig::default()))
        .build()
        .await?;
    let foreign = signup(&auth, "otp-malformed-foreign@example.test").await;
    let email = "otp-malformed-new-owner@example.test";
    let _ = call(
        &auth,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":email,"type":"sign-in"})),
            "",
        ),
        200,
    )
    .await;
    let proof = mailbox.take();
    assert_eq!(db.count("verification").await?, 1);
    let before = db.tables(&["user", "account", "session"]).await?;
    let rejected = call(
        &auth,
        request(
            "/sign-in/email-otp",
            Some(json!({"email":email,"otp":proof.otp,"username":5})),
            "",
        ),
        500,
    )
    .await;
    assert!(rejected.body.is_empty());
    assert!(rejected.headers.get_all("set-cookie").next().is_none());
    assert_eq!(db.tables(&["user", "account", "session"]).await?, before);
    assert_eq!(db.count("verification").await?, 0);
    let replay = call(
        &auth,
        request(
            "/sign-in/email-otp",
            Some(json!({"email":email,"otp":proof.otp,"username":"Recovered_Owner"})),
            "",
        ),
        400,
    )
    .await;
    assert_eq!(body(&replay)["code"], "INVALID_OTP");
    assert!(replay.headers.get_all("set-cookie").next().is_none());
    assert_eq!(db.tables(&["user", "account", "session"]).await?, before);
    assert_eq!(db.count("verification").await?, 0);
    authenticated(
        &auth,
        &cookies(&foreign),
        "otp-malformed-foreign@example.test",
    )
    .await;
    let _ = call(
        &auth,
        request(
            "/email-otp/send-verification-otp",
            Some(json!({"email":email,"type":"sign-in"})),
            "",
        ),
        200,
    )
    .await;
    let fresh = mailbox.take();
    let accepted = call(&auth, request("/sign-in/email-otp", Some(json!({"email":email,"otp":fresh.otp,"username":"Recovered_Owner","displayUsername":"Recovered Owner"})), ""), 200).await;
    let user = body(&accepted)["user"].clone();
    assert_eq!(user["email"], email);
    assert_eq!(user["emailVerified"], true);
    assert_eq!(user["username"], "recovered_owner");
    assert_eq!(user["displayUsername"], "Recovered Owner");
    assert_eq!(db.count("user").await?, 2);
    assert_eq!(db.count("account").await?, 1);
    assert_eq!(db.count("session").await?, 2);
    assert_eq!(db.count("verification").await?, 0);
    let current = body(
        &call(
            &auth,
            request("/get-session", None, &cookies(&accepted)),
            200,
        )
        .await,
    );
    assert_eq!(current["user"], user);
    assert_eq!(current["session"]["token"], body(&accepted)["token"]);
    let committed = db
        .tables(&["user", "account", "session", "verification"])
        .await?;
    let replay = call(
        &auth,
        request(
            "/sign-in/email-otp",
            Some(json!({"email":email,"otp":fresh.otp,"username":"Recovered_Owner"})),
            "",
        ),
        400,
    )
    .await;
    assert_eq!(body(&replay)["code"], "INVALID_OTP");
    assert!(replay.headers.get_all("set-cookie").next().is_none());
    assert_eq!(
        db.tables(&["user", "account", "session", "verification"])
            .await?,
        committed
    );
    assert!(mailbox.0.lock().unwrap().is_empty());
    authenticated(
        &auth,
        &cookies(&foreign),
        "otp-malformed-foreign@example.test",
    )
    .await;
    B::close(connection).await
}

async fn email_otp_raw_username_creation_preserves_hook_admission_and_scalar_storage<B: Backend>(
    db: Db,
) -> TestResult {
    use alibi::plugins::email_password::{UsernameConfig, UsernameNormalization};
    for (label, value, preserve, status, expected_username, expected_display) in [
        ("negative", json!(-1), false, 400, Value::Null, Value::Null),
        ("zero", json!(0), false, 200, json!("0"), Value::Null),
        ("false", json!(false), false, 200, json!("0"), Value::Null),
        ("preserve", json!(5), true, 200, json!("5"), json!("5")),
    ] {
        let db = db.fresh().await?;
        let (connection, _) = db.migrated::<B>(SECRET).await?;
        let mailbox = Arc::new(Mailbox::default());
        let config = AuthConfig::new(SECRET).base_url(ORIGIN);
        let auth = AuthBuilder::new(config.clone())
            .store(B::store(Arc::new(config), &connection))
            .rate_limit(alibi::middleware::RateLimitConfig::new().enabled(false))
            .plugin(
                fast_password()
                    .enable_username(true)
                    .username_config(UsernameConfig {
                        normalization: if preserve {
                            UsernameNormalization::Preserve
                        } else {
                            UsernameNormalization::Lowercase
                        },
                        ..Default::default()
                    }),
            )
            .plugin(SessionManagementPlugin::new())
            .plugin(plugin(&mailbox, EmailOtpConfig::default()))
            .build()
            .await?;
        let foreign = signup(&auth, "raw-otp-foreign@example.test").await;
        let before = db.tables(&["user", "account", "session"]).await?;
        let email = format!("raw-{label}@example.test");
        let _ = call(
            &auth,
            request(
                "/email-otp/send-verification-otp",
                Some(json!({"email":email,"type":"sign-in"})),
                "",
            ),
            200,
        )
        .await;
        let proof = mailbox.take();
        let response = call(
            &auth,
            request(
                "/sign-in/email-otp",
                Some(json!({"email":email,"otp":proof.otp,"username":value})),
                "",
            ),
            status,
        )
        .await;
        assert_eq!(db.count("verification").await?, 0);
        if status == 400 {
            assert_eq!(body(&response)["code"], "INVALID_USERNAME");
            assert!(response.headers.get_all("set-cookie").next().is_none());
            assert_eq!(db.tables(&["user", "account", "session"]).await?, before);
        } else {
            let user = body(&response)["user"].clone();
            assert_eq!(user["username"], expected_username);
            assert_eq!(user["displayUsername"], expected_display);
            assert_eq!(user["emailVerified"], true);
            let current = body(
                &call(
                    &auth,
                    request("/get-session", None, &cookies(&response)),
                    200,
                )
                .await,
            );
            assert_eq!(current["user"], user);
            assert_eq!(current["session"]["token"], body(&response)["token"]);
            assert_eq!(db.count("user").await?, 2);
            assert_eq!(db.count("account").await?, 1);
            assert_eq!(db.count("session").await?, 2);
        }
        let stable = db.tables(&["user", "account", "session"]).await?;
        let replay = call(
            &auth,
            request(
                "/sign-in/email-otp",
                Some(json!({"email":email,"otp":proof.otp,"username":"recovery"})),
                "",
            ),
            400,
        )
        .await;
        assert_eq!(body(&replay)["code"], "INVALID_OTP");
        assert_eq!(db.tables(&["user", "account", "session"]).await?, stable);
        authenticated(&auth, &cookies(&foreign), "raw-otp-foreign@example.test").await;
        B::close(connection).await?;
    }
    Ok(())
}

async fn server_email_otp_sending_preserves_scope_and_delivery_admission<B: Backend>(
    db: Db,
) -> TestResult {
    use alibi::endpoint::{EndpointOptions, ServerEndpoint};
    use alibi::plugins::email_otp::EmailOtpType;
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let mailbox = Arc::new(Mailbox::default());
    let auth = Box::pin(
        fast_builder::<B>(&connection)
            .plugin(plugin(&mailbox, EmailOtpConfig::default()))
            .build(),
    )
    .await?;
    let owner = Box::pin(signup(&auth, "server-otp-owner@example.test")).await;
    let identities = db.tables(&["user", "account", "session"]).await?;
    let before = db.table("verification").await?;
    let endpoint = |input: &Value| {
        ServerEndpoint::<Value>::new("email-otp", "sendVerificationOTP").with_body(input)
    };
    for (input, expected) in [
        (
            json!({"email":42,"type":"sign-in"}),
            json!({"code":"VALIDATION_ERROR","message":"[body.email] Invalid input: expected string, received number"}),
        ),
        (
            json!({"email":"not-an-email","type":"sign-in"}),
            json!({"code":"INVALID_EMAIL","message":"Invalid email"}),
        ),
        (
            json!({"email":"server-otp-owner@example.test","type":"change-email"}),
            json!({"message":"Invalid OTP type"}),
        ),
    ] {
        let error = Box::pin(auth.dispatch_endpoint(endpoint(&input)?, EndpointOptions::default()))
            .await
            .unwrap_err();
        assert_eq!(error.error.status_code(), 400);
        assert_eq!(body(&error.error.to_auth_response()), expected);
        assert_eq!(db.table("verification").await?, before);
        assert!(mailbox.0.lock().unwrap().is_empty());
    }
    let mut incoming = request("/actual-incoming-message", None, "");
    let _ = incoming.headers.remove("cookie");
    incoming.headers.extend([
        ("origin".into(), "https://untrusted.example.test".into()),
        ("sec-fetch-site".into(), "cross-site".into()),
        ("sec-fetch-mode".into(), "navigate".into()),
    ]);
    let denied = Box::pin(auth.dispatch_endpoint(
        endpoint(&json!({"email":"server-otp-owner@example.test","type":"sign-in"}))?,
        EndpointOptions {
            request: Some(incoming),
            ..Default::default()
        },
    ))
    .await
    .unwrap_err();
    assert_eq!(denied.error.status_code(), 403);
    assert_eq!(
        denied.error.error_payload().1.as_deref(),
        Some("CROSS_SITE_NAVIGATION_LOGIN_BLOCKED")
    );
    assert_eq!(db.table("verification").await?, before);
    assert!(mailbox.0.lock().unwrap().is_empty());
    for kind in [
        EmailOtpType::EmailVerification,
        EmailOtpType::ForgetPassword,
    ] {
        let response = Box::pin(auth.dispatch_endpoint(endpoint(&json!({"email":"SERVER-OTP-OWNER@EXAMPLE.TEST","type":kind.as_str(),"ignored":true}))?,EndpointOptions::default())).await?;
        assert_eq!(response.decode()?, json!({"success":true}));
        assert!(response.headers().get_all("set-cookie").next().is_none());
        let sent = mailbox.take();
        assert_eq!(sent.email, "server-otp-owner@example.test");
        assert_eq!(sent.otp_type, kind);
        assert_eq!(sent.otp.len(), 6);
        assert_eq!(
            Box::pin(auth.dispatch_endpoint(
                alibi::plugins::email_otp::EmailOtpPlugin::get_verification_otp_endpoint(
                    sent.email, kind
                ),
                EndpointOptions::default()
            ))
            .await?
            .decode()?
            .otp,
            Some(sent.otp)
        );
    }
    for kind in [
        EmailOtpType::EmailVerification,
        EmailOtpType::ForgetPassword,
    ] {
        let output = Box::pin(auth.dispatch_endpoint(
            endpoint(&json!({"email":"server-otp-absent@example.test","type":kind.as_str()}))?,
            EndpointOptions::default(),
        ))
        .await?;
        assert_eq!(output.decode()?, json!({"success":true}));
        assert!(
            auth.store()
                .get_verification_by_identifier(&format!(
                    "{}-otp-server-otp-absent@example.test",
                    kind.as_str()
                ))
                .await?
                .is_none()
        );
        assert!(mailbox.0.lock().unwrap().is_empty());
    }
    let guest = "server-otp-guest@example.test";
    let output = Box::pin(
        auth.dispatch_endpoint(
            EmailOtpPlugin::send_verification_otp_endpoint(
                guest.to_uppercase(),
                EmailOtpType::SignIn,
            ),
            EndpointOptions {
                headers: Some(
                    [
                        ("origin".into(), "https://untrusted.example.test".into()),
                        ("sec-fetch-site".into(), "cross-site".into()),
                        ("sec-fetch-mode".into(), "navigate".into()),
                    ]
                    .into_iter()
                    .collect(),
                ),
                ..Default::default()
            },
        ),
    )
    .await?;
    assert!(output.decode()?.success);
    let sent = mailbox.take();
    assert_eq!(sent.email, guest);
    assert_eq!(sent.otp_type, EmailOtpType::SignIn);
    assert!(sent.otp.bytes().all(|byte| byte.is_ascii_digit()));
    assert_eq!(
        db.tables(&["user", "account", "session"]).await?,
        identities
    );
    let signed_in = Box::pin(call(
        &auth,
        request(
            "/sign-in/email-otp",
            Some(json!({"email":guest,"otp":sent.otp})),
            "",
        ),
        200,
    ))
    .await;
    Box::pin(authenticated(&auth, &cookies(&signed_in), guest)).await;
    assert!(
        auth.store()
            .get_verification_by_identifier(&format!("sign-in-otp-{guest}"))
            .await?
            .is_none()
    );
    Box::pin(authenticated(
        &auth,
        &cookies(&owner),
        "server-otp-owner@example.test",
    ))
    .await;
    let missing = Box::pin(
        fast_builder::<B>(&connection)
            .plugin(EmailOtpPlugin::new(EmailOtpConfig::default()))
            .build(),
    )
    .await?;
    let proofs = db.table("verification").await?;
    let error = Box::pin(missing.dispatch_endpoint(
        endpoint(&json!({"email":"not-an-email","type":"sign-in"}))?,
        EndpointOptions::default(),
    ))
    .await
    .unwrap_err();
    assert_eq!(error.error.status_code(), 400);
    assert_eq!(
        body(&error.error.to_auth_response()),
        json!({"message":"send email verification is not implemented"})
    );
    assert_eq!(db.table("verification").await?, proofs);
    Ok(())
}

async fn server_email_otp_reset_request_aliases_preserve_delivery_and_hidden_mailboxes<
    B: Backend,
>(
    parent: Db,
) -> TestResult {
    use alibi::endpoint::{EndpointOptions, ServerEndpoint};
    use alibi::plugins::email_otp::EmailOtpType;
    for operation in ["requestPasswordResetEmailOTP", "forgetPasswordEmailOTP"] {
        let db = parent.fresh().await?;
        let (connection, _) = db.migrated::<B>(SECRET).await?;
        let mailbox = Arc::new(Mailbox::default());
        let auth = Box::pin(
            fast_builder::<B>(&connection)
                .plugin(plugin(&mailbox, EmailOtpConfig::default()))
                .build(),
        )
        .await?;
        let email = "server-otp-reset-owner@example.test";
        let owner = Box::pin(signup(&auth, email)).await;
        let identities = db.tables(&["user", "account", "session"]).await?;
        let endpoint =
            |body: &Value| ServerEndpoint::<Value>::new("email-otp", operation).with_body(body);
        let invalid = Box::pin(
            auth.dispatch_endpoint(endpoint(&json!({"email":42}))?, EndpointOptions::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(invalid.error.status_code(), 400);
        assert_eq!(
            invalid.error.error_payload().1.as_deref(),
            Some("VALIDATION_ERROR")
        );
        assert_eq!(db.count("verification").await?, 0);
        assert!(mailbox.0.lock().unwrap().is_empty());
        for email in ["not-an-email", "server-otp-reset-absent@example.test"] {
            let hidden = Box::pin(auth.dispatch_endpoint(
                endpoint(&json!({"email":email}))?,
                EndpointOptions::default(),
            ))
            .await;
            if email == "not-an-email" {
                let error = hidden.unwrap_err();
                assert_eq!(error.error.status_code(), 400);
                assert_eq!(
                    error.error.error_payload().1.as_deref(),
                    Some("INVALID_EMAIL")
                );
            } else {
                assert_eq!(hidden?.decode()?, json!({"success":true}));
            }
            assert_eq!(db.count("verification").await?, 0);
            assert!(mailbox.0.lock().unwrap().is_empty());
        }
        let sent = Box::pin(
            auth.dispatch_endpoint(
                (if operation == "forgetPasswordEmailOTP" {
                    EmailOtpPlugin::forget_password_email_otp_endpoint(email.to_uppercase())
                } else {
                    EmailOtpPlugin::request_password_reset_email_otp_endpoint(email.to_uppercase())
                })
                .with_body(&json!({"email":email.to_uppercase(),"ignored":true}))?,
                EndpointOptions::default(),
            ),
        )
        .await?;
        assert!(sent.decode()?.success);
        assert!(sent.headers().get_all("set-cookie").next().is_none());
        let delivery = mailbox.take();
        assert_eq!(delivery.email, email);
        assert_eq!(delivery.otp_type, EmailOtpType::ForgetPassword);
        assert!(delivery.otp.bytes().all(|byte| byte.is_ascii_digit()));
        let key = format!("forget-password-otp-{email}");
        use alibi::AuthVerification;
        assert_eq!(
            auth.store()
                .get_verification_by_identifier(&key)
                .await?
                .unwrap()
                .value(),
            format!("{}:0", delivery.otp)
        );
        assert_eq!(
            db.tables(&["user", "account", "session"]).await?,
            identities
        );
        let _=Box::pin(call(&auth,request("/email-otp/reset-password",Some(json!({"email":email,"otp":delivery.otp,"password":"changed-reset-password123"})),""),200)).await;
        assert_eq!(db.count("verification").await?, 0);
        let rejected = Box::pin(call(
            &auth,
            request(
                "/sign-in/email",
                Some(json!({"email":email,"password":PASSWORD})),
                "",
            ),
            401,
        ))
        .await;
        assert_eq!(body(&rejected)["code"], "INVALID_EMAIL_OR_PASSWORD");
        let accepted = Box::pin(call(
            &auth,
            request(
                "/sign-in/email",
                Some(json!({"email":email,"password":"changed-reset-password123"})),
                "",
            ),
            200,
        ))
        .await;
        assert_eq!(body(&accepted)["user"]["id"], body(&owner)["user"]["id"]);
        let missing = Box::pin(
            fast_builder::<B>(&connection)
                .plugin(EmailOtpPlugin::new(EmailOtpConfig::default()))
                .build(),
        )
        .await?;
        let identities = db.tables(&["user", "account", "session"]).await?;
        let failed = Box::pin(missing.dispatch_endpoint(
            endpoint(&json!({"email":email}))?,
            EndpointOptions::default(),
        ))
        .await
        .unwrap_err();
        assert_eq!(failed.error.status_code(), 500);
        assert!(matches!(failed.error, AuthError::CallbackFailure(_)));
        let proof = missing
            .store()
            .get_verification_by_identifier(&key)
            .await?
            .unwrap();
        assert!(proof.value().ends_with(":0"));
        assert_eq!(
            db.tables(&["user", "account", "session"]).await?,
            identities
        );
        B::close(connection).await?;
    }
    Ok(())
}

async fn server_email_otp_change_lifecycle_preserves_proof_and_caller_authority<B: Backend>(
    parent: Db,
) -> TestResult {
    use alibi::endpoint::{EndpointOptions, ServerEndpoint};
    use alibi::plugins::email_otp::EmailOtpType;
    for current in [false, true] {
        let db = parent.fresh().await?;
        let (connection, _) = db.migrated::<B>(SECRET).await?;
        let mailbox = Arc::new(Mailbox::default());
        let auth = Box::pin(
            fast_builder::<B>(&connection)
                .plugin(plugin(
                    &mailbox,
                    EmailOtpConfig {
                        change_email_enabled: true,
                        verify_current_email: current,
                        ..Default::default()
                    },
                ))
                .build(),
        )
        .await?;
        let email = "server-change-owner@example.test";
        let new_email = "server-change-new@example.test";
        let other_email = "server-change-other@example.test";
        let owner = Box::pin(signup(&auth, email)).await;
        let owner_id = body(&owner)["user"]["id"].as_str().unwrap().to_owned();
        let foreign = Box::pin(signup(&auth, other_email)).await;
        let cookie = cookies(&owner);
        let credentials = || EndpointOptions {
            headers: Some([("cookie".into(), cookie.clone())].into_iter().collect()),
            ..Default::default()
        };
        let endpoint = |body: &Value| {
            ServerEndpoint::<Value>::new("email-otp", "requestEmailChangeEmailOTP").with_body(body)
        };
        let old_otp = Box::pin(auth.dispatch_endpoint(
            EmailOtpPlugin::create_verification_otp_endpoint(
                email,
                EmailOtpType::EmailVerification,
            ),
            EndpointOptions::default(),
        ))
        .await?
        .decode()?;
        let old_key = format!("email-verification-otp-{email}");
        let identities = db.tables(&["user", "account", "session"]).await?;
        let before = db.table("verification").await?;
        let unauthenticated = Box::pin(auth.dispatch_endpoint(
            endpoint(&json!({"newEmail":new_email}))?,
            EndpointOptions::default(),
        ))
        .await
        .unwrap_err();
        assert_eq!(unauthenticated.error.status_code(), 401);
        assert_eq!(
            unauthenticated.error.error_payload().1.as_deref(),
            Some("UNAUTHORIZED")
        );
        for (input, message) in [
            (json!({"newEmail":"not-an-email"}), "Invalid email"),
            (
                json!({"newEmail":email.to_uppercase()}),
                "Email is the same",
            ),
        ] {
            let error = Box::pin(
                auth.dispatch_endpoint(
                    EmailOtpPlugin::request_email_change_email_otp_endpoint(
                        &serde_json::from_value(input.clone())?,
                    )?
                    .with_body(&input)?,
                    credentials(),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.error.status_code(), 400);
            assert_eq!(error.error.error_payload().2, message);
            assert_eq!(db.table("verification").await?, before);
        }
        if current {
            let required = Box::pin(
                auth.dispatch_endpoint(endpoint(&json!({"newEmail":new_email}))?, credentials()),
            )
            .await
            .unwrap_err();
            assert_eq!(
                required.error.error_payload().2,
                "OTP is required to verify current email"
            );
            assert_eq!(db.table("verification").await?, before);
            let wrong = Box::pin(auth.dispatch_endpoint(
                endpoint(&json!({"newEmail":new_email,"otp":"wrong"}))?,
                credentials(),
            ))
            .await
            .unwrap_err();
            assert_eq!(
                wrong.error.error_payload().1.as_deref(),
                Some("INVALID_OTP")
            );
        }
        let mut input = json!({"newEmail":new_email.to_uppercase(),"ignored":true});
        if current {
            input["otp"] = json!(old_otp);
        }
        let issued = Box::pin(
            auth.dispatch_endpoint(
                EmailOtpPlugin::request_email_change_email_otp_endpoint(&serde_json::from_value(
                    input.clone(),
                )?)?
                .with_body(&input)?,
                credentials(),
            ),
        )
        .await?;
        assert!(issued.decode()?.success);
        assert!(issued.headers().get_all("set-cookie").next().is_none());
        let delivery = mailbox.take();
        assert_eq!(delivery.email, new_email);
        assert_eq!(delivery.otp_type, EmailOtpType::ChangeEmail);
        let target_key = format!("change-email-otp-{owner_id}:{new_email}");
        use alibi::AuthVerification;
        assert_eq!(
            auth.store()
                .get_verification_by_identifier(&target_key)
                .await?
                .unwrap()
                .value(),
            format!("{}:0", delivery.otp)
        );
        assert_eq!(
            auth.store()
                .get_verification_by_identifier(&old_key)
                .await?
                .is_none(),
            current
        );
        assert_eq!(
            db.tables(&["user", "account", "session"]).await?,
            identities
        );
        let mut hidden_input = json!({"newEmail":other_email});
        if current {
            let proof = Box::pin(auth.dispatch_endpoint(
                EmailOtpPlugin::create_verification_otp_endpoint(
                    email,
                    EmailOtpType::EmailVerification,
                ),
                EndpointOptions::default(),
            ))
            .await?
            .decode()?;
            hidden_input["otp"] = json!(proof);
        }
        let hidden =
            Box::pin(auth.dispatch_endpoint(endpoint(&hidden_input)?, credentials())).await?;
        assert_eq!(hidden.decode()?, json!({"success":true}));
        assert!(mailbox.0.lock().unwrap().is_empty());
        assert!(
            auth.store()
                .get_verification_by_identifier(&format!(
                    "change-email-otp-{owner_id}:{other_email}"
                ))
                .await?
                .is_none()
        );
        assert_eq!(
            db.tables(&["user", "account", "session"]).await?,
            identities
        );
        let disabled = Box::pin(
            fast_builder::<B>(&connection)
                .plugin(EmailOtpPlugin::new(EmailOtpConfig::default()))
                .build(),
        )
        .await?;
        let proofs = db.table("verification").await?;
        let error = Box::pin(
            disabled.dispatch_endpoint(endpoint(&json!({"newEmail":new_email}))?, credentials()),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.error.error_payload().2,
            "Change email with OTP is disabled"
        );
        assert_eq!(db.table("verification").await?, proofs);
        let completion = |input: &Value| {
            ServerEndpoint::<Value>::new("email-otp", "changeEmailEmailOTP").with_body(input)
        };
        let retained = db.table("verification").await?;
        let invalid = Box::pin(auth.dispatch_endpoint(
            completion(&json!({"newEmail":new_email,"otp":42}))?,
            credentials(),
        ))
        .await
        .unwrap_err();
        assert_eq!(invalid.error.status_code(), 400);
        assert_eq!(
            invalid.error.error_payload().1.as_deref(),
            Some("VALIDATION_ERROR")
        );
        assert_eq!(db.table("verification").await?, retained);
        let unauthenticated = Box::pin(auth.dispatch_endpoint(
            completion(&json!({"newEmail":new_email,"otp":delivery.otp}))?,
            EndpointOptions::default(),
        ))
        .await
        .unwrap_err();
        assert_eq!(unauthenticated.error.status_code(), 401);
        assert_eq!(db.table("verification").await?, retained);
        let foreign_attempt = Box::pin(auth.dispatch_endpoint(
            completion(&json!({"newEmail":new_email,"otp":delivery.otp}))?,
            EndpointOptions {
                headers: Some([("cookie".into(), cookies(&foreign))].into_iter().collect()),
                ..Default::default()
            },
        ))
        .await
        .unwrap_err();
        assert_eq!(
            foreign_attempt.error.error_payload().1.as_deref(),
            Some("INVALID_OTP")
        );
        assert_eq!(db.table("verification").await?, retained);
        let wrong = Box::pin(auth.dispatch_endpoint(
            completion(&json!({"newEmail":new_email,"otp":"wrong"}))?,
            credentials(),
        ))
        .await
        .unwrap_err();
        assert_eq!(
            wrong.error.error_payload().1.as_deref(),
            Some("INVALID_OTP")
        );
        let response = if current {
            let changed = Box::pin(auth.dispatch_endpoint(
                completion(&json!({"newEmail":new_email.to_uppercase(),"otp":delivery.otp,"userId":body(&foreign)["user"]["id"]}))?,
                credentials(),
            )).await?;
            assert_eq!(changed.decode()?, json!({"success":true}));
            changed.into_response()?
        } else {
            let changed = Box::pin(auth.dispatch_endpoint(
                EmailOtpPlugin::change_email_email_otp_endpoint(
                    &alibi::plugins::email_otp::EmailOtpChangeInput {
                        new_email: new_email.to_uppercase(),
                        otp: delivery.otp.clone(),
                    },
                )?,
                credentials(),
            ))
            .await?;
            assert!(changed.decode()?.success);
            changed.into_response()?
        };
        assert!(response.headers.get_all("set-cookie").next().is_some());
        Box::pin(authenticated(&auth, &cookies(&response), new_email)).await;
        let completed = db
            .tables(&["user", "account", "session", "verification"])
            .await?;
        let replay = Box::pin(auth.dispatch_endpoint(
            completion(&json!({"newEmail":new_email,"otp":delivery.otp}))?,
            credentials(),
        ))
        .await
        .unwrap_err();
        assert_eq!(replay.error.status_code(), 400);
        assert_eq!(replay.error.error_payload().2, "Email is the same");
        assert_eq!(
            db.tables(&["user", "account", "session", "verification"])
                .await?,
            completed
        );
        assert!(
            auth.store()
                .get_verification_by_identifier(&target_key)
                .await?
                .is_none()
        );
        Box::pin(authenticated(&auth, &cookie, new_email)).await;
        Box::pin(authenticated(&auth, &cookies(&foreign), other_email)).await;
        B::close(connection).await?;
    }
    Ok(())
}

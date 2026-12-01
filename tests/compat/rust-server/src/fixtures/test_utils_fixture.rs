mod adapter_bundled_memory;
mod adapter_case_insensitive;
mod adapter_generated_rows;
mod adapter_suite;
mod adapter_transactions;

use crate::{TestSchema, backend};
use alibi::config::{CookieAttributes, CookieOverride, DatabaseIdStrategy, SameSite};
use alibi::plugins::test_utils::adapter::{CleanupResult, RowsByModel, cleanup_rows};
use alibi::plugins::{
    OrganizationPlugin, SessionManagementPlugin, TestAuthOptions, TestCookie, TestHelpers,
    TestUtilsPlugin,
};
use alibi::seaorm::sea_orm::Database;
use alibi::store::{SchemaMigrator, StatelessSchema};
use alibi::{
    Alibi, AuthBuilder, AuthConfig, AuthError, AuthRequest, AuthResult, AuthSession, AuthUser,
    CreateUser, CreateVerification, HttpMethod,
};
use axum::{Json, Router, routing::get};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

pub(crate) fn router(config: AuthConfig) -> Router<Arc<Alibi<TestSchema>>> {
    let defaults_config = config.clone();
    Router::new()
        .route("/api/auth/__test/test-utils", get(move || probe(config)))
        .route("/api/auth/__test/test-utils/cleanup", get(cleanup_probe))
        .route("/api/auth/__test/adapter-suite", get(adapter_suite::probe))
        .route(
            "/api/auth/__test/adapter-bundled-memory",
            get(adapter_bundled_memory::probe),
        )
        .route("/api/auth/__test/adapter-transactions", get(adapter_transactions::probe))
        .route(
            "/api/auth/__test/adapter-case-insensitive",
            get(adapter_case_insensitive::probe),
        )
        .route("/api/auth/__test/adapter-generated-rows", get(adapter_generated_rows::probe))
        .route(
            "/api/auth/__test/test-utils/defaults",
            get(move || defaults(defaults_config)),
        )
}

async fn cleanup_probe() -> Json<Value> {
    let tracked = RowsByModel::from([
        ("user".into(), vec!["deleted", "error", "later"]),
        ("10".into(), vec!["ten"]),
        ("4294967295".into(), vec!["ordinary"]),
        ("organization".into(), vec!["other"]),
        ("02".into(), vec!["zero-padded"]),
        ("2".into(), vec!["two"]),
        ("4294967294".into(), vec!["largest-index"]),
        ("empty".into(), vec![]),
    ]);
    let mut attempts = Vec::new();
    let mut failed_once = false;
    let mut deferred_once = false;
    let mut remove = |model: &str, row: &&str| {
        attempts.push([model.to_owned(), (*row).to_owned()]);
        let result = match *row {
            "error" if !failed_once => {
                failed_once = true;
                Err("temporary cleanup error")
            }
            "later" if !deferred_once => {
                deferred_once = true;
                Ok(CleanupResult::Retry)
            }
            _ => Ok(CleanupResult::Complete),
        };
        std::future::ready(result)
    };
    let first = cleanup_rows(tracked, &mut remove).await;
    let second = cleanup_rows(first.clone(), &mut remove).await;
    let third = cleanup_rows(second.clone(), &mut remove).await;
    Json(json!({ "first": first, "second": second, "third": third, "attempts": attempts }))
}

async fn probe(mut config: AuthConfig) -> AuthResult<Json<Value>> {
    let default_id_lengths = factory_id_lengths(&config).await?;
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let generated = Arc::clone(&calls);
    config.advanced.database.generate_id = Some(DatabaseIdStrategy::Custom(Arc::new(
        move |model: &str, _| {
            let mut generated = generated
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            generated.push(model.to_owned());
            Ok(Some(format!("fixture-{model}-{}", generated.len())))
        },
    )));
    config.advanced.cookies.insert(
        "session_token".into(),
        CookieOverride {
            name: Some("test-utils-token".into()),
            attributes: CookieAttributes {
                same_site: Some(SameSite::Strict),
                ..Default::default()
            },
        },
    );
    let database = Database::connect("sqlite::memory:")
        .await
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let store = backend::store::<TestSchema>(config.clone(), database);
    store.migrate().await?;
    let auth = AuthBuilder::<TestSchema>::new(config)
        .store(store)
        .plugin(SessionManagementPlugin::new())
        .plugin(OrganizationPlugin::new())
        .plugin(TestUtilsPlugin::new().capture_otp(true))
        .build()
        .await?;
    let context = auth.context();
    let helpers = TestHelpers::from_context(context)
        .ok_or_else(|| AuthError::internal("Missing installed test helpers"))?;
    let draft = helpers.create_user(CreateUser {
        id: Some("fixture-user".into()),
        email: Some("helpers@example.test".into()),
        ..Default::default()
    })?;
    let factory_calls = calls
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let draft_persisted = context
        .database
        .get_user_by_id("fixture-user")
        .await?
        .is_some();
    let draft_value = json!({
        "id": draft.id, "name": draft.name, "email": draft.email, "verified": draft.email_verified,
    });
    let user = helpers.save_user(draft).await?;
    let user_id = user.id().to_string();
    let options = || TestAuthOptions {
        user_id: user_id.clone(),
        ..Default::default()
    };
    let login = helpers.login(options()).await?;
    let header = login
        .headers
        .get("cookie")
        .ok_or_else(|| AuthError::internal("Missing login cookie header"))?;
    let mut request = AuthRequest::new(HttpMethod::Get, "/api/auth/get-session");
    _ = request
        .headers
        .insert("cookie".to_owned(), header.to_owned());
    let response = auth.handle_request(request).await?;
    let session: Value = serde_json::from_slice(&response.body)?;
    let separate = helpers.get_auth_headers(options()).await?;
    let browser_cookies = helpers
        .get_cookies(options(), Some("browser.example"))
        .await?;
    let org = helpers
        .save_organization(helpers.create_organization(Some("Fixture Team"), None)?)
        .await?;
    let member = helpers.add_member(&org.id, &user_id, None).await?;
    let member_persisted = context.database.get_member_by_id(&member.id).await?.is_some();
    _ = context
        .database
        .create_verification(CreateVerification {
            identifier: "sign-in-otp-helpers@example.test".into(),
            value: "123456:0".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
        })
        .await?;
    let otp = helpers.get_otp("helpers@example.test");
    helpers.clear_otps();
    let cleared = helpers.get_otp("helpers@example.test").is_none();
    helpers.delete_organization(&org.id).await?;
    let member_deleted = context.database.get_member_by_id(&member.id).await?.is_none();
    helpers.delete_user(&user_id).await?;
    let login_cookie = &login.cookies[0];
    Ok(Json(json!({
        "factoryCalls": factory_calls,
        "defaultIdLengths": default_id_lengths,
        "draftPersisted": draft_persisted,
        "draft": draft_value,
        "login": {
            "userMatches": login.user.id() == user.id(),
            "ownerMatches": login.session.user_id() == user.id(),
            "tokenMatches": login.session.token() == login.token,
            "cookieMatches": login.headers.get("cookie").is_some_and(|header| *header == format!("{}={}", login_cookie.name, login_cookie.value)),
            "accepted": response.status == 200 && session["user"]["id"] == user_id,
            "independent": separate.get("cookie") != login.headers.get("cookie"),
        },
        "cookies": [cookie(login_cookie), cookie(&browser_cookies[0])],
        "organization": {
            "name": org.name,
            "validSlug": org.slug.strip_prefix("fixture-team-").is_some_and(|suffix| suffix.len() == 4 && suffix.bytes().all(|char| char.is_ascii_digit() || char.is_ascii_lowercase())),
            "memberRole": member.role,
            "generatedMemberId": member.id.starts_with("fixture-member-") && calls.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter().filter(|model| model.as_str() == "member").count() == 1,
            "ownerMatches": member.user_id == user_id && member.organization_id == org.id,
            "memberPersisted": member_persisted,
            "memberDeleted": member_deleted,
            "deleted": context.database.get_organization_by_id(&org.id).await?.is_none(),
        },
        "otp": otp,
        "cleared": cleared,
        "userDeleted": context.database.get_user_by_id(&user_id).await?.is_none(),
    })))
}

async fn factory_id_lengths(config: &AuthConfig) -> AuthResult<Vec<[Option<usize>; 3]>> {
    let mut lengths = Vec::new();
    let without_generated_id =
        DatabaseIdStrategy::Custom(Arc::new(|_model: &str, _size: Option<usize>| Ok(None)));
    for generate_id in [
        None,
        Some(DatabaseIdStrategy::Serial),
        Some(without_generated_id),
    ] {
        let mut config = config.clone();
        config.advanced.database.generate_id = generate_id;
        let serial = config.advanced.database.serial_ids();
        let auth = AuthBuilder::<StatelessSchema>::in_memory(config)
            .plugin(OrganizationPlugin::new())
            .plugin(TestUtilsPlugin::new())
            .build()
            .await?;
        let helpers = TestHelpers::from_context(auth.context())
            .ok_or_else(|| AuthError::internal("Missing installed test helpers"))?;
        let user = helpers.create_user(CreateUser::default())?;
        let organization = helpers.create_organization(None, None)?;
        let user_length = user.id.as_ref().map(String::len);
        let organization_length = organization.id.as_ref().map(String::len);
        let member_length = if serial {
            None
        } else {
            let user = helpers.save_user(user).await?;
            let organization = helpers.save_organization(organization).await?;
            let member = helpers
                .add_member(&organization.id, user.id().as_ref(), None)
                .await?;
            Some(member.id.len())
        };
        lengths.push([user_length, organization_length, member_length]);
    }
    Ok(lengths)
}

fn cookie(cookie: &TestCookie) -> Value {
    json!({
        "name": cookie.name,
        "domain": cookie.domain,
        "path": cookie.path,
        "sameSite": cookie.same_site,
        "httpOnly": cookie.http_only,
        "secure": cookie.secure,
        "hasExpiry": cookie.expires.is_some_and(f64::is_finite),
    })
}

async fn defaults(mut config: AuthConfig) -> AuthResult<Json<Value>> {
    config.base_url = "https://[::1]:9443".into();
    config.advanced.cookies.insert(
        "session_token".into(),
        CookieOverride {
            attributes: CookieAttributes {
                same_site: Some(SameSite::None),
                http_only: Some(false),
                path: Some(String::new()),
                max_age: Some(f64::NAN),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let plain = AuthBuilder::<StatelessSchema>::in_memory(config.clone())
        .plugin(TestUtilsPlugin::new())
        .build()
        .await?;
    let plain_helpers = TestHelpers::from_context(plain.context())
        .ok_or_else(|| AuthError::internal("Missing installed test helpers"))?;
    let auth = AuthBuilder::<StatelessSchema>::in_memory(config)
        .plugin(OrganizationPlugin::new())
        .plugin(TestUtilsPlugin::new().capture_otp(true))
        .build()
        .await?;
    let context = auth.context();
    let helpers = TestHelpers::from_context(context)
        .ok_or_else(|| AuthError::internal("Missing installed test helpers"))?;
    let organization = helpers.create_organization(Some(""), None)?;
    let user = helpers
        .save_user(helpers.create_user(CreateUser::default())?)
        .await?;
    let cookies = helpers
        .get_cookies(
            TestAuthOptions {
                user_id: user.id().to_string(),
                ..Default::default()
            },
            Some(""),
        )
        .await?;
    let cookie = cookies
        .first()
        .ok_or_else(|| AuthError::internal("Missing test cookie"))?;
    for (identifier, value) in [
        ("email-verification-otp-email", "123456:0"),
        ("sign-in-otp-sign-in", "234567:3"),
        ("forget-password-otp-password", "345678"),
        ("phone-verification-otp-phone", "456789:1"),
        ("other", "567890"),
        ("sign-in-otp-empty", ":0"),
    ] {
        _ = context
            .database
            .create_verification(CreateVerification {
                identifier: identifier.into(),
                value: value.into(),
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
            })
            .await?;
    }
    _ = plain
        .context()
        .database
        .create_verification(CreateVerification {
            identifier: "sign-in-otp-sign-in".into(),
            value: "000000:0".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
        })
        .await?;
    let otp =
        ["email", "sign-in", "password", "phone", "other", "empty"].map(|key| helpers.get_otp(key));
    Ok(Json(json!({
        "hasOrganizationHelpers": plain_helpers.create_organization(None, None).is_ok(),
        "capturesByDefault": plain_helpers.get_otp("sign-in").is_some(),
        "organization": {
            "name": organization.name,
            "defaultSlug": organization.slug.strip_prefix("test-organization-").is_some_and(|suffix| {
                suffix.len() == 4 && suffix.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            }),
        },
        "cookie": {
            "name": cookie.name,
            "domain": cookie.domain,
            "path": cookie.path,
            "sameSite": cookie.same_site,
            "httpOnly": cookie.http_only,
            "secure": cookie.secure,
            "hasExpiry": cookie.expires.is_some(),
        },
        "otp": otp,
    })))
}

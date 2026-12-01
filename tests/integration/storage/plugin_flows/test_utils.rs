use super::*;
use alibi::plugins::{OrganizationPlugin, TestAuthOptions, TestHelpers, TestUtilsPlugin};
use alibi::utils::cookie_utils::verify_cookie_value;
use alibi::{AuthSession, AuthUser, CreateUser};

backend_tests!(test_utils_creates_browser_sessions_and_captures_verifications);
postgres_tests!(test_utils_creates_browser_sessions_and_captures_verifications);

async fn test_utils_creates_browser_sessions_and_captures_verifications<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let auth = super::auth_probe::fast_builder::<B>(&connection)
        .plugin(OrganizationPlugin::new())
        .plugin(TestUtilsPlugin::new().capture_otp(true))
        .build()
        .await?;
    let helpers = TestHelpers::from_context(auth.context()).unwrap();
    let draft = helpers.create_user(CreateUser {
        email: Some("helpers@example.test".into()),
        ..Default::default()
    })?;
    assert_eq!(draft.name.as_deref(), Some("Test User"));
    assert_eq!(draft.email_verified, Some(true));
    let user = helpers.save_user(draft).await?;
    let user_id = user.id().to_string();
    let login = helpers
        .login(TestAuthOptions {
            user_id: user_id.clone(),
            ..Default::default()
        })
        .await?;
    assert_eq!(login.user.id(), user.id());
    assert_eq!(login.session.user_id(), user.id());
    let browser_cookie = &login.cookies[0];
    assert_eq!(
        verify_cookie_value(&browser_cookie.value, SECRET).as_deref(),
        Some(login.token.as_str())
    );
    assert_eq!(browser_cookie.domain, "localhost");
    assert!(browser_cookie.http_only);
    assert_eq!(browser_cookie.same_site, "Lax");
    assert!(browser_cookie.expires.is_some());
    let header = login.headers.get("cookie").unwrap();
    let session = Box::pin(auth.handle_request(request("/get-session", None, header))).await?;
    assert_eq!(session.status, 200);
    assert_eq!(body(&session)["user"]["id"], user_id);

    let organization = helpers.create_organization(Some("Project Team"), None)?;
    assert!(organization.slug.starts_with("project-team-"));
    let organization = helpers.save_organization(organization).await?;
    let member = helpers.add_member(&organization.id, &user_id, None).await?;
    assert_eq!(member.role, "member");

    let _ = auth
        .context()
        .database
        .create_verification(alibi::CreateVerification {
            identifier: "sign-in-otp-helpers@example.test".into(),
            value: "123456:0".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
        })
        .await?;
    assert_eq!(
        helpers.get_otp("helpers@example.test").as_deref(),
        Some("123456")
    );
    helpers.clear_otps();
    assert!(helpers.get_otp("helpers@example.test").is_none());
    helpers.delete_organization(&organization.id).await?;
    helpers.delete_user(&user_id).await?;
    assert!(
        auth.context()
            .database
            .get_user_by_id(&user_id)
            .await?
            .is_none()
    );
    B::close(connection).await
}

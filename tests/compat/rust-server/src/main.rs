mod account_linking_profiles;
use axum::http::StatusCode;
use serde_json::{Value, json};
mod additional_field_models;
mod admin_user_model;
mod fixtures;
use fixtures::managed_secrets_fixture;
mod anonymous_user_model;
mod backend;
mod magic_profiles;
mod otp_profiles;
mod parity_controls;
mod phone_profiles;
mod session_field_model;
mod session_profiles;
use backend::entities;
mod sqlite_fixture;
mod verification_profiles;
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::api_key::{
    ApiKeyConfig, ApiKeyReferences, ApiKeyVerificationError, CreateKeyRequest, UpdateKeyRequest,
    VerifyApiKey,
};
use alibi::plugins::{
    AccountManagementPlugin, AdminPlugin, ApiKeyPlugin, DeviceAuthorizationPlugin,
    EmailPasswordPlugin, EmailVerificationPlugin, OAuthPlugin, OrganizationPlugin, PasskeyPlugin,
    PasswordManagementPlugin, SendTwoFactorOtp, SessionManagementPlugin, TwoFactorPlugin,
    UserManagementPlugin,
    email_verification::SendVerificationEmail,
    oauth::{
        OAuthIdTokenVerifier, OAuthProvider, OAuthRefreshTokenHandler, OAuthTokenSet,
        OAuthUserInfo, OAuthUserInfoHandler, OAuthUserInfoRequest, OAuthUserInfoResponse,
    },
    password_management::SendResetPassword,
    user_management::SendChangeEmailConfirmation,
};
use alibi::prelude::{AuthAccount, AuthUser, CreateAccount, CreateVerification, UpdateAccount};
use alibi::seaorm::sea_orm::{DatabaseConnection, DbErr, EntityTrait};
use alibi::seaorm::store::entities::{
    account, api_key, device_code, invitation, member, organization, passkey, session, two_factor,
    user, verification, wallet_address,
};
use alibi::wire::UserView;
use alibi::{Alibi, AuthBuilder, AuthConfig, AuthError, AuthResult};
use axum::{
    Json, Router,
    extract::Query,
    response::IntoResponse,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use fixtures::microsoft_provider_fixture;
use fixtures::{
    additional_fields_fixture, admin_banned_message_fixture, admin_permission_fixture,
    anonymous_fixture, api_key_background_fixture, api_key_generation_fixture,
    api_key_hook_fixture, api_key_options_fixture, api_key_storage_fixture, apple_provider_fixture,
    atlassian_provider_fixture, bearer_fixture, captcha_fixture, client_ip_fixture,
    cloudflare_provider_fixture, cognito_provider_fixture, compromised_password_fixture,
    custom_session_fixture, device_fixture, dispatch_fixture, dropbox_provider_fixture,
    facebook_provider_fixture, figma_provider_fixture, google_id_token_fixture,
    huggingface_provider_fixture, invitation_fixture, jwt_fixture, jwt_keyring_fixture,
    jwt_remote_fixture, kakao_provider_fixture, kick_provider_fixture, last_login_method_fixture,
    lifecycle_fixture, line_provider_fixture, linear_provider_fixture, linkedin_provider_fixture,
    multiple_session_fixture, naver_provider_fixture, notion_provider_fixture, oauth_proxy_fixture,
    one_tap_fixture, one_time_token_fixture, open_api_fixture, organization_creation_fixture,
    organization_creation_hooks_fixture, organization_deletion_hooks_fixture,
    organization_invitation_acceptance_fixture, organization_member_addition_fixture,
    organization_member_removal_hooks_fixture, organization_member_role_hooks_fixture,
    organization_membership_policy_fixture, organization_timestamp_fixture,
    organization_transport_probe, organization_update_hooks_fixture,
    passkey_authentication_fixture, passkey_fixture, passkey_registration_fixture,
    paybin_provider_fixture, paypal_provider_fixture, physical_cookie_fixture,
    polar_provider_fixture, provider_batch_fixture, railway_provider_fixture, rate_limit_fixture,
    reddit_provider_fixture, server_endpoint_fixture, session_cookie_cache_fixture,
    session_fields_fixture, set_password_fixture, signup_policy_fixture, siwe_fixture,
    social_provider_fixture, team_fixture, two_factor_delivery_fixture, two_factor_otp_fixture,
    two_factor_pending_lookup_fixture, two_factor_policy_fixture, two_factor_totp_fixture,
    user_lifecycle_fixture, user_validation_fixture, verification_storage_fixture,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

type TestSchema = backend::TestSchema;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case")]
enum PasswordFixtureRequest {
    Hash { password: String },
    Verify { password: String, hash: String },
    Import { email: String, hash: String },
    Credential { email: String },
}

async fn password_fixture_operation(
    auth: &Alibi<TestSchema>,
    body: PasswordFixtureRequest,
) -> AuthResult<serde_json::Value> {
    match body {
        PasswordFixtureRequest::Hash { password } => Ok(serde_json::json!({
            "hash": alibi::hash_password(None, &password).await?,
        })),
        PasswordFixtureRequest::Verify { password, hash } => {
            let valid = match alibi::verify_password(None, &password, &hash).await {
                Ok(()) => true,
                Err(AuthError::InvalidCredentials) => false,
                Err(error) => return Err(error),
            };
            Ok(serde_json::json!({ "valid": valid }))
        }
        body => {
            let (email, imported_hash) = match body {
                PasswordFixtureRequest::Import { email, hash } => (email, Some(hash)),
                PasswordFixtureRequest::Credential { email } => (email, None),
                _ => return Err(AuthError::bad_request("Invalid password operation")),
            };
            let user = auth
                .store()
                .get_user_by_email(&alibi::utils::json::JsString::from(email))
                .await?
                .ok_or_else(|| AuthError::not_found("Credential not found"))?;
            let account = auth
                .store()
                .get_user_accounts(&user.id())
                .await?
                .into_iter()
                .find(|account| account.provider_id() == "credential")
                .ok_or_else(|| AuthError::not_found("Credential not found"))?;
            let account = if let Some(hash) = imported_hash {
                auth.store()
                    .update_account(
                        &account.id(),
                        UpdateAccount {
                            password: Some(hash),
                            ..Default::default()
                        },
                    )
                    .await?
            } else {
                account
            };
            Ok(serde_json::json!({
                "userId": user.id(),
                "accountId": account.id(),
                "hash": account.password(),
            }))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyApiKeyBody {
    key: String,
    config_id: Option<String>,
    permissions: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResetPasswordMode {
    Capture,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OAuthRefreshMode {
    Success,
    Error,
}

#[derive(Clone)]
struct CompatResetSender {
    outbox: Arc<Mutex<HashMap<String, EmailOutboxRecord>>>,
    mode: Arc<Mutex<ResetPasswordMode>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct EmailOutboxRecord {
    url: String,
    token: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ChangeEmailOutboxRecord {
    new_email: String,
    url: String,
    token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SocialProfile {
    sub: String,
    email: String,
    name: String,
    image: Option<String>,
    email_verified: bool,
}

fn default_social_profile() -> SocialProfile {
    SocialProfile {
        sub: "google-account-id".to_string(),
        email: "google@example.com".to_string(),
        name: "Google Compat User".to_string(),
        image: None,
        email_verified: true,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitHubEmailRecord {
    email: String,
    primary: bool,
    verified: bool,
    visibility: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitHubProfile {
    #[serde(skip)]
    emails_status: u16,
    #[serde(skip)]
    requests: Vec<String>,
    id: String,
    login: String,
    name: Option<String>,
    email: Option<String>,
    avatar_url: Option<String>,
    emails: Vec<GitHubEmailRecord>,
}

fn default_github_profile() -> GitHubProfile {
    GitHubProfile {
        emails_status: 200,
        requests: Vec::new(),
        id: "github-account-id".to_string(),
        login: "github-compat-user".to_string(),
        name: None,
        email: None,
        avatar_url: Some("https://avatars.githubusercontent.com/u/1?v=4".to_string()),
        emails: vec![GitHubEmailRecord {
            email: "github@example.com".to_string(),
            primary: true,
            verified: true,
            visibility: Some("private".to_string()),
        }],
    }
}

async fn reset_database_state(database: &DatabaseConnection) -> Result<(), DbErr> {
    alibi::seaorm::rate_limit::entity::Entity::delete_many()
        .exec(database)
        .await?;
    alibi::seaorm::store::entities::jwk::Entity::delete_many()
        .exec(database)
        .await?;
    let _ = wallet_address::Entity::delete_many().exec(database).await?;
    device_code::Entity::delete_many().exec(database).await?;
    passkey::Entity::delete_many().exec(database).await?;
    api_key::Entity::delete_many().exec(database).await?;
    two_factor::Entity::delete_many().exec(database).await?;
    // Dynamic roles are organization-scoped; the TypeScript reset clears them too.
    alibi::seaorm::store::entities::organization_role::Entity::delete_many()
        .exec(database)
        .await?;
    alibi::seaorm::store::entities::team_member::Entity::delete_many()
        .exec(database)
        .await?;
    alibi::seaorm::store::entities::team::Entity::delete_many()
        .exec(database)
        .await?;
    invitation::Entity::delete_many().exec(database).await?;
    member::Entity::delete_many().exec(database).await?;
    organization::Entity::delete_many().exec(database).await?;
    verification::Entity::delete_many().exec(database).await?;
    account::Entity::delete_many().exec(database).await?;
    session::Entity::delete_many().exec(database).await?;
    user::Entity::delete_many().exec(database).await?;
    // Fixture-owned table: the application keys of the custom-adapter JWT
    // keyring profiles.
    {
        use alibi::seaorm::sea_orm::{ConnectionTrait, DbBackend, Statement};
        for trigger in [
            "reject_scim_usage",
            "reject_scim_rotation_event",
            "reject_scim_revocation_event",
            "reject_scim_binding_completion",
            "reject_scim_decommission_event",
            "reject_scim_late_event",
        ] {
            database
                .execute_unprepared(&format!("DROP TRIGGER IF EXISTS {trigger}"))
                .await?;
        }
        for table in [
            "fixtureJwtKeyring",
            "application_delete_receipts",
            "oauthAccessToken",
            "oauthRefreshToken",
            "oauthClientAssertion",
            "oauthConsent",
            "oauthClientResource",
            "oauthResource",
            "oauthClient",
            "ssoProvider",
            "scimGroupMember",
            "scimProjectionGrant",
            "scimIdentityTombstone",
            "scimSubject",
            "scimGroup",
            "scimUser",
            "scimConnectionBinding",
            "scimManagedConnectionEvent",
            "scimManagedCredential",
            "scimManagedConnection",
        ] {
            let _ = database
                .execute_raw(Statement::from_string(
                    DbBackend::Sqlite,
                    format!("DELETE FROM {table}"),
                ))
                .await?;
        }
    }

    Ok(())
}

/// Row counts of every non-empty table. The scenario runner requires an empty
/// result after `/__test/reset-state`, so state cannot leak between scenarios.
async fn database_residue(
    database: &DatabaseConnection,
) -> Result<serde_json::Map<String, serde_json::Value>, DbErr> {
    use alibi::seaorm::sea_orm::{ConnectionTrait, DbBackend, Statement};
    let tables = database
        .query_all_raw(Statement::from_string(
            DbBackend::Sqlite,
            // Migration bookkeeping is schema, not scenario state.
            "SELECT \"name\" FROM sqlite_master WHERE type = 'table' AND \"name\" NOT LIKE 'sqlite_%' AND \"name\" NOT IN ('better_auth_migrations', 'better_auth_rate_limit_migrations') ORDER BY \"name\"",
        ))
        .await?;
    let mut residue = serde_json::Map::new();
    for table in tables {
        let name: String = table.try_get("", "name")?;
        let count: i64 = database
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                format!(
                    "SELECT \"count\"(*) AS n FROM \"{}\"",
                    name.replace('"', "\"\"")
                ),
            ))
            .await?
            .ok_or_else(|| DbErr::RecordNotFound(name.clone()))?
            .try_get("", "n")?;
        if count > 0 {
            let _ = residue.insert(name, count.into());
        }
    }
    Ok(residue)
}

#[async_trait::async_trait]
impl SendResetPassword for CompatResetSender {
    async fn send(
        &self,
        user: &serde_json::Value,
        url: &str,
        token: &str,
    ) -> alibi::AuthResult<()> {
        if *self.mode.lock().await == ResetPasswordMode::Fail {
            return Err(alibi::AuthError::internal(
                "compat reset sender failure".to_string(),
            ));
        }

        if let Some(email) = user.get("email").and_then(|value| value.as_str()) {
            self.outbox.lock().await.insert(
                email.to_string(),
                EmailOutboxRecord {
                    url: url.to_owned(),
                    token: token.to_owned(),
                },
            );
        }
        Ok(())
    }
}

#[derive(Clone)]
struct CompatVerificationSender {
    outbox: Arc<Mutex<HashMap<String, EmailOutboxRecord>>>,
}

#[async_trait::async_trait]
impl SendVerificationEmail for CompatVerificationSender {
    async fn send(&self, user: &UserView, url: &str, token: &str) -> alibi::AuthResult<()> {
        if let Some(email) = user.email() {
            self.outbox.lock().await.insert(
                email.to_string(),
                EmailOutboxRecord {
                    url: url.to_string(),
                    token: token.to_string(),
                },
            );
        }
        Ok(())
    }
}

#[derive(Clone)]
struct CompatTwoFactorOtpSender {
    outbox: Arc<Mutex<HashMap<String, String>>>,
}

#[async_trait::async_trait]
impl SendTwoFactorOtp for CompatTwoFactorOtpSender {
    async fn send(&self, user: &UserView, otp: &str) -> alibi::AuthResult<()> {
        if let Some(email) = user.email() {
            self.outbox
                .lock()
                .await
                .insert(email.to_string(), otp.to_string());
        }
        Ok(())
    }
}

#[derive(Clone)]
struct CompatChangeEmailSender {
    verification_outbox: Arc<Mutex<HashMap<String, EmailOutboxRecord>>>,
    outbox: Arc<Mutex<HashMap<String, ChangeEmailOutboxRecord>>>,
}

#[async_trait::async_trait]
impl SendChangeEmailConfirmation for CompatChangeEmailSender {
    async fn send(
        &self,
        user: &alibi::plugins::user_management::UserInfo,
        new_email: &str,
        url: &str,
        token: &str,
    ) -> alibi::AuthResult<()> {
        if user.email_verified {
            if let Some(email) = &user.email {
                self.outbox.lock().await.insert(
                    email.clone(),
                    ChangeEmailOutboxRecord {
                        new_email: new_email.to_string(),
                        url: url.to_string(),
                        token: token.to_string(),
                    },
                );
            }
        } else {
            self.verification_outbox.lock().await.insert(
                new_email.to_string(),
                EmailOutboxRecord {
                    url: url.to_string(),
                    token: token.to_string(),
                },
            );
        }
        Ok(())
    }
}

#[derive(Clone)]
struct CompatGoogleUserInfoHandler {
    profile: Arc<Mutex<SocialProfile>>,
}

#[async_trait::async_trait]
impl OAuthUserInfoHandler for CompatGoogleUserInfoHandler {
    async fn get_user_info(
        &self,
        _request: OAuthUserInfoRequest,
    ) -> Result<OAuthUserInfoResponse, String> {
        let profile = self.profile.lock().await.clone();
        Ok(OAuthUserInfoResponse {
            account_subject: None,
            user: OAuthUserInfo {
                additional_fields: Default::default(),
                id: profile.sub.clone().into(),
                email: profile.email.clone().into(),
                name: Some(profile.name.clone().into()),
                image: profile.image.clone().map(Into::into),
                email_verified: profile.email_verified,
            }
            .public_profile(true),
            data: serde_json::json!({
                "sub": profile.sub,
                "email": profile.email,
                "name": profile.name,
                "picture": profile.image,
                "email_verified": profile.email_verified,
            })
            .into(),
        })
    }
}

#[derive(Clone)]
struct CompatGoogleIdTokenVerifier {
    valid: Arc<Mutex<bool>>,
}

#[async_trait::async_trait]
impl OAuthIdTokenVerifier for CompatGoogleIdTokenVerifier {
    async fn verify_id_token(&self, _token: &str, _nonce: Option<&str>) -> Result<bool, String> {
        Ok(*self.valid.lock().await)
    }
}

#[derive(Clone)]
struct CompatGoogleRefreshHandler {
    mode: Arc<Mutex<OAuthRefreshMode>>,
}

#[async_trait::async_trait]
impl OAuthRefreshTokenHandler for CompatGoogleRefreshHandler {
    async fn refresh_access_token(&self, _refresh_token: &str) -> Result<OAuthTokenSet, String> {
        if *self.mode.lock().await == OAuthRefreshMode::Error {
            return Err("invalid refresh token".to_string());
        }

        Ok(OAuthTokenSet {
            token_type: Some("Bearer".to_string()),
            access_token: Some("google-access-token".to_string()),
            refresh_token: Some("google-refresh-token".to_string()),
            access_token_expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            refresh_token_expires_at: Some(Utc::now() + chrono::Duration::hours(2)),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            id_token: Some("google-id-token".to_string()),
            raw: None,
        })
    }
}

#[derive(Deserialize)]
struct ResetTokenQuery {
    email: String,
}

#[derive(Deserialize)]
struct EmailQuery {
    email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserIdQuery {
    user_id: String,
}

#[derive(Deserialize)]
struct ModeRequest {
    mode: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeedResetPasswordRequest {
    email: String,
    token: String,
    expires_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeedDeleteUserTokenRequest {
    email: String,
    token: String,
    expires_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoveCredentialAccountRequest {
    email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeedOAuthAccountRequest {
    email: String,
    provider_id: Option<String>,
    account_id: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    id_token: Option<String>,
    access_token_expires_at: Option<String>,
    refresh_token_expires_at: Option<String>,
    scope: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetSocialProfileRequest {
    sub: Option<String>,
    email: Option<String>,
    name: Option<String>,
    image: Option<String>,
    email_verified: Option<bool>,
    id_token_valid: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetGitHubProfileRequest {
    id: Option<String>,
    login: Option<String>,
    name: Option<String>,
    email: Option<String>,
    avatar_url: Option<String>,
    emails: Option<Vec<GitHubEmailRecord>>,
}

fn parse_rfc3339(value: &str) -> Result<DateTime<Utc>, chrono::ParseError> {
    DateTime::parse_from_rfc3339(value).map(|value| value.with_timezone(&Utc))
}

fn mock_oauth_plugin(
    port: u16,
    social_profile: Arc<Mutex<SocialProfile>>,
    social_id_token_valid: Arc<Mutex<bool>>,
    oauth_refresh_mode: Arc<Mutex<OAuthRefreshMode>>,
) -> OAuthPlugin {
    mock_oauth_plugin_at(
        port,
        social_profile,
        social_id_token_valid,
        oauth_refresh_mode,
        None,
    )
}
fn mock_oauth_plugin_at(
    port: u16,
    social_profile: Arc<Mutex<SocialProfile>>,
    social_id_token_valid: Arc<Mutex<bool>>,
    oauth_refresh_mode: Arc<Mutex<OAuthRefreshMode>>,
    google_token_url: Option<String>,
) -> OAuthPlugin {
    OAuthPlugin::new()
        .add_provider(
            "mock",
            OAuthProvider {
                client_id: "mock-client-id".to_string(),
                additional_client_ids: Vec::new(),
                hosted_domain: None,
                require_email_verification: false,
                client_secret: "mock-client-secret".to_string(),
                auth_url: format!("http://127.0.0.1:{port}/__test/oauth/authorize"),
                token_url: format!("http://127.0.0.1:{port}/__test/oauth/token"),
                user_info_url: Some(format!("http://127.0.0.1:{port}/__test/oauth/userinfo")),
                scopes: vec![
                    "openid".to_string(),
                    "email".to_string(),
                    "profile".to_string(),
                ],
                authorization: None,
                allowed_request_params: Vec::new(),
                authorization_params: Vec::new(),
                account_subject: Some(|_| Ok("mock-account-id".into())),
                map_user_info: Some(|_value| {
                    Ok(OAuthUserInfo {
                        additional_fields: Default::default(),
                        id: "mock-account-id".to_string().into(),
                        email: "mock@example.com".to_string().into(),
                        name: Some("Mock OAuth User".to_string().into()),
                        image: None,
                        email_verified: true,
                    }
                    .public_profile(false))
                }),
                get_user_info: None,
                refresh_access_token: None,
                get_account_fields: None,
                verify_id_token: None,
                id_token: None,
                disable_id_token_sign_in: false,
                disable_implicit_sign_up: false,
                disable_sign_up: false,
                allow_idp_initiated: false,
                override_user_info_on_sign_in: false,
            },
        )
        .add_provider(
            "github",
            OAuthProvider::github_with_endpoints(
                "github-client-id",
                "github-client-secret",
                &format!("http://127.0.0.1:{port}/oauth/authorize"),
                &format!("http://127.0.0.1:{port}/__test/github/oauth/token"),
                &format!("http://127.0.0.1:{port}/__test/github/user"),
                &format!("http://127.0.0.1:{port}/__test/github/user/emails"),
            ),
        )
        .add_provider(
            "google",
            OAuthProvider {
                client_id: "google-client-id".to_string(),
                additional_client_ids: Vec::new(),
                hosted_domain: None,
                require_email_verification: false,
                client_secret: "google-client-secret".to_string(),
                auth_url: format!("http://127.0.0.1:{port}/oauth/authorize"),
                token_url: google_token_url
                    .unwrap_or_else(|| format!("http://127.0.0.1:{port}/__test/oauth/token")),
                user_info_url: None,
                scopes: vec![
                    "email".to_string(),
                    "profile".to_string(),
                    "openid".to_string(),
                ],
                authorization: None,
                allowed_request_params: Vec::new(),
                authorization_params: vec![(
                    "include_granted_scopes".to_string(),
                    "true".to_string(),
                )],
                account_subject: None,
                map_user_info: None,
                get_user_info: Some(Arc::new(CompatGoogleUserInfoHandler {
                    profile: social_profile,
                })),
                refresh_access_token: Some(Arc::new(CompatGoogleRefreshHandler {
                    mode: oauth_refresh_mode,
                })),
                get_account_fields: None,
                id_token: None,
                disable_id_token_sign_in: false,
                verify_id_token: Some(Arc::new(CompatGoogleIdTokenVerifier {
                    valid: social_id_token_valid,
                })),
                disable_implicit_sign_up: false,
                disable_sign_up: false,
                allow_idp_initiated: false,
                override_user_info_on_sign_in: false,
            },
        )
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("--telemetry-project-probe") {
        let mode = args.next().ok_or("Missing telemetry project probe mode")?;
        println!(
            "{}",
            fixtures::telemetry_fixture::project_process(&mode).await?
        );
        return Ok(());
    }
    backend::init_tracing();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3200);

    let secret = "compat-test-only-key-not-real-minimum-32chars";
    // The pinned reference awaits lifecycle mail and logs delivery errors.
    // Default native propagation is independently owned by HTTP integration tests.
    let config = AuthConfig::new(secret)
        .awaited_notification_errors(alibi::AwaitedNotificationErrorPolicy::LogAndContinue)
        .base_url(format!("http://localhost:{port}"));

    let (database, invitation_status_observer) = sqlite_fixture::connect().await?;
    crate::backend::migrate(&database).await?;
    let set_password_router = set_password_fixture::router(&config, database.clone()).await?;
    let captcha_router = captcha_fixture::router(&config, database.clone(), port).await?;
    let reset_database = database.clone();
    let signup_policy_router = signup_policy_fixture::router(&config, database.clone()).await?;
    let compromised_password_router =
        compromised_password_fixture::router(&config, database.clone()).await?;
    let (user_validation_router, user_validation_app) =
        user_validation_fixture::router(&config, database.clone()).await?;
    let verification_outbox = Arc::new(Mutex::new(HashMap::new()));
    let team_profiles = team_fixture::profiles(
        &config,
        &database,
        Arc::new(CompatVerificationSender {
            outbox: verification_outbox.clone(),
        }),
    )
    .await?;
    let team_router = team_fixture::router(database.clone(), team_profiles);
    let creation_router = organization_creation_fixture::router(&config, database.clone()).await?;
    let probe = organization_transport_probe::Probe::default();
    let membership_router = organization_membership_policy_fixture::router(
        &config,
        database.clone(),
        verification_outbox.clone(),
    )
    .await?;
    let member_addition_router =
        organization_member_addition_fixture::router(&config, database.clone()).await?;
    let member_removal_hooks_router =
        organization_member_removal_hooks_fixture::router(&config, database.clone()).await?;
    let member_role_hooks_router =
        organization_member_role_hooks_fixture::router(&config, database.clone()).await?;
    let session_adapter_failure_router =
        fixtures::session_adapter_failure_fixture::router(&config, database.clone()).await?;
    let pending_lookup_router =
        two_factor_pending_lookup_fixture::router(&config, database.clone()).await?;
    let update_hooks_router =
        organization_update_hooks_fixture::router(&config, database.clone()).await?;
    let creation_hooks_router =
        organization_creation_hooks_fixture::router(&config, database.clone(), probe.clone())
            .await?;
    let deletion_hooks_router =
        organization_deletion_hooks_fixture::router(&config, database.clone(), probe.clone())
            .await?;

    let magic_outbox = Arc::new(Mutex::new(HashMap::new()));
    let magic_link = magic_profiles::plugin(magic_outbox.clone());
    let magic_router =
        magic_profiles::router(&config, database.clone(), magic_outbox.clone()).await?;
    let magic_outbox_for_reset = magic_outbox;
    let otp_outbox = Arc::new(Mutex::new(HashMap::new()));
    let email_otp = otp_profiles::plugin(otp_outbox.clone());
    let otp_database = database.clone();
    let reset_outbox = Arc::new(Mutex::new(HashMap::new()));
    let change_email_outbox = Arc::new(Mutex::new(HashMap::new()));
    let two_factor_otp_outbox = Arc::new(Mutex::new(HashMap::new()));
    let reset_password_mode = Arc::new(Mutex::new(ResetPasswordMode::Capture));
    let oauth_refresh_mode = Arc::new(Mutex::new(OAuthRefreshMode::Success));
    let social_profile = Arc::new(Mutex::new(default_social_profile()));
    let github_profile = Arc::new(Mutex::new(default_github_profile()));
    let social_id_token_valid = Arc::new(Mutex::new(true));
    let (verification_storage_router, verification_storage_reset) =
        verification_storage_fixture::router(&config, database.clone(), || {
            mock_oauth_plugin_at(
                port,
                social_profile.clone(),
                social_id_token_valid.clone(),
                oauth_refresh_mode.clone(),
                Some(format!(
                    "http://127.0.0.1:{port}/__test/verification-storage/oauth/token"
                )),
            )
        })
        .await?;

    let account_linking_router =
        account_linking_profiles::router(&config, database.clone(), || {
            mock_oauth_plugin(
                port,
                social_profile.clone(),
                social_id_token_valid.clone(),
                oauth_refresh_mode.clone(),
            )
        })
        .await?;
    let verification_profile_router =
        verification_profiles::router(&config, database.clone(), verification_outbox.clone())
            .await?;
    let session_profile_router = session_profiles::router(
        &config,
        database.clone(),
        Arc::new(CompatResetSender {
            outbox: reset_outbox.clone(),
            mode: reset_password_mode.clone(),
        }),
        || {
            mock_oauth_plugin(
                port,
                social_profile.clone(),
                social_id_token_valid.clone(),
                oauth_refresh_mode.clone(),
            )
        },
    )
    .await?;
    let (api_key_storage_router, api_key_storage_reset) =
        api_key_storage_fixture::router(&config, database.clone()).await?;
    let api_key_background_router =
        api_key_background_fixture::router(&config, database.clone()).await?;
    let api_key_hook_router = api_key_hook_fixture::router(&config, database.clone()).await?;
    let multiple_session_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let physical_cookie_router = physical_cookie_fixture::router(&config, database.clone()).await?;
    let api_error_router = fixtures::api_error_fixture::router(&config, database.clone()).await?;
    let dispatch_router = dispatch_fixture::router(&config, database.clone()).await?;
    let dispatch_reset_sender: Arc<dyn SendResetPassword> = Arc::new(CompatResetSender {
        outbox: reset_outbox.clone(),
        mode: reset_password_mode.clone(),
    });
    let dispatch_verification_sender: Arc<dyn SendVerificationEmail> =
        Arc::new(CompatVerificationSender {
            outbox: verification_outbox.clone(),
        });
    let server_error_router = fixtures::server_error_fixture::router(&config).await?;
    let framework_router = fixtures::framework_fixture::router(&config).await?;
    let server_endpoint_router = server_endpoint_fixture::router(
        &config,
        database.clone(),
        "server-dispatch",
        false,
        dispatch_reset_sender.clone(),
        dispatch_verification_sender.clone(),
    )
    .await?;
    let server_endpoint_cache_router = server_endpoint_fixture::router(
        &config,
        database.clone(),
        "server-dispatch-cache",
        true,
        dispatch_reset_sender.clone(),
        dispatch_verification_sender.clone(),
    )
    .await?;
    let mut server_endpoint_dynamic_router = Router::new();
    for profile in [
        "server-dispatch-dynamic",
        "server-dispatch-dynamic-fallback",
        "server-dispatch-dynamic-path",
        "server-dispatch-api-key",
        "server-dispatch-api-key-multi",
    ] {
        server_endpoint_dynamic_router = server_endpoint_dynamic_router.merge(
            server_endpoint_fixture::router(
                &config,
                database.clone(),
                profile,
                false,
                dispatch_reset_sender.clone(),
                dispatch_verification_sender.clone(),
            )
            .await?,
        );
    }
    let server_endpoint_version_router = server_endpoint_fixture::router(
        &config,
        database.clone(),
        "server-dispatch-cache-version",
        true,
        dispatch_reset_sender,
        dispatch_verification_sender,
    )
    .await?;
    let bearer_router =
        bearer_fixture::router(&config, database.clone(), multiple_session_counter.clone()).await?;
    let managed_secrets_router = managed_secrets_fixture::router(&config, database.clone(), || {
        mock_oauth_plugin(
            port,
            social_profile.clone(),
            social_id_token_valid.clone(),
            oauth_refresh_mode.clone(),
        )
    })
    .await?;
    let custom_session_router =
        custom_session_fixture::router(&config, database.clone(), multiple_session_counter.clone())
            .await?;
    let multiple_session_router = multiple_session_fixture::router(
        &config,
        database.clone(),
        multiple_session_counter.clone(),
    )
    .await?;
    let admin_banned_message_router =
        admin_banned_message_fixture::router(&config, database.clone()).await?;
    let admin_permission_router =
        admin_permission_fixture::router(&config, database.clone()).await?;
    let oauth_popup_router = fixtures::oauth_popup_fixture::router(&config).await?;
    let (oauth_proxy_router, oauth_proxy_reset) = oauth_proxy_fixture::router(&config).await?;
    let (cookie_proxy_router, cookie_proxy_reset) =
        oauth_proxy_fixture::cookie_router(&config).await?;
    let (managed_proxy_router, managed_proxy_reset) =
        oauth_proxy_fixture::managed_router(&config).await?;
    let (railway_router, railway_reset) =
        railway_provider_fixture::router(&config, database.clone()).await?;
    let (reddit_router, reddit_reset) =
        reddit_provider_fixture::router(&config, database.clone()).await?;
    let (provider_batch_router, provider_batch_reset) =
        provider_batch_fixture::router(&config, database.clone()).await?;
    let (polar_router, polar_reset) =
        polar_provider_fixture::router(&config, database.clone()).await?;
    let (generic_discovery_router, generic_discovery_reset) =
        fixtures::generic_discovery_fixture::router(&config, database.clone()).await?;
    let (generic_token_router, generic_token_reset) =
        fixtures::generic_token_params_fixture::router(&config, database.clone()).await?;
    let (paypal_router, paypal_reset) =
        paypal_provider_fixture::router(&config, database.clone()).await?;
    let (notion_router, notion_reset) =
        notion_provider_fixture::router(&config, database.clone()).await?;
    let (paybin_router, paybin_reset) =
        paybin_provider_fixture::router(&config, database.clone()).await?;
    let (cloudflare_router, cloudflare_reset) =
        cloudflare_provider_fixture::router(&config, database.clone()).await?;
    let (facebook_router, facebook_reset) =
        facebook_provider_fixture::router(&config, database.clone()).await?;
    let (dropbox_router, dropbox_reset) =
        dropbox_provider_fixture::router(&config, database.clone()).await?;
    let (microsoft_router, microsoft_reset) =
        microsoft_provider_fixture::router(&config, database.clone()).await?;
    let (figma_router, figma_reset) =
        figma_provider_fixture::router(&config, database.clone()).await?;
    let (huggingface_router, huggingface_reset) =
        huggingface_provider_fixture::router(&config, database.clone()).await?;
    let (linkedin_router, linkedin_reset) =
        linkedin_provider_fixture::router(&config, database.clone()).await?;
    let (kakao_router, kakao_reset) =
        kakao_provider_fixture::router(&config, database.clone()).await?;
    let (line_router, line_reset) =
        line_provider_fixture::router(&config, database.clone()).await?;
    let (linear_router, linear_reset) =
        linear_provider_fixture::router(&config, database.clone()).await?;
    let (naver_router, naver_reset) =
        naver_provider_fixture::router(&config, database.clone()).await?;
    let (kick_router, kick_reset) =
        kick_provider_fixture::router(&config, database.clone()).await?;
    let (cognito_router, cognito_reset) =
        cognito_provider_fixture::router(&config, database.clone()).await?;
    let (additional_fields_router, additional_fields_reset) =
        additional_fields_fixture::router(&config).await?;
    let (atlassian_router, atlassian_reset) =
        atlassian_provider_fixture::router(&config, database.clone()).await?;
    let (apple_router, apple_reset) =
        apple_provider_fixture::router(&config, database.clone()).await?;
    let (social_provider_router, social_provider_reset) =
        social_provider_fixture::router(&config, database.clone()).await?;
    let google_id_router = google_id_token_fixture::router(&config, database.clone()).await?;
    let (anonymous_router, anonymous_reset) =
        anonymous_fixture::router(&config, database.clone()).await?;
    let session_fields_router = session_fields_fixture::router(&config, database.clone()).await?;
    let session_cookie_cache_router =
        session_cookie_cache_fixture::router(&config, database.clone()).await?;
    let user_lifecycle_router = user_lifecycle_fixture::router(&config, database.clone()).await?;
    let api_key_generation_router =
        api_key_generation_fixture::router(&config, database.clone()).await?;
    let api_key_options_router = api_key_options_fixture::router(&config, database.clone()).await?;
    let api_key_org_static_router =
        api_key_options_fixture::organization_static_router(&config, database.clone()).await?;
    let api_key_no_default_router =
        api_key_options_fixture::no_default_router(&config, database.clone()).await?;
    let passkey_auth_events: passkey_authentication_fixture::Events = Arc::default();
    let passkey_auth_router = passkey_authentication_fixture::router(
        &config,
        database.clone(),
        passkey_auth_events.clone(),
    )
    .await?;
    let passkey_router = passkey_fixture::router(&config, database.clone()).await?;
    let (invitation_lifecycle_router, invitation_lifecycle_reset) =
        fixtures::organization_invitation_lifecycle_fixture::router(&config, database.clone())
            .await?;
    let (invitation_acceptance_router, invitation_acceptance_reset) =
        organization_invitation_acceptance_fixture::router(
            &config,
            database.clone(),
            invitation_status_observer,
        )
        .await?;
    let (registration_router, registration_receipts) =
        passkey_registration_fixture::router(&config, database.clone()).await?;
    let siwe_state = siwe_fixture::state();
    let siwe_profile_router =
        siwe_fixture::router(&config, database.clone(), siwe_state.clone()).await?;
    let phone_controls = phone_profiles::Controls::default();
    let (phone_router, phone_runtimes) = phone_profiles::build(
        &config,
        database.clone(),
        phone_controls.clone(),
        two_factor_otp_outbox.clone(),
    )
    .await?;
    let one_tap_router =
        one_tap_fixture::router(&config, database.clone(), verification_outbox.clone()).await?;
    let store = crate::backend::store::<TestSchema>(config.clone(), database);
    let two_factor_plugin =
        TwoFactorPlugin::new().custom_send_otp(Arc::new(CompatTwoFactorOtpSender {
            outbox: two_factor_otp_outbox.clone(),
        }));
    let api_key_plugin = ApiKeyPlugin::builder()
        .enable_metadata(true)
        .build()
        .configuration(ApiKeyConfig {
            config_id: "secondary".to_string(),
            enable_metadata: true,
            ..ApiKeyConfig::default()
        })
        .configuration(ApiKeyConfig {
            config_id: "organization".to_string(),
            references: ApiKeyReferences::Organization,
            enable_metadata: true,
            ..ApiKeyConfig::default()
        });
    let api_key_plugin = api_key_plugin.configuration(ApiKeyConfig {
        config_id: "session".to_string(),
        enable_session_for_api_keys: true,
        api_key_headers: vec!["x-api-key".to_string(), "x-machine-key".to_string()],
        ..ApiKeyConfig::default()
    });
    let api_key_plugin =
        ["shared-first", "shared-second"]
            .into_iter()
            .fold(api_key_plugin, |plugin, id| {
                plugin.configuration(ApiKeyConfig {
                    config_id: id.to_string(),
                    enable_session_for_api_keys: true,
                    api_key_headers: vec!["x-shared-key".to_string()],
                    ..ApiKeyConfig::default()
                })
            });
    let lifecycle_fixture = lifecycle_fixture::LifecycleFixture::default();
    let lifecycle_controls = lifecycle_fixture.router();
    let auth = Arc::new(
        AuthBuilder::<TestSchema>::new(config.clone())
            .store(store)
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new().enable_signup(true))
            .plugin(lifecycle_fixture.clone())
            .plugin(lifecycle_fixture.observer())
            .plugin(SessionManagementPlugin::new())
            .plugin(AccountManagementPlugin::new())
            .plugin(DeviceAuthorizationPlugin::new())
            .plugin(api_key_plugin.clone())
            .plugin(OrganizationPlugin::new())
            .plugin(AdminPlugin::new())
            .plugin(PasskeyPlugin::new())
            .plugin(
                PasswordManagementPlugin::new().send_reset_password(Arc::new(CompatResetSender {
                    outbox: reset_outbox.clone(),
                    mode: reset_password_mode.clone(),
                })),
            )
            .plugin(
                EmailVerificationPlugin::new().custom_send_verification_email(Arc::new(
                    CompatVerificationSender {
                        outbox: verification_outbox.clone(),
                    },
                )),
            )
            .plugin(
                UserManagementPlugin::new()
                    .change_email_enabled(true)
                    .send_change_email_confirmation(Arc::new(CompatChangeEmailSender {
                        verification_outbox: verification_outbox.clone(),
                        outbox: change_email_outbox.clone(),
                    }))
                    .delete_user_enabled(true)
                    .require_delete_verification(false),
            )
            .plugin(email_otp.clone())
            .plugin(magic_link)
            .plugin(two_factor_plugin.clone())
            .plugin(mock_oauth_plugin(
                port,
                social_profile.clone(),
                social_id_token_valid.clone(),
                oauth_refresh_mode.clone(),
            ))
            .build()
            .await?,
    );

    let last_login_router = last_login_method_fixture::router(
        &config,
        reset_database.clone(),
        port,
        social_profile.clone(),
        social_id_token_valid.clone(),
        oauth_refresh_mode.clone(),
    )
    .await?;
    let otp_router = otp_profiles::router(
        &config,
        otp_database,
        otp_outbox.clone(),
        verification_outbox.clone(),
        auth.clone(),
        email_otp.clone(),
    )
    .await?;
    let otp_outbox_for_reset = otp_outbox.clone();
    let auth_router = auth.clone().axum_router();
    let mut error_url_router = Router::new();
    for mode in ["redirect", "html"] {
        let path = format!("/__test/profiles/error-url-{mode}/api/auth");
        let mut profile_config = config
            .clone()
            .base_path(&path)
            .api_error_url("/problem?keep=a%2Bb#error-panel");
        profile_config.render_error_page = mode == "html";
        let profile_auth = Arc::new(
            AuthBuilder::<TestSchema>::new(profile_config.clone())
                .store(crate::backend::store::<TestSchema>(
                    profile_config,
                    reset_database.clone(),
                ))
                .rate_limit(RateLimitConfig::new().enabled(false))
                .build()
                .await?,
        );
        error_url_router = error_url_router.nest(
            &path,
            profile_auth.clone().axum_router().with_state(profile_auth),
        );
    }
    let error_page_path = "/__test/profiles/error-page/api/auth";
    let mut error_page_config = config.clone().base_path(error_page_path);
    error_page_config.render_error_page = true;
    let error_page_auth = Arc::new(
        AuthBuilder::<TestSchema>::new(error_page_config.clone())
            .store(crate::backend::store::<TestSchema>(
                error_page_config,
                reset_database.clone(),
            ))
            .rate_limit(RateLimitConfig::new().enabled(false))
            .build()
            .await?,
    );
    let error_page_router = Router::new().nest(
        error_page_path,
        error_page_auth
            .clone()
            .axum_router()
            .with_state(error_page_auth),
    );
    let jwt_router = jwt_fixture::router(&config, reset_database.clone()).await?;
    let jwt_keyring_router = jwt_keyring_fixture::router(&config, reset_database.clone()).await?;
    let jwt_remote_router = jwt_remote_fixture::router(&config, reset_database.clone()).await?;
    let device_profiles = device_fixture::profiles(&config, reset_database.clone()).await?;
    let (rate_limit_router, rate_limit_reset) =
        rate_limit_fixture::router(&config, reset_database.clone(), otp_outbox.clone()).await?;
    let client_ip_router = client_ip_fixture::router(
        &config,
        reset_database.clone(),
        Arc::new(CompatVerificationSender {
            outbox: verification_outbox.clone(),
        }),
    )
    .await?;

    let reset_outbox_for_token = reset_outbox.clone();
    let reset_outbox_for_reset = reset_outbox.clone();
    let verification_outbox_for_get = verification_outbox.clone();
    let verification_outbox_for_reset = verification_outbox.clone();
    let change_email_outbox_for_get = change_email_outbox.clone();
    let change_email_outbox_for_reset = change_email_outbox.clone();
    let two_factor_otp_outbox_for_get = two_factor_otp_outbox.clone();
    let two_factor_otp_outbox_for_reset = two_factor_otp_outbox.clone();
    let reset_mode_for_reset = reset_password_mode.clone();
    let reset_mode_for_set = reset_password_mode.clone();
    let oauth_mode_for_reset = oauth_refresh_mode.clone();
    let oauth_mode_for_set = oauth_refresh_mode.clone();
    let oauth_mode_for_token = oauth_refresh_mode.clone();
    let oauth_mode_for_github_token = oauth_refresh_mode.clone();
    let social_profile_for_reset = social_profile.clone();
    let social_profile_for_set = social_profile.clone();
    let github_profile_for_reset = github_profile.clone();
    let github_profile_for_set = github_profile.clone();
    let github_profile_for_transport_get = github_profile.clone();
    let github_profile_for_transport_set = github_profile.clone();
    let github_profile_for_user = github_profile.clone();
    let github_profile_for_emails = github_profile.clone();
    let social_id_token_valid_for_reset = social_id_token_valid.clone();
    let social_id_token_valid_for_set = social_id_token_valid.clone();
    let database_for_reset = reset_database.clone();
    let database_for_residue = reset_database.clone();
    let auth_for_reset_seed = auth.clone();
    let auth_for_delete_seed = auth.clone();
    let auth_for_remove_credential = auth.clone();
    let auth_for_oauth_seed = auth.clone();
    let db_for_oauth_seed = reset_database.clone();
    let auth_for_promote_admin = auth.clone();
    let auth_for_view_backup_codes = auth.clone();
    let auth_for_password = auth.clone();

    let auth_for_two_factor_generate_backup = auth.clone();
    let auth_for_two_factor_verify_backup = auth.clone();
    let auth_for_two_factor_verify_otp = auth.clone();
    let auth_for_two_factor_send_otp = auth.clone();
    let auth_for_two_factor_verify_totp = auth.clone();
    let auth_for_two_factor_uri = auth.clone();
    let auth_for_two_factor_disable = auth.clone();
    let auth_for_two_factor_enable = auth.clone();
    let auth_for_passkey_authenticate = auth.clone();
    let auth_for_passkey_register = auth.clone();
    let auth_for_passkey_auth_options = auth.clone();
    let auth_for_passkey_register_options = auth.clone();
    let auth_for_passkey_update = auth.clone();
    let auth_for_passkey_delete = auth.clone();
    let auth_for_passkey_list = auth.clone();
    let auth_for_device_token = auth.clone();
    let auth_for_device_deny = auth.clone();
    let auth_for_device_approve = auth.clone();
    let auth_for_device_verify = auth.clone();
    let auth_for_device_code = auth.clone();
    let auth_for_magic_verify = auth.clone();
    let auth_for_magic_sign_in = auth.clone();
    let auth_for_api_key_delete = auth.clone();
    let auth_for_api_key_list = auth.clone();
    let auth_for_api_key_get = auth.clone();
    let auth_for_api_key_create = auth.clone();
    let auth_for_api_key_update = auth.clone();
    let auth_for_api_key_verify = auth.clone();
    let api_key_for_create = api_key_plugin.clone();
    let api_key_for_update = api_key_plugin.clone();

    let totp_router = two_factor_totp_fixture::router(&config, reset_database.clone()).await?;
    let backup_receipts = two_factor_policy_fixture::BackupReceipts::default();
    let policy_router =
        two_factor_policy_fixture::router(&config, reset_database.clone(), backup_receipts.clone())
            .await?;
    let (two_factor_otp_router, two_factor_otp_controls) =
        two_factor_otp_fixture::router(&config, reset_database.clone()).await?;
    let delivery_router =
        two_factor_delivery_fixture::router(&config, reset_database.clone()).await?;
    let (ott_router, ott_reset) =
        one_time_token_fixture::router(&config, reset_database.clone()).await?;
    let open_api_router = open_api_fixture::router(&config, reset_database.clone()).await?;
    let sso_date_router = fixtures::sso_date_fixture::router(&config).await?;
    let (scim_router, scim_reset) =
        fixtures::scim_fixture::router(&config, reset_database.clone()).await?;
    let sso_router = fixtures::sso_fixture::router(&config, reset_database.clone()).await?;
    let sso_memory_router = fixtures::sso_memory_fixture::router(&config).await?;
    let scim_memory_router = fixtures::scim_memory_fixture::router(&config).await?;
    let oauth_memory_router = fixtures::oauth_memory_fixture::router(&config).await?;
    let oauth_provider_router =
        fixtures::oauth_provider_fixture::router(&config, reset_database.clone()).await?;
    let expo_router = fixtures::expo_fixture::router(&config, reset_database.clone()).await?;
    let electron_router =
        fixtures::electron_fixture::router(&config, reset_database.clone()).await?;
    let (stripe_router, stripe_reset) =
        fixtures::stripe_fixture::router(&config, reset_database.clone()).await?;
    let memory_adapter_router = fixtures::memory_adapter_fixture::router(&config).await?;
    let cimd_router =
        fixtures::cimd_discovery_fixture::router(&config, reset_database.clone()).await?;
    let mcp_resource = "https://mcp.fixture.test/mcp/";
    let mut mcp_jwt = alibi::plugins::jwt::JwtPluginConfig::default();
    mcp_jwt.claims.issuer = Some("https://issuer.fixture.test/mcp".into());
    let mcp_jwt = alibi::plugins::jwt::JwtPlugin::with_config(mcp_jwt);
    let mcp_provider = alibi::plugins::OAuthProviderPlugin::with_mcp_resource(
        alibi::plugins::OAuthProviderConfig {
            scopes: ["openid", "offline_access", "mcp:read"]
                .map(str::to_owned)
                .into(),
            resources: vec![serde_json::json!({
                "identifier": mcp_resource,
                "dpopBoundAccessTokensRequired": true
            })],
            ..Default::default()
        },
        mcp_resource,
        None,
    )?;
    let mcp_auth = Arc::new(
        AuthBuilder::<TestSchema>::new(config.clone())
            .store(backend::store::<TestSchema>(
                config.clone(),
                reset_database.clone(),
            ))
            .plugin(mcp_jwt.clone())
            .plugin(mcp_provider)
            .build()
            .await?,
    );
    let mcp_admission_router = fixtures::mcp_admission_fixture::router(mcp_auth.clone(), mcp_jwt)?;
    let mcp_router: Router = mcp_auth.clone().axum_router().with_state(mcp_auth);

    let database_delete_hooks_router =
        fixtures::delete_hooks_fixture::router(&config, reset_database.clone()).await?;
    let factor_table_router =
        fixtures::two_factor_table_fixture::router(&config, reset_database.clone()).await?;
    let api_key_schema_router = fixtures::api_key_schema_fixture::router(&config).await?;
    let (postgres_schema_router, postgres_schema_reset) =
        fixtures::postgres_schema_fixture::router(&config).await?;
    let app = Router::new()
        .merge(lifecycle_controls)
        .merge(fixtures::instrumentation_fixture::router(config.clone()))
        .merge(fixtures::telemetry_fixture::router())
        .merge(fixtures::schema_validation_fixture::router(config.clone()))
        .merge(fixtures::test_utils_fixture::router(config.clone()))
        .merge(fixtures::cli_secret_fixture::router())
        .merge(fixtures::cli_info_fixture::router())
        .merge(fixtures::redis_storage_fixture::router())
        .merge(organization_timestamp_fixture::router(
            reset_database.clone(),
        ))
        .merge(parity_controls::router(phone_runtimes))
        .merge(device_fixture::router(reset_database.clone()))
        .merge(invitation_fixture::router(reset_database.clone()))
        .route("/__health", get(health_check))
        .route("/api/auth/__test/i18n/dictionaries", get(i18n_dictionaries))
        .route("/api/auth/__test/i18n/options", post(i18n_options))
        .route("/api/auth/__test/i18n/direct", post(i18n_direct))
        .route("/__test/server-api/passkey-auth-options", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_passkey_auth_options.clone();
            async move {
                let mut endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("passkey", "generatePasskeyAuthenticationOptions");
                if let Some(query) = input.get("query") { endpoint = endpoint.with_query(query).unwrap(); }
                if let Some(body) = input.get("body") { endpoint = endpoint.with_body(body).unwrap(); }
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/passkey-register-options", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_passkey_register_options.clone();
            async move {
                let mut endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("passkey", "generatePasskeyRegistrationOptions");
                if let Some(query) = input.get("query") { endpoint = endpoint.with_query(query).unwrap(); }
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/two-factor-generate-backup", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_two_factor_generate_backup.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("two-factor", "generateBackupCodes").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/two-factor-verify-backup", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_two_factor_verify_backup.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("two-factor", "verifyBackupCode").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/two-factor-verify-otp", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_two_factor_verify_otp.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("two-factor", "verifyTwoFactorOTP").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/two-factor-send-otp", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_two_factor_send_otp.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("two-factor", "sendTwoFactorOTP").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/two-factor-verify-totp", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_two_factor_verify_totp.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("two-factor", "verifyTOTP").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/two-factor-uri", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_two_factor_uri.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("two-factor", "getTOTPURI").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/two-factor-disable", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_two_factor_disable.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("two-factor", "disableTwoFactor").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/two-factor-enable", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_two_factor_enable.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("two-factor", "enableTwoFactor").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/passkey-authenticate", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_passkey_authenticate.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("passkey", "verifyPasskeyAuthentication").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/passkey-register", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_passkey_register.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("passkey", "verifyPasskeyRegistration").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/passkey-update", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_passkey_update.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("passkey", "updatePasskey").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/passkey-delete", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_passkey_delete.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("passkey", "deletePasskey").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())} else {error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/passkey-list", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_passkey_list.clone();
            async move {
                let mut endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("passkey", "listPasskeys");
                if let Some(body) = input.get("body") {endpoint=endpoint.with_body(body).unwrap();}
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/device-token", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_device_token.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("device-authorization", "deviceToken").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/device-deny", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_device_deny.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("device-authorization", "deviceDeny").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/device-approve", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_device_approve.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("device-authorization", "deviceApprove").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/device-verify", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_device_verify.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("device-authorization", "deviceVerify").with_query(&input["query"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions { headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()), ..Default::default() }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/device-code", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_device_code.clone();
            async move {
                let endpoint = alibi::endpoint::ServerEndpoint::<serde_json::Value>::new("device-authorization", "deviceCode").with_body(&input["body"]).unwrap();
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions::default()).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { if name.eq_ignore_ascii_case("set-cookie") { response.headers.append(name,value); } else { response.headers.insert(name,value); } } }
                        response.into_response()
                    }
                }
            }
        }))
        .route(
            "/__test/password",
            post(move |Json(body): Json<PasswordFixtureRequest>| {
                let auth = auth_for_password.clone();
                async move {
                    match password_fixture_operation(&auth, body).await {
                        Ok(value) => Json(value).into_response(),
                        Err(error) => (
                            axum::http::StatusCode::from_u16(error.status_code()).unwrap(),
                            Json(serde_json::json!({ "message": error.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route("/__test/server-api/magic-link-verify", post(move |request: axum::extract::Request| {
            let auth = auth_for_magic_verify.clone();
            async move {
                let (parts,body)=request.into_parts();
                let bytes=axum::body::to_bytes(body,1024*1024).await.unwrap();
                let input:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
                let original = if input["originalRequest"].as_bool()==Some(true) {
                    let mut request=alibi::AuthRequest::new(alibi::HttpMethod::Post,parts.uri.path())
                        .with_url(url::Url::parse(&format!("http://{}{}",parts.headers.get("host").unwrap().to_str().unwrap(),parts.uri)).unwrap());
                    request.headers=parts.headers.iter().filter_map(|(name,value)|value.to_str().ok().map(|value|(name.to_string(),value.to_owned()))).collect();
                    request.body=Some(bytes.to_vec());
                    Some(request)
                } else {None};
                let mut endpoint = alibi::endpoint::ServerEndpoint::<alibi::utils::json::JsValue>::new("magic-link", "magicLinkVerify");
                if let Some(query) = input.get("query") { endpoint = endpoint.with_query(query).unwrap(); }
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions {
                    headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                    request:original,
                    ..Default::default()
                }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = if error.body_absent {alibi::AuthResponse::new(error.error.status_code())}else{error.error.to_auth_response()};
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        if let Some(headers) = error.headers { for (name,value) in headers.iter() { response.headers.append(name,value); } }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/magic-link-sign-in", post(move |request: axum::extract::Request| {
            let auth = auth_for_magic_sign_in.clone();
            async move {
                let (parts,body)=request.into_parts();
                let bytes=axum::body::to_bytes(body,1024*1024).await.unwrap();
                let input:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
                let original = if input["originalRequest"].as_bool()==Some(true) {
                    let mut request=alibi::AuthRequest::new(alibi::HttpMethod::Post,parts.uri.path())
                        .with_url(url::Url::parse(&format!("http://{}{}",parts.headers.get("host").unwrap().to_str().unwrap(),parts.uri)).unwrap());
                    request.headers=parts.headers.iter().filter_map(|(name,value)|value.to_str().ok().map(|value|(name.to_string(),value.to_owned()))).collect();
                    request.body=Some(bytes.to_vec());
                    Some(request)
                } else {None};
                let mut endpoint = alibi::endpoint::ServerEndpoint::<alibi::utils::json::JsValue>::new("magic-link", "signInMagicLink");
                if let Some(body) = input.get("body") { endpoint = endpoint.with_body(body).unwrap(); }
                match auth.dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions {
                    headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                    request:original,
                    ..Default::default()
                }).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/api-key-delete", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_api_key_delete.clone();
            async move {
                let mut endpoint = alibi::endpoint::ServerEndpoint::<alibi::utils::json::JsValue>::new("api-key", "deleteApiKey");
                if let Some(body) = input.get("body") { endpoint = endpoint.with_body(body).unwrap(); }
                let options = alibi::endpoint::EndpointOptions {
                    headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                    ..Default::default()
                };
                match auth.dispatch_endpoint(endpoint, options).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/api-key-list", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_api_key_list.clone();
            async move {
                let mut endpoint = alibi::endpoint::ServerEndpoint::<alibi::utils::json::JsValue>::new("api-key", "listApiKeys");
                if let Some(query) = input.get("query") { endpoint = endpoint.with_query(query).unwrap(); }
                let options = alibi::endpoint::EndpointOptions {
                    headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                    ..Default::default()
                };
                match auth.dispatch_endpoint(endpoint, options).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        response.into_response()
                    }
                }
            }
        }))
        .route("/__test/server-api/api-key-get", post(move |Json(input): Json<serde_json::Value>| {
            let auth = auth_for_api_key_get.clone();
            async move {
                let mut endpoint = alibi::endpoint::ServerEndpoint::<alibi::utils::json::JsValue>::new("api-key", "getApiKey");
                if let Some(query) = input.get("query") { endpoint = endpoint.with_query(query).unwrap(); }
                let options = alibi::endpoint::EndpointOptions {
                    headers: input.get("headers").map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                    ..Default::default()
                };
                match auth.dispatch_endpoint(endpoint, options).await {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body { response.body = serde_json::to_vec(&*body).unwrap(); }
                        response.into_response()
                    }
                }
            }
        }))
        .route(
            "/__test/api-key/create",
            post(move |Json(body): Json<CreateKeyRequest>| {
                let auth = auth_for_api_key_create.clone();
                let plugin = api_key_for_create.clone();
                async move {
                    let ctx = auth.context();
                    match plugin.create_key(ctx, &body).await {
                        Ok(key) => Json(serde_json::to_value(key).unwrap()).into_response(),
                        Err(error) => (
                            axum::http::StatusCode::from_u16(error.status_code()).unwrap(),
                            Json(serde_json::json!({ "message": error.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/__test/api-key/update",
            post(move |Json(body): Json<UpdateKeyRequest>| {
                let auth = auth_for_api_key_update.clone();
                let plugin = api_key_for_update.clone();
                async move {
                    let ctx = auth.context();
                    match plugin.update_key(ctx, &body).await {
                        Ok(key) => Json(serde_json::to_value(key).unwrap()).into_response(),
                        Err(error) => (
                            axum::http::StatusCode::from_u16(error.status_code()).unwrap(),
                            Json(serde_json::json!({ "message": error.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/__test/api-key/verify",
            post(move |Json(body): Json<VerifyApiKeyBody>| {
                let auth = auth_for_api_key_verify.clone();
                let plugin = api_key_plugin.clone();
                async move {
                    let ctx = auth.context();
                    let input = VerifyApiKey {
                        key: &body.key,
                        config_id: body.config_id.as_deref(),
                        permissions: body.permissions.as_ref(),
                    };
                    match plugin.verify_api_key(&input, ctx).await {
                        Ok(key) => {
                            Json(serde_json::json!({ "valid": true, "error": null, "key": key }))
                                .into_response()
                        }
                        Err(ApiKeyVerificationError::Validation(error)) => {
                            Json(serde_json::json!({
                                "valid": false, "error": error, "key": null,
                            }))
                            .into_response()
                        }
                        Err(ApiKeyVerificationError::Internal(error) | ApiKeyVerificationError::ExplicitValidator(error)) => {
                            tracing::error!(%error, "API key verification failed");
                            (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({
                                    "message": error.to_string(),
                                })),
                            )
                                .into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/__test/verification-email",
            get(move |Query(query): Query<EmailQuery>| {
                let verification_outbox = verification_outbox_for_get.clone();
                async move {
                    let record = verification_outbox.lock().await.get(&query.email).cloned();
                    match record {
                        Some(record) => (
                            axum::http::StatusCode::OK,
                            Json(serde_json::to_value(record).unwrap()),
                        ),
                        None => (
                            axum::http::StatusCode::NOT_FOUND,
                            Json(serde_json::json!({ "message": "Not found" })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/__test/change-email-confirmation",
            get(move |Query(query): Query<EmailQuery>| {
                let change_email_outbox = change_email_outbox_for_get.clone();
                async move {
                    let record = change_email_outbox.lock().await.get(&query.email).cloned();
                    match record {
                        Some(record) => (
                            axum::http::StatusCode::OK,
                            Json(serde_json::to_value(record).unwrap()),
                        ),
                        None => (
                            axum::http::StatusCode::NOT_FOUND,
                            Json(serde_json::json!({ "message": "Not found" })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/__test/reset-password-token",
            get(move |Query(query): Query<ResetTokenQuery>| {
                let reset_outbox = reset_outbox_for_token.clone();
                async move {
                    let delivery = reset_outbox.lock().await.get(&query.email).cloned();
                    match delivery {
                        Some(delivery) => (
                            axum::http::StatusCode::OK,
                            Json(serde_json::json!(delivery)),
                        ),
                        None => (
                            axum::http::StatusCode::NOT_FOUND,
                            Json(serde_json::json!({ "message": "Not found" })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/__test/two-factor-otp",
            get(move |Query(query): Query<EmailQuery>| {
                let two_factor_otp_outbox = two_factor_otp_outbox_for_get.clone();
                async move {
                    let record = two_factor_otp_outbox
                        .lock()
                        .await
                        .get(&query.email)
                        .cloned();
                    match record {
                        Some(otp) => (
                            axum::http::StatusCode::OK,
                            Json(serde_json::json!({ "otp": otp })),
                        ),
                        None => (
                            axum::http::StatusCode::NOT_FOUND,
                            Json(serde_json::json!({ "message": "Not found" })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/__test/view-backup-codes",
            get(move |Query(query): Query<UserIdQuery>| {
                let auth = auth_for_view_backup_codes.clone();
                async move {
                    match auth
                        .dispatch_endpoint(TwoFactorPlugin::view_backup_codes_endpoint(query.user_id), Default::default())
                        .await
                        .map_err(|error| error.error)
                        .and_then(|output| output.decode())
                    {
                        Ok(output) => (
                            axum::http::StatusCode::OK,
                            Json(serde_json::json!({
                                "status": output.status,
                                "backupCodes": output.backup_codes,
                            })),
                        ),
                        Err(error) => (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({
                                "message": error.to_string(),
                            })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/__test/residue",
            get(move || {
                let database = database_for_residue.clone();
                async move {
                    match database_residue(&database).await {
                        Ok(residue) => (
                            axum::http::StatusCode::OK,
                            Json(serde_json::Value::Object(residue)),
                        ),
                        Err(error) => (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "message": error.to_string() })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/__test/reset-state",
            post(move || {
                let ott_reset = ott_reset.clone();
                let scim_reset = scim_reset.clone();
                let rate_limit_reset = rate_limit_reset.clone();
                let stripe_reset = stripe_reset.clone();
                let api_key_storage_reset = api_key_storage_reset.clone();
                let verification_storage_reset = verification_storage_reset.clone();
                let user_validation_app = user_validation_app.clone();
                let registration_receipts = registration_receipts.clone();
                let passkey_auth_events = passkey_auth_events.clone();
                let backup_receipts = backup_receipts.clone();
                let phone_controls = phone_controls.clone();
                let otp_outbox = otp_outbox_for_reset.clone();
                let magic_outbox = magic_outbox_for_reset.clone();
                let siwe_state = siwe_state.clone();
                let multiple_session_counter = multiple_session_counter.clone();
                let reset_outbox = reset_outbox_for_reset.clone();
                let verification_outbox = verification_outbox_for_reset.clone();
                let change_email_outbox = change_email_outbox_for_reset.clone();
                let two_factor_otp_outbox = two_factor_otp_outbox_for_reset.clone();
                let two_factor_otp_controls = two_factor_otp_controls.clone();
                let reset_mode = reset_mode_for_reset.clone();
                let oauth_mode = oauth_mode_for_reset.clone();
                let social_profile = social_profile_for_reset.clone();
                let github_profile = github_profile_for_reset.clone();
                let social_id_token_valid = social_id_token_valid_for_reset.clone();
                let database = database_for_reset.clone();
                let railway_reset=railway_reset.clone();
                let reddit_reset=reddit_reset.clone();
                let provider_batch_reset=provider_batch_reset.clone();
                let polar_reset=polar_reset.clone();
                let notion_reset=notion_reset.clone();
                let paypal_reset=paypal_reset.clone();
                let generic_discovery_reset=generic_discovery_reset.clone();
                let generic_token_reset=generic_token_reset.clone();
                let paybin_reset=paybin_reset.clone();
                let cloudflare_reset=cloudflare_reset.clone();
                let cognito_reset=cognito_reset.clone();
                let additional_fields_reset=additional_fields_reset.clone();
                let dropbox_reset=dropbox_reset.clone();
                let facebook_reset=facebook_reset.clone();
                let figma_reset=figma_reset.clone();
                let microsoft_reset=microsoft_reset.clone();
                let huggingface_reset=huggingface_reset.clone();
                let linkedin_reset=linkedin_reset.clone();
                let kakao_reset=kakao_reset.clone();
                let line_reset = line_reset.clone();
                let linear_reset=linear_reset.clone();
                let naver_reset=naver_reset.clone();
                let kick_reset=kick_reset.clone();
                let atlassian_reset=atlassian_reset.clone();
                let apple_reset = apple_reset.clone();
                let social_provider_reset = social_provider_reset.clone();
                let oauth_proxy_reset = oauth_proxy_reset.clone();
                let cookie_proxy_reset = cookie_proxy_reset.clone();
                let managed_proxy_reset = managed_proxy_reset.clone();
                let invitation_acceptance_reset = invitation_acceptance_reset.clone();
                let invitation_lifecycle_reset = invitation_lifecycle_reset.clone();
                let anonymous_reset = anonymous_reset.clone();
                let postgres_schema_reset = postgres_schema_reset.clone();
                async move {
                    ott_reset.reset();
                    scim_reset().await;
                    rate_limit_reset().await;
                    if let Err(error) = stripe_reset.reset().await {
                        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"message":error.to_string()})));
                    }
                    if let Err(error)=fixtures::application_device_grant_fixture::reset(&database).await {return (axum::http::StatusCode::INTERNAL_SERVER_ERROR,Json(serde_json::json!({"message":error.to_string()})));}
                    api_key_storage_reset.reset().await;
                    railway_reset.reset().await;
                    reddit_reset.reset().await;
                    provider_batch_reset.reset().await;
                    polar_reset.reset().await;
                    notion_reset.reset().await;
                    paypal_reset.reset().await;
                    generic_discovery_reset.reset().await;
                    generic_token_reset.reset().await;
                    paybin_reset.reset().await;
                    cloudflare_reset.reset().await;
                    cognito_reset.reset().await;
                    if let Err(error) = additional_fields_reset.reset().await {
                        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"message":error.to_string()})));
                    }
                    dropbox_reset.reset().await;
                    facebook_reset.reset().await;
                    figma_reset.reset().await;
                    microsoft_reset.reset().await;
                    huggingface_reset.reset().await;
                    linkedin_reset.reset().await;
                    kakao_reset.reset().await;
                    line_reset.reset().await;
                    linear_reset.reset().await;
                    naver_reset.reset().await;
                    kick_reset.reset().await;
                    atlassian_reset.reset().await;
                    apple_reset.reset().await;
                    social_provider_reset.reset().await;
                    if let Err(error) = oauth_proxy_reset.reset().await {
                        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"message":error.to_string()})));
                    }
                    if let Err(error) = cookie_proxy_reset.reset().await {
                        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"message":error.to_string()})));
                    }
                    if let Err(error) = managed_proxy_reset.reset().await {
                        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"message":error.to_string()})));
                    }
                    invitation_acceptance_reset.reset().await;
                    invitation_lifecycle_reset.reset().await;
                    anonymous_reset.reset();
                    user_validation_app.reset();
                    verification_storage_reset.reset();
                    siwe_fixture::reset(&siwe_state).await;
                    multiple_session_counter.store(0, std::sync::atomic::Ordering::SeqCst);
                    registration_receipts.reset();
                    passkey_auth_events.lock().unwrap().clear();
                    backup_receipts.reset();
                    if let Err(error) = postgres_schema_reset.reset().await {
                        return (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "message": error.to_string() })),
                        );
                    }
                    if let Err(error) = reset_database_state(&database).await {
                        return (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "message": error.to_string() })),
                        );
                    }
                    phone_controls.reset().await;
                    otp_outbox.lock().await.clear();
                    magic_outbox.lock().await.clear();
                    reset_outbox.lock().await.clear();
                    verification_outbox.lock().await.clear();
                    change_email_outbox.lock().await.clear();
                    two_factor_otp_outbox.lock().await.clear();
                    two_factor_otp_controls.reset().await;
                    *reset_mode.lock().await = ResetPasswordMode::Capture;
                    *oauth_mode.lock().await = OAuthRefreshMode::Success;
                    *social_profile.lock().await = default_social_profile();
                    *github_profile.lock().await = default_github_profile();
                    *social_id_token_valid.lock().await = true;
                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({ "status": true })),
                    )
                }
            }),
        )
        .route(
            "/__test/set-reset-password-mode",
            post(move |Json(body): Json<ModeRequest>| {
                let reset_mode = reset_mode_for_set.clone();
                async move {
                    *reset_mode.lock().await = if body.mode == "throw" {
                        ResetPasswordMode::Fail
                    } else {
                        ResetPasswordMode::Capture
                    };
                    Json(serde_json::json!({ "status": true }))
                }
            }),
        )
        .route(
            "/__test/seed-reset-password-token",
            post(move |Json(body): Json<SeedResetPasswordRequest>| {
                let auth = auth_for_reset_seed.clone();
                async move {
                    let user = match auth.store().get_user_by_email(&alibi::utils::json::JsString::from(body.email)).await {
                        Ok(Some(user)) => user,
                        Ok(None) => {
                            return (
                                axum::http::StatusCode::NOT_FOUND,
                                Json(serde_json::json!({ "message": "User not found" })),
                            );
                        }
                        Err(error) => {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    let expires_at = match parse_rfc3339(&body.expires_at) {
                        Ok(expires_at) => expires_at,
                        Err(error) => {
                            return (
                                axum::http::StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    if let Err(error) = auth
                        .store()
                        .create_verification(CreateVerification {
                            identifier: format!("reset-password:{}", body.token),
                            value: user.id.to_string(),
                            expires_at,
                        })
                        .await
                    {
                        return (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "message": error.to_string() })),
                        );
                    }

                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({ "status": true })),
                    )
                }
            }),
        )
        .route(
            "/__test/seed-delete-user-token",
            post(move |Json(body): Json<SeedDeleteUserTokenRequest>| {
                let auth = auth_for_delete_seed.clone();
                async move {
                    let user = match auth.store().get_user_by_email(&alibi::utils::json::JsString::from(body.email)).await {
                        Ok(Some(user)) => user,
                        Ok(None) => {
                            return (
                                axum::http::StatusCode::NOT_FOUND,
                                Json(serde_json::json!({ "message": "User not found" })),
                            );
                        }
                        Err(error) => {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    let expires_at = match parse_rfc3339(&body.expires_at) {
                        Ok(expires_at) => expires_at,
                        Err(error) => {
                            return (
                                axum::http::StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    if let Err(error) = auth
                        .store()
                        .create_verification(CreateVerification {
                            identifier: format!("delete-account-{}", body.token),
                            value: user.id.to_string(),
                            expires_at,
                        })
                        .await
                    {
                        return (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "message": error.to_string() })),
                        );
                    }

                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({ "status": true })),
                    )
                }
            }),
        )
        .route(
            "/__test/remove-credential-account",
            post(move |Json(body): Json<RemoveCredentialAccountRequest>| {
                let auth = auth_for_remove_credential.clone();
                async move {
                    let user = match auth.store().get_user_by_email(&alibi::utils::json::JsString::from(body.email)).await {
                        Ok(Some(user)) => user,
                        Ok(None) => {
                            return (
                                axum::http::StatusCode::NOT_FOUND,
                                Json(serde_json::json!({ "message": "User not found" })),
                            );
                        }
                        Err(error) => {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    let accounts = match auth.store().get_user_accounts(&user.id.to_string()).await
                    {
                        Ok(accounts) => accounts,
                        Err(error) => {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    for account in accounts {
                        if account.provider_id() == "credential" {
                            if let Err(error) = auth.store().delete_account(&account.id()).await {
                                return (
                                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(serde_json::json!({ "message": error.to_string() })),
                                );
                            }
                        }
                    }

                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({ "status": true })),
                    )
                }
            }),
        )
        .route(
            "/__test/promote-admin",
            post(move |Json(body): Json<RemoveCredentialAccountRequest>| {
                let auth = auth_for_promote_admin.clone();
                async move {
                    let user = match auth.store().get_user_by_email(&alibi::utils::json::JsString::from(body.email)).await {
                        Ok(Some(user)) => user,
                        Ok(None) => {
                            return (
                                axum::http::StatusCode::NOT_FOUND,
                                Json(serde_json::json!({ "message": "User not found" })),
                            );
                        }
                        Err(error) => {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    if let Err(error) = auth
                        .store()
                        .update_user(
                            &user.id(),
                            alibi::prelude::UpdateUser {
                                role: Some("admin".to_string()),
                                ..Default::default()
                            },
                        )
                        .await
                    {
                        return (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "message": error.to_string() })),
                        );
                    }

                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({ "status": true })),
                    )
                }
            }),
        )
        .route(
            "/__test/set-oauth-refresh-mode",
            post(move |Json(body): Json<ModeRequest>| {
                let oauth_mode = oauth_mode_for_set.clone();
                async move {
                    *oauth_mode.lock().await = if body.mode == "error" {
                        OAuthRefreshMode::Error
                    } else {
                        OAuthRefreshMode::Success
                    };
                    Json(serde_json::json!({ "status": true }))
                }
            }),
        )
        .route(
            "/__test/set-social-profile",
            post(move |Json(body): Json<SetSocialProfileRequest>| {
                let social_profile = social_profile_for_set.clone();
                let social_id_token_valid = social_id_token_valid_for_set.clone();
                async move {
                    let mut profile = social_profile.lock().await;
                    if let Some(sub) = body.sub {
                        profile.sub = sub;
                    }
                    if let Some(email) = body.email {
                        profile.email = email;
                    }
                    if let Some(name) = body.name {
                        profile.name = name;
                    }
                    if body.image.is_some() {
                        profile.image = body.image;
                    }
                    if let Some(email_verified) = body.email_verified {
                        profile.email_verified = email_verified;
                    }
                    if let Some(id_token_valid) = body.id_token_valid {
                        *social_id_token_valid.lock().await = id_token_valid;
                    }
                    Json(serde_json::json!({
                        "status": true,
                        "profile": &*profile,
                        "idTokenValid": *social_id_token_valid.lock().await,
                    }))
                }
            }),
        )
        .route("/__test/github-email-transport", get(move || {
            let profile = github_profile_for_transport_get.clone();
            async move { Json(profile.lock().await.requests.clone()) }
        }).post(move |Json(body): Json<Value>| {
            let profile = github_profile_for_transport_set.clone();
            async move {
                let mut profile = profile.lock().await;
                profile.emails_status = body["status"].as_u64().unwrap() as u16;
                profile.requests.clear();
                Json(json!({"status": profile.emails_status}))
            }
        }))
        .route(
            "/__test/set-github-profile",
            post(move |Json(body): Json<SetGitHubProfileRequest>| {
                let github_profile = github_profile_for_set.clone();
                async move {
                    let mut profile = github_profile.lock().await;
                    if let Some(id) = body.id {
                        profile.id = id;
                    }
                    if let Some(login) = body.login {
                        profile.login = login;
                    }
                    if let Some(name) = body.name {
                        profile.name = Some(name);
                    }
                    if let Some(email) = body.email {
                        profile.email = Some(email);
                    }
                    if let Some(avatar_url) = body.avatar_url {
                        profile.avatar_url = Some(avatar_url);
                    }
                    if let Some(emails) = body.emails {
                        profile.emails = emails;
                    }
                    Json(serde_json::json!({
                        "status": true,
                        "profile": &*profile,
                    }))
                }
            }),
        )
        .route(
            "/__test/seed-oauth-account",
            post(move |Json(body): Json<SeedOAuthAccountRequest>| {
                let auth = auth_for_oauth_seed.clone();
                let db_for_oauth_seed = db_for_oauth_seed.clone();
                async move {
                    let timestamps = match (&body.created_at, &body.updated_at) {
                        (None, None) => None,
                        (Some(created), Some(updated)) if parse_rfc3339(created).is_ok() && parse_rfc3339(updated).is_ok() => Some((created.clone(), updated.clone())),
                        _ => return (axum::http::StatusCode::BAD_REQUEST, Json(serde_json::json!({"message":"Both valid account timestamps required"}))),
                    };
                    let user = match auth.store().get_user_by_email(&alibi::utils::json::JsString::from(body.email)).await {
                        Ok(Some(user)) => user,
                        Ok(None) => {
                            return (
                                axum::http::StatusCode::NOT_FOUND,
                                Json(serde_json::json!({ "message": "User not found" })),
                            );
                        }
                        Err(error) => {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    let provider_id = body.provider_id.unwrap_or_else(|| "mock".to_string());
                    let account_id = body
                        .account_id
                        .unwrap_or_else(|| "mock-account-id".to_string());
                    let access_token_expires_at = match body
                        .access_token_expires_at
                        .as_deref()
                        .map(parse_rfc3339)
                        .transpose()
                    {
                        Ok(value) => value,
                        Err(error) => {
                            return (
                                axum::http::StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };
                    let refresh_token_expires_at = match body
                        .refresh_token_expires_at
                        .as_deref()
                        .map(parse_rfc3339)
                        .transpose()
                    {
                        Ok(value) => value,
                        Err(error) => {
                            return (
                                axum::http::StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    let accounts = match auth.store().get_user_accounts(&user.id.to_string()).await
                    {
                        Ok(accounts) => accounts,
                        Err(error) => {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };
                    let existing = accounts.iter().find(|account|
                        account.provider_id() == provider_id && account.account_id() == account_id
                    );
                    let result = if let Some(existing) = existing {
                        auth.store().update_account(&existing.id(), alibi::UpdateAccount {
                            provider_token_nulls: [body.access_token.is_none(), body.refresh_token.is_none(), body.id_token.is_none()],
                            access_token: body.access_token,
                            refresh_token: body.refresh_token,
                            id_token: body.id_token,
                            access_token_expires_at,
                            refresh_token_expires_at,
                            scope: body.scope,
                            ..Default::default()
                        }).await
                    } else {
                        auth.store().create_account(CreateAccount {
                            additional_fields: Default::default(),
                            user_id: user.id.to_string(),
                            account_id: account_id.into(),
                            provider_id,
                            access_token: body.access_token,
                            refresh_token: body.refresh_token,
                            id_token: body.id_token,
                            access_token_expires_at,
                            refresh_token_expires_at,
                            scope: body.scope,
                            password: None,
                        }).await
                    };
                    let account = match result {
                        Ok(account) => account,
                        Err(error) => {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": error.to_string() })),
                            );
                        }
                    };

                    if let Some((created, updated)) = timestamps {
                        use alibi::seaorm::sea_orm::{ConnectionTrait, DbBackend, Statement};
                        let result: AuthResult<serde_json::Value> = async {
                            db_for_oauth_seed.execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite,
                                "UPDATE \"account\" SET \"createdAt\"=?,\"updatedAt\"=? WHERE id=?", [created.into(),updated.into(),account.id().into()])).await.map_err(|error| AuthError::Internal(error.to_string()))?;
                            let row = db_for_oauth_seed.query_one_raw(Statement::from_sql_and_values(DbBackend::Sqlite,
                                "SELECT \"createdAt\" AS createdAt,\"updatedAt\" AS updatedAt FROM \"account\" WHERE id=?", [account.id().into()])).await.map_err(|error|AuthError::Internal(error.to_string()))?.ok_or_else(||AuthError::Internal("Seeded account missing".into()))?;
                            Ok(serde_json::json!({"createdAt":row.try_get::<String>("","createdAt").map_err(|error|AuthError::Internal(error.to_string()))?,"updatedAt":row.try_get::<String>("","updatedAt").map_err(|error|AuthError::Internal(error.to_string()))?}))
                        }.await;
                        return match result {
                            Ok(timestamps) => (axum::http::StatusCode::OK,Json(serde_json::json!({"status":true,"accountId":account.id(),"timestamps":timestamps}))),
                            Err(error) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR,Json(serde_json::json!({"message":error.to_string()}))),
                        };
                    }
                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({ "status": true, "accountId": account.id() })),
                    )
                }
            }),
        )
        .route(
            "/__test/github/oauth/token",
            post(move || {
                let oauth_mode = oauth_mode_for_github_token.clone();
                async move {
                    if *oauth_mode.lock().await == OAuthRefreshMode::Error {
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({
                                "error": "invalid_grant",
                                "error_description": "invalid refresh token",
                            })),
                        );
                    }

                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({
                            "access_token": "github-access-token",
                            "refresh_token": "github-refresh-token",
                            "expires_in": 3600,
                            "refresh_token_expires_in": 7200,
                            "scope": "read:user user:email",
                            "token_type": "bearer",
                        })),
                    )
                }
            }),
        )
        .route(
            "/__test/github/user",
            get(move || {
                let github_profile = github_profile_for_user.clone();
                async move {
                    let mut locked = github_profile.lock().await;
                    locked.requests.push("/user".into());
                    let profile = locked.clone();
                    Json(serde_json::json!({
                        "id": profile.id,
                        "login": profile.login,
                        "name": profile.name,
                        "email": profile.email,
                        "avatar_url": profile.avatar_url,
                    }))
                }
            }),
        )
        .route(
            "/__test/github/user/emails",
            get(move || {
                let github_profile = github_profile_for_emails.clone();
                async move {
                    let mut profile = github_profile.lock().await;
                    profile.requests.push("/user/emails".into());
                    let body = if profile.emails_status == 200 { json!(profile.emails) } else { json!({"message": "Configured ancillary request failure"}) };
                    (StatusCode::from_u16(profile.emails_status).unwrap(), Json(body))
                }
            }),
        )
        .route(
            "/__test/oauth/authorize",
            get(|Query(query): Query<HashMap<String, String>>| async move {
                let Some(redirect_uri) = query.get("redirect_uri") else {
                    return (
                        axum::http::StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "message": "redirect_uri is required" })),
                    )
                        .into_response();
                };
                let Some(state) = query.get("state") else {
                    return (
                        axum::http::StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "message": "state is required" })),
                    )
                        .into_response();
                };
                let mut url = match url::Url::parse(redirect_uri) {
                    Ok(url) => url,
                    Err(error) => {
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "message": error.to_string() })),
                        )
                            .into_response();
                    }
                };
                url.query_pairs_mut()
                    .append_pair("code", "compat-code")
                    .append_pair("state", state);
                axum::response::Redirect::to(url.as_ref()).into_response()
            }),
        )
        .route(
            "/__test/oauth/token",
            post(move || {
                let oauth_mode = oauth_mode_for_token.clone();
                async move {
                    if *oauth_mode.lock().await == OAuthRefreshMode::Error {
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({
                                "error": "invalid_grant",
                                "error_description": "invalid refresh token",
                            })),
                        );
                    }

                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({
                            "access_token": "new-access-token",
                            "refresh_token": "new-refresh-token",
                            "id_token": "google-id-token",
                            "expires_in": 3600,
                            "refresh_token_expires_in": 7200,
                            "scope": "openid,email,profile",
                        })),
                    )
                }
            }),
        )
        .route(
            "/__test/oauth/userinfo",
            get(|| async {
                Json(serde_json::json!({
                    "id": "mock-account-id",
                    "email": "mock@example.com",
                    "name": "Mock OAuth User",
                    "image": serde_json::Value::Null,
                    "emailVerified": true,
                }))
            }),
        )
        .merge(totp_router)
        .merge(policy_router)
        .merge(two_factor_otp_router)
        .merge(delivery_router)
        .merge(ott_router)
        .merge(jwt_router)
        .merge(device_profiles)
        .merge(client_ip_router)
        .merge(rate_limit_router)
        .merge(team_router)
        .merge(creation_router)
        .merge(creation_hooks_router)
        .merge(update_hooks_router)
        .merge(pending_lookup_router)
        .merge(member_role_hooks_router)
        .merge(member_addition_router)
        .merge(member_removal_hooks_router)
        .merge(deletion_hooks_router)
        .nest("/api/auth", auth_router)
        .with_state(auth)
        .merge(session_adapter_failure_router)
        .merge(database_delete_hooks_router)
        .merge(factor_table_router)
        .merge(api_key_schema_router)
        .merge(postgres_schema_router)
        .merge(error_page_router)
        .merge(error_url_router)
        .merge(railway_router)
        .merge(reddit_router)
        .merge(provider_batch_router)
        .merge(polar_router)
        .merge(notion_router)
        .merge(paypal_router)
        .merge(generic_discovery_router)
        .merge(generic_token_router)
        .merge(paybin_router)
        .merge(cloudflare_router)
        .merge(cognito_router)
        .merge(additional_fields_router)
        .merge(dropbox_router)
        .merge(facebook_router)
        .merge(figma_router)
        .merge(microsoft_router)
        .merge(huggingface_router)
        .merge(linkedin_router)
        .merge(kakao_router)
        .merge(line_router)
        .merge(linear_router)
        .merge(naver_router)
        .merge(kick_router)
        .merge(atlassian_router)
        .merge(apple_router)
        .merge(social_provider_router)
        .merge(oauth_proxy_router)
        .merge(cookie_proxy_router)
        .merge(oauth_popup_router)
        .merge(managed_proxy_router)
        .merge(anonymous_router)
        .merge(membership_router)
        .merge(invitation_acceptance_router)
        .merge(invitation_lifecycle_router)
        .merge(verification_profile_router)
        .merge(account_linking_router)
        .merge(session_profile_router)
        .merge(bearer_router)
        .merge(captcha_router)
        .merge(api_error_router)
        .merge(fixtures::error_page_fixture::router(config.clone()))
        .merge(dispatch_router)
        .merge(physical_cookie_router)
        .merge(server_error_router)
        .merge(server_endpoint_router)
        .merge(framework_router)
        .merge(fixtures::utility_fixture::router())
        .merge(fixtures::base_url_fixture::router())
        .merge(fixtures::oauth_authorization_urls_fixture::router())
        .merge(fixtures::oauth_request_values_fixture::router())
        .merge(fixtures::secret_rotation_fixture::router())
        .merge(fixtures::request_state_fixture::router(config.clone()))
        .merge(fixtures::startup_diagnostics_fixture::router(config.clone()))
        .merge(fixtures::context_defaults_fixture::router(secret))
        .merge(server_endpoint_cache_router)
        .merge(server_endpoint_version_router)
        .merge(server_endpoint_dynamic_router)
        .merge(multiple_session_router)
        .merge(custom_session_router)
        .merge(managed_secrets_router)
        .merge(admin_permission_router)
        .merge(admin_banned_message_router)
        .merge(api_key_generation_router)
        .merge(api_key_options_router)
        .merge(api_key_org_static_router)
        .merge(api_key_no_default_router)
        .merge(api_key_storage_router)
        .merge(api_key_background_router)
        .merge(api_key_hook_router)
        .merge(session_fields_router)
        .merge(session_cookie_cache_router)
        .merge(user_lifecycle_router)
        .merge(open_api_router)
        .merge(oauth_provider_router)
        .merge(expo_router)
        .merge(electron_router)
        .merge(stripe_router)
        .merge(memory_adapter_router)
        .merge(fixtures::database_limits_fixture::router(&config))
        .merge(cimd_router)
        .merge(fixtures::cimd_validation_fixture::router())
        .merge(mcp_admission_router)
        .route(
            "/__test/mcp/jwks",
            get({
                let auth = mcp_router.clone();
                move || async move {
                    use tower::ServiceExt;
                    auth.oneshot(
                        axum::http::Request::get("/api/auth/jwks")
                            .body(axum::body::Body::empty())
                            .expect("static request is valid"),
                    )
                    .await
                    .expect("auth router is infallible")
                }
            }),
        )
        .route_service(
            "/.well-known/oauth-protected-resource",
            mcp_router.clone().into_service(),
        )
        .route_service(
            "/.well-known/oauth-protected-resource/mcp",
            mcp_router.into_service(),
        )
        .merge(sso_router)
        .merge(sso_memory_router)
        .merge(oauth_memory_router)
        .merge(scim_router)
        .merge(scim_memory_router)
        .merge(sso_date_router)
        .merge(passkey_auth_router)
        .merge(passkey_router)
        .merge(registration_router)
        .merge(set_password_router)
        .merge(one_tap_router)
        .merge(google_id_router)
        .merge(otp_router)
        .merge(last_login_router)
        .merge(jwt_keyring_router)
        .merge(jwt_remote_router)
        .merge(verification_storage_router)
        .merge(signup_policy_router)
        .merge(compromised_password_router)
        .merge(user_validation_router)
        .merge(magic_router)
        .merge(siwe_profile_router)
        .merge(phone_router);

    let app = app
        .layer(axum::middleware::from_fn_with_state(
            probe.clone(),
            organization_transport_probe::observe,
        ))
        .merge(organization_transport_probe::router(probe));

    let addr = format!("0.0.0.0:{port}");
    println!("[rust-server] Listening on http://localhost:{port}");
    println!("READY");

    let listener = TcpListener::bind(&addr).await?;
    // Resolve the complete profile router once. Passing Router directly to
    // serve repeats with_state(()) and clones its route tables per connection.
    axum::serve(listener, app.into_make_service())
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("register fixture SIGTERM");
        tokio::select! {
            _ = terminate.recv() => {},
            _ = tokio::signal::ctrl_c() => {},
        }
    }
    #[cfg(not(unix))]
    {
        drop(tokio::signal::ctrl_c().await);
    }
}

/// The pinned upstream release this fixture claims parity with; the harness
/// refuses to compare against a reference server reporting another version.
const UPSTREAM_VERSION: &str = "1.7.29";

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct I18nOptionsProbe {
    translations: std::collections::BTreeMap<String, alibi::plugins::i18n::TranslationDictionary>,
    default_locale: Option<String>,
    detection: Option<Vec<String>>,
    locale_cookie: Option<String>,
    user_locale_field: Option<String>,
}

impl I18nOptionsProbe {
    fn plugin<S: alibi::AuthSchema>(self) -> AuthResult<alibi::plugins::i18n::I18nPlugin<S>> {
        use alibi::plugins::i18n::{I18nPlugin, LocaleDetectionStrategy};

        let mut plugin = I18nPlugin::new(self.translations)?;
        if let Some(locale) = self.default_locale {
            plugin.default_locale = locale;
        }
        if let Some(detection) = self.detection {
            plugin.detection = detection
                .into_iter()
                .filter_map(|strategy| {
                    Some(match strategy.as_str() {
                        "header" => LocaleDetectionStrategy::Header,
                        "cookie" => LocaleDetectionStrategy::Cookie,
                        "session" => LocaleDetectionStrategy::Session,
                        "callback" => LocaleDetectionStrategy::Callback,
                        _ => return None,
                    })
                })
                .collect();
        }
        if let Some(cookie) = self.locale_cookie {
            plugin.locale_cookie = cookie;
        }
        if let Some(field) = self.user_locale_field {
            plugin.user_locale_field = field;
        }
        Ok(plugin)
    }
}

async fn i18n_options(Json(input): Json<I18nOptionsProbe>) -> Json<serde_json::Value> {
    use alibi::plugins::i18n::LocaleDetectionStrategy;
    use serde_json::json;

    match input.plugin::<TestSchema>() {
        Ok(plugin) => {
            let detection: Vec<_> = plugin
                .detection
                .iter()
                .map(|strategy| match strategy {
                    LocaleDetectionStrategy::Header => "header",
                    LocaleDetectionStrategy::Cookie => "cookie",
                    LocaleDetectionStrategy::Session => "session",
                    LocaleDetectionStrategy::Callback => "callback",
                })
                .collect();
            Json(json!({
                "defaultLocale": plugin.default_locale,
                "detection": detection,
                "localeCookie": plugin.locale_cookie,
                "userLocaleField": plugin.user_locale_field,
            }))
        }
        Err(AuthError::Internal(message)) => Json(json!({ "error": message })),
        Err(error) => Json(json!({ "error": error.to_string() })),
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct I18nDirectProbe {
    #[serde(flatten)]
    options: I18nOptionsProbe,
    callback_locale: Option<String>,
}

struct I18nRequestlessLocale(String);

#[async_trait::async_trait]
impl alibi::plugins::i18n::GetLocale<alibi::store::StatelessSchema> for I18nRequestlessLocale {
    async fn get_locale(
        &self,
        call: &alibi::endpoint::EndpointCall,
        _: &alibi::AuthContext<alibi::store::StatelessSchema>,
    ) -> AuthResult<Option<String>> {
        Ok(call.request().is_none().then(|| self.0.clone()))
    }
}

async fn i18n_direct(Json(input): Json<I18nDirectProbe>) -> axum::response::Response {
    use alibi::endpoint::{EndpointOptions, EndpointResponse, ServerEndpoint};
    use alibi::plugins::i18n::LocaleDetectionStrategy;

    let run = async {
        let mut plugin = input.options.plugin()?;
        if let Some(locale) = input.callback_locale {
            plugin.detection = vec![LocaleDetectionStrategy::Callback];
            plugin.get_locale = Some(Arc::new(I18nRequestlessLocale(locale)));
        }
        let config = AuthConfig::new("alibi-parity-synthetic-probe-secret-42")
            .base_url("http://localhost:3000");
        let auth = AuthBuilder::in_memory(config)
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new())
            .plugin(plugin)
            .build()
            .await?;
        let endpoint = ServerEndpoint::<Value>::new("email-password", "signInEmail")
            .with_body(&json!({ "email": "missing@example.test", "password": "wrongpassword" }))?;
        match auth
            .dispatch_endpoint(endpoint, EndpointOptions::default())
            .await
        {
            Ok(output) => output.into_response(),
            Err(error) => {
                let mut response = EndpointResponse::error(error.error);
                if let Some(body) = error.body {
                    response = response.with_error_body(*body);
                }
                response.to_response()
            }
        }
    };
    match run.await {
        Ok(response) => response.into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response(),
    }
}

async fn i18n_dictionaries()
-> Result<Json<std::collections::BTreeMap<String, String>>, axum::http::StatusCode> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};

    let dictionaries = alibi::plugins::i18n::locales()
        .into_iter()
        .map(|(locale, dictionary)| {
            let bytes = serde_json::to_vec(&dictionary)?;
            Ok((locale, URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))))
        })
        .collect::<Result<_, serde_json::Error>>()
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(dictionaries))
}

async fn health_check() -> impl IntoResponse {
    let backend = if cfg!(feature = "seaorm") {
        "seaorm"
    } else {
        "sqlx"
    };
    axum::Json(serde_json::json!({
        "ok": true,
        "upstreamVersion": UPSTREAM_VERSION,
        "backend": backend,
        "assuranceRunId": std::env::var("COMPAT_ASSURANCE_RUN_ID").ok(),
    }))
}

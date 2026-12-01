//! Server-only helpers for integration tests with a dedicated auth instance.
pub mod adapter;
pub mod scim;

use alibi_core::field_policy::FieldValues;
use alibi_core::user_validation::UserValidationSource;
use alibi_core::utils::cookie_utils::{
    related_cookie_name, session_token_cookie_attributes, sign_cookie_value,
};
use alibi_core::{
    AuthContext, AuthError, AuthInitContext, AuthPlugin, AuthRequest, AuthResponse, AuthResult,
    AuthRoute, AuthSchema, AuthSession, CreateMember, CreateOrganization, CreateSession,
    CreateUser, Headers, Member, Organization,
};
use chrono::Utc;
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct OtpStore(Arc<Mutex<HashMap<String, String>>>);

impl OtpStore {
    fn capture(&self, identifier: &str, value: &str) {
        let otp = value.split_once(':').map_or(value, |(otp, _)| otp);
        if identifier.is_empty() || otp.is_empty() {
            return;
        }
        let identifier = [
            "email-verification-otp-",
            "sign-in-otp-",
            "forget-password-otp-",
            "phone-verification-otp-",
        ]
        .into_iter()
        .find_map(|prefix| identifier.strip_prefix(prefix))
        .unwrap_or(identifier);
        if let Ok(mut entries) = self.0.lock() {
            _ = entries.insert(identifier.into(), otp.into());
        }
    }
}

#[derive(Clone)]
struct Installed {
    capture_otp: Option<OtpStore>,
}

pub struct TestUtilsPlugin {
    capture_otp: bool,
}

impl TestUtilsPlugin {
    #[must_use]
    pub const fn new() -> Self {
        Self { capture_otp: false }
    }

    /// Capture verification codes in the instance's test context.
    #[must_use]
    pub const fn capture_otp(mut self, enabled: bool) -> Self {
        self.capture_otp = enabled;
        self
    }
}

impl Default for TestUtilsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl<S: AuthSchema> AuthPlugin<S> for TestUtilsPlugin {
    fn name(&self) -> &'static str {
        "test-utils"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        Vec::new()
    }

    async fn on_init(&self, context: &mut AuthInitContext<S>) -> AuthResult<()> {
        let capture_otp = self.capture_otp.then(OtpStore::default);
        if let Some(store) = capture_otp.clone() {
            context.register_verification_created_observer(move |identifier, value| {
                store.capture(identifier, value);
            });
        }
        context.extensions.insert(Installed { capture_otp });
        Ok(())
    }

    async fn on_request(
        &self,
        _request: &AuthRequest,
        _context: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        Ok(None)
    }
}

#[derive(Debug, Clone, Default)]
pub struct TestAuthOptions {
    pub user_id: String,
    pub session: FieldValues,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<f64>,
}

pub struct TestLogin<S: AuthSchema> {
    pub session: S::Session,
    pub user: S::User,
    pub headers: Headers,
    pub cookies: Vec<TestCookie>,
    pub token: String,
}

pub struct TestHelpers<'a, S: AuthSchema> {
    context: &'a AuthContext<S>,
    installed: Arc<Installed>,
}

impl<'a, S: AuthSchema> TestHelpers<'a, S> {
    #[must_use]
    pub fn from_context(context: &'a AuthContext<S>) -> Option<Self> {
        context
            .extensions
            .get::<Installed>()
            .map(|installed| Self { context, installed })
    }

    pub fn create_user(&self, mut user: CreateUser) -> AuthResult<CreateUser> {
        let generated = self.id("user")?;
        let now = Utc::now();
        _ = user.id.get_or_insert(generated);
        _ = user.created_at.get_or_insert(now);
        _ = user.updated_at.get_or_insert(now);
        _ = user.name.get_or_insert_with(|| "Test User".into());
        _ = user
            .email
            .get_or_insert_with(|| format!("test-{}@example.com", lowercase_id(8)));
        _ = user.email_verified.get_or_insert(true);
        Ok(user)
    }

    pub async fn save_user(&self, user: CreateUser) -> AuthResult<S::User> {
        self.context
            .database
            .create_user_with_source(user, UserValidationSource::creation("test"))
            .await
    }

    pub async fn delete_user(&self, id: &str) -> AuthResult<()> {
        self.context.database.delete_user(id).await
    }

    pub fn create_organization(
        &self,
        name: Option<&str>,
        slug: Option<&str>,
    ) -> AuthResult<CreateOrganization> {
        self.require_organization()?;
        const DEFAULT_NAME: &str = "Test Organization";
        let name = name.unwrap_or(DEFAULT_NAME);
        let slug = slug.map_or_else(
            || {
                let lowercase = if name.is_empty() { DEFAULT_NAME } else { name }.to_lowercase();
                let mut slug = String::new();
                let mut in_whitespace = false;
                for character in lowercase.chars() {
                    if alibi_core::utils::javascript::is_whitespace(character) {
                        if !in_whitespace {
                            slug.push('-');
                        }
                        in_whitespace = true;
                    } else {
                        slug.push(character);
                        in_whitespace = false;
                    }
                }
                format!("{slug}-{}", lowercase_id(4))
            },
            str::to_owned,
        );
        let mut draft = CreateOrganization::new(name, slug);
        draft.id = Some(self.id("organization")?);
        Ok(draft)
    }

    pub async fn save_organization(
        &self,
        organization: CreateOrganization,
    ) -> AuthResult<Organization> {
        self.require_organization()?;
        self.context
            .database
            .create_organization(organization)
            .await
    }

    pub async fn delete_organization(&self, id: &str) -> AuthResult<()> {
        self.require_organization()?;
        self.context.database.delete_organization(id).await
    }

    pub async fn add_member(
        &self,
        organization_id: &str,
        user_id: &str,
        role: Option<&str>,
    ) -> AuthResult<Member> {
        let role = role.filter(|role| !role.is_empty()).unwrap_or("member");
        self.require_organization()?;
        let member = CreateMember::new(organization_id, user_id, role);
        if self.context.config.advanced.database.serial_ids() {
            return self.context.database.create_member(member).await;
        }
        let id = self.id("member")?;
        self.context
            .database
            .create_member_with_id(member, id)
            .await
    }

    pub async fn login(&self, options: TestAuthOptions) -> AuthResult<TestLogin<S>> {
        let user = self
            .context
            .database
            .get_user_by_id(&options.user_id)
            .await?
            .ok_or_else(|| AuthError::not_found(format!("User not found: {}", options.user_id)))?;
        let session = self.create_session(options).await?;
        let token = session.token().to_string();
        let headers = self.headers(&token);
        let cookies = self.cookies(&token, None);
        Ok(TestLogin {
            session,
            user,
            headers,
            cookies,
            token,
        })
    }

    pub async fn get_auth_headers(&self, options: TestAuthOptions) -> AuthResult<Headers> {
        let session = self.create_session(options).await?;
        Ok(self.headers(&session.token()))
    }

    pub async fn get_cookies(
        &self,
        options: TestAuthOptions,
        domain: Option<&str>,
    ) -> AuthResult<Vec<TestCookie>> {
        let session = self.create_session(options).await?;
        Ok(self.cookies(&session.token(), domain))
    }

    #[must_use]
    pub fn get_otp(&self, identifier: &str) -> Option<String> {
        self.installed
            .capture_otp
            .as_ref()?
            .0
            .lock()
            .ok()?
            .get(identifier)
            .cloned()
    }

    pub fn clear_otps(&self) {
        if let Some(store) = &self.installed.capture_otp
            && let Ok(mut entries) = store.0.lock()
        {
            entries.clear();
        }
    }

    fn require_organization(&self) -> AuthResult<()> {
        if self
            .context
            .metadata
            .get(crate::organization::METADATA_ENABLED)
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            return Ok(());
        }
        Err(AuthError::config(
            "Organization test helpers require the organization plugin",
        ))
    }

    fn id(&self, model: &str) -> AuthResult<String> {
        let database = &self.context.config.advanced.database;
        if let Some(alibi_core::config::DatabaseIdStrategy::Custom(generator)) =
            &database.generate_id
        {
            return generator
                .generate(model, None)
                .map(|id| id.unwrap_or_else(|| alibi_core::utils::id::generate_id(24)))
                .map_err(alibi_core::store::adapter::callback_error);
        }
        let length = if database.serial_ids() { 24 } else { 32 };
        Ok(database
            .generated_id(model)?
            .unwrap_or_else(|| alibi_core::utils::id::generate_id(length)))
    }

    async fn create_session(&self, mut options: TestAuthOptions) -> AuthResult<S::Session> {
        for field in [
            "id",
            "token",
            "userId",
            "expiresAt",
            "createdAt",
            "updatedAt",
            "ipAddress",
            "userAgent",
        ] {
            _ = options.session.shift_remove(field);
        }
        self.context
            .database
            .create_session(CreateSession {
                additional_fields: options.session,
                token: None,
                user_id: options.user_id,
                expires_at: Utc::now() + self.context.config.session.expires_in,
                ip_address: None,
                user_agent: None,
                impersonated_by: None,
                active_organization_id: None,
                active_team_id: None,
            })
            .await
    }

    fn headers(&self, token: &str) -> Headers {
        let cookie = self.cookies(token, None).pop();
        let mut headers = Headers::new();
        if let Some(cookie) = cookie {
            let _ = headers.insert("cookie", format!("{}={}", cookie.name, cookie.value));
        }
        headers
    }

    #[expect(
        clippy::cast_precision_loss,
        clippy::as_conversions,
        reason = "The JavaScript cookie timestamp uses binary64 seconds"
    )]
    fn cookies(&self, token: &str, domain: Option<&str>) -> Vec<TestCookie> {
        let config = &self.context.config;
        let name = related_cookie_name(config, "session_token");
        let attributes = session_token_cookie_attributes(config);
        let value = sign_cookie_value(token, config.current_secret());
        let encoded = format!("cookie={value}");
        let value = url::form_urlencoded::parse(encoded.as_bytes())
            .next()
            .map_or(value, |(_, value)| value.into_owned());
        let domain = domain
            .filter(|domain| !domain.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                url::Url::parse(&config.base_url)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_owned))
                    .unwrap_or_else(|| "localhost".into())
            });
        let same_site = match attributes.same_site {
            Some(alibi_core::config::SameSite::Strict) => "Strict",
            Some(alibi_core::config::SameSite::None) => "None",
            _ => "Lax",
        };
        vec![TestCookie {
            name,
            value,
            domain,
            path: attributes
                .path
                .filter(|path| !path.is_empty())
                .unwrap_or_else(|| "/".into()),
            http_only: attributes.http_only.unwrap_or(true),
            secure: attributes.secure.unwrap_or(false),
            same_site: same_site.into(),
            expires: attributes
                .max_age
                .filter(|age| *age != 0.0 && !age.is_nan())
                .map(|age| Utc::now().timestamp() as f64 + age),
        }]
    }
}

fn lowercase_id(length: usize) -> String {
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut random = rand::rng();
    (0..length)
        .map(|_| char::from(alphabet[random.random_range(..alphabet.len())]))
        .collect()
}

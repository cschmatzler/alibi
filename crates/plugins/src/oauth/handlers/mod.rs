mod authorization;
mod cookies;
mod http;
mod identity;
mod linking;
mod redirects;
mod token_exchange;
pub(crate) mod transactional_identity;

use super::providers::{
    OAuthCallbackUserName, OAuthCallbackUserPayload, OAuthProvider, OAuthTokenSet, OAuthUserInfo,
    OAuthUserInfoResponse,
};
use super::state::{AccountCookiePayload, OAuthStateLink, OAuthStatePayload};
use super::types::SocialSignInResponse;
use crate::helpers::SessionIssueError;
use alibi_core::error::codes;
use alibi_core::wire::{SessionView, UserView};
use alibi_core::{AuthContext, AuthError, AuthRequest, AuthResult};
pub(crate) use authorization::build_authorization_url;
pub(super) use authorization::{
    link_social_core, social_sign_in_core, validate_authorization_params,
};
pub(crate) use cookies::create_account_cookie_headers;
pub(super) use cookies::decode_account_cookie;
pub(super) use cookies::{cookie_state_header, state_cookie_header};
pub(super) use http::handle_link_social;
pub(crate) use http::handle_social_sign_in;
pub(super) use http::{callback_core, callback_post_response, handle_callback};
pub(crate) use identity::process_oauth_sign_in;
pub(crate) use identity::process_oauth_sign_in_in_transaction;
pub(crate) use identity::process_oauth_sign_in_with_account_fields;
pub(crate) use identity::process_oauth_sign_in_with_output;
pub(crate) use linking::complete_link_social;
pub(super) use linking::{link_with_id_token_core, sign_in_with_id_token_core};
pub(crate) use redirects::ambiguous_account_sign_in_response;
pub(super) use redirects::callback_failure_redirect;
pub(crate) use token_exchange::fetch_user_info_from_provider;
pub(super) use token_exchange::refresh_tokens_via_provider;
pub(crate) use token_exchange::validate_authorization_code_via_provider;

pub(crate) struct ProcessOAuthUserResult {
    pub(crate) session: SessionView,
    pub(crate) user: UserView,
    pub(crate) is_register: bool,
    pub(crate) account_cookie: Option<AccountCookiePayload>,
}

pub(crate) enum OAuthSignInError {
    Generic(String),
    AccountLookup(AuthError),
    SessionAuth(AuthError),
    IdentityDenied { code: String, message: String },
    Banned(String),
    EmailNotVerified,
}

impl OAuthSignInError {
    fn from_identity_denial(error: &AuthError) -> Self {
        let (_, code, message) = error.error_payload();
        Self::IdentityDenied {
            code: code.unwrap_or_else(|| "validation_failed".into()),
            message,
        }
    }
    fn from_account_lookup(error: AuthError) -> Self {
        if matches!(
            error,
            AuthError::Database(alibi_core::DatabaseError::AmbiguousAccount { .. })
        ) {
            Self::AccountLookup(error)
        } else {
            Self::Generic(error.to_string())
        }
    }

    pub(crate) fn is_ambiguous_account(&self) -> bool {
        matches!(
            self,
            Self::AccountLookup(AuthError::Database(
                alibi_core::DatabaseError::AmbiguousAccount { .. }
            ))
        )
    }

    pub(crate) fn redirect_parts(&self) -> (String, Option<&str>) {
        match self {
            // Upstream turns a plain internal error string into the `error`
            // param verbatim, with no description.
            Self::Generic(message) => (message.replace(' ', "_"), None),
            Self::AccountLookup(error) | Self::SessionAuth(error) => {
                (error.to_string().replace(' ', "_"), None)
            }
            // An APIError instead redirects with its `code` and message, so the
            // param is the constant, not a lowercased word.
            Self::Banned(message) => (codes::BANNED_USER.to_owned(), Some(message.as_str())),
            Self::IdentityDenied { code, message } => (code.clone(), Some(message.as_str())),
            Self::EmailNotVerified => ("email_not_verified".to_owned(), None),
        }
    }
}

impl From<String> for OAuthSignInError {
    fn from(value: String) -> Self {
        Self::Generic(value)
    }
}

impl From<SessionIssueError> for OAuthSignInError {
    fn from(value: SessionIssueError) -> Self {
        match value {
            SessionIssueError::Auth(error) => Self::SessionAuth(error),
            SessionIssueError::Banned { message } => Self::Banned(message),
        }
    }
}

pub(super) struct InitiatedOAuthFlow {
    pub(super) response: SocialSignInResponse,
    pub(super) state: String,
    pub(super) payload: OAuthStatePayload,
}

struct FlowStartRequest<'a> {
    provider_name: &'a str,
    provider: &'a OAuthProvider,
    callback_url: &'a str,
    new_user_callback_url: Option<String>,
    error_callback_url: Option<String>,
    scopes: Option<&'a [String]>,
    login_hint: Option<&'a str>,
    additional_params: Option<&'a std::collections::BTreeMap<String, String>>,
    authorization_params: Option<&'a std::collections::BTreeMap<String, String>>,
    request_sign_up: Option<bool>,
    additional_data: serde_json::Map<String, serde_json::Value>,
    link: Option<OAuthStateLink>,
    disable_redirect: bool,
}

/// Normalized policy shared by social callbacks and One Tap.
#[derive(Clone, Default)]
pub(crate) struct OAuthProcessPolicy {
    pub(crate) override_user_info: bool,
    pub(crate) require_email_verification: bool,
    pub(crate) callback_url: Option<String>,
    pub(crate) use_updated_user: bool,
    pub(crate) user_validation_method: Option<&'static str>,
}

impl OAuthProcessPolicy {
    const fn for_provider(provider: &OAuthProvider, callback_url: Option<String>) -> Self {
        Self {
            override_user_info: provider.override_user_info_on_sign_in
                && match &provider.authorization {
                    Some(policy) => policy.honor_factory_options,
                    None => true,
                },
            require_email_verification: provider.require_email_verification
                && match &provider.authorization {
                    Some(policy) => policy.honor_factory_options,
                    None => true,
                },
            callback_url,
            use_updated_user: true,
            user_validation_method: None,
        }
    }
}

/// Authenticate the current request and return the validated session.
async fn require_session<S: alibi_core::AuthSchema>(
    req: &AuthRequest,
    ctx: &AuthContext<S>,
) -> Result<alibi_core::SessionView, AuthError> {
    ctx.require_authoritative_session(req)
        .await
        .map(|(_, session)| session)
}

pub async fn resolve_oauth_account_key(
    provider: &OAuthProvider,
    tokens: &OAuthTokenSet,
    response: &mut OAuthUserInfoResponse,
) -> AuthResult<()> {
    let subject = if let Some(resolver) = provider
        .authorization
        .as_ref()
        .and_then(|policy| policy.account_key.as_ref())
    {
        let value = resolver
            .0
            .resolve(super::providers::OAuthAccountKeyContext {
                tokens: tokens.clone(),
                profile: response.data.clone(),
            })
            .await
            .map_err(AuthError::internal)?;
        super::providers::remaining_profile::raw_subject(Some(&value))
            .map_err(AuthError::internal)?
    } else if provider
        .authorization
        .as_ref()
        .is_some_and(|policy| policy.discovery_openid_scope && policy.verify_grant_id_token)
        && let Some(token) = tokens.id_token.as_deref()
    {
        let claims = super::providers::remaining_profile::decode_grant_jwt(token)
            .map_err(AuthError::internal)?;
        super::providers::remaining_profile::raw_subject(claims.get("sub"))
            .map_err(AuthError::internal)?
    } else if let Some(subject) = provider.account_subject {
        subject(&response.data).map_err(AuthError::internal)?
    } else {
        super::providers::remaining_profile::raw_subject(response.user.get("id"))
            .map_err(AuthError::internal)?
    };
    if subject
        .trim_matches(super::providers::remaining_profile::js_whitespace)
        .is_empty()
        || matches!(subject.as_str(), Some("null" | "undefined"))
    {
        return Err(AuthError::internal("Invalid provider subject"));
    }
    response.account_subject = Some(subject);
    Ok(())
}

/// Checks that a provider callback answers this authorization request before
/// its code is exchanged. Every route completing a provider callback runs it.
pub(crate) fn callback_binding_error(
    provider: &OAuthProvider,
    issuer: Option<&str>,
    id_token_nonce: Option<&str>,
) -> Option<&'static str> {
    let policy = provider.authorization.as_ref();
    // RFC 9207: only validated when the provider sends `iss`.
    if let Some(issuer) = issuer.filter(|issuer| !issuer.is_empty())
        && let Some(expected) = policy
            .and_then(|policy| policy.issuer.as_deref())
            .filter(|expected| !expected.is_empty())
        && issuer != expected
    {
        return Some("issuer_mismatch");
    }
    // Fail closed: a provider that binds its ID token to a nonce cannot enforce
    // the binding when state carries no expected nonce.
    if policy.is_some_and(|policy| policy.id_token_nonce_binding)
        && id_token_nonce.is_none_or(str::is_empty)
    {
        return Some("nonce_binding_missing");
    }
    None
}

/// Verifies a grant's ID token, and its expected nonce, when the provider
/// requires grant verification. An absent ID token is left to user info.
pub(crate) async fn grant_id_token_verified(
    provider: &OAuthProvider,
    tokens: &OAuthTokenSet,
    id_token_nonce: Option<&str>,
) -> bool {
    if !provider
        .authorization
        .as_ref()
        .is_some_and(|policy| policy.verify_grant_id_token)
    {
        return true;
    }
    match tokens.id_token.as_deref().filter(|token| !token.is_empty()) {
        Some(token) => {
            crate::oauth::id_token::verify_provider_token(provider, token, id_token_nonce).await
        }
        None => true,
    }
}

pub fn oauth_callback_path(provider_id: &str, provider: &OAuthProvider) -> String {
    match provider
        .authorization
        .as_ref()
        .and_then(|policy| policy.callback_path.as_deref())
        .filter(|path| !path.is_empty())
    {
        Some(path) if path.starts_with('/') => path.to_owned(),
        Some(path) => format!("/{path}"),
        None => format!("/callback/{provider_id}"),
    }
}
pub fn oauth_disable_sign_up_option(provider: &OAuthProvider) -> Option<bool> {
    provider
        .authorization
        .as_ref()
        .and_then(|policy| policy.disable_sign_up_option)
        .or_else(|| provider.disable_sign_up.then_some(true))
}

pub(crate) fn parse_callback_user_payload(
    user_data: Option<&str>,
) -> Option<OAuthCallbackUserPayload> {
    let value: serde_json::Value = serde_json::from_str(user_data?).ok()?;
    Some(OAuthCallbackUserPayload {
        name: value
            .get("name")
            .and_then(|value| value.as_object())
            .map(|name| OAuthCallbackUserName {
                first_name: name
                    .get("firstName")
                    .and_then(|value_2| value_2.as_str())
                    .map(String::from),
                last_name: name
                    .get("lastName")
                    .and_then(|value_3| value_3.as_str())
                    .map(String::from),
            }),
        email: value
            .get("email")
            .and_then(|value| value.as_str())
            .map(String::from),
    })
}

/// Provider account binding a grant to its user, with the encrypted token set.
pub(super) fn provider_account(
    user_id: String,
    account_id: alibi_core::utils::json::JsString,
    provider_id: String,
    token_bundle: crate::oauth::encryption::EncryptedTokenSet,
    tokens: &OAuthTokenSet,
) -> alibi_core::CreateAccount {
    alibi_core::CreateAccount {
        additional_fields: alibi_core::field_policy::FieldValues::default(),
        user_id,
        account_id,
        provider_id,
        access_token: token_bundle.access_token,
        refresh_token: token_bundle.refresh_token,
        id_token: token_bundle.id_token,
        access_token_expires_at: tokens.access_token_expires_at,
        refresh_token_expires_at: tokens.refresh_token_expires_at,
        scope: (tokens.raw.is_some() || !tokens.scopes.is_empty()).then(|| tokens.scopes.join(",")),
        password: None,
    }
}

/// Account columns Alibi owns. A provider's `getAccountFields` can never write
/// them, so the hook cannot rebind an account or replace its tokens.
const RESERVED_ACCOUNT_FIELDS: [&str; 13] = [
    "id",
    "userId",
    "providerId",
    "accountId",
    "accessToken",
    "refreshToken",
    "idToken",
    "accessTokenExpiresAt",
    "refreshTokenExpiresAt",
    "scope",
    "password",
    "createdAt",
    "updatedAt",
];

/// Runs the provider's `getAccountFields` hook and returns the values that may
/// be stored on the provider account, or `None` when there is nothing to store.
/// The values follow the rule for mapped user fields: a read-only field stays
/// server-owned and the rest pass through the field's validator. The store
/// applies the field's input transform when it writes the account, so it is
/// not applied here.
pub(crate) async fn resolve_oauth_account_fields(
    provider: &OAuthProvider,
    tokens: &OAuthTokenSet,
    user: &OAuthUserInfo,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<Option<alibi_core::field_policy::FieldValues>> {
    let Some(resolver) = &provider.get_account_fields else {
        return Ok(None);
    };
    let Some(values) = resolver.0.account_fields(tokens, user).await? else {
        return Ok(None);
    };
    let registered = ctx
        .extensions
        .get::<alibi_core::field_policy::AdapterFieldPolicies>();
    let declared = registered
        .as_ref()
        .map_or(&ctx.config.account.additional_fields, |policies| {
            &*policies.account.0
        });
    let accepted: indexmap::IndexMap<String, alibi_core::utils::json::JsValue> = values
        .into_iter()
        .filter_map(|(name, value)| {
            let name = name.as_str()?.to_owned();
            (!value.is_undefined()
                && !RESERVED_ACCOUNT_FIELDS.contains(&name.as_str())
                && declared.get(&name).is_some_and(|field| {
                    field.input
                        && field
                            .field_name
                            .as_deref()
                            .is_none_or(|column| !RESERVED_ACCOUNT_FIELDS.contains(&column))
                }))
            .then_some((name, value))
        })
        .collect();
    if accepted.is_empty() {
        return Ok(None);
    }
    let validation = alibi_core::field_policy::SessionFields(
        declared
            .iter()
            .map(|(name, field)| {
                let mut field = field.clone();
                field.transform = None;
                (name.clone(), field)
            })
            .collect(),
    );
    let parsed = validation
        .parse_update(&accepted)
        .map_err(|error| match error {
            alibi_core::field_policy::FieldInputError::Validation { code, message } => {
                AuthError::Api {
                    status: 400,
                    code: Some(code.into()),
                    message,
                }
            }
            alibi_core::field_policy::FieldInputError::Transform(error) => error,
        })?;
    Ok((!parsed.is_empty()).then_some(parsed))
}

/// Mapped provider identity together with its original provenance.
pub(crate) struct OAuthIdentity<'a> {
    pub provider_name: &'a str,
    pub user: &'a OAuthUserInfo,
    pub profile: &'a alibi_core::utils::json::JsValue,
}

enum LinkSocialOutcome {
    Linked,
    InvalidRawEmail,
}

// LCOV_EXCL_START
#[cfg(test)]
mod tests {
    use crate::helpers::validate_redirect_target;
    use crate::oauth::handlers::redirects::build_redirect_url;
    use crate::test_helpers;

    // Upstream reference: packages/better-auth/src/api/middlewares/origin-check.ts :: originCheck respects ctx.context.skipOriginCheck.
    #[tokio::test]
    async fn validate_redirect_target_respects_disable_origin_check() {
        let config = test_helpers::create_test_config().disable_origin_check(true);
        let ctx = test_helpers::create_test_context_with_config(config).await;

        assert!(
            validate_redirect_target("https://evil.com/phish", &ctx, "Invalid callbackURL").is_ok()
        );
    }

    // Upstream reference: packages/better-auth/src/api/middlewares/origin-check.ts :: originCheck rejects untrusted origins by default.
    #[tokio::test]
    async fn validate_redirect_target_rejects_untrusted_by_default() {
        let ctx = test_helpers::create_test_context().await;

        assert!(
            validate_redirect_target("https://evil.com/phish", &ctx, "Invalid callbackURL")
                .is_err()
        );
    }

    // Upstream reference: packages/better-auth/src/api/middlewares/origin-check.ts :: originCheck allows relative paths.
    #[tokio::test]
    async fn validate_redirect_target_allows_relative() {
        let ctx = test_helpers::create_test_context().await;

        assert!(validate_redirect_target("/dashboard", &ctx, "Invalid callbackURL").is_ok());
    }

    #[test]
    fn build_redirect_url_preserves_plus_in_path_and_encodes_spaces_in_query() {
        let url = build_redirect_url(
            "http://localhost:3000/api/auth",
            Some("/dashboard+beta"),
            &[("error_description", "space value")],
        )
        .expect("redirect URL should build");

        assert_eq!(
            url,
            "http://localhost:3000/dashboard+beta?error_description=space%20value"
        );
    }
}
// LCOV_EXCL_STOP

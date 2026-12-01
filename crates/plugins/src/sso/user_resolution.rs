//! Application-owned resolution of a cryptographically verified enterprise identity.
use crate::oauth::handlers::{
    OAuthIdentity, OAuthSignInError, ProcessOAuthUserResult, process_oauth_sign_in_in_transaction,
    transactional_identity::Identity,
};
use alibi_core::store::{AfterCommitErrorPolicy, SsoProvider, transaction_with_policy};
use alibi_core::{AuthError, AuthResult, AuthSchema, AuthTransaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{any::Any, sync::Arc};
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SsoProtocol {
    Oidc,
    Saml,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SsoAccountKey {
    pub issuer: String,
    pub account_id: alibi_core::utils::json::JsString,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SsoUserResolutionInput {
    pub protocol: SsoProtocol,
    pub provider_id: String,
    pub account_key: SsoAccountKey,
    pub provider_user: alibi_core::utils::json::JsValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_claims: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_id_token_claims: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_attributes: Option<Value>,
    pub provider_reference: Value,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SsoResolvedProfile {
    Preserve,
    Update,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum SsoUserResolution {
    Continue,
    Link {
        #[serde(rename = "userId")]
        user_id: String,
        profile: SsoResolvedProfile,
    },
    Reject {
        code: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
}
impl SsoUserResolution {
    pub(super) fn valid(&self) -> bool {
        match self {
            Self::Continue => true,
            Self::Link { user_id, .. } => !user_id.trim().is_empty(),
            Self::Reject { code, .. } => !code.trim().is_empty(),
        }
    }
}
#[async_trait::async_trait]
pub trait SsoUserResolver<S: AuthSchema>: Send + Sync {
    async fn resolve(
        &self,
        input: SsoUserResolutionInput,
        database: &dyn AuthTransaction<S>,
    ) -> AuthResult<SsoUserResolution>;
}
#[derive(Clone)]
pub struct SsoResolver {
    callback: Arc<dyn Any + Send + Sync>,
}
impl SsoResolver {
    pub fn new<S: AuthSchema>(callback: Arc<dyn SsoUserResolver<S>>) -> Self {
        Self {
            callback: Arc::new(callback),
        }
    }
    pub(super) fn resolve<S: AuthSchema>(&self) -> AuthResult<Arc<dyn SsoUserResolver<S>>> {
        self.callback
            .downcast_ref::<Arc<dyn SsoUserResolver<S>>>()
            .cloned()
            .ok_or_else(|| {
                alibi_core::AuthError::config(
                    "SSO user resolver schema does not match the application schema",
                )
            })
    }
}
impl std::fmt::Debug for SsoResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsoResolver").finish_non_exhaustive()
    }
}

pub(super) struct Authentication<'a, S: AuthSchema> {
    pub identity: crate::oauth::handlers::transactional_identity::Identity<'a, S>,
    pub input: SsoUserResolutionInput,
    pub provider: &'a alibi_core::store::SsoProvider,
}
fn failure() -> alibi_core::AuthError {
    alibi_core::AuthError::Api {
        status: 500,
        code: Some("SSO_USER_RESOLUTION_FAILED".into()),
        message: "Unable to resolve the SSO user".into(),
    }
}

pub(super) fn resolution_error(error: &alibi_core::AuthError) -> (&str, Option<&str>) {
    let code = match error {
        alibi_core::AuthError::Api {
            code: Some(code), ..
        } => code.as_str(),
        _ => "SSO_USER_RESOLUTION_FAILED",
    };
    let message = match error {
        alibi_core::AuthError::Api { message, .. } => message.as_str(),
        _ => "Unable to resolve the SSO user",
    };
    (code, (!message.is_empty()).then_some(message))
}

fn provider_changed() -> AuthError {
    AuthError::Api {
        status: 409,
        code: Some("SSO_PROVIDER_CHANGED".into()),
        message: "SSO provider changed while account linking was in progress".into(),
    }
}

async fn recheck_locked_provider<S: AuthSchema>(
    database: &dyn AuthTransaction<S>,
    provider: &SsoProvider,
    verified_field: bool,
    expected: &Value,
) -> AuthResult<()> {
    if provider.id.is_empty() {
        return Ok(());
    }
    let current = database
        .lock_sso_provider(&provider.id, &provider.provider_id)
        .await?
        .ok_or_else(provider_changed)?;
    if super::sign_in::provider_reference(&current, verified_field)? != *expected {
        return Err(provider_changed());
    }
    Ok(())
}

impl super::SsoPlugin {
    pub(super) async fn default_authentication<S: AuthSchema>(
        &self,
        identity: Identity<'_, S>,
        provider: &SsoProvider,
    ) -> Result<ProcessOAuthUserResult, OAuthSignInError> {
        let ctx = identity.ctx.clone();
        let scoped = ctx.clone();
        let provider = provider.clone();
        let verified_field = self.config.domain_verification;
        let expected = super::sign_in::provider_reference(&provider, verified_field)
            .map_err(OAuthSignInError::SessionAuth)?;
        let name = identity.provider.to_owned();
        let user = identity.user.clone();
        let profile = identity.profile.clone();
        let policy = identity.policy.clone();
        let tokens = identity.tokens.clone();
        let meta = identity.meta.clone();
        let disabled = identity.disable_signup;
        let completed = transaction_with_policy(
            ctx.database.as_ref(),
            AfterCommitErrorPolicy::Report,
            move |database| {
                Box::pin(async move {
                    recheck_locked_provider(database, &provider, verified_field, &expected).await?;
                    // The default Better Auth flow returns its sign-in outcome from
                    // the transaction even when the ordinary OAuth operation reports an error.
                    Ok(process_oauth_sign_in_in_transaction(
                        OAuthIdentity {
                            provider_name: &name,
                            user: &user,
                            profile: &profile,
                        },
                        &policy,
                        &tokens,
                        disabled,
                        &meta,
                        &scoped,
                        database,
                    )
                    .await)
                })
            },
        )
        .await
        .map_err(|error| match error {
            AuthError::Api {
                code: Some(code),
                message,
                ..
            } if code == "SSO_PROVIDER_CHANGED" => {
                OAuthSignInError::IdentityDenied { code, message }
            }
            other => OAuthSignInError::SessionAuth(other),
        })??;
        crate::helpers::publish_committed_session(&ctx, &completed.issued)
            .await
            .map_err(OAuthSignInError::SessionAuth)?;
        Ok(completed.result)
    }

    pub(super) async fn resolved_authentication<S: AuthSchema>(
        &self,
        request: Authentication<'_, S>,
    ) -> AuthResult<crate::oauth::handlers::ProcessOAuthUserResult> {
        let resolver = self
            .config
            .resolve_user
            .as_ref()
            .ok_or_else(failure)?
            .resolve::<S>()?;
        let identity = request.identity;
        let ctx = identity.ctx.clone();
        if !ctx.database.supports_native_transactions() {
            return Err(AuthError::Api {
                status: 501,
                code: Some("SSO_USER_RESOLUTION_REQUIRES_NATIVE_TRANSACTIONS".into()),
                message: "SSO user resolution requires a database adapter with native transaction support".into(),
            });
        }
        if ctx.config.session.stateless {
            return Err(alibi_core::AuthError::Api {
                status: 501,
                code: Some("SSO_USER_RESOLUTION_REQUIRES_DATABASE_SESSIONS".into()),
                message:
                    "SSO user resolution requires database-backed sessions with database fallback"
                        .into(),
            });
        }
        let provider = request.provider.clone();
        let input = request.input;
        let verified = self.config.domain_verification;
        let name = identity.provider.to_owned();
        let user = identity.user.clone();
        let profile = identity.profile.clone();
        let policy = identity.policy.clone();
        let tokens = identity.tokens.clone();
        let meta = identity.meta.clone();
        let disabled = identity.disable_signup;
        let scoped = ctx.clone();
        let authenticated = alibi_core::store::transaction_with_policy(
            ctx.database.as_ref(),
            alibi_core::store::AfterCommitErrorPolicy::Report,
            move |database| {
                Box::pin(async move {
                    recheck_locked_provider(
                        database,
                        &provider,
                        verified,
                        &input.provider_reference,
                    )
                    .await?;
                    let decision = resolver.resolve(input, database).await.map_err(|_| {
                        tracing::error!("SSO user resolution failed");
                        failure()
                    })?;
                    if !decision.valid() {
                        return Err(failure());
                    }
                    if let SsoUserResolution::Reject { code, message } = &decision {
                        return Err(alibi_core::AuthError::Api {
                            status: 403,
                            code: Some(code.clone()),
                            message: message.clone().unwrap_or_default(),
                        });
                    }
                    let identity = crate::oauth::handlers::transactional_identity::Identity {
                        provider: &name,
                        user: &user,
                        profile: &profile.clone().into(),
                        policy: &policy,
                        tokens: &tokens,
                        disable_signup: disabled,
                        meta: &meta,
                        ctx: &scoped,
                    };
                    crate::oauth::handlers::transactional_identity::authenticate(
                        &identity, &decision, database,
                    )
                    .await
                })
            },
        )
        .await?;
        crate::oauth::handlers::transactional_identity::publish(&ctx, authenticated).await
    }
}

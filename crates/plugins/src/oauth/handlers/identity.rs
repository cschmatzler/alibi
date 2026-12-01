use super::OAuthIdentity;
use super::OAuthProcessPolicy;
use super::OAuthSignInError;
use super::ProcessOAuthUserResult;
use super::cookies::account_cookie_max_age;
use super::provider_account;
use crate::helpers::apply_default_role;
use crate::helpers::issue_selected_user_session_record;
use crate::oauth::encryption::encrypt_provider_token_set;
use crate::oauth::encryption::provider_token_nulls;
use crate::oauth::providers::OAuthTokenSet;
use crate::oauth::providers::OAuthUserInfo;
use crate::oauth::state::AccountCookiePayload;
use crate::oauth::state::account_cookie_name;
use alibi_core::entity::AuthUser;
use alibi_core::user_validation::UserValidationAction;
use alibi_core::user_validation::UserValidationData;
use alibi_core::user_validation::UserValidationSource;
use alibi_core::user_validation::validate_user_info;
use alibi_core::{
    AdapterRecord, AuthAccount, AuthContext, AuthError, AuthResult, AuthSchema, AuthTransaction,
    CreateAccount, CreateUser, UpdateAccount, UpdateUser,
};
pub(in crate::oauth::handlers) async fn finish_oauth_session<S: alibi_core::AuthSchema>(
    user: &alibi_core::AdapterRecord<S::User>,
    is_register: bool,
    policy: &OAuthProcessPolicy,
    meta: &alibi_core::RequestMeta,
    ctx: &AuthContext<S>,
    transaction: Option<&dyn AuthTransaction<S>>,
) -> Result<crate::helpers::IssuedSessionRecord<S>, OAuthSignInError> {
    if !user.email_verified() {
        let config = ctx
            .extensions
            .get::<crate::email_verification::EmailVerificationConfig>();
        let should_send = if is_register {
            config
                .as_ref()
                .and_then(|config| config.send_on_sign_up)
                .unwrap_or(policy.require_email_verification)
        } else {
            policy.require_email_verification
                && config.as_ref().is_some_and(|config| config.send_on_sign_in)
        };
        if should_send {
            if let Some(config) = config {
                // OAuth delivery completes after identity/account commit, before a session.
                if config.send_verification_email.is_some() {
                    if let Some(email) = user.email() {
                        let plugin =
                            crate::email_verification::EmailVerificationPlugin::with_config(
                                (*config).clone(),
                            );
                        plugin
                            .send_verification_email_for_user(
                                user,
                                email,
                                policy.callback_url.as_deref(),
                                ctx,
                            )
                            .await
                            .map_err(|error| error.to_string())?;
                    }
                } else if let Some(sender) = ctx.email_verification_override() {
                    crate::authentication_helpers::run_notification(sender.0.send(
                        &ctx.user_view(user).map_err(|error| error.to_string())?,
                        None,
                        ctx,
                    ))
                    .await;
                }
            } else if let Some(sender) = ctx.email_verification_override() {
                crate::authentication_helpers::run_notification(sender.0.send(
                    &ctx.user_view(user).map_err(|error| error.to_string())?,
                    None,
                    ctx,
                ))
                .await;
            }
        }
        if policy.require_email_verification {
            return Err(OAuthSignInError::EmailNotVerified);
        }
    }
    match transaction {
        Some(tx) => {
            crate::helpers::issue_selected_user_session_in_transaction(
                ctx,
                tx,
                user.clone(),
                meta.ip_address.clone(),
                meta.user_agent.clone(),
            )
            .await
        }
        None => {
            issue_selected_user_session_record(
                ctx,
                user.clone(),
                meta.ip_address.clone(),
                meta.user_agent.clone(),
            )
            .await
        }
    }
    .map_err(OAuthSignInError::from)
}

pub(in crate::oauth::handlers) fn provider_fields(
    user_info: &OAuthUserInfo,
    creation: bool,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> Result<alibi_core::field_policy::FieldValues, OAuthSignInError> {
    let registered = ctx.extensions.get::<alibi_core::field_policy::UserFields>();
    let fallback =
        alibi_core::field_policy::SessionFields(ctx.config.user.additional_fields.clone());
    let fields = registered.as_ref().map_or(&fallback, |fields| &fields.0);
    let input: alibi_core::utils::json::JsObject = user_info
        .additional_fields
        .iter()
        .filter(|(name, _)| {
            !matches!(
                name.as_str(),
                Some("id" | "email" | "emailVerified" | "name" | "image")
            ) && name
                .as_str()
                .and_then(|name| fields.0.get(name))
                .is_some_and(|field| field.input)
        })
        .map(|(name, value)| {
            (
                name.clone(),
                alibi_core::utils::json::JsValue::from(value.clone()),
            )
        })
        .collect();
    let result = if creation {
        fields.parse_create(&input)
    } else {
        fields.parse_update(&input)
    };
    result.map_err(|error| match error {
        alibi_core::field_policy::FieldInputError::Validation { code, message } => {
            OAuthSignInError::IdentityDenied {
                code: code.into(),
                message,
            }
        }
        alibi_core::field_policy::FieldInputError::Transform(error) => match error {
            AuthError::Api { .. } | AuthError::Upstream { .. } => {
                OAuthSignInError::from_identity_denial(&error)
            }
            _ if creation => OAuthSignInError::Generic("unable to create user".into()),
            _ => OAuthSignInError::Generic(error.to_string()),
        },
    })
}

pub(in crate::oauth::handlers) fn provider_candidate(
    user_info: &OAuthUserInfo,
    user_id: Option<&str>,
) -> CreateUser {
    let mut candidate = CreateUser::new();
    candidate.id = user_id.map(str::to_owned);
    candidate.email = user_info.email.to_lowercase().as_str().map(str::to_owned);
    candidate.provider_email = Some(alibi_core::utils::json::JsValue::String(
        user_info.email.to_lowercase(),
    ));
    candidate.name = user_info
        .name
        .as_ref()
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    candidate.provider_name = user_info
        .name
        .clone()
        .map(alibi_core::utils::json::JsValue::String);
    candidate.image = user_info
        .image
        .as_ref()
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    candidate.provider_image = user_info
        .image
        .clone()
        .map(alibi_core::utils::json::JsValue::String);
    candidate.email_verified = Some(user_info.email_verified);
    candidate
}

pub(in crate::oauth::handlers) fn identity_source(
    provider: &str,
    profile: &alibi_core::utils::json::JsValue,
    action: UserValidationAction,
    policy: &OAuthProcessPolicy,
) -> UserValidationSource {
    if let Some(method) = policy.user_validation_method {
        UserValidationSource {
            method: method.into(),
            action,
            oauth: None,
            sso: Some(alibi_core::user_validation::UserValidationProvider {
                provider_id: provider.into(),
                profile: profile.is_object().then(|| profile.clone()),
            }),
        }
    } else {
        UserValidationSource::oauth(provider, profile, action)
    }
}
pub(in crate::oauth::handlers) async fn validate_provider_identity(
    provider: &str,
    profile: &alibi_core::utils::json::JsValue,
    user: &OAuthUserInfo,
    user_id: &str,
    action: UserValidationAction,
    policy: &OAuthProcessPolicy,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> Result<(), OAuthSignInError> {
    let mut data = UserValidationData {
        user: provider_candidate(user, Some(user_id)),
        source: identity_source(provider, profile, action, policy),
    };
    // Sign-in completion supplies an empty name before the shared policy.
    // Explicit linking validates the original mapped optional name instead.
    data.user.name = user
        .name
        .as_ref()
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    data.user.provider_name = Some(user.name.clone().map_or_else(
        || alibi_core::utils::json::JsValue::String("".into()),
        alibi_core::utils::json::JsValue::String,
    ));
    validate_user_info(&ctx.config, &mut data)
        .await
        .map_err(|error| OAuthSignInError::from_identity_denial(&error))
}

pub(in crate::oauth::handlers) fn verification_override(
    user: &impl AuthUser,
    email: &alibi_core::utils::json::JsString,
    incoming: Option<&alibi_core::utils::json::JsValue>,
) -> Option<alibi_core::utils::json::JsValue> {
    incoming.map(|incoming| {
        if user
            .email()
            .is_some_and(|stored| email.eq_ignore_str(stored))
            && user.email_verified()
        {
            user.adapter_snapshot()
                .and_then(|output| output.values().get("emailVerified"))
                .cloned()
                .map(alibi_core::utils::json::JsValue::from)
                .unwrap_or(alibi_core::utils::json::JsValue::Bool(true))
        } else {
            incoming.clone()
        }
    })
}

pub(crate) async fn process_oauth_sign_in(
    identity: OAuthIdentity<'_>,
    policy: &OAuthProcessPolicy,
    tokens: &OAuthTokenSet,
    disable_sign_up: bool,
    meta: &alibi_core::RequestMeta,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> Result<ProcessOAuthUserResult, OAuthSignInError> {
    process_oauth_sign_in_with_output(
        identity,
        policy,
        tokens,
        disable_sign_up,
        meta,
        ctx,
        (None, None),
    )
    .await
}

pub(crate) async fn process_oauth_sign_in_with_output(
    identity: OAuthIdentity<'_>,
    policy: &OAuthProcessPolicy,
    tokens: &OAuthTokenSet,
    disable_sign_up: bool,
    meta: &alibi_core::RequestMeta,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
    raw: (
        Option<&alibi_core::utils::json::JsObject>,
        Option<&crate::oauth::providers::OAuthAuthorizationPolicy>,
    ),
) -> Result<ProcessOAuthUserResult, OAuthSignInError> {
    process_oauth_sign_in_with_account_fields(
        identity,
        policy,
        tokens,
        disable_sign_up,
        meta,
        ctx,
        raw,
        None,
    )
    .await
}

/// `account_fields` are the provider's resolved `getAccountFields` values.
/// Alibi's own account columns always take precedence over them.
#[expect(
    clippy::too_many_arguments,
    reason = "Keep the established OAuth handler inputs"
)]
pub(crate) async fn process_oauth_sign_in_with_account_fields(
    identity: OAuthIdentity<'_>,
    policy: &OAuthProcessPolicy,
    tokens: &OAuthTokenSet,
    disable_sign_up: bool,
    meta: &alibi_core::RequestMeta,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
    (raw_output, raw_policy): (
        Option<&alibi_core::utils::json::JsObject>,
        Option<&crate::oauth::providers::OAuthAuthorizationPolicy>,
    ),
    account_fields: Option<&alibi_core::field_policy::FieldValues>,
) -> Result<ProcessOAuthUserResult, OAuthSignInError> {
    process_oauth_sign_in_scoped(
        identity,
        policy,
        tokens,
        disable_sign_up,
        meta,
        ctx,
        (raw_output, raw_policy),
        account_fields,
        None,
    )
    .await
    .map(|completed| completed.result)
}

pub(crate) struct ScopedOAuthSignIn<S: AuthSchema> {
    pub(crate) result: ProcessOAuthUserResult,
    pub(crate) issued: crate::helpers::IssuedSessionRecord<S>,
}

pub(crate) async fn process_oauth_sign_in_in_transaction<S: AuthSchema>(
    identity: OAuthIdentity<'_>,
    policy: &OAuthProcessPolicy,
    tokens: &OAuthTokenSet,
    disable_sign_up: bool,
    meta: &alibi_core::RequestMeta,
    ctx: &AuthContext<S>,
    transaction: &dyn AuthTransaction<S>,
) -> Result<ScopedOAuthSignIn<S>, OAuthSignInError> {
    process_oauth_sign_in_scoped(
        identity,
        policy,
        tokens,
        disable_sign_up,
        meta,
        ctx,
        (None, None),
        None,
        Some(transaction),
    )
    .await
}

macro_rules! store_call {
    ($ctx:ident, $transaction:ident, $method:ident($($arg:expr),+ $(,)?)) => {
        match $transaction {
            Some(tx) => tx.$method($($arg),+).await,
            None => $ctx.database.$method($($arg),+).await,
        }
    };
}

async fn register_oauth_identity<S: AuthSchema>(
    tx: &dyn AuthTransaction<S>,
    user: CreateUser,
    mut account: CreateAccount,
    source: UserValidationSource,
) -> AuthResult<(AdapterRecord<S::User>, AdapterRecord<S::Account>)> {
    let user = tx.create_user_with_source_record(user, source).await?;
    account.user_id = user.id().to_string();
    let account = tx.create_account_record(account).await?;
    Ok((user, account))
}

#[expect(
    clippy::too_many_arguments,
    reason = "The same OAuth flow runs on the root store or an existing transaction"
)]
async fn process_oauth_sign_in_scoped<S: AuthSchema>(
    identity: OAuthIdentity<'_>,
    policy: &OAuthProcessPolicy,
    tokens: &OAuthTokenSet,
    disable_sign_up: bool,
    meta: &alibi_core::RequestMeta,
    ctx: &AuthContext<S>,
    (raw_output, raw_policy): (
        Option<&alibi_core::utils::json::JsObject>,
        Option<&crate::oauth::providers::OAuthAuthorizationPolicy>,
    ),
    account_fields: Option<&alibi_core::field_policy::FieldValues>,
    transaction: Option<&dyn AuthTransaction<S>>,
) -> Result<ScopedOAuthSignIn<S>, OAuthSignInError> {
    let normalized_verification = raw_output
        .and_then(|output| output.get("emailVerified"))
        .map(|value| {
            alibi_core::utils::json::JsValue::Bool(crate::oauth::providers::email_verified_claim(
                Some(value),
            ))
        });
    let raw_verification = normalized_verification.as_ref();
    let OAuthIdentity {
        provider_name,
        user: user_info,
        profile,
    } = identity;
    if user_info.email.is_empty() {
        return Err(OAuthSignInError::Generic("email not found".to_owned()));
    }

    let linked_account = store_call!(
        ctx,
        transaction,
        get_account_record(
            provider_name,
            &alibi_core::utils::json::JsString::from(&user_info.id),
        )
    )
    .map_err(OAuthSignInError::from_account_lookup)?;

    let token_bundle = encrypt_provider_token_set(ctx, tokens, raw_policy)
        .await
        .map_err(|error| error.to_string())?;

    if let Some(existing_account) = linked_account {
        let existing_user = store_call!(
            ctx,
            transaction,
            get_user_by_id_record(&existing_account.user_id())
        )
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "unable to link account".to_owned())?;
        validate_provider_identity(
            provider_name,
            profile,
            user_info,
            &existing_user.id(),
            UserValidationAction::SignIn,
            policy,
            ctx,
        )
        .await?;
        if ctx.config.account.update_account_on_sign_in {
            _ = store_call!(
                ctx,
                transaction,
                update_account_record(
                    &existing_account.id(),
                    UpdateAccount {
                        additional_fields: account_fields.cloned().unwrap_or_default(),
                        provider_token_nulls: provider_token_nulls(tokens, raw_policy),
                        access_token: token_bundle.access_token.clone(),
                        refresh_token: token_bundle.refresh_token.clone(),
                        id_token: token_bundle.id_token.clone(),
                        access_token_expires_at: tokens.access_token_expires_at,
                        refresh_token_expires_at: tokens.refresh_token_expires_at,
                        ..Default::default()
                    },
                )
            )
            .map_err(|error| error.to_string())?;
        }

        let mut user = existing_user;

        if user_info.email_verified
            && !user.email_verified()
            && user
                .email()
                .is_some_and(|email| user_info.email.eq_ignore_str(email))
        {
            let updated = store_call!(
                ctx,
                transaction,
                update_user_record(
                    &user.id(),
                    UpdateUser {
                        email_verified: Some(true),
                        ..Default::default()
                    },
                )
            )
            .map_err(|error| error.to_string())?;
            if policy.use_updated_user {
                user = updated;
            }
        }

        if policy.override_user_info {
            let additional_fields = provider_fields(user_info, false, ctx)?;
            let verification = verification_override(&user, &user_info.email, raw_verification);
            user = store_call!(
                ctx,
                transaction,
                update_user_record(
                    &user.id(),
                    UpdateUser {
                        name: user_info
                            .name
                            .as_ref()
                            .and_then(|value| value.as_str())
                            .map(str::to_owned),
                        image: user_info
                            .image
                            .as_ref()
                            .and_then(|value| value.as_str())
                            .map(str::to_owned),
                        email: user_info.email.to_lowercase().as_str().map(str::to_owned),
                        additional_fields,
                        email_verified: Some(verification.as_ref().map_or_else(
                            || {
                                (user
                                    .email()
                                    .is_some_and(|email| user_info.email.eq_ignore_str(email))
                                    && user.email_verified())
                                    || user_info.email_verified
                            },
                            alibi_core::utils::json::JsValue::is_truthy,
                        )),
                        provider_email_verified: verification,
                        provider_name: raw_output.and_then(|output| output.get("name")).cloned(),
                        provider_image: raw_output.and_then(|output| output.get("image")).cloned(),
                        ..Default::default()
                    },
                )
            )
            .map_err(|error| error.to_string())?;
        }

        let issued = finish_oauth_session(&user, false, policy, meta, ctx, transaction).await?;
        let account_cookie = ctx
            .config
            .account
            .store_account_cookie
            .then(|| {
                if !ctx.config.account.update_account_on_sign_in {
                    return AccountCookiePayload::from_account(&existing_account);
                }
                Ok(AccountCookiePayload {
                    id: Some(existing_account.id().to_string()),
                    user_id: existing_account.user_id().to_string(),
                    provider_id: provider_name.to_owned(),
                    account_id: existing_account.account_id().to_owned(),
                    access_token: token_bundle.access_token.or_else(|| {
                        (!provider_token_nulls(tokens, raw_policy)[0])
                            .then(|| existing_account.access_token().map(str::to_owned))
                            .flatten()
                    }),
                    refresh_token: token_bundle.refresh_token.or_else(|| {
                        (!provider_token_nulls(tokens, raw_policy)[1])
                            .then(|| existing_account.refresh_token().map(str::to_owned))
                            .flatten()
                    }),
                    id_token: token_bundle.id_token.or_else(|| {
                        (!provider_token_nulls(tokens, raw_policy)[2])
                            .then(|| existing_account.id_token().map(str::to_owned))
                            .flatten()
                    }),
                    access_token_expires_at: tokens
                        .access_token_expires_at
                        .or_else(|| existing_account.access_token_expires_at()),
                    refresh_token_expires_at: tokens
                        .refresh_token_expires_at
                        .or_else(|| existing_account.refresh_token_expires_at()),
                    scope: existing_account.scope().map(str::to_owned),
                    password: existing_account.password().map(str::to_owned),
                    created_at: Some(existing_account.created_at()),
                    updated_at: Some(existing_account.updated_at()),
                    ..AccountCookiePayload::from_account(&existing_account)?
                }
                .with_account_fields(account_fields))
            })
            .transpose()
            .map_err(|error| error.to_string())?;

        let result = ProcessOAuthUserResult {
            session: ctx
                .session_view(&issued.session)
                .map_err(|error| error.to_string())?,
            user: if policy.use_updated_user {
                ctx.user_view(&issued.user)
                    .map_err(|error| error.to_string())?
            } else {
                ctx.user_view(&user).map_err(|error| error.to_string())?
            },
            is_register: false,
            account_cookie,
        };
        return Ok(ScopedOAuthSignIn { result, issued });
    }

    let existing_user = store_call!(
        ctx,
        transaction,
        get_user_by_email_record(&alibi_core::utils::json::JsString::from(
            &user_info.email.to_lowercase(),
        ))
    )
    .map_err(|error| error.to_string())?;

    if let Some(existing_user) = existing_user {
        let linking = &ctx.config.account.account_linking;
        let trusted_provider = linking
            .trusted_providers
            .iter()
            .any(|trusted| trusted == provider_name);

        // Mirrors upstream's linking guard, including the local-account check:
        // an unverified local account is not implicitly linkable.
        if !linking.enabled
            || linking.disable_implicit_linking
            || (!trusted_provider && !user_info.email_verified)
            || (linking.require_local_email_verified && !existing_user.email_verified())
        {
            return Err(OAuthSignInError::Generic("account not linked".to_owned()));
        }

        let mut linked_user = existing_user;
        validate_provider_identity(
            provider_name,
            profile,
            user_info,
            &linked_user.id(),
            UserValidationAction::LinkAccount,
            policy,
            ctx,
        )
        .await?;
        let created_account = store_call!(
            ctx,
            transaction,
            create_account_record(alibi_core::CreateAccount {
                additional_fields: account_fields.cloned().unwrap_or_default(),
                ..provider_account(
                    linked_user.id().to_string(),
                    user_info.id.clone(),
                    provider_name.to_owned(),
                    token_bundle,
                    tokens,
                )
            })
        )
        .map_err(|_error| "unable to link account".to_owned())?;

        if user_info.email_verified
            && !linked_user.email_verified()
            && linked_user
                .email()
                .is_some_and(|email| user_info.email.eq_ignore_str(email))
        {
            let updated = store_call!(
                ctx,
                transaction,
                update_user_record(
                    &linked_user.id(),
                    UpdateUser {
                        email_verified: Some(true),
                        ..Default::default()
                    },
                )
            )
            .map_err(|error| error.to_string())?;
            if policy.use_updated_user {
                linked_user = updated;
            }
        }

        if linking.update_user_info_on_link {
            match store_call!(
                ctx,
                transaction,
                update_user_record(
                    &linked_user.id(),
                    UpdateUser {
                        name: user_info
                            .name
                            .as_ref()
                            .and_then(|value| value.as_str())
                            .map(str::to_owned),
                        image: user_info
                            .image
                            .as_ref()
                            .and_then(|value| value.as_str())
                            .map(str::to_owned),
                        ..Default::default()
                    },
                )
            ) {
                Ok(updated) => linked_user = updated,
                Err(error) => tracing::warn!(%error, "Could not update user info on account link"),
            }
        }

        if policy.override_user_info {
            let additional_fields = provider_fields(user_info, false, ctx)?;
            let verification =
                verification_override(&linked_user, &user_info.email, raw_verification);
            linked_user = store_call!(
                ctx,
                transaction,
                update_user_record(
                    &linked_user.id(),
                    UpdateUser {
                        name: user_info
                            .name
                            .as_ref()
                            .and_then(|value| value.as_str())
                            .map(str::to_owned),
                        image: user_info
                            .image
                            .as_ref()
                            .and_then(|value| value.as_str())
                            .map(str::to_owned),
                        email: user_info.email.to_lowercase().as_str().map(str::to_owned),
                        additional_fields,
                        email_verified: Some(verification.as_ref().map_or_else(
                            || {
                                (linked_user
                                    .email()
                                    .is_some_and(|email| user_info.email.eq_ignore_str(email))
                                    && linked_user.email_verified())
                                    || user_info.email_verified
                            },
                            alibi_core::utils::json::JsValue::is_truthy,
                        )),
                        provider_email_verified: verification,
                        ..Default::default()
                    },
                )
            )
            .map_err(|error| error.to_string())?;
        }

        let issued =
            finish_oauth_session(&linked_user, false, policy, meta, ctx, transaction).await?;
        let account_cookie = ctx
            .config
            .account
            .store_account_cookie
            .then(|| AccountCookiePayload::from_account(&created_account))
            .transpose()
            .map_err(|error| error.to_string())?;

        let result = ProcessOAuthUserResult {
            session: ctx
                .session_view(&issued.session)
                .map_err(|error| error.to_string())?,
            user: if policy.use_updated_user {
                ctx.user_view(&issued.user)
                    .map_err(|error| error.to_string())?
            } else {
                ctx.user_view(&linked_user)
                    .map_err(|error| error.to_string())?
            },
            is_register: false,
            account_cookie,
        };
        Ok(ScopedOAuthSignIn { result, issued })
    } else {
        if disable_sign_up {
            return Err(OAuthSignInError::Generic("signup disabled".to_owned()));
        }

        let mut create_user = provider_candidate(user_info, None);
        crate::authentication_helpers::apply_creation_input_defaults(ctx, &mut create_user);
        apply_default_role(ctx, &mut create_user);
        create_user.provider_email_verified =
            raw_verification.filter(|value| !value.is_null()).cloned();
        create_user.image = user_info
            .image
            .as_ref()
            .and_then(|value| value.as_str())
            .map(str::to_owned);
        create_user.additional_fields = provider_fields(user_info, true, ctx)?;

        let mut create_account = provider_account(
            String::new(),
            user_info.id.clone(),
            provider_name.to_owned(),
            token_bundle,
            tokens,
        );
        create_account.additional_fields = account_fields.cloned().unwrap_or_default();
        let source = identity_source(
            provider_name,
            profile,
            UserValidationAction::CreateUser,
            policy,
        );
        // OAuth registration commits its identity and provider binding together.
        // Notifications and session creation follow the committed transaction.
        let (persisted_user, persisted_account) = match transaction {
            Some(tx) => register_oauth_identity(tx, create_user, create_account, source).await,
            None => {
                alibi_core::store::transaction(ctx.database.as_ref(), move |tx| {
                    Box::pin(register_oauth_identity(
                        tx,
                        create_user,
                        create_account,
                        source,
                    ))
                })
                .await
            }
        }
        .map_err(|error| {
            if error.status_code() == 403 && !matches!(error, AuthError::UserCreationCancelled) {
                OAuthSignInError::from_identity_denial(&error)
            } else {
                OAuthSignInError::Generic("unable to create user".to_owned())
            }
        })?;

        if ctx.config.account.store_account_cookie {
            let age = account_cookie_max_age(&ctx.config);
            // Published registration commits the identity first, then catches
            // account-cookie configuration failures before issuing a session.
            if !age.is_finite()
                || alibi_core::utils::cookie_utils::create_account_cookie_header(
                    &account_cookie_name(&ctx.config),
                    &account_cookie_name(&ctx.config),
                    "",
                    age,
                    &ctx.config,
                )
                .is_err()
            {
                return Err(OAuthSignInError::Generic("unable to create user".into()));
            }
        }
        let issued =
            finish_oauth_session(&persisted_user, true, policy, meta, ctx, transaction).await?;
        let account_cookie = ctx
            .config
            .account
            .store_account_cookie
            .then(|| AccountCookiePayload::from_account(&persisted_account))
            .transpose()
            .map_err(|error| error.to_string())?;

        let result = ProcessOAuthUserResult {
            session: ctx
                .session_view(&issued.session)
                .map_err(|error| error.to_string())?,
            user: if policy.use_updated_user {
                ctx.user_view(&issued.user)
                    .map_err(|error| error.to_string())?
            } else {
                ctx.user_view(&persisted_user)
                    .map_err(|error| error.to_string())?
            },
            is_register: true,
            account_cookie,
        };
        Ok(ScopedOAuthSignIn { result, issued })
    }
}

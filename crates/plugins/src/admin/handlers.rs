use super::access::has_permission;
use super::types::{
    AdminUpdateUserRequest, AdminUserView, BanUserRequest, CreateUserRequest, GetUserQuery,
    HasPermissionRequest, ListSessionsResponse, ListUsersQueryParams, ListUsersResponse,
    PermissionResponse, RevokeSessionRequest, RoleInput, SessionUserResponse, SetRoleRequest,
    SetUserPasswordRequest, SuccessResponse, UserIdRequest, UserResponse,
};
use super::{AdminConfig, target_is_admin};
use crate::StatusResponse;
use alibi_core::entity::{AuthAccount, AuthSession, AuthUser};
use alibi_core::error::codes;
use alibi_core::field_policy::FieldValues;
use alibi_core::wire::{SessionView, UserView};
use alibi_core::{AuthContext, AuthError, AuthResult, CreateAccount, CreateSession, UpdateUser};
use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::{Deserialize, Serialize};

const MESSAGE_USER_NOT_FOUND: &str = "User not found";

const MESSAGE_NON_EXISTENT_ROLE: &str = "You are not allowed to set a non-existent role value";

const MESSAGE_INVALID_ROLE_TYPE: &str = "Invalid role type";

const MESSAGE_NO_DATA_TO_UPDATE: &str = "No data to update";

const MESSAGE_CHANGE_ROLE: &str = "You are not allowed to change users role";

const MESSAGE_CANNOT_IMPERSONATE_ADMINS: &str = "You cannot impersonate admins";

const MESSAGE_NOT_IMPERSONATING: &str = "You are not impersonating anyone";

const MESSAGE_FAILED_TO_FIND_USER: &str = "Failed to find user";

const MESSAGE_FAILED_TO_FIND_ADMIN_SESSION: &str = "Failed to find admin session";

/// Date-construction failures have the route-local empty 500 response.
/// Storage, application hook and authorization errors retain their own identity.
#[derive(Debug)]
pub(crate) enum AdminDateOperationError {
    InvalidDate,
    Auth(AuthError),
}

impl From<AuthError> for AdminDateOperationError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdminSessionCookieClaims {
    #[serde(rename = "sessionToken")]
    session_token: String,
    #[serde(rename = "dontRemember")]
    dont_remember: bool,
    exp: usize,
    iat: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct AdminSessionCookiePayload {
    pub session_token: String,
    pub dont_remember: bool,
}

fn truthy_duration(duration: Option<f64>) -> Option<f64> {
    duration.filter(|value| *value != 0.0 && !value.is_nan())
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    reason = "JavaScript-compatible numbers deliberately retain IEEE754 rounding and guarded integer coercion at the wire or adapter boundary"
)]
fn date_after_seconds(seconds: f64) -> Result<DateTime<Utc>, AdminDateOperationError> {
    let milliseconds = seconds.mul_add(1000.0, Utc::now().timestamp_millis() as f64);
    // Date TimeClip truncates the complete timestamp, not the duration. These
    // checked bounds are inside i64 and the exact integer range of f64.
    if !milliseconds.is_finite() || milliseconds.abs() > 8_640_000_000_000_000.0 {
        return Err(AdminDateOperationError::InvalidDate);
    }
    DateTime::from_timestamp_millis(milliseconds.trunc() as i64)
        .ok_or(AdminDateOperationError::InvalidDate)
}

pub(crate) fn decode_admin_session_cookie_value(
    secret: &str,
    token: &str,
) -> AuthResult<AdminSessionCookiePayload> {
    if let Some(payload) = alibi_core::utils::cookie_utils::verify_cookie_value(token, secret) {
        let mut parts = payload.split(':');
        return Ok(AdminSessionCookiePayload {
            session_token: parts.next().unwrap_or_default().to_owned(),
            dont_remember: parts.next().is_some_and(|flag| !flag.is_empty()),
        });
    }
    // Existing Alibi installations issued JWT cookies; keep those restorable
    // while all new cookies use the reference's signed payload.
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    let claims = decode::<AdminSessionCookieClaims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )?
    .claims;

    Ok(AdminSessionCookiePayload {
        session_token: claims.session_token,
        dont_remember: claims.dont_remember,
    })
}

fn validate_role_input(role: &RoleInput, config: &AdminConfig) -> AuthResult<()> {
    let Some(roles) = &config.roles else {
        return Ok(());
    };

    if role
        .roles()
        .into_iter()
        .all(|item| roles.contains_key(item))
    {
        Ok(())
    } else {
        Err(AuthError::bad_request(MESSAGE_NON_EXISTENT_ROLE))
    }
}

pub(crate) async fn set_role_core(
    body: &SetRoleRequest,
    config: &AdminConfig,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<UserResponse<AdminUserView>> {
    validate_role_input(&body.role, config)?;

    _ = ctx
        .database
        .get_user_by_id_record(&body.user_id)
        .await?
        .ok_or_else(|| AuthError::not_found(MESSAGE_USER_NOT_FOUND))?;

    let update = UpdateUser {
        role: Some(body.role.joined()),
        ..Default::default()
    };

    let updated_user = ctx
        .database
        .update_user_record(&body.user_id, update)
        .await?;
    Ok(UserResponse {
        user: AdminUserView::from_output(ctx, &updated_user)?,
    })
}

pub(crate) async fn get_user_core(
    query: &GetUserQuery,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<AdminUserView> {
    let user = ctx
        .database
        .get_user_by_id_record(&query.id)
        .await?
        .ok_or_else(|| AuthError::not_found(MESSAGE_USER_NOT_FOUND))?;
    AdminUserView::from_output(ctx, &user)
}

fn requested_create_role(body: &CreateUserRequest) -> AuthResult<Option<RoleInput>> {
    if let Some(role) = &body.role {
        return Ok(Some(role.clone()));
    }
    body.data
        .as_ref()
        .and_then(|data| data.get("role"))
        .map(|value| {
            serde_json::from_value::<RoleInput>(value.clone())
                .map_err(|_error| AuthError::bad_request(MESSAGE_INVALID_ROLE_TYPE))
        })
        .transpose()
}

pub(crate) async fn create_user_core(
    body: &CreateUserRequest,
    config: &AdminConfig,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<UserResponse<UserView>> {
    let requested_role = requested_create_role(body)?;
    if let Some(role) = &requested_role {
        validate_role_input(role, config)?;
    }
    let email = body.email.to_lowercase();
    if !super::validation::valid_email(&email) {
        return Err(AuthError::Api {
            status: 400,
            code: Some(codes::INVALID_EMAIL.into()),
            message: "Invalid email".into(),
        });
    }
    let password_policy = ctx.extensions.get::<crate::EmailPasswordConfig>();
    let (_, maximum) = crate::email_password::password_length_limits(ctx);
    if body
        .password
        .as_deref()
        .is_some_and(|password| password.encode_utf16().count() > maximum)
    {
        return Err(AuthError::Api {
            status: 400,
            code: Some(codes::PASSWORD_TOO_LONG.into()),
            message: "Password too long".into(),
        });
    }
    if ctx
        .database
        .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&email))
        .await?
        .is_some()
    {
        return Err(AuthError::bad_request(
            "User already exists. Use another email.",
        ));
    }

    let role = requested_role
        .as_ref()
        .map_or_else(|| config.default_role.clone(), RoleInput::joined);

    let mut data = body.data.clone().unwrap_or_default();
    let mut native_fields = std::collections::BTreeMap::new();
    for (wire, field) in [
        ("id", "id"),
        ("createdAt", "created_at"),
        ("updatedAt", "updated_at"),
        ("emailVerified", "email_verified"),
        ("displayUsername", "display_username"),
        ("twoFactorEnabled", "two_factor_enabled"),
        ("isAnonymous", "is_anonymous"),
        ("phoneNumber", "phone_number"),
        ("phoneNumberVerified", "phone_number_verified"),
        ("lastLoginMethod", "last_login_method"),
        ("image", "image"),
        ("username", "username"),
        ("banned", "banned"),
        ("banReason", "ban_reason"),
        ("banExpires", "ban_expires"),
        ("metadata", "metadata"),
    ] {
        let value = data.remove(wire);
        _ = data.remove(field);
        if let Some(mut value) = value {
            if value.is_null() && matches!(wire, "id" | "createdAt" | "updatedAt" | "emailVerified")
            {
                continue;
            }
            if matches!(wire, "createdAt" | "updatedAt" | "banExpires") {
                if let Some(date) = value.as_str() {
                    let millis = alibi_core::utils::datetime::parse_date_millis(date)
                        .ok_or_else(|| AuthError::internal("Invalid time value"))?;
                    value = serde_json::Value::String(
                        alibi_core::utils::datetime::json_date_millis(millis),
                    );
                }
            }
            let typed = serde_json::from_value::<alibi_core::CreateUser>(
                serde_json::json!({field: value.clone()}),
            );
            if typed.is_ok() {
                _ = data.insert(field.to_owned(), value.clone());
            }
            if value.is_null()
                || typed.is_err()
                || matches!(wire, "banReason" | "banExpires")
                || (wire == "id" && value.as_str() == Some(""))
            {
                _ = native_fields.insert(wire.to_owned(), value.into());
            }
        }
    }
    _ = data.insert("email".to_owned(), serde_json::Value::String(email));
    _ = data.insert(
        "name".to_owned(),
        serde_json::Value::String(body.name.clone()),
    );
    _ = data.insert("role".to_owned(), serde_json::Value::String(role));
    let mut create_user =
        serde_json::from_value::<alibi_core::CreateUser>(serde_json::Value::Object(data))
            .map_err(|error| AuthError::bad_request(error.to_string()))?;
    create_user.adapter_native_fields = native_fields;
    let registered = ctx.extensions.get::<alibi_core::field_policy::UserFields>();
    let fields = registered
        .as_ref()
        .map_or(&ctx.config.user.additional_fields, |fields| &fields.0.0);
    create_user
        .additional_fields
        .retain(|name, _| fields.contains_key(name));

    // Hash before creating the user so a hasher rejection (for example the
    // Have I Been Pwned check) leaves no orphan user behind.
    let password_hash = match body
        .password
        .as_deref()
        .filter(|password| !password.is_empty())
    {
        Some(password) => Some(
            ctx.hash_password(
                password_policy
                    .as_ref()
                    .and_then(|policy| policy.password_hasher.as_ref()),
                password,
            )
            .await?,
        ),
        None => None,
    };

    // The user and its credential account are created atomically, so a failed
    // account insert cannot block a retry with the same email.
    let user = alibi_core::store::transaction(ctx.database.as_ref(), move |tx| {
        Box::pin(async move {
            let user = tx
                .create_user_with_source_record(
                    create_user,
                    alibi_core::user_validation::UserValidationSource::creation("admin"),
                )
                .await?;
            if let Some(password_hash) = password_hash {
                _ = tx
                    .create_account_record(CreateAccount {
                        additional_fields: FieldValues::default(),
                        user_id: user.id().to_string(),
                        account_id: user.id().to_string().into(),
                        provider_id: "credential".to_owned(),
                        access_token: None,
                        refresh_token: None,
                        id_token: None,
                        access_token_expires_at: None,
                        refresh_token_expires_at: None,
                        scope: None,
                        password: Some(password_hash),
                    })
                    .await?;
            }
            Ok(user)
        })
    })
    .await?;

    Ok(UserResponse {
        user: ctx.user_view(&user)?,
    })
}

pub(crate) async fn update_user_core(
    body: &AdminUpdateUserRequest,
    acting_user: &UserView,
    config: &AdminConfig,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<AdminUserView> {
    if body.data.is_empty() {
        return Err(AuthError::bad_request(MESSAGE_NO_DATA_TO_UPDATE));
    }

    if body.data.contains_key("password") {
        return Err(AuthError::Api {
            status: 400,
            code: Some(codes::PASSWORD_CANNOT_BE_UPDATED_VIA_UPDATE_USER.into()),
            message: "Password cannot be updated through update-user. Use the set-user-password endpoint instead".into(),
        });
    }

    if body.data.contains_key("id") {
        return Err(AuthError::Upstream {
            status: 400,
            code: codes::USER_ID_CANNOT_BE_UPDATED,
            message: "User id cannot be updated",
        });
    }

    let mut update = UpdateUser::default();

    if let Some(value) = body.data.get("role") {
        let permissions =
            std::collections::HashMap::from([("user".to_owned(), vec!["set-role".to_owned()])]);
        if !has_permission(
            Some(acting_user.id.as_str()),
            acting_user.role.as_deref(),
            config,
            &permissions,
        ) {
            return Err(AuthError::forbidden(MESSAGE_CHANGE_ROLE));
        }

        let role = serde_json::from_value::<RoleInput>(value.clone())
            .map_err(|_error| AuthError::bad_request(MESSAGE_INVALID_ROLE_TYPE))?;
        validate_role_input(&role, config)?;
        update.role = Some(role.joined());
    }

    if ["banned", "banReason", "banExpires"]
        .iter()
        .any(|key| body.data.contains_key(*key))
    {
        let permissions =
            std::collections::HashMap::from([("user".to_owned(), vec!["ban".to_owned()])]);
        if !has_permission(
            Some(acting_user.id.as_str()),
            acting_user.role.as_deref(),
            config,
            &permissions,
        ) {
            return Err(AuthError::forbidden("You are not allowed to ban users"));
        }
        if body.data.get("banned") == Some(&serde_json::Value::Bool(true))
            && body.user_id == acting_user.id
        {
            return Err(AuthError::bad_request("You cannot ban yourself"));
        }
    }

    if ["email", "emailVerified"]
        .iter()
        .any(|key| body.data.contains_key(*key))
    {
        let permissions =
            std::collections::HashMap::from([("user".to_owned(), vec!["set-email".to_owned()])]);
        if !has_permission(
            Some(acting_user.id.as_str()),
            acting_user.role.as_deref(),
            config,
            &permissions,
        ) {
            return Err(AuthError::Api {
                status: 403,
                code: Some(codes::YOU_ARE_NOT_ALLOWED_TO_SET_USERS_EMAIL.into()),
                message: "You are not allowed to update users email".into(),
            });
        }
    }

    if ["phoneNumber", "phoneNumberVerified"]
        .iter()
        .any(|key| body.data.contains_key(*key))
    {
        let permissions =
            std::collections::HashMap::from([("user".to_owned(), vec!["set-phone".to_owned()])]);
        if !has_permission(
            Some(acting_user.id.as_str()),
            acting_user.role.as_deref(),
            config,
            &permissions,
        ) {
            return Err(AuthError::Upstream {
                status: 403,
                code: "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PHONE_NUMBER",
                message: "You are not allowed to update users phone number",
            });
        }
    }

    if let Some(value) = body.data.get("email") {
        let email = alibi_core::utils::json::JsValue::from(value.clone())
            .coerce_string()
            .map_err(AuthError::internal)?
            .to_lowercase();
        if !super::validation::valid_email(&email) {
            return Err(AuthError::Api {
                status: 400,
                code: Some(codes::INVALID_EMAIL.into()),
                message: "Invalid email".into(),
            });
        }
        if let Some(existing) = ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&email))
            .await?
            && existing.id().as_ref() != body.user_id
        {
            return Err(AuthError::Api {
                status: 400,
                code: Some(codes::USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL.into()),
                message: "User already exists. Use another email.".into(),
            });
        }
        update.email = Some(email);
    }
    if let Some(value) = body.data.get("name").and_then(|value| value.as_str()) {
        update.name = Some(value.to_owned());
    }
    if body.data.get("name") == Some(&serde_json::Value::Null) {
        update.provider_name = Some(serde_json::Value::Null.into());
    }
    if let Some(value) = body.data.get("image").and_then(|value| value.as_str()) {
        update.image = Some(value.to_owned());
    }
    if body.data.get("image") == Some(&serde_json::Value::Null) {
        update.provider_image = Some(serde_json::Value::Null.into());
    }
    if let Some(value) = body
        .data
        .get("emailVerified")
        .and_then(serde_json::Value::as_bool)
    {
        update.email_verified = Some(value);
    }
    for name in ["username", "displayUsername"] {
        if let Some(value) = body.data.get(name) {
            if let Some(text) = value.as_str() {
                match name {
                    "username" => update.username = Some(text.to_owned()),
                    _ => update.display_username = Some(text.to_owned()),
                }
            } else {
                _ = update
                    .adapter_native_fields
                    .insert(name.to_owned(), value.clone().into());
            }
        }
    }
    if let Some(value) = body.data.get("phoneNumber") {
        match value {
            serde_json::Value::Null => update.phone_number = Some(None),
            serde_json::Value::String(value) => update.phone_number = Some(Some(value.clone())),
            _ => {}
        }
    }
    if let Some(value) = body
        .data
        .get("phoneNumberVerified")
        .and_then(serde_json::Value::as_bool)
    {
        update.phone_number_verified = Some(value);
    }
    if let Some(value) = body
        .data
        .get("isAnonymous")
        .and_then(serde_json::Value::as_bool)
    {
        update.is_anonymous = Some(value);
    }
    if let Some(value) = body.data.get("lastLoginMethod") {
        match value {
            serde_json::Value::Null => update.last_login_method = Some(None),
            serde_json::Value::String(value) => {
                update.last_login_method = Some(Some(value.clone()))
            }
            _ => {}
        }
    }
    if let Some(value) = body.data.get("banned").and_then(serde_json::Value::as_bool) {
        update.banned = Some(value);
    }
    update.clear_ban_reason = body.data.get("banReason") == Some(&serde_json::Value::Null);
    if let Some(value) = body.data.get("banReason").and_then(|value| value.as_str()) {
        update.ban_reason = Some(value.to_owned());
    }
    if body.data.get("banExpires") == Some(&serde_json::Value::Null) {
        update.ban_expires = Some(None);
    }
    if let Some(value) = body.data.get("banExpires").filter(|value| !value.is_null()) {
        if let Some(text) = value.as_str() {
            let millis = alibi_core::utils::datetime::parse_date_millis(text)
                .ok_or_else(|| AuthError::internal("Invalid time value"))?;
            if let Some(parsed) = DateTime::<Utc>::from_timestamp_millis(millis) {
                update.ban_expires = Some(Some(parsed));
            } else {
                _ = update.adapter_native_fields.insert(
                    "banExpires".to_owned(),
                    serde_json::Value::String(alibi_core::utils::datetime::json_date_millis(
                        millis,
                    ))
                    .into(),
                );
            }
        } else {
            _ = update
                .adapter_native_fields
                .insert("banExpires".to_owned(), value.clone().into());
        }
    }
    if let Some(value) = body
        .data
        .get("twoFactorEnabled")
        .and_then(serde_json::Value::as_bool)
    {
        update.two_factor_enabled = Some(value);
    }
    if let Some(value) = body
        .data
        .get("metadata")
        .and_then(|value| value.as_object())
    {
        update.metadata = Some(serde_json::Value::Object(value.clone()));
    }

    let registered = ctx.extensions.get::<alibi_core::field_policy::UserFields>();
    let fields = registered
        .as_ref()
        .map_or(&ctx.config.user.additional_fields, |fields| &fields.0.0);
    for name in fields.keys() {
        if let Some(value) = body.data.get(name) {
            _ = update
                .additional_fields
                .insert(name.clone(), value.clone().into());
        }
    }

    // The source resolves the target before running installed user database hooks.
    _ = ctx
        .database
        .get_user_by_id_record(&body.user_id)
        .await?
        .ok_or_else(|| AuthError::not_found(MESSAGE_USER_NOT_FOUND))?;
    let updated_user = ctx
        .database
        .update_user_record(&body.user_id, update)
        .await?;
    if body.data.get("banned").and_then(serde_json::Value::as_bool) == Some(true) {
        ctx.database.delete_user_sessions(&body.user_id).await?;
    }
    AdminUserView::from_output(ctx, &updated_user)
}

pub(crate) async fn list_users_core(
    query: &ListUsersQueryParams,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<ListUsersResponse<AdminUserView>> {
    let adapter_field = |field: &str| match field {
        "_id" => "id".to_owned(),
        field => field.to_owned(),
    };
    let params = alibi_core::ListUsersParams {
        source_limit: query.source_limit,
        source_offset: query.source_offset,
        limit: query.limit,
        offset: query.offset,
        search_field: query.search_field.clone(),
        search_value: query.search_value.clone(),
        search_operator: query.search_operator.clone(),
        sort_by: query.sort_by.as_deref().map(adapter_field),
        sort_direction: query.sort_direction.clone(),
        filter_field: query.filter_field.as_deref().map(adapter_field),
        filter_value: query.filter_value.clone(),
        filter_operator: query.filter_operator.clone(),
    };

    // Pinned list-users catches adapter query/count failures after authorization,
    // returning no pagination fields. Authentication and permission errors never
    // reach this boundary.
    let Ok((users, total)) = ctx.database.list_users_record(params).await else {
        return Ok(ListUsersResponse {
            users: Vec::new(),
            total: 0,
            limit: None,
            offset: None,
        });
    };
    Ok(ListUsersResponse {
        users: users
            .iter()
            .map(|user| AdminUserView::from_output(ctx, user))
            .collect::<AuthResult<_>>()?,
        total,
        limit: query.source_limit.or_else(|| {
            query
                .limit
                .filter(|limit| *limit > 0)
                .and_then(|limit| limit.to_string().parse().ok())
        }),
        offset: query.source_offset.or_else(|| {
            query
                .offset
                .filter(|offset| *offset > 0)
                .and_then(|offset| offset.to_string().parse().ok())
        }),
    })
}

pub(crate) async fn list_user_sessions_core(
    body: &UserIdRequest,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<ListSessionsResponse<SessionView>> {
    let sessions = ctx
        .database
        .list_user_sessions_record_page(
            &body.user_id,
            false,
            ctx.config.advanced.database.find_many_limit(),
        )
        .await?;
    Ok(ListSessionsResponse {
        sessions: sessions
            .iter()
            .map(|session| ctx.session_view(session))
            .collect::<AuthResult<_>>()?,
    })
}

pub(crate) async fn ban_user_core(
    body: &BanUserRequest,
    admin_user_id: impl AsRef<str>,
    config: &AdminConfig,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> Result<UserResponse<AdminUserView>, AdminDateOperationError> {
    if body.user_id == admin_user_id.as_ref() {
        return Err(AuthError::bad_request("You cannot ban yourself").into());
    }

    _ = ctx
        .database
        .get_user_by_id_record(&body.user_id)
        .await?
        .ok_or_else(|| AuthError::not_found(MESSAGE_USER_NOT_FOUND))?;

    let ban_expires = truthy_duration(body.ban_expires_in)
        .or_else(|| truthy_duration(config.default_ban_expires_in))
        .map(date_after_seconds)
        .transpose()?;

    let update = UpdateUser {
        banned: Some(true),
        ban_reason: Some(
            body.ban_reason
                .clone()
                .filter(|reason| !reason.is_empty())
                .or_else(|| {
                    config
                        .default_ban_reason
                        .clone()
                        .filter(|reason| !reason.is_empty())
                })
                .unwrap_or_else(|| "No reason".to_owned()),
        ),
        ban_expires: Some(ban_expires),
        ..Default::default()
    };

    let updated_user = ctx
        .database
        .update_user_record(&body.user_id, update)
        .await?;
    _ = ctx
        .session_manager()
        .revoke_all_user_sessions(&body.user_id)
        .await?;

    Ok(UserResponse {
        user: AdminUserView::from_output(ctx, &updated_user)?,
    })
}

pub(crate) async fn unban_user_core(
    body: &UserIdRequest,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<UserResponse<AdminUserView>> {
    _ = ctx
        .database
        .get_user_by_id_record(&body.user_id)
        .await?
        .ok_or_else(|| AuthError::not_found(MESSAGE_USER_NOT_FOUND))?;

    let update = UpdateUser {
        banned: Some(false),
        clear_ban_reason: true,
        ban_expires: Some(None),
        ..Default::default()
    };

    let updated_user = ctx
        .database
        .update_user_record(&body.user_id, update)
        .await?;
    Ok(UserResponse {
        user: AdminUserView::from_output(ctx, &updated_user)?,
    })
}

pub(crate) async fn impersonate_user_core(
    body: &UserIdRequest,
    admin_user_id: impl AsRef<str>,
    admin_role: Option<&str>,
    request: &impl alibi_core::session::SessionRequest,
    config: &AdminConfig,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> Result<(SessionUserResponse<SessionView, UserView>, String), AdminDateOperationError> {
    let target = ctx
        .database
        .get_user_by_id_record(&body.user_id)
        .await?
        .ok_or_else(|| AuthError::not_found(MESSAGE_USER_NOT_FOUND))?;

    if target_is_admin(Some(target.id().as_ref()), target.role(), config)
        && !config.allow_impersonating_admins
        && !has_permission(
            Some(admin_user_id.as_ref()),
            admin_role,
            config,
            &std::collections::HashMap::from([(
                "user".to_owned(),
                vec!["impersonate-admins".to_owned()],
            )]),
        )
    {
        return Err(AuthError::forbidden(MESSAGE_CANNOT_IMPERSONATE_ADMINS).into());
    }

    if target.banned() {
        if super::ban_expired_at(&target, Utc::now())? {
            _ = ctx
                .database
                .update_user_record(
                    &body.user_id,
                    UpdateUser {
                        banned: Some(false),
                        clear_ban_reason: true,
                        ban_expires: Some(None),
                        ..Default::default()
                    },
                )
                .await?;
        } else {
            let message = match &config.banned_user_message_callback {
                Some(handler) => handler.message(&target).await?,
                None => config.banned_user_message.clone(),
            };
            return Err(AuthError::banned_user(message).into());
        }
    }

    let expires_at = date_after_seconds(
        truthy_duration(config.impersonation_session_duration).unwrap_or(3600.0),
    )?;
    let headers = request.session_headers();
    let ip_address = ctx
        .config
        .advanced
        .ip_address
        .resolve_ip(headers)
        .unwrap_or_default();
    let user_agent = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    let create_session = CreateSession {
        additional_fields: alibi_core::field_policy::FieldValues::default(),
        token: None,
        active_team_id: None,
        user_id: target.id().to_string(),
        expires_at,
        ip_address: Some(ip_address),
        user_agent: Some(user_agent),
        impersonated_by: Some(admin_user_id.as_ref().to_owned()),
        active_organization_id: None,
    };

    let session = ctx
        .database
        .create_session_record(create_session)
        .await
        .map_err(|error| match error {
            AuthError::SessionCreationCancelled => AuthError::Upstream {
                status: 500,
                code: codes::FAILED_TO_CREATE_USER,
                message: "Failed to create user",
            },
            other => other,
        })?;
    alibi_core::session::cookie_cache::runtime::set_issuance_preference(request, true);
    alibi_core::session::cookie_cache::runtime::emit_issuance(ctx, &target, &session).await?;
    let token = session.token().to_owned();
    let response = SessionUserResponse {
        session: ctx.session_view(&session)?,
        user: ctx.user_view(&target)?,
    };

    Ok((response, token))
}

pub(crate) async fn stop_impersonating_core(
    session: &impl AuthSession,
    request: &impl alibi_core::session::SessionRequest,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<(SessionUserResponse<SessionView, UserView>, String, bool)> {
    let admin_id = session
        .impersonated_by()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AuthError::bad_request(MESSAGE_NOT_IMPERSONATING))?
        .to_owned();

    let admin_user = ctx
        .database
        .get_user_by_id_record(&admin_id)
        .await?
        .ok_or_else(|| AuthError::internal(MESSAGE_FAILED_TO_FIND_USER))?;

    let headers = request.session_headers();
    let cookie_name =
        alibi_core::utils::cookie_utils::related_cookie_name(&ctx.config, "admin_session");
    let failure = || AuthError::Api {
        status: 500,
        code: None,
        message: MESSAGE_FAILED_TO_FIND_ADMIN_SESSION.into(),
    };
    let cookie = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .and_then(|(_, cookies)| {
            cookies.split(';').find_map(|pair| {
                let (name, value) = pair.trim().split_once('=')?;
                (name == cookie_name).then_some(value)
            })
        })
        .ok_or_else(failure)?;
    let admin_cookie = decode_admin_session_cookie_value(ctx.config.current_secret(), cookie)
        .map_err(|_| failure())?;
    let admin_session = ctx
        .database
        .get_session_record(&admin_cookie.session_token)
        .await?
        .ok_or_else(|| AuthError::Api {
            status: 500,
            code: None,
            message: MESSAGE_FAILED_TO_FIND_ADMIN_SESSION.into(),
        })?;

    if admin_session.user_id() != admin_user.id() {
        return Err(AuthError::Api {
            status: 500,
            code: None,
            message: MESSAGE_FAILED_TO_FIND_ADMIN_SESSION.into(),
        });
    }

    ctx.session_manager()
        .delete_session(session.token())
        .await?;

    alibi_core::session::cookie_cache::runtime::set_issuance_preference(
        request,
        admin_cookie.dont_remember,
    );
    alibi_core::session::cookie_cache::runtime::emit_issuance(ctx, &admin_user, &admin_session)
        .await?;
    let token = admin_session.token().to_owned();
    let response = SessionUserResponse {
        session: ctx.session_view(&admin_session)?,
        user: ctx.user_view(&admin_user)?,
    };

    Ok((response, token, admin_cookie.dont_remember))
}

pub(crate) async fn revoke_user_session_core(
    body: &RevokeSessionRequest,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<SuccessResponse> {
    ctx.session_manager()
        .delete_session(&body.session_token)
        .await?;
    let remaining = ctx.database.get_session(&body.session_token).await?;
    Ok(SuccessResponse {
        success: !remaining.is_some_and(|session| session.expires_at() > chrono::Utc::now()),
    })
}

pub(crate) async fn revoke_user_sessions_core(
    body: &UserIdRequest,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<SuccessResponse> {
    let _ignored_revoke_all_user_sessions_2 = ctx
        .session_manager()
        .revoke_all_user_sessions(&body.user_id)
        .await?;

    Ok(SuccessResponse { success: true })
}

pub(crate) async fn remove_user_core(
    body: &UserIdRequest,
    admin_user_id: impl AsRef<str>,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<SuccessResponse> {
    if body.user_id == admin_user_id.as_ref() {
        return Err(AuthError::bad_request("You cannot remove yourself"));
    }

    _ = ctx
        .database
        .get_user_by_id_record(&body.user_id)
        .await?
        .ok_or_else(|| AuthError::not_found(MESSAGE_USER_NOT_FOUND))?;

    ctx.database.delete_user(&body.user_id).await?;
    Ok(SuccessResponse { success: true })
}

pub(crate) async fn set_user_password_core(
    body: &SetUserPasswordRequest,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<StatusResponse> {
    let (minimum, maximum) = crate::email_password::password_length_limits(ctx);
    alibi_core::utils::password::validate_password(&body.new_password, minimum, maximum, ctx)?;

    let target = ctx
        .database
        .get_user_by_id_record(&body.user_id)
        .await?
        .ok_or(AuthError::Upstream {
            status: 404,
            code: codes::USER_NOT_FOUND,
            message: MESSAGE_USER_NOT_FOUND,
        })?;

    let password_policy = ctx.extensions.get::<crate::EmailPasswordConfig>();
    let password_hash = ctx
        .hash_password(
            password_policy
                .as_ref()
                .and_then(|policy| policy.password_hasher.as_ref()),
            &body.new_password,
        )
        .await?;

    if let Some(account) = crate::helpers::get_credential_account(ctx, &body.user_id).await? {
        _ = ctx
            .database
            .update_account_record(
                &account.id(),
                alibi_core::UpdateAccount {
                    password: Some(password_hash),
                    ..Default::default()
                },
            )
            .await?;
    } else {
        _ = ctx
            .database
            .create_account_record(CreateAccount {
                additional_fields: FieldValues::default(),
                user_id: body.user_id.clone(),
                account_id: target.id().to_string().into(),
                provider_id: "credential".into(),
                password: Some(password_hash),
                access_token: None,
                refresh_token: None,
                id_token: None,
                access_token_expires_at: None,
                refresh_token_expires_at: None,
                scope: None,
            })
            .await?;
    }

    Ok(StatusResponse { status: true })
}

pub(crate) fn has_permission_core(
    body: &HasPermissionRequest,
    user: &UserView,
    config: &AdminConfig,
) -> AuthResult<PermissionResponse> {
    let requested = body.requested_permissions().ok_or_else(|| {
        AuthError::bad_request("invalid permission check. no permission(s) were passed.")
    })?;

    Ok(PermissionResponse {
        error: None,
        success: has_permission(
            Some(user.id.as_str()),
            user.role.as_deref(),
            config,
            requested,
        ),
    })
}

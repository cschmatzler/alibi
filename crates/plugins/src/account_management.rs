use super::authentication_helpers::{JsonField, RequestBody, parse_body};
use alibi_core::entity::{AuthAccount, AuthUser};
use alibi_core::error::codes;
use alibi_core::{AuthContext, AuthError, AuthRequest, AuthResponse, AuthResult};
use serde::{Deserialize, Serialize};
use validator::Validate;

/// Successful deletion of the authenticated caller's selected linked account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlinkAccountOutput {
    pub status: bool,
}

/// Account management plugin for listing and unlinking user accounts.
pub struct AccountManagementPlugin {
    config: AccountManagementConfig,
}

#[derive(Debug, Clone, alibi_core::PluginConfig)]
#[plugin(name = "AccountManagementPlugin")]
pub struct AccountManagementConfig {
    #[config(default = true)]
    pub require_authentication: bool,
}

#[derive(Debug, Deserialize, Validate)]
struct UnlinkAccountRequest {
    #[serde(rename = "accountId")]
    account_id: String,
}

impl RequestBody for UnlinkAccountRequest {
    const FIELDS: &'static [JsonField] = &[JsonField::string("accountId", true)];
}

alibi_core::impl_auth_plugin! {
    AccountManagementPlugin, "account-management";
    routes {
        get "/list-accounts" => handle_list_accounts, "list_accounts";
        post "/unlink-account" => handle_unlink_account, "unlink_account";
    }

 extra {
    route_openapi_metadata!(S);

    fn server_endpoints(&self) -> Vec<alibi_core::endpoint::EndpointDefinition> {
        vec![
            crate::endpoint::definition("listUserAccounts", "listUserAccounts", Some("/list-accounts"), alibi_core::HttpMethod::Get),
            crate::endpoint::definition("unlinkAccount", "unlinkAccount", Some("/unlink-account"), alibi_core::HttpMethod::Post),
        ]
    }

    fn validate_endpoint(
        &self,
        call: &alibi_core::endpoint::EndpointCall,
        _ctx: &AuthContext<S>,
    ) -> AuthResult<alibi_core::endpoint::EndpointInput> {
        let body = if call.operation_id() == "unlinkAccount" {
            Some(crate::endpoint::validate_fields(call.body(), "body", UnlinkAccountRequest::FIELDS)?)
        } else {
            call.body().cloned()
        };
        Ok(alibi_core::endpoint::EndpointInput { body, query: call.query().cloned() })
    }

    async fn on_endpoint(
        &self,
        call: &alibi_core::endpoint::EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<alibi_core::endpoint::EndpointResponse> {
        if call.operation_id() == "unlinkAccount" {
            let body: UnlinkAccountRequest = call.body_as()?;
            let user = unlink_session(call, ctx).await?;
            return alibi_core::endpoint::EndpointResponse::json(&unlink_account_core(&user, &body.account_id, ctx).await?);
        }
        let (user, session) = ctx.require_cached_session(call).await.map_err(|error| {
            if matches!(error, AuthError::Unauthenticated | AuthError::SessionNotFound) {
                super::organization::handlers::extension_common::org_error(401, codes::UNAUTHORIZED)
            } else {
                error
            }
        })?;
        call.record_authenticated_session(match &user {
            alibi_core::AuthenticatedUser::Stored(user) => ctx.user_view(user)?,
            alibi_core::AuthenticatedUser::Cached(user) => (**user).clone(),
        }, session);
        alibi_core::endpoint::EndpointResponse::json(&list_accounts_core(&user, ctx).await?)
    }
 }
}

impl AccountManagementPlugin {
    /// List the authenticated caller's linked accounts through logical endpoint hooks.
    ///
    /// The result retains configured account output fields and parsed scopes, while
    /// omitting credentials. Supply incoming headers using `EndpointOptions`.
    #[must_use]
    pub const fn list_accounts_endpoint()
    -> alibi_core::endpoint::ServerEndpoint<Vec<serde_json::Map<String, serde_json::Value>>> {
        alibi_core::endpoint::ServerEndpoint::new("account-management", "listUserAccounts")
    }

    /// Unlink a selected account using logical incoming headers and installed endpoint hooks.
    #[must_use]
    pub fn unlink_account_endpoint(
        account_id: impl Into<String>,
    ) -> alibi_core::endpoint::ServerEndpoint<UnlinkAccountOutput> {
        alibi_core::endpoint::ServerEndpoint::new("account-management", "unlinkAccount")
            .with_body_value(alibi_core::utils::json::JsValue::Object(
                [(
                    "accountId".into(),
                    alibi_core::utils::json::JsValue::String(account_id.into().into()),
                )]
                .into_iter()
                .collect(),
            ))
    }

    async fn handle_list_accounts(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl alibi_core::AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        let (user, _session) =
            super::organization::handlers::extension_common::session(req, ctx).await?;
        let filtered = list_accounts_core(&user, ctx).await?;
        Ok(AuthResponse::json(200, &filtered)?)
    }

    async fn handle_unlink_account(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl alibi_core::AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        let unlink_req: UnlinkAccountRequest = match parse_body(req) {
            Ok(v) => v,
            Err(resp) => return Ok(resp),
        };

        let user = unlink_session(req, ctx).await?;
        let response = unlink_account_core(&user, &unlink_req.account_id, ctx).await?;
        Ok(AuthResponse::json(200, &response)?)
    }
}

impl std::fmt::Debug for AccountManagementPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountManagementPlugin")
            .finish_non_exhaustive()
    }
}

pub(crate) async fn list_accounts_core(
    user: &impl AuthUser,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<Vec<alibi_core::utils::json::JsObject>> {
    let accounts = ctx
        .database
        .list_user_accounts_record(
            &user.id(),
            ctx.config.advanced.database.default_find_many_limit,
        )
        .await?;
    accounts
        .iter()
        .map(|account| {
            let mut output = ctx.account_view(account)?;
            let scopes = match output.shift_remove("scope") {
                None | Some(alibi_core::utils::json::JsValue::Null) => Vec::new(),
                Some(alibi_core::utils::json::JsValue::String(scope)) => scope
                    .code_units()
                    .split(|unit| *unit == u16::from(b','))
                    .map(|scope| {
                        alibi_core::utils::json::JsString::from_code_units(scope.to_vec())
                            .trim_matches(char::is_whitespace)
                    })
                    .filter(|scope| !scope.is_empty())
                    .collect(),
                Some(_) => return Err(AuthError::internal("Account scope must be a string")),
            };
            _ = output.insert(
                "scopes".into(),
                alibi_core::utils::json::to_js_value(&scopes)?.into(),
            );
            Ok(output)
        })
        .collect()
}

async fn unlink_session<S: alibi_core::AuthSchema>(
    request: &impl alibi_core::session::SessionRequest,
    ctx: &AuthContext<S>,
) -> AuthResult<alibi_core::AuthenticatedUser<S>> {
    let (user, session) = ctx.require_cached_session(request).await.map_err(|error| {
        if matches!(
            error,
            AuthError::Unauthenticated | AuthError::SessionNotFound
        ) {
            super::organization::handlers::extension_common::org_error(401, codes::UNAUTHORIZED)
        } else {
            error
        }
    })?;
    if let Some(call) = request.endpoint_call() {
        call.record_authenticated_session(
            match &user {
                alibi_core::AuthenticatedUser::Stored(user) => ctx.user_view(user)?,
                alibi_core::AuthenticatedUser::Cached(user) => (**user).clone(),
            },
            session.clone(),
        );
    }
    if !ctx.session_manager().is_session_fresh(&session) {
        return Err(AuthError::Upstream {
            status: 403,
            code: codes::SESSION_NOT_FRESH,
            message: "Session is not fresh",
        });
    }
    Ok(user)
}

pub(crate) async fn unlink_account_core(
    user: &impl AuthUser,
    account_id: &str,
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<UnlinkAccountOutput> {
    let accounts = ctx
        .database
        .list_user_accounts_record(
            &user.id(),
            ctx.config.advanced.database.default_find_many_limit,
        )
        .await?;
    if accounts.len() == 1 && !ctx.config.account.account_linking.allow_unlinking_all {
        return Err(AuthError::bad_request("You can't unlink your last account"));
    }
    let account = accounts
        .iter()
        .find(|account| account.id() == account_id)
        .ok_or_else(|| AuthError::bad_request("Account not found"))?;
    ctx.database.delete_account(&account.id()).await?;
    Ok(UnlinkAccountOutput { status: true })
}

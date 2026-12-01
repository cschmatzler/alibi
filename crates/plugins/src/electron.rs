//! Server endpoints and session transfer for the Better Auth Electron client.
use crate::authentication_helpers::{
    JsonField, JsonFieldKind, dont_remember_preference, session_cookie_headers,
};
use alibi_core::endpoint::{
    EndpointCall, EndpointDefinition, EndpointHook, EndpointInput, EndpointResponse, ServerEndpoint,
};
use alibi_core::utils::{
    cookie_utils::{
        create_clear_cookie, create_cookie, create_session_transfer_cookie, related_cookie_name,
        sign_cookie_value, verify_cookie_value,
    },
    id::generate_id,
    json::JsValue,
};
use alibi_core::{
    AuthContext, AuthError, AuthPlugin, AuthRequest, AuthResponse, AuthResult, AuthRoute,
    AuthSchema, AuthSession, AuthUser, CreateVerification, HttpMethod,
};
use base64::{
    Engine as _,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::sync::OnceLock;

const TOKEN: &str = "electronToken";
const OAUTH_PROXY: &str = "electronInitOAuthProxy";
const TRANSFER: &str = "electronTransferUser";
const ROUTES: [(&str, &str, HttpMethod); 3] = [
    (TOKEN, "/electron/token", HttpMethod::Post),
    (OAUTH_PROXY, "/electron/init-oauth-proxy", HttpMethod::Get),
    (TRANSFER, "/electron/transfer-user", HttpMethod::Post),
];
const TRANSFER_COOKIE: &str = "transfer_token";

#[derive(Clone, Debug)]
pub struct ElectronPlugin {
    pub client_id: String,
    pub code_expires_in: i64,
    pub redirect_cookie_expires_in: i64,
    pub cookie_prefix: String,
}

impl Default for ElectronPlugin {
    fn default() -> Self {
        Self {
            client_id: "electron".into(),
            code_expires_in: 300,
            redirect_cookie_expires_in: 120,
            cookie_prefix: "better-auth".into(),
        }
    }
}

#[derive(Deserialize)]
struct TokenInput {
    token: String,
    state: String,
    code_verifier: String,
}

#[derive(Deserialize)]
struct ProxyInput {
    provider: String,
    state: String,
    code_challenge: String,
}

#[derive(Deserialize, Serialize)]
struct TransferInput {
    client_id: String,
    state: String,
    code_challenge: String,
}

#[derive(Deserialize)]
struct TransferBody {
    #[serde(rename = "callbackURL")]
    callback_url: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Verification {
    user_id: String,
    #[serde(default)]
    source_session_token_hash: String,
    #[serde(default)]
    code_challenge: String,
    state: String,
}

const fn nonempty(name: &'static str) -> JsonField {
    JsonField {
        name,
        kind: JsonFieldKind::NonEmptyString,
        required: true,
    }
}

fn error(status: u16, code: &'static str, message: &'static str) -> AuthError {
    AuthError::Upstream {
        status,
        code,
        message,
    }
}

fn invalid_token(status: u16) -> AuthError {
    error(status, "INVALID_TOKEN", "Invalid or expired token.")
}

fn hash(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

impl ElectronPlugin {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Call Electron's authenticated transfer endpoint through the server API.
    #[must_use]
    pub const fn transfer_user_endpoint() -> ServerEndpoint<JsValue> {
        ServerEndpoint::new("electron", TRANSFER)
    }

    async fn transfer<S: AuthSchema>(
        &self,
        input: &TransferInput,
        user_id: &str,
        session_token: &str,
        ctx: &AuthContext<S>,
    ) -> AuthResult<(String, String)> {
        if input.client_id != self.client_id {
            return Err(error(400, "INVALID_CLIENT_ID", "Invalid client ID"));
        }
        if input.state.is_empty() {
            return Err(error(400, "MISSING_STATE", "state is required"));
        }
        if input.code_challenge.is_empty() {
            return Err(error(400, "MISSING_PKCE", "pkce is required"));
        }
        let identifier = generate_id(32);
        let expires_at = Duration::try_seconds(self.code_expires_in)
            .and_then(|ttl| Utc::now().checked_add_signed(ttl))
            .ok_or_else(|| AuthError::internal("Electron code expiry is out of range"))?;
        let value = serde_json::to_string(&Verification {
            user_id: user_id.into(),
            source_session_token_hash: hash(session_token),
            state: input.state.clone(),
            code_challenge: input.code_challenge.clone(),
        })?;
        _ = ctx
            .verifications()
            .create(CreateVerification {
                identifier: format!("electron:{identifier}"),
                value,
                expires_at,
            })
            .await?;
        let redirect =
            serde_json::to_vec(&json!({ "identifier": identifier, "state": input.state }))?;
        let cookie = create_session_transfer_cookie(
            &format!("{}.{}", self.cookie_prefix, self.client_id),
            &URL_SAFE.encode(redirect),
            self.redirect_cookie_expires_in,
            &ctx.config,
        )?;
        Ok((identifier, cookie))
    }

    async fn exchange<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let input: TokenInput = call.body_as()?;
        let record = ctx
            .verifications()
            .consume(&format!("electron:{}", input.token))
            .await?
            .ok_or_else(|| invalid_token(404))?;
        let record: Verification =
            serde_json::from_str(&record.value()?).map_err(|_| invalid_token(500))?;
        if record.state != input.state {
            return Err(error(400, "STATE_MISMATCH", "state mismatch"));
        }
        if record.code_challenge.is_empty() {
            return Err(error(
                400,
                "MISSING_CODE_CHALLENGE",
                "missing code challenge",
            ));
        }
        if hash(&input.code_verifier) != record.code_challenge {
            return Err(error(400, "INVALID_CODE_VERIFIER", "Invalid code verifier"));
        }
        let sessions = ctx
            .database
            .list_user_sessions_record(
                &record.user_id,
                false,
                ctx.config.advanced.database.default_find_many_limit,
            )
            .await?;
        let now = Utc::now();
        if !sessions.iter().any(|session| {
            session.expires_at() > now && hash(session.token()) == record.source_session_token_hash
        }) {
            return Err(invalid_token(404));
        }
        let metadata = crate::helpers::session_meta(call, &ctx.config);
        let dont_remember = dont_remember_preference(call, &ctx.config);
        alibi_core::session::cookie_cache::runtime::set_issuance_preference(call, dont_remember);
        let issued = crate::helpers::issue_user_session_record(
            ctx,
            &record.user_id,
            metadata.ip_address,
            metadata.user_agent,
        )
        .await
        .map_err(|error| match error {
            crate::helpers::SessionIssueError::Auth(AuthError::UserNotFound) => {
                self::error(500, "USER_NOT_FOUND", "User not found")
            }
            other => other.into_auth_error(),
        })?;
        let token = issued.session.stored().token();
        let mut response =
            EndpointResponse::json(&json!({"token": token, "user": ctx.user_view(&issued.user)?}))?;
        response.merge_headers(session_cookie_headers(&ctx.config, token, dont_remember)?);
        Ok(response)
    }

    async fn proxy<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
        let input: ProxyInput = call.query_as()?;
        let mut url = url::Url::parse(&format!(
            "{}{}/sign-in/social",
            ctx.config.base_url.trim_end_matches('/'),
            ctx.config.base_path.trim_end_matches('/')
        ))
        .map_err(|_| AuthError::config("Invalid authentication base URL"))?;
        let origin = url.origin().ascii_serialization();
        let client_id = if self.client_id.is_empty() {
            "electron"
        } else {
            &self.client_id
        };
        _ = url
            .query_pairs_mut()
            .append_pair("client_id", client_id)
            .append_pair("code_challenge", &input.code_challenge)
            .append_pair("state", &input.state);
        let mut request = CLIENT.get_or_init(reqwest::Client::new).post(url);
        for (name, value) in call
            .request()
            .into_iter()
            .flat_map(|request| &request.headers)
        {
            if !["host", "content-length", "content-type", "origin"]
                .iter()
                .any(|header| name.eq_ignore_ascii_case(header))
            {
                request = request.header(name, value);
            }
        }
        let response = request
            .header("origin", origin)
            .json(&json!({"provider": input.provider}))
            .send()
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let status = response.status();
        let mut headers = alibi_core::Headers::new();
        for cookie in response
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
        {
            headers.append("set-cookie", cookie);
        }
        let data: JsValue = response
            .json()
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        if !status.is_success() {
            return Err(AuthError::Api {
                status: 500,
                code: None,
                message: data
                    .get("message")
                    .and_then(JsValue::as_str)
                    .filter(|message| !message.is_empty())
                    .unwrap_or("An unknown error occurred.")
                    .into(),
            });
        }
        let redirect = data.get("redirect") == Some(&JsValue::Bool(true));
        let location = data
            .get("url")
            .and_then(JsValue::as_str)
            .filter(|url| !url.is_empty());
        let mut output = if let (true, Some(location)) = (redirect, location) {
            EndpointResponse::from_http_response(AuthResponse::new(302))
                .with_status(302)
                .with_header("location", location)
        } else {
            EndpointResponse::value(data)
        };
        output.merge_headers(headers);
        Ok(output)
    }
}

#[async_trait::async_trait]
impl<S: AuthSchema> AuthPlugin<S> for ElectronPlugin {
    route_openapi_metadata!(S);

    fn name(&self) -> &'static str {
        "electron"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        ROUTES
            .into_iter()
            .map(|(name, path, method)| AuthRoute::new(method, path, name))
            .collect()
    }

    fn server_endpoints(&self) -> Vec<EndpointDefinition> {
        ROUTES
            .into_iter()
            .map(|(name, path, method)| crate::endpoint::definition(name, name, Some(path), method))
            .collect()
    }

    fn validate_endpoint(
        &self,
        call: &EndpointCall,
        _ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointInput> {
        use crate::endpoint::validate_fields;
        let (body, query) = match call.operation_id() {
            TOKEN => (
                Some(validate_fields(
                    call.body(),
                    "body",
                    &[
                        nonempty("token"),
                        nonempty("state"),
                        nonempty("code_verifier"),
                    ],
                )?),
                None,
            ),
            OAUTH_PROXY => (
                None,
                Some(validate_fields(
                    call.query(),
                    "query",
                    &[
                        nonempty("provider"),
                        JsonField::string("state", true),
                        JsonField::string("code_challenge", true),
                    ],
                )?),
            ),
            _ => (
                Some(validate_fields(
                    call.body(),
                    "body",
                    &[JsonField::string("callbackURL", false)],
                )?),
                Some(validate_fields(
                    call.query(),
                    "query",
                    &[
                        JsonField::string("client_id", true),
                        JsonField::string("state", true),
                        JsonField::string("code_challenge", true),
                    ],
                )?),
            ),
        };
        Ok(EndpointInput { body, query })
    }

    async fn on_endpoint(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        match call.operation_id() {
            TOKEN => self.exchange(call, ctx).await,
            OAUTH_PROXY => self.proxy(call, ctx).await,
            _ => {
                let (user, session) = crate::helpers::ordinary_session(call, ctx).await?;
                let user = match user {
                    alibi_core::AuthenticatedUser::Stored(record) => ctx.user_view(&record)?,
                    alibi_core::AuthenticatedUser::Cached(user) => (*user).clone(),
                };
                call.record_authenticated_session(user.clone(), session.clone());
                let (identifier, cookie) = self
                    .transfer(&call.query_as()?, &user.id, &session.token, ctx)
                    .await?;
                let body: TransferBody = call.body_as()?;
                let url = body.callback_url.filter(|url| !url.is_empty());
                Ok(EndpointResponse::json(&json!({"url": url, "redirect": url.is_some(), "electron_authorization_code": identifier}))?
                    .with_header("set-cookie", cookie))
            }
        }
    }

    async fn on_request(
        &self,
        request: &AuthRequest,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        let Some((name, path, method)) = ROUTES
            .into_iter()
            .find(|(_, path, method)| request.path() == *path && request.method() == method)
        else {
            return Ok(None);
        };
        let call = alibi_core::endpoint::current_endpoint_call_context().unwrap_or_else(|| {
            EndpointCall::from_http_request(request, &AuthRoute::new(method, path, name))
        });
        let input = self.validate_endpoint(&call, ctx)?;
        let call = call.handler_context(input.body, input.query);
        let response = self.on_endpoint(&call, ctx).await?.to_response()?;
        Ok(Some(response))
    }

    fn endpoint_hooks(&self) -> Vec<&dyn EndpointHook<S>> {
        vec![self]
    }
    fn http_endpoint_hooks(&self) -> Vec<&dyn EndpointHook<S>> {
        self.endpoint_hooks()
    }
}

fn transfer_path(path: &str) -> bool {
    [
        "/sign-in",
        "/sign-up",
        "/callback",
        "/magic-link/verify",
        "/email-otp/verify-email",
        "/verify-email",
        "/one-tap/callback",
        "/passkey/verify-authentication",
        "/phone-number/verify",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

#[async_trait::async_trait]
impl<S: AuthSchema> EndpointHook<S> for ElectronPlugin {
    async fn after(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
        mut response: EndpointResponse,
    ) -> AuthResult<EndpointResponse> {
        let path = call.path().unwrap_or_default();
        let config = &ctx.config;
        let name = related_cookie_name(config, TRANSFER_COOKIE);
        let issued = call
            .extensions()
            .get::<crate::helpers::CompletedSession<S>>();
        let read_cookie = |name: &str| {
            crate::helpers::get_cookie(call, name)
                .and_then(|value| verify_cookie_value(&value, config.current_secret()))
        };
        let sign_cookie = |value: &str| {
            create_cookie(
                &name,
                &sign_cookie_value(value, config.current_secret()),
                self.code_expires_in,
                config,
            )
        };
        if !transfer_path(path) {
            if issued.is_some()
                && let Some(value) =
                    read_cookie(&format!("{}.{}", self.cookie_prefix, TRANSFER_COOKIE))
            {
                response = response.with_header("set-cookie", sign_cookie(&value)?);
            }
            return Ok(response);
        }
        let query = call.query_as::<TransferInput>().ok().filter(|input| {
            input.client_id == self.client_id
                && !input.state.is_empty()
                && !input.code_challenge.is_empty()
        });
        if (path.starts_with("/sign-in") || path.starts_with("/sign-up"))
            && let Some(query) = &query
        {
            response =
                response.with_header("set-cookie", sign_cookie(&serde_json::to_string(query)?)?);
        }
        let Some(issued) = issued else {
            return Ok(response);
        };
        response = response.with_header("set-cookie", create_clear_cookie(&name, config)?);
        let input = match read_cookie(&name) {
            Some(value) => serde_json::from_str::<TransferInput>(&value)
                .ok()
                .filter(|input| {
                    input.client_id == self.client_id
                        && !input.state.is_empty()
                        && !input.code_challenge.is_empty()
                }),
            None => query,
        };
        let Some(input) = input else {
            return Ok(response);
        };
        let (identifier, cookie) = match call.session() {
            Some((user, session)) => self.transfer(&input, &user.id, &session.token, ctx).await?,
            None => {
                self.transfer(
                    &input,
                    issued.user.id().as_ref(),
                    issued.session.token(),
                    ctx,
                )
                .await?
            }
        };
        let mut body = response
            .result()
            .as_ref()
            .ok()
            .and_then(JsValue::as_object)
            .cloned()
            .unwrap_or_default();
        _ = body.insert(
            "electron_authorization_code".into(),
            JsValue::String(identifier.into()),
        );
        response.replace(JsValue::Object(body));
        Ok(response.with_header("set-cookie", cookie))
    }
}

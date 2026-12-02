use super::McpResource;
use super::token::{LocalJwks, McpVerificationOptions, TokenVerifier};
use crate::oauth2::{
    DPOP_SIGNING_ALGORITHMS, DpopReplayStore, EnforceDpopBindingParams, create_dpop_replay_store,
    enforce_dpop_binding, is_dpop_binding_error, parse_access_token_authorization,
};
use alibi_core::{AuthContext, AuthError, AuthRequest, AuthResponse, AuthResult, AuthSchema};
use serde_json::{Map, Value, json};
use std::{collections::HashSet, future::Future, sync::Arc};

type ScopePolicy = dyn Fn(&str, &HashSet<&str>) -> bool + Send + Sync;

/// Request-level DPoP verification and replay policy.
#[derive(Clone, Default)]
pub struct McpDpopOptions {
    pub proof_max_age_seconds: Option<f64>,
    pub signing_algorithms: Option<Vec<String>>,
    pub replay_store: Option<Arc<dyn DpopReplayStore>>,
}

/// Scope and sender-binding policy for a protected MCP endpoint.
#[derive(Clone, Default)]
pub struct McpAuthOptions {
    pub required_scopes: Vec<String>,
    pub challenge_scopes: Option<Vec<String>>,
    pub is_scope_satisfied: Option<Arc<ScopePolicy>>,
    pub dpop: McpDpopOptions,
}

/// A protected operation may raise a scoped authorization response or an ordinary application error.
#[derive(Debug)]
pub struct McpHandlerError {
    message: String,
    kind: Failure,
}

impl std::fmt::Display for McpHandlerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for McpHandlerError {}

#[derive(Debug)]
enum Failure {
    Unauthorized(Option<String>),
    InsufficientScope(String),
    Application(AuthError),
}

impl From<AuthError> for McpHandlerError {
    fn from(error: AuthError) -> Self {
        Self {
            message: error.to_string(),
            kind: Failure::Application(error),
        }
    }
}

impl McpHandlerError {
    /// Request precisely the additional scopes needed by this operation.
    pub fn insufficient_scope(required: &[String], description: Option<&str>) -> AuthResult<Self> {
        if required.is_empty() {
            return Err(AuthError::config(
                "requiredScopes must contain at least one scope",
            ));
        }
        validate_scopes(required, "required scope")?;
        let message = description.map_or_else(
            || {
                format!(
                    "access token is missing required scope: {}",
                    required.join(" ")
                )
            },
            str::to_owned,
        );
        if message.is_empty() || !message.bytes().all(|byte| byte == b' ' || scope_byte(byte)) {
            return Err(AuthError::config("invalid error_description"));
        }
        Ok(Self {
            message,
            kind: Failure::InsufficientScope(serialize_scopes(required)),
        })
    }

    pub(super) fn invalid_token(message: &str) -> Self {
        Self::unauthorized(Some("invalid_token".into()), message.into())
    }

    fn unauthorized(code: Option<String>, message: String) -> Self {
        Self {
            message,
            kind: Failure::Unauthorized(code),
        }
    }
}

/// A reusable MCP admission handler with an explicit authorization server and resource.
/// Keep one instance with the protected route to retain its JWKS cache.
pub struct McpRequestHandler {
    token: TokenVerifier,
    resource_metadata: String,
    auth: McpAuthOptions,
}

impl McpRequestHandler {
    /// Recognize application-defined critical JOSE parameters in compact access tokens.
    /// Each listed parameter must still be present in the protected header.
    #[must_use]
    pub fn with_critical_headers(mut self, names: impl IntoIterator<Item = String>) -> Self {
        self.token.critical_headers = names.into_iter().collect();
        self
    }

    /// Build the protected request handler and validate its canonical resource URL.
    pub fn new(verification: McpVerificationOptions, auth: McpAuthOptions) -> AuthResult<Self> {
        let resource = McpResource::new(verification.audience.clone())?;
        validate_scopes(&auth.required_scopes, "required scope")?;
        if let Some(scopes) = &auth.challenge_scopes {
            validate_scopes(scopes, "challenge scope")?;
        }
        if let Some(algorithms) = &auth.dpop.signing_algorithms {
            if algorithms
                .iter()
                .any(|value| value.bytes().any(|byte| byte.is_ascii_control()))
            {
                return Err(AuthError::config("invalid WWW-Authenticate parameter"));
            }
        }
        let url = url::Url::parse(&resource.identifier)
            .map_err(|_| AuthError::config("MCP resource must be an absolute URL"))?;
        let resource_metadata = format!(
            "{}{}",
            url.origin().ascii_serialization(),
            resource.discovery_alias
        );
        Ok(Self {
            token: TokenVerifier::new(verification)?,
            resource_metadata,
            auth,
        })
    }

    /// Verify the request and call the operation with the accepted access-token claims.
    pub async fn handle<'a, F, R>(
        &self,
        request: &'a AuthRequest,
        operation: F,
    ) -> AuthResult<AuthResponse>
    where
        F: FnOnce(&'a AuthRequest, Map<String, Value>) -> R,
        R: Future<Output = Result<AuthResponse, McpHandlerError>>,
    {
        self.dispatch(request, operation, None, None).await
    }

    async fn dispatch<'a, F, R>(
        &self,
        request: &'a AuthRequest,
        operation: F,
        local_jwks: Option<&LocalJwks<'_>>,
        auth_replay: Option<&dyn DpopReplayStore>,
    ) -> AuthResult<AuthResponse>
    where
        F: FnOnce(&'a AuthRequest, Map<String, Value>) -> R,
        R: Future<Output = Result<AuthResponse, McpHandlerError>>,
    {
        let authorization =
            parse_access_token_authorization(request.header("authorization").map(String::as_str));
        let scheme = authorization.as_ref().map(|value| value.scheme.as_str());
        let result = async {
            let authorization = authorization.as_ref().ok_or_else(|| {
                McpHandlerError::unauthorized(None, "missing authorization header".into())
            })?;
            if authorization.scheme == "Unknown" {
                return Err(McpHandlerError::invalid_token(
                    "authorization scheme must be Bearer or DPoP",
                ));
            }
            let payload = self.token.verify(&authorization.token, local_jwks).await?;
            self.require_scopes(&payload)?;
            let payload = Value::Object(payload);
            let url = request.url().map_or("", url::Url::as_str);
            let method = request.method().as_str();
            let mut binding = EnforceDpopBindingParams::new(&payload, authorization, method, url);
            binding.proof_jwt = request.header("dpop").map(String::as_str);
            static REPLAY: std::sync::LazyLock<crate::oauth2::InMemoryDpopReplayStore> =
                std::sync::LazyLock::new(crate::oauth2::create_in_memory_dpop_replay_store);
            binding.replay_store = self
                .auth
                .dpop
                .replay_store
                .as_deref()
                .or(auth_replay)
                .or(Some(&*REPLAY));
            binding.proof_max_age_seconds = self.auth.dpop.proof_max_age_seconds;
            binding
                .signing_algorithms
                .clone_from(&self.auth.dpop.signing_algorithms);
            enforce_dpop_binding(&binding).await.map_err(|error| {
                if is_dpop_binding_error(&error) {
                    McpHandlerError::unauthorized(error.code, error.message)
                } else {
                    AuthError::internal(error.message).into()
                }
            })?;
            let Value::Object(claims) = payload else {
                return Err(AuthError::internal("Verified token payload must be an object").into());
            };
            operation(request, claims).await
        }
        .await;
        match result {
            Ok(response) => Ok(response),
            Err(error) => self.challenge(error, scheme),
        }
    }

    fn require_scopes(&self, claims: &Map<String, Value>) -> Result<(), McpHandlerError> {
        let granted = match claims.get("scope") {
            None => HashSet::new(),
            Some(Value::String(value)) if value.split(' ').all(scope_token) => {
                value.split(' ').collect()
            }
            _ => {
                return Err(McpHandlerError::invalid_token(
                    "access token scope claim is invalid",
                ));
            }
        };
        let missing = self
            .auth
            .required_scopes
            .iter()
            .filter(|scope| {
                !self.auth.is_scope_satisfied.as_ref().map_or_else(
                    || granted.contains(scope.as_str()),
                    |satisfied| satisfied(scope, &granted),
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(McpHandlerError::insufficient_scope(&missing, None)?)
        }
    }

    fn challenge(&self, error: McpHandlerError, scheme: Option<&str>) -> AuthResult<AuthResponse> {
        let McpHandlerError { message, kind } = error;
        let (status, code, scope, dpop) = match kind {
            Failure::Application(error) => return Err(error),
            Failure::Unauthorized(code) => {
                let dpop = scheme == Some("DPoP")
                    || scheme == Some("Bearer")
                        && (code.as_deref() == Some("invalid_dpop_proof")
                            || code.as_deref() == Some("invalid_token")
                                && message.contains("DPoP"));
                let code = if dpop {
                    Some(code.unwrap_or_else(|| "invalid_token".into()))
                } else {
                    code.filter(|code| code == "invalid_token")
                };
                let scope = (!dpop).then(|| {
                    serialize_scopes(
                        self.auth
                            .challenge_scopes
                            .as_ref()
                            .unwrap_or(&self.auth.required_scopes),
                    )
                });
                (401, code, scope, dpop)
            }
            Failure::InsufficientScope(scope) => (
                403,
                Some("insufficient_scope".into()),
                Some(scope),
                scheme == Some("DPoP"),
            ),
        };
        let mut parameters = Vec::new();
        let description = code
            .as_ref()
            .and_then(|_| super::super::userinfo::challenge_description(&message))
            .map(|description| format!("error_description=\"{description}\""));
        if let Some(code) = code {
            parameters.push(format!("error=\"{code}\""));
        }
        if status == 401
            && let Some(description) = &description
        {
            parameters.push(description.clone());
        }
        if !dpop && status == 401 {
            parameters.push(format!("resource_metadata=\"{}\"", self.resource_metadata));
        }
        if let Some(scope) = scope.filter(|scope| !scope.is_empty()) {
            parameters.push(format!("scope=\"{scope}\""));
        }
        if !dpop && status == 403 {
            parameters.push(format!("resource_metadata=\"{}\"", self.resource_metadata));
        }
        if status == 403
            && let Some(description) = description
        {
            parameters.push(description);
        }
        if dpop {
            let algorithms = self.auth.dpop.signing_algorithms.as_ref().map_or_else(
                || DPOP_SIGNING_ALGORITHMS.join(" "),
                |algorithms| algorithms.join(" "),
            );
            let algorithms = algorithms.replace('\\', "\\\\").replace('"', "\\\"");
            parameters.push(format!("algs=\"{algorithms}\""));
        }
        let challenge = format!(
            "{} {}",
            if dpop { "DPoP" } else { "Bearer" },
            parameters.join(", ")
        );
        Ok(AuthResponse::json(
            status,
            &json!({
                "jsonrpc": "2.0",
                "error": {"code": -32000, "message": message},
                "id": null,
            }),
        )?
        .with_header("WWW-Authenticate", challenge)
        .with_header("Access-Control-Expose-Headers", "WWW-Authenticate"))
    }
}

/// The same-process form of MCP admission. Uses the installed JWT source and
/// the auth database for shared DPoP replay reservations.
pub struct McpAuthHandler<'a, S: AuthSchema> {
    context: &'a AuthContext<S>,
    handler: McpRequestHandler,
    local: Option<Arc<crate::jwt::JwtPlugin>>,
}

impl<'a, S: AuthSchema> McpAuthHandler<'a, S> {
    /// Build from an initialized auth instance with a fixed base URL.
    /// Issuer and resource default to the full base URL, including the auth path.
    pub fn new(
        context: &'a AuthContext<S>,
        issuer: Option<String>,
        resource: Option<String>,
        jwks_url: Option<String>,
        auth: McpAuthOptions,
    ) -> AuthResult<Self> {
        if context.config.dynamic_base_url.is_some() || context.config.base_url.is_empty() {
            return Err(AuthError::config(
                "requireMcpAuth requires a resolvable base URL. For dynamic base URLs use McpRequestHandler with explicit verification options.",
            ));
        }
        let base = super::super::endpoint_url(context, "");
        let mut verification = McpVerificationOptions::new(
            issuer.unwrap_or_else(|| base.clone()),
            resource.unwrap_or_else(|| base.clone()),
        );
        verification.jwt.required_claims.push("azp".into());
        let discovery = context.extensions.get::<crate::jwt::JwtDiscoveryOptions>();
        let remote = discovery
            .as_ref()
            .and_then(|options| options.remote_url.clone());
        let local = if jwks_url.is_none() && remote.is_none() {
            context.extensions.get::<crate::jwt::JwtPlugin>()
        } else {
            None
        };
        if local.is_none() {
            verification.jwks_url = jwks_url.or(remote).or_else(|| Some(format!("{base}/jwks")));
        }
        let handler = McpRequestHandler::new(verification, auth)?;
        Ok(Self {
            context,
            handler,
            local,
        })
    }

    /// Admit a request using the auth instance and run the protected operation.
    pub async fn handle<'r, F, R>(
        &self,
        request: &'r AuthRequest,
        operation: F,
    ) -> AuthResult<AuthResponse>
    where
        F: FnOnce(&'r AuthRequest, Map<String, Value>) -> R,
        R: Future<Output = Result<AuthResponse, McpHandlerError>>,
    {
        let replay = create_dpop_replay_store(self.context);
        let local_jwks = || -> futures_util::future::BoxFuture<'_, AuthResult<Value>> {
            Box::pin(async {
                let jwt = self
                    .local
                    .as_ref()
                    .ok_or_else(|| AuthError::internal("JWT plugin is unavailable"))?;
                jwt.jwks_value(Some(request), self.context).await
            })
        };
        let source = self.local.as_ref().map(|_| &local_jwks as _);
        self.handler
            .dispatch(request, operation, source, Some(&replay))
            .await
    }
}

fn scope_byte(byte: u8) -> bool {
    matches!(byte, b'!' | b'#'..=b'[' | b']'..=b'~')
}

fn scope_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(scope_byte)
}

fn validate_scopes(scopes: &[String], label: &str) -> AuthResult<()> {
    if let Some(invalid) = scopes.iter().find(|scope| !scope_token(scope)) {
        return Err(AuthError::config(format!("invalid {label}: {invalid:?}")));
    }
    Ok(())
}

fn serialize_scopes(scopes: &[String]) -> String {
    let mut unique = HashSet::new();
    scopes
        .iter()
        .map(String::as_str)
        .filter(|scope| unique.insert(*scope))
        .collect::<Vec<_>>()
        .join(" ")
}

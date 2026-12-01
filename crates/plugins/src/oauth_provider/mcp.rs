//! OAuth provider configuration, RFC 9728 discovery, and MCP request admission.
mod handler;
mod token;
use super::{OAuthProviderConfig, OAuthProviderPlugin, endpoint_url, normalize_issuer};
use alibi_core::{
    AuthContext, AuthError, AuthRequest, AuthResponse, AuthResult, AuthSchema, HttpMethod,
};
pub use handler::{
    McpAuthHandler, McpAuthOptions, McpDpopOptions, McpHandlerError, McpRequestHandler,
};
use serde_json::{Value, json};
pub use token::{
    McpIntrospection, McpJwksCacheKey, McpJwksFetch, McpJwtVerification, McpVerificationOptions,
};

const DISCOVERY_PATH: &str = "/.well-known/oauth-protected-resource";
const CACHE_CONTROL: &str = "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400";

#[derive(Clone, Debug)]
pub(super) struct McpResource {
    identifier: String,
    discovery_alias: String,
}

impl McpResource {
    fn new(identifier: String) -> AuthResult<Self> {
        let url = url::Url::parse(&identifier)
            .map_err(|_| AuthError::config("MCP resource must be an absolute URL"))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(AuthError::config(
                "MCP resource URL must not contain credentials",
            ));
        }
        if identifier.contains('#') {
            return Err(AuthError::config(
                "MCP resource URL must not contain a fragment",
            ));
        }
        if identifier.contains('?') {
            return Err(AuthError::config(
                "MCP resource URL must not contain a query; to protect a query-carrying resource, verify tokens with verifyAccessTokenRequest and build challenges with createResourceServerChallenge",
            ));
        }
        if url.scheme() != "https"
            && !(url.scheme() == "http" && alibi_core::utils::redirect_uri::loopback_host(&url))
        {
            return Err(AuthError::config(
                "MCP resource URL must use HTTPS, except for localhost or loopback IP development URLs",
            ));
        }
        let path = url.path();
        Ok(Self {
            identifier,
            discovery_alias: format!("{DISCOVERY_PATH}{}", path.strip_suffix('/').unwrap_or(path)),
        })
    }
}

fn resource_identifier(value: &Value) -> Option<&str> {
    value.as_str().or_else(|| value.get("identifier")?.as_str())
}

impl OAuthProviderPlugin {
    /// Configure the OAuth provider for a canonical MCP resource.
    /// Dynamic client registration follows the application's OAuth provider policy.
    ///
    /// `refresh_token_reuse_interval` defaults to 30 seconds. Pass zero for strict replay handling.
    ///
    /// # Errors
    /// Returns a configuration error if the resource URL is invalid or unsuitable for MCP.
    pub fn with_mcp_resource(
        mut config: OAuthProviderConfig,
        resource: impl Into<String>,
        refresh_token_reuse_interval: Option<f64>,
    ) -> AuthResult<Self> {
        let resource = McpResource::new(resource.into())?;
        if !config
            .resources
            .iter()
            .any(|value| resource_identifier(value) == Some(resource.identifier.as_str()))
        {
            config.resources.push(json!(resource.identifier));
        }
        let defaults = config
            .client_registration_default_resources
            .get_or_insert_with(Vec::new);
        if !defaults.contains(&resource.identifier) {
            defaults.push(resource.identifier.clone());
        }
        config.refresh_token_reuse_interval = refresh_token_reuse_interval.unwrap_or(30.0);
        let mut provider = Self::with_config(config);
        provider.mcp_resource = Some(resource);
        Ok(provider)
    }

    pub(super) fn mcp_resource_metadata<S: AuthSchema>(
        &self,
        request: &AuthRequest,
        context: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        let Some(resource) = &self.mcp_resource else {
            return Ok(None);
        };
        let path = if context.config.advanced.skip_trailing_slashes {
            request.path().trim_end_matches('/')
        } else {
            request.path()
        };
        if path != DISCOVERY_PATH && path != resource.discovery_alias {
            return Ok(None);
        }
        if !matches!(request.method(), HttpMethod::Get | HttpMethod::Head) {
            return Ok(Some(
                AuthResponse::new(405).with_header("Allow", "GET, HEAD"),
            ));
        }

        let headers = |response: AuthResponse| {
            response
                .with_header("Content-Type", "application/json")
                .with_header("Cache-Control", CACHE_CONTROL)
        };
        if *request.method() == HttpMethod::Head {
            return Ok(Some(headers(AuthResponse::new(200))));
        }
        let issuer = if self.config.disable_jwt_plugin {
            None
        } else {
            context
                .extensions
                .get::<crate::jwt::JwtDiscoveryOptions>()
                .and_then(|jwt| jwt.issuer.clone())
        };
        let issuer = normalize_issuer(&issuer.unwrap_or_else(|| endpoint_url(context, "")));
        let algorithms = self.config.dpop_signing_algorithms.as_deref();
        let mut metadata = json!({
            "resource": resource.identifier,
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": algorithms.map_or_else(
                || json!(crate::oauth2::DPOP_SIGNING_ALGORITHMS),
                |algorithms| json!(algorithms),
            ),
        });
        let scopes: Vec<_> = self
            .config
            .advertised_scopes
            .as_ref()
            .unwrap_or(&self.config.scopes)
            .iter()
            .filter(|scope| {
                !matches!(
                    scope.as_str(),
                    "openid" | "profile" | "email" | "phone" | "address" | "offline_access"
                )
            })
            .collect();
        if !scopes.is_empty() {
            metadata["scopes_supported"] = json!(scopes);
        }
        if self
            .config
            .resources
            .iter()
            .find(|value| resource_identifier(value) == Some(resource.identifier.as_str()))
            .is_some_and(|value| {
                value
                    .get("dpopBoundAccessTokensRequired")
                    .and_then(Value::as_bool)
                    == Some(true)
            })
        {
            metadata["dpop_bound_access_tokens_required"] = json!(true);
        }
        Ok(Some(headers(AuthResponse::json(200, &metadata)?)))
    }
}

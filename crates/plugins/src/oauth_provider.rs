//! OAuth authorization-server discovery from installed issuer and provider policy.
pub use authentication::{OAuthAuthenticatedClient, OAuthClientAuthenticationOptions};
mod access_validation;
mod authentication;
pub use client_secret::{OAuthClientSecretCipher, OAuthClientSecretHasher};
mod assertion;
mod authorization;
pub mod cimd;
mod claims_request;
mod client_jwks;
mod client_secret;
mod clients;
mod metadata_document;
pub use metadata_document::{
    OAuthClientMetadata, OAuthClientRegistrationResult, RegisterClientMetadataDocumentInput,
};
mod consent;
mod continuation;
mod credentials;
mod discovery;
mod dpop;
mod extension_authentication;
pub(crate) mod interaction;
pub use extension_authentication::{
    OAuthClientAssertionInput, OAuthClientAuthenticationStrategy,
    OAuthExtensionClientAuthentication, OAuthVerifiedClientAssertion,
};
mod extension_claims;
pub use extension_claims::{
    OAuthExtensionClaims, OAuthTokenClaimsContributor, OAuthTokenClaimsInput,
    OAuthUserInfoClaimsContributor, OAuthUserInfoClaimsInput,
};
mod extensions;
pub use extensions::{
    OAuthExtensionGrantHandler, OAuthExtensionGrantInput, OAuthMetadataContributor,
    OAuthMetadataExtensionInput, OAuthMetadataType, OAuthProviderApi, OAuthProviderExtension,
    extend_oauth_provider,
};
mod id_token;
mod issuance;
pub use issuance::{OAuthTokenGenerator, OAuthTokenIssueParams};
mod initial_access_token;
mod introspection;
pub use initial_access_token::{
    OAuthInitialAccessTokenAuthorization, OAuthInitialAccessTokenError,
    OAuthInitialAccessTokenInput, OAuthInitialAccessTokenValidator,
};
mod logout;
mod machine;
pub mod mcp;
mod post_login;
mod rate_limit;
mod refresh;
#[doc(hidden)]
pub mod request_values;
pub use rate_limit::{OAuthEndpointRateLimit, OAuthProviderRateLimits};
mod refresh_format;
pub use refresh_format::{
    OAuthDecodedRefreshToken, OAuthRefreshTokenEncryption, OAuthRefreshTokenFormatter,
};
mod resource_cache;
mod resource_metadata;
pub use resource_metadata::protected_resource_metadata;
mod resource_policy;
mod resource_seed;
pub use resource_seed::{
    OAuthResourceIdentifierValidator, OAuthResourceSeedMode, OAuthResourceSeedScope,
};
mod resources;
mod revocation;
mod select_account;
mod session_retirement;
mod signup;
pub use post_login::{
    OAuthConsentReference, OAuthConsentReferenceContext, OAuthInteractionContext,
    OAuthPostLoginConfig, OAuthPostLoginContext, OAuthPostLoginPolicy,
};
pub use select_account::{
    OAuthSelectAccountConfig, OAuthSelectAccountContext, OAuthSelectAccountPolicy,
};
pub use signup::{OAuthSignupConfig, OAuthSignupContext, OAuthSignupPolicy, OAuthSignupRedirect};
mod subject;
mod token;
mod token_storage;
pub use token_storage::OAuthTokenHasher;
mod userinfo;
use alibi_core::endpoint::{
    EndpointCall, EndpointDefinition, EndpointError, EndpointInput, EndpointResponse,
    ServerEndpoint,
};
use alibi_core::{
    AuthContext, AuthError, AuthPlugin, AuthRequest, AuthResponse, AuthResult, AuthRoute,
    AuthSchema, Headers, HttpMethod,
};
pub use assertion::consume_client_assertion;
use async_trait::async_trait;
pub use client_jwks::{
    OAuthClientMetadataAbortSignal, OAuthClientMetadataFetchOptions,
    OAuthClientMetadataFetchResponse, OAuthClientMetadataResourceFetch,
};
pub use clients::{
    CreateOAuthClientInput, OAuthClientRegistrationApplicationType, RegisterOAuthClientInput,
};
pub use discovery::OAuthClientDiscovery;
use serde_json::{Value, json};

/// Actual authenticated context passed to an operator client-privilege decision.
/// The pinned hook receives no client or reference identifier.
#[derive(Debug, Clone)]
pub struct OAuthClientPrivilegeContext {
    pub action: &'static str,
    pub headers: alibi_core::Headers,
    pub user: Value,
    pub session: Value,
    /// The requested `client_id` for actions on an existing client; absent for
    /// creation and listing. The client may not exist, and this value does not
    /// establish ownership.
    pub client_id: Option<String>,
}
#[async_trait]
pub trait OAuthClientPrivileges: Send + Sync + std::fmt::Debug {
    async fn allowed(&self, context: &OAuthClientPrivilegeContext) -> AuthResult<bool>;
}
/// Authenticated operator input for resource catalog and client-resource link management.
#[derive(Debug, Clone)]
pub struct OAuthResourcePrivilegeContext {
    pub action: &'static str,
    pub headers: alibi_core::Headers,
    pub user: Value,
    pub session: Value,
    /// Decoded resource identifier; absent for create and list. No client identity is supplied.
    pub resource_id: Option<String>,
}
#[async_trait]
pub trait OAuthResourcePrivileges: Send + Sync + std::fmt::Debug {
    async fn allowed(&self, context: &OAuthResourcePrivilegeContext) -> AuthResult<bool>;
}
/// Application-owned client identifiers. Empty output is preserved, matching the reference.
pub trait OAuthClientIdGenerator: Send + Sync + std::fmt::Debug {
    fn generate(&self) -> AuthResult<String>;
}
/// Application-owned client credential generation. Empty output uses the default generator.
pub trait OAuthClientSecretGenerator: Send + Sync + std::fmt::Debug {
    fn generate(&self) -> AuthResult<String>;
}
/// Application redirect trust decision. URI safety remains provider-owned.
///
/// The URI is raw effective input on schema errors (the original URL query on
/// request-object or URI-resolution errors), and schema-parsed input otherwise.
/// Neither argument uses parsed URL equality. Errors deny trust rather than failing the route.
#[async_trait]
pub trait OAuthRedirectUriValidator: Send + Sync + std::fmt::Debug {
    async fn validate(
        &self,
        redirect_uri: &str,
        registered_uris: &[String],
        default_result: bool,
    ) -> AuthResult<bool>;
}
/// Application policy for otherwise disallowed HTTP redirects.
pub trait OAuthInsecureRedirectUriPolicy: Send + Sync + std::fmt::Debug {
    fn allows(&self, uri: &url::Url) -> AuthResult<bool>;
}
/// The original request URI and URL-supplied client identity, before schema parsing.
pub struct OAuthRequestUriInput<'a> {
    pub request_uri: &'a str,
    pub client_id: &'a str,
    /// Initialized application context, original logical query and genuine physical request.
    pub context: &'a alibi_core::CallbackContext,
}
/// Authorization parameters with JavaScript-compatible extension values.
pub type OAuthAuthorizationQuery = indexmap::IndexMap<String, alibi_core::utils::json::JsValue>;
/// Application-owned asynchronous authorization request lookup.
///
/// Resolved parameters replace the URL query, except that the original client
/// identity always wins. `None` means invalid or expired; errors propagate at
/// the endpoint boundary. Values retain JavaScript numbers, including nonfinite values.
#[async_trait]
pub trait OAuthRequestUriResolver: Send + Sync + std::fmt::Debug {
    async fn resolve(
        &self,
        input: OAuthRequestUriInput<'_>,
    ) -> AuthResult<Option<OAuthAuthorizationQuery>>;
}
/// Immutable policy shared by authorization-server metadata and grant admission.
#[derive(Clone, Debug)]
pub struct OAuthProviderConfig {
    /// Protocol quotas registered with the global rate limiter, not private API calls.
    pub rate_limit: OAuthProviderRateLimits,
    pub scopes: Vec<String>,
    /// Require an explicit openid scope on authorization requests.
    pub require_openid: bool,
    pub extensions: Vec<std::sync::Arc<OAuthProviderExtension>>,
    /// Operator-owned `UserInfo` claims, applied after additive extension claims.
    /// May override ordinary profile claims, but never the authoritative subject.
    pub custom_user_info_claims: Option<std::sync::Arc<dyn OAuthUserInfoClaimsContributor>>,
    /// Operator-owned ID-token claims. Profile claims may override additive
    /// contributions; provider-owned protocol claims remain authoritative.
    pub custom_id_token_claims: Option<std::sync::Arc<dyn OAuthTokenClaimsContributor>>,
    /// Operator access claims, above per-issuance claims but below resource
    /// policy. Opaque validation re-derives them without an issuance grant.
    pub custom_access_token_claims: Option<std::sync::Arc<dyn OAuthTokenClaimsContributor>>,
    /// Application response-envelope fields, collected before token writes.
    /// Per-issuance fields take precedence; protocol response fields remain provider-owned.
    pub custom_token_response_fields: Option<std::sync::Arc<dyn OAuthTokenClaimsContributor>>,
    pub client_discoveries: Vec<std::sync::Arc<dyn OAuthClientDiscovery>>,
    /// Managed identities cached by provider instance and protected from API mutations.
    pub cached_trusted_clients: std::collections::HashSet<String>,
    /// Global client-management policy, checked before client lookup or mutation.
    /// Metadata and secret operations remain owner-controlled. Administrative
    /// scopes-only patches additionally require the configure-scopes decision.
    pub client_privileges: Option<std::sync::Arc<dyn OAuthClientPrivileges>>,
    /// Operator decision for assigning client-credentials scopes.
    /// This narrower policy does not authorize other management actions.
    /// When both policies are configured, both must allow scope assignment.
    pub client_credentials_scope_privileges: Option<std::sync::Arc<dyn OAuthClientPrivileges>>,
    pub client_id_generator: Option<std::sync::Arc<dyn OAuthClientIdGenerator>>,
    pub client_secret_generator: Option<std::sync::Arc<dyn OAuthClientSecretGenerator>>,
    /// Override registered redirect matching after provider-owned URI safety checks.
    pub validate_redirect_uri: Option<std::sync::Arc<dyn OAuthRedirectUriValidator>>,
    /// Opt in to HTTP redirects for URLs controlled by the application.
    pub allow_insecure_redirect_uri: Option<std::sync::Arc<dyn OAuthInsecureRedirectUriPolicy>>,
    /// Optional request registry; absent by default (`request_uri_not_supported`).
    pub request_uri_resolver: Option<std::sync::Arc<dyn OAuthRequestUriResolver>>,
    pub client_secret_hasher: Option<std::sync::Arc<dyn OAuthClientSecretHasher>>,
    /// Application token hashing for authorization codes, access and refresh tokens.
    pub token_hasher: Option<std::sync::Arc<dyn OAuthTokenHasher>>,
    pub opaque_access_token_generator: Option<std::sync::Arc<dyn OAuthTokenGenerator>>,
    pub refresh_token_generator: Option<std::sync::Arc<dyn OAuthTokenGenerator>>,
    /// Presentation prefix for opaque access credentials; storage hashes plaintext.
    pub opaque_access_token_prefix: Option<String>,
    /// Presentation prefix for refresh credentials; storage hashes plaintext.
    pub refresh_token_prefix: Option<String>,
    /// Application-owned refresh presentation, separate from generation and hashing.
    pub refresh_token_formatter: Option<std::sync::Arc<dyn OAuthRefreshTokenFormatter>>,
    pub client_secret_cipher: Option<std::sync::Arc<dyn OAuthClientSecretCipher>>,
    /// Wire prefix matching Better Auth's `prefix.clientSecret`; stored credentials exclude it.
    pub client_secret_prefix: Option<String>,
    pub login_page: String,
    pub consent_page: String,
    pub select_account_page: Option<String>,
    pub select_account: Option<OAuthSelectAccountConfig>,
    pub signup: Option<OAuthSignupConfig>,
    pub post_login: Option<OAuthPostLoginConfig>,
    pub code_expires_in: f64,
    /// User access-token lifetime in seconds, including refresh grant issuance.
    pub access_token_expires_in: f64,
    /// Access-token lifetime for issuance without a user.
    pub m2m_access_token_expires_in: f64,
    pub id_token_expires_in: f64,
    pub refresh_token_expires_in: f64,
    /// Per-scope access-expiration ceilings. Numeric values are absolute Unix
    /// seconds (and numeric zero is ignored), matching the reference policy.
    pub scope_expirations: std::collections::HashMap<String, crate::jwt::JwtExpiration>,
    /// Maximum assertion future expiration and issued-at age, in seconds (default 300).
    pub assertion_max_lifetime: f64,
    /// Seconds of `private_key_jwt` clock skew accepted on `nbf`, `exp` and
    /// `iat`, also added to how long the `jti` is remembered (default 0, max 60).
    pub assertion_clock_tolerance: f64,
    pub refresh_token_reuse_interval: f64,
    pub allow_public_client_prelogin: bool,
    pub enforce_per_client_resources: bool,
    /// Opt-in resource-policy cache membership. Entries are process-global by
    /// identifier, including across initialized stores, matching the pinned provider.
    /// External writes remain live by default; successful admin CRUD evicts entries.
    pub cached_resources: std::collections::HashSet<String>,
    /// Configured resource identifiers or policy objects, using the provider's camelCase fields.
    pub resources: Vec<Value>,
    pub resource_seed_mode: OAuthResourceSeedMode,
    pub resource_seed_scope: OAuthResourceSeedScope,
    pub identifier_validator: Option<std::sync::Arc<dyn OAuthResourceIdentifierValidator>>,
    /// Optional operator decision for resource CRUD and link/unlink actions.
    /// Without a hook, any authenticated session with headers may manage resources.
    pub resource_privileges: Option<std::sync::Arc<dyn OAuthResourcePrivileges>>,
    pub advertised_scopes: Option<Vec<String>>,
    pub advertised_token_endpoint_auth_methods: Option<Vec<String>>,
    pub advertised_claims: Option<Vec<String>>,
    pub grant_types: Vec<String>,
    pub allow_dynamic_client_registration: bool,
    /// Dynamic confidential clients may omit PKCE only when explicitly false.
    /// Public and managed clients retain their existing PKCE policy.
    pub client_registration_require_pkce: Option<bool>,
    /// Let confidential `private_key_jwt` clients replace their own inline
    /// `jwks` at `/oauth2/client/rotate-keys`, authenticated by a client
    /// assertion signed with a current key. Requires an adapter that enforces
    /// unique, caller-supplied IDs for single-use assertion markers.
    pub allow_client_key_rotation: bool,
    /// `application_type` for dynamic registrations that omit it. A sent value
    /// is never overridden; managed clients and metadata documents are unaffected.
    pub client_registration_default_application_type: OAuthClientRegistrationApplicationType,
    /// Baseline dynamic-registration capabilities. `None` uses provider scopes;
    /// `Some(vec![])` deliberately supplies no baseline capabilities.
    pub client_registration_default_scopes: Option<Vec<String>>,
    /// Additional dynamic-registration capabilities, unioned after the baseline.
    /// Requested registration scopes validate against, but do not narrow, this union.
    pub client_registration_allowed_scopes: Option<Vec<String>>,
    /// Server-default resource links for newly registered clients. Omitted and empty
    /// lists both supply no links; identifiers must be present in `resources`.
    pub client_registration_default_resources: Option<Vec<String>>,
    /// Additional resource identifiers that dynamic registration may explicitly request.
    /// Defaults remain admitted even when this list is empty.
    pub client_registration_allowed_resources: Option<Vec<String>>,
    /// Operator authorization for Bearer credentials presented without a genuine user session.
    pub initial_access_token_validator:
        Option<std::sync::Arc<dyn OAuthInitialAccessTokenValidator>>,
    pub allow_unauthenticated_client_registration: bool,
    pub disable_jwt_plugin: bool,
    pub pairwise_secret: Option<String>,
    pub dpop_signing_algorithms: Option<Vec<String>>,
    pub dpop_proof_max_age_seconds: Option<f64>,
}
impl Default for OAuthProviderConfig {
    fn default() -> Self {
        Self {
            rate_limit: OAuthProviderRateLimits::default(),
            extensions: Vec::new(),
            custom_user_info_claims: None,
            custom_id_token_claims: None,
            custom_access_token_claims: None,
            custom_token_response_fields: None,
            client_discoveries: Vec::new(),
            cached_trusted_clients: std::collections::HashSet::new(),
            client_privileges: None,
            client_credentials_scope_privileges: None,
            client_id_generator: None,
            client_secret_generator: None,
            validate_redirect_uri: None,
            allow_insecure_redirect_uri: None,
            request_uri_resolver: None,
            client_secret_hasher: None,
            client_secret_cipher: None,
            token_hasher: None,
            opaque_access_token_generator: None,
            refresh_token_generator: None,
            opaque_access_token_prefix: None,
            refresh_token_prefix: None,
            refresh_token_formatter: None,
            client_secret_prefix: None,
            login_page: "/login".into(),
            consent_page: "/consent".into(),
            select_account_page: None,
            select_account: None,
            signup: None,
            post_login: None,
            code_expires_in: 600.0,
            access_token_expires_in: 3600.0,
            m2m_access_token_expires_in: 3600.0,
            id_token_expires_in: 36_000.0,
            refresh_token_expires_in: 2_592_000.0,
            scope_expirations: std::collections::HashMap::new(),
            assertion_max_lifetime: 300.0,
            assertion_clock_tolerance: 0.0,
            refresh_token_reuse_interval: 0.0,
            allow_public_client_prelogin: false,
            enforce_per_client_resources: true,
            cached_resources: std::collections::HashSet::new(),
            resources: Vec::new(),
            resource_seed_mode: OAuthResourceSeedMode::default(),
            resource_seed_scope: OAuthResourceSeedScope::default(),
            identifier_validator: None,
            resource_privileges: None,
            scopes: ["openid", "profile", "email", "offline_access"]
                .map(str::to_owned)
                .into(),
            advertised_scopes: None,
            advertised_token_endpoint_auth_methods: None,
            require_openid: false,
            advertised_claims: None,
            grant_types: ["authorization_code", "client_credentials", "refresh_token"]
                .map(str::to_owned)
                .into(),
            allow_dynamic_client_registration: false,
            client_registration_require_pkce: None,
            allow_client_key_rotation: false,
            client_registration_default_application_type:
                OAuthClientRegistrationApplicationType::default(),
            client_registration_default_scopes: None,
            client_registration_allowed_scopes: None,
            client_registration_default_resources: None,
            client_registration_allowed_resources: None,
            initial_access_token_validator: None,
            allow_unauthenticated_client_registration: false,
            disable_jwt_plugin: false,
            pairwise_secret: None,
            dpop_signing_algorithms: None,
            dpop_proof_max_age_seconds: None,
        }
    }
}
#[derive(Clone, Debug, Default)]
pub struct OAuthProviderPlugin {
    config: OAuthProviderConfig,
    seed_options: std::sync::Arc<()>,
    client_jwks: std::sync::Arc<client_jwks::Cache>,
    trusted_clients: std::sync::Arc<discovery::TrustedCache>,
    mcp_resource: Option<mcp::McpResource>,
}
impl OAuthProviderPlugin {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn with_config(mut config: OAuthProviderConfig) -> Self {
        config.scopes = unique(
            config
                .scopes
                .into_iter()
                .filter(|scope| !scope.is_empty())
                .collect(),
        );
        config.client_discoveries.extend(
            config
                .extensions
                .iter()
                .flat_map(|extension| extension.client_discoveries.iter().cloned()),
        );
        Self {
            config,
            ..Self::default()
        }
    }
    /// Return the issuer's authorization-server configuration for trusted server callers.
    #[must_use]
    pub fn get_oauth_server_config_endpoint() -> ServerEndpoint<Value> {
        ServerEndpoint::new("oauth-provider", "getOAuthServerConfig")
    }
    /// Return `OpenID` configuration when the provider supports the openid scope.
    #[must_use]
    pub fn get_open_id_config_endpoint() -> ServerEndpoint<Value> {
        ServerEndpoint::new("oauth-provider", "getOpenIdConfig")
    }

    fn issuer_metadata_request<S: AuthSchema>(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        const OAUTH_METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
        const OIDC_METADATA_PATH: &str = "/.well-known/openid-configuration";

        // The transport URL keeps the full path when a host nests its auth router.
        let path = req.url().map_or_else(|| req.path(), url::Url::path);
        let path = if ctx.config.advanced.skip_trailing_slashes {
            path.trim_end_matches('/')
        } else {
            path
        };
        let inserted = path.strip_prefix(OAUTH_METADATA_PATH);
        let appended = path.strip_suffix(OAUTH_METADATA_PATH).or_else(|| {
            path.strip_suffix(OIDC_METADATA_PATH)
                .filter(|_| self.supports_openid())
        });
        if inserted.is_none() && appended.is_none() {
            return Ok(None);
        }

        let jwt_issuer = (!self.config.disable_jwt_plugin)
            .then(|| ctx.extensions.get::<super::jwt::JwtDiscoveryOptions>())
            .flatten()
            .and_then(|jwt| {
                jwt.issuer
                    .as_deref()
                    .and_then(|issuer| url::Url::parse(issuer).ok())
            });
        let Some(issuer) = jwt_issuer.or_else(|| url::Url::parse(&endpoint_url(ctx, "")).ok())
        else {
            return Ok(None);
        };
        let issuer_path = issuer.path().strip_suffix('/').unwrap_or(issuer.path());
        if inserted != Some(issuer_path) && appended != Some(issuer_path) {
            return Ok(None);
        }

        if !matches!(req.method(), HttpMethod::Get | HttpMethod::Head) {
            return Ok(Some(
                AuthResponse::new(405).with_header("Allow", "GET, HEAD"),
            ));
        }
        let metadata = alibi_core::utils::json::JsValue::from(self.metadata(ctx)?);
        let mut response = metadata_response(&metadata, Headers::new())?;
        if *req.method() == HttpMethod::Head {
            response.body.clear();
        }
        Ok(Some(response))
    }

    fn supports_openid(&self) -> bool {
        self.config.scopes.iter().any(|scope| scope == "openid")
    }

    fn metadata<S: AuthSchema>(&self, ctx: &AuthContext<S>) -> AuthResult<Value> {
        let jwt = if self.config.disable_jwt_plugin {
            None
        } else {
            Some(
                ctx.extensions
                    .get::<super::jwt::JwtDiscoveryOptions>()
                    .ok_or_else(|| AuthError::config("jwt_config"))?,
            )
        };
        let base = endpoint_url(ctx, "");
        let issuer = jwt
            .as_ref()
            .and_then(|jwt| jwt.issuer.as_deref())
            .unwrap_or(&base);
        let issuer = normalize_issuer(issuer);
        let grants = self.supported_grant_types();
        let endpoint_auth = self.supported_auth_methods(false);
        self.validate_advertised_auth_methods(&endpoint_auth)?;
        let mut token_auth = endpoint_auth.clone();
        if self.config.allow_unauthenticated_client_registration
            || !self.config.client_discoveries.is_empty()
        {
            token_auth.insert(0, "none".into());
        }
        let signing = [
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
            "EdDSA",
        ];
        let mut output: serde_json::Map<String, Value> = serde_json::from_value(json!({
            "scopes_supported":self.config.advertised_scopes.as_ref().unwrap_or(&self.config.scopes),
            "issuer":issuer,"authorization_endpoint":format!("{base}/oauth2/authorize"),"token_endpoint":format!("{base}/oauth2/token"),
            "introspection_endpoint":format!("{base}/oauth2/introspect"),"revocation_endpoint":format!("{base}/oauth2/revoke"),
            "response_types_supported":if grants.iter().any(|grant|grant=="authorization_code"){vec!["code"]}else{vec![]},
            "response_modes_supported":["query"],"grant_types_supported":grants,
            "token_endpoint_auth_methods_supported":self.config.advertised_token_endpoint_auth_methods.as_ref().unwrap_or(&token_auth),"token_endpoint_auth_signing_alg_values_supported":signing,
            "introspection_endpoint_auth_methods_supported":endpoint_auth,
            "introspection_endpoint_auth_signing_alg_values_supported":signing,
            "revocation_endpoint_auth_methods_supported":endpoint_auth,
            "revocation_endpoint_auth_signing_alg_values_supported":signing,
            "code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true,
            "dpop_signing_alg_values_supported":self.config.dpop_signing_algorithms.clone().unwrap_or_else(||["EdDSA","ES256","ES512","PS256","RS256"].map(str::to_owned).into()),
            "backchannel_logout_supported":!self.config.disable_jwt_plugin,"backchannel_logout_session_supported":!self.config.disable_jwt_plugin,
        }))?;
        if let Some(jwt) = jwt.as_ref() {
            _ = output.insert(
                "jwks_uri".into(),
                json!(
                    jwt.remote_url
                        .clone()
                        .unwrap_or_else(|| format!("{base}{}", jwt.jwks_path))
                ),
            );
        }
        if self.config.allow_dynamic_client_registration {
            _ = output.insert(
                "registration_endpoint".into(),
                json!(format!("{base}/oauth2/register")),
            );
        }
        if self.supports_openid() {
            _ = output.insert("claims_supported".into(), json!(self.supported_claims()));
            _ = output.insert("claims_parameter_supported".into(), json!(true));
            _ = output.insert(
                "userinfo_endpoint".into(),
                json!(format!("{base}/oauth2/userinfo")),
            );
            _ = output.insert(
                "subject_types_supported".into(),
                json!(if self
                    .config
                    .pairwise_secret
                    .as_ref()
                    .is_some_and(|secret| !secret.is_empty())
                {
                    vec!["public", "pairwise"]
                } else {
                    vec!["public"]
                }),
            );
            _ = output.insert("acr_values_supported".into(), json!(["0"]));
            _ = output.insert(
                "id_token_signing_alg_values_supported".into(),
                json!(jwt.as_ref().map_or_else(
                    || vec!["HS256".to_owned()],
                    |jwt| jwt.signing_algorithms.clone()
                )),
            );
            _ = output.insert(
                "end_session_endpoint".into(),
                json!(format!("{base}/oauth2/end-session")),
            );
            _ = output.insert("request_parameter_supported".into(), json!(false));
            _ = output.insert("request_uri_parameter_supported".into(), json!(false));
            _ = output.insert(
                "prompt_values_supported".into(),
                json!(["login", "consent", "create", "select_account", "none"]),
            );
        }
        let mut contributed = serde_json::Map::new();
        for discovery in &self.config.client_discoveries {
            contributed.extend(discovery.discovery_metadata());
        }
        contributed.extend(output);
        self.apply_metadata_extensions(ctx, Value::Object(contributed))
    }
}

const METADATA_CACHE_CONTROL: &str =
    "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400";

/// Serialize an OAuth discovery document with the default cache policy.
/// A supplied `Cache-Control` value takes precedence.
///
/// # Errors
/// Returns a serialization error when the document cannot be encoded as JSON.
pub fn metadata_response(
    document: &alibi_core::utils::json::JsValue,
    mut headers: Headers,
) -> AuthResult<AuthResponse> {
    if !headers.contains_key("Cache-Control") {
        _ = headers.insert("Cache-Control", METADATA_CACHE_CONTROL);
    }
    _ = headers.insert("Content-Type", "application/json");
    let mut response = AuthResponse::json_value(200, document)?;
    response.headers = headers;
    Ok(response)
}

/// The JWT plugin can initialize after the OAuth provider.
#[derive(Clone, Copy)]
pub(super) struct ValidateOAuthJwtIssuer;

impl ValidateOAuthJwtIssuer {
    pub(super) fn check(config: &alibi_core::AuthConfig, issuer: Option<&str>) -> AuthResult<()> {
        let issuer = match issuer {
            Some(issuer) => issuer,
            None if config.dynamic_base_url.is_some() => return Ok(()),
            None => &config.base_url,
        };
        url::Url::parse(issuer)
            .map(|_| ())
            .map_err(|_| AuthError::config("Invalid URL"))
    }
}

/// `Object.prototype` member names that a JS claim merge must never assign.
pub(super) fn is_reserved_property(key: &str) -> bool {
    matches!(
        key,
        "__proto__"
            | "constructor"
            | "toString"
            | "toLocaleString"
            | "valueOf"
            | "hasOwnProperty"
            | "isPrototypeOf"
            | "propertyIsEnumerable"
            | "__defineGetter__"
            | "__defineSetter__"
            | "__lookupGetter__"
            | "__lookupSetter__"
    )
}

fn unique(values: Vec<String>) -> Vec<String> {
    let mut result = Vec::new();
    for value in values {
        if !result.contains(&value) {
            result.push(value);
        }
    }
    result
}
pub(super) fn endpoint_url<S: AuthSchema>(ctx: &AuthContext<S>, path: &str) -> String {
    format!(
        "{}{}{path}",
        ctx.config.base_url.trim_end_matches('/'),
        ctx.config.base_path.trim_end_matches('/')
    )
}
fn normalize_issuer(value: &str) -> String {
    let Ok(mut url) = url::Url::parse(value) else {
        return value.into();
    };
    url.set_query(None);
    url.set_fragment(None);
    let url = url.to_string();
    url.strip_suffix('/').unwrap_or(&url).to_owned()
}
/// Protocol error envelope carrying the failure status, optional body and headers.
pub(super) fn endpoint_error_response(error: EndpointError) -> EndpointResponse {
    let mut response = EndpointResponse::error(error.error);
    if error.body_absent {
        response = response.without_error_body();
    } else if let Some(body) = error.body {
        response = response.with_error_body(*body);
    }
    if let Some(headers) = error.headers {
        response.merge_headers(headers);
    }
    response
}
#[async_trait]
impl<S: AuthSchema> AuthPlugin<S> for OAuthProviderPlugin {
    fn instruments_http_request(&self) -> bool {
        true
    }

    async fn on_http_request(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        let registered = self.registered_provider(&ctx.extensions);
        let provider = registered.as_ref().map_or(self, |entry| &entry.0);
        if let Some(response) = provider.issuer_metadata_request(req, ctx)? {
            return Ok(Some(response));
        }
        provider.mcp_resource_metadata(req, ctx)
    }

    fn name(&self) -> &'static str {
        "oauth-provider"
    }
    fn rate_limits(&self) -> Vec<alibi_core::PluginRateLimit> {
        self.config.rate_limit.rules()
    }
    fn endpoint_hooks(&self) -> Vec<&dyn alibi_core::endpoint::EndpointHook<S>> {
        vec![self]
    }
    async fn before_request(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Option<alibi_core::BeforeRequestAction>> {
        let body = req.body_as_json::<alibi_core::utils::json::JsValue>().ok();
        interaction::admit(
            body.as_ref().and_then(|body| body.get("oauth_query")),
            ctx.config.current_secret(),
            req.extensions(),
        )?
        .map(|response| {
            response
                .to_response()
                .map(alibi_core::BeforeRequestAction::Respond)
        })
        .transpose()
    }
    async fn after_request(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<S>,
        response: AuthResponse,
    ) -> AuthResult<AuthResponse> {
        let Some(mut resumed) = interaction::resume(self, req, &response.headers, ctx).await?
        else {
            return Ok(response);
        };
        interaction::retain_login_headers(&mut resumed, response.headers);
        resumed.to_response()
    }
    fn allowed_media_types(&self, route: &AuthRoute) -> Vec<&'static str> {
        match route.path.as_str() {
            "/oauth2/authorize"
            | "/oauth2/end-session/confirm"
            | "/oauth2/token"
            | "/oauth2/introspect"
            | "/oauth2/revoke"
            | "/oauth2/userinfo" => vec!["application/x-www-form-urlencoded"],
            "/oauth2/end-session" => vec!["application/json", "application/x-www-form-urlencoded"],
            _ => vec!["application/json"],
        }
    }
    fn routes(&self) -> Vec<AuthRoute> {
        vec![
            AuthRoute::post(
                "/oauth2/end-session/confirm",
                "oauth2EndSessionConfirmation",
            ),
            AuthRoute::get("/oauth2/end-session", "oauth2EndSession"),
            AuthRoute::post("/oauth2/end-session", "oauth2EndSession"),
            AuthRoute::get("/oauth2/userinfo", "oauth2UserInfo"),
            AuthRoute::post("/oauth2/userinfo", "oauth2UserInfo"),
            AuthRoute::post("/oauth2/revoke", "oauth2Revoke"),
            AuthRoute::post("/oauth2/introspect", "oauth2Introspect"),
            AuthRoute::post("/oauth2/token", "oauth2Token"),
            AuthRoute::post("/oauth2/create-client", "createOAuthClient"),
            AuthRoute::get("/oauth2/get-client", "getOAuthClient"),
            AuthRoute::get("/oauth2/public-client", "getOAuthClientPublic"),
            AuthRoute::post(
                "/oauth2/public-client-prelogin",
                "getOAuthClientPublicPrelogin",
            ),
            AuthRoute::get("/oauth2/get-clients", "getOAuthClients"),
            AuthRoute::post("/oauth2/delete-client", "deleteOAuthClient"),
            AuthRoute::post("/oauth2/update-client", "updateOAuthClient"),
            AuthRoute::post("/oauth2/register", "registerOAuthClient"),
            AuthRoute::post("/oauth2/consent", "oauth2Consent"),
            AuthRoute::post("/oauth2/continue", "oauth2Continue"),
            AuthRoute::get("/oauth2/get-consents", "getOAuthConsents"),
            AuthRoute::get("/oauth2/get-consent", "getOAuthConsent"),
            AuthRoute::post("/oauth2/update-consent", "updateOAuthConsent"),
            AuthRoute::post("/oauth2/delete-consent", "deleteOAuthConsent"),
            AuthRoute::get("/oauth2/authorize", "oauth2Authorize"),
            AuthRoute::post("/oauth2/authorize", "oauth2Authorize"),
            AuthRoute::post("/oauth2/client/rotate-secret", "rotateClientSecret"),
            AuthRoute::post("/oauth2/client/rotate-keys", "rotateClientKeys"),
        ]
    }
    fn server_endpoints(&self) -> Vec<EndpointDefinition> {
        vec![
            crate::endpoint::definition(
                "oauth2EndSessionConfirmation",
                "oauth2EndSessionConfirmation",
                Some("/oauth2/end-session/confirm"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "oauth2EndSession",
                "oauth2EndSession",
                Some("/oauth2/end-session"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "oauth2UserInfo",
                "oauth2UserInfo",
                Some("/oauth2/userinfo"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "oauth2Revoke",
                "oauth2Revoke",
                Some("/oauth2/revoke"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "oauth2Introspect",
                "oauth2Introspect",
                Some("/oauth2/introspect"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "oauth2Token",
                "oauth2Token",
                Some("/oauth2/token"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "oauth2Continue",
                "oauth2Continue",
                Some("/oauth2/continue"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "adminUnlinkClientResource",
                "adminUnlinkClientResource",
                Some("/admin/oauth2/resources/:identifier/clients/:client_id"),
                HttpMethod::Delete,
            ),
            crate::endpoint::definition(
                "adminLinkClientResource",
                "adminLinkClientResource",
                Some("/admin/oauth2/resources/:identifier/clients/:client_id"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "adminDeleteOAuthResource",
                "adminDeleteOAuthResource",
                Some("/admin/oauth2/resources/:identifier"),
                HttpMethod::Delete,
            ),
            crate::endpoint::definition(
                "adminUpdateOAuthResource",
                "adminUpdateOAuthResource",
                Some("/admin/oauth2/resources/:identifier"),
                HttpMethod::Patch,
            ),
            crate::endpoint::definition(
                "adminGetOAuthResource",
                "adminGetOAuthResource",
                Some("/admin/oauth2/resources/:identifier"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "adminListOAuthResources",
                "adminListOAuthResources",
                Some("/admin/oauth2/resources"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "adminCreateOAuthResource",
                "adminCreateOAuthResource",
                Some("/admin/oauth2/resources"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "deleteOAuthConsent",
                "deleteOAuthConsent",
                Some("/oauth2/delete-consent"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "updateOAuthConsent",
                "updateOAuthConsent",
                Some("/oauth2/update-consent"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "getOAuthConsent",
                "getOAuthConsent",
                Some("/oauth2/get-consent"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "getOAuthConsents",
                "getOAuthConsents",
                Some("/oauth2/get-consents"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "oauth2Consent",
                "oauth2Consent",
                Some("/oauth2/consent"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "getOAuthClientPublicPrelogin",
                "getOAuthClientPublicPrelogin",
                Some("/oauth2/public-client-prelogin"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "oauth2Authorize",
                "oauth2Authorize",
                Some("/oauth2/authorize"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "adminUpdateOAuthClient",
                "adminUpdateOAuthClient",
                Some("/admin/oauth2/update-client"),
                HttpMethod::Patch,
            ),
            crate::endpoint::definition(
                "adminCreateOAuthClient",
                "adminCreateOAuthClient",
                Some("/admin/oauth2/create-client"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "registerOAuthClient",
                "registerOAuthClient",
                Some("/oauth2/register"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "updateOAuthClient",
                "updateOAuthClient",
                Some("/oauth2/update-client"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "rotateClientSecret",
                "rotateClientSecret",
                Some("/oauth2/client/rotate-secret"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "rotateClientKeys",
                "rotateClientKeys",
                Some("/oauth2/client/rotate-keys"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "deleteOAuthClient",
                "deleteOAuthClient",
                Some("/oauth2/delete-client"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "getOAuthClients",
                "getOAuthClients",
                Some("/oauth2/get-clients"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "getOAuthClientPublic",
                "getOAuthClientPublic",
                Some("/oauth2/public-client"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "getOAuthClient",
                "getOAuthClient",
                Some("/oauth2/get-client"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "createOAuthClient",
                "createOAuthClient",
                Some("/oauth2/create-client"),
                HttpMethod::Post,
            ),
            crate::endpoint::definition(
                "getOAuthServerConfig",
                "getOAuthServerConfig",
                Some("/.well-known/oauth-authorization-server"),
                HttpMethod::Get,
            ),
            crate::endpoint::definition(
                "getOpenIdConfig",
                "getOpenIdConfig",
                Some("/.well-known/openid-configuration"),
                HttpMethod::Get,
            ),
        ]
    }
    fn validate_endpoint(
        &self,
        call: &EndpointCall,
        _ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointInput> {
        Ok(EndpointInput {
            body: if call.operation_id() == "oauth2EndSessionConfirmation" {
                Some(crate::endpoint::validate_fields(
                    call.body(),
                    "body",
                    &[crate::authentication_helpers::JsonField {
                        name: "action",
                        kind: crate::authentication_helpers::JsonFieldKind::OneOf(&["confirm"]),
                        required: true,
                    }],
                )?)
            } else if call.operation_id() == "oauth2EndSession" {
                logout::validate(call.body(), "body")?
            } else if call.operation_id() == "oauth2UserInfo" {
                call.body()
                    .map(|body| {
                        crate::endpoint::validate_fields(
                            Some(body),
                            "body",
                            &[crate::authentication_helpers::JsonField::string(
                                "access_token",
                                false,
                            )],
                        )
                    })
                    .transpose()?
            } else if call.operation_id() == "oauth2Continue" {
                Some(continuation::validate(call.body())?)
            } else if call.operation_id() == "adminUpdateOAuthResource" {
                Some(resources::validate_update(call.body())?)
            } else if call.operation_id() == "adminCreateOAuthResource" {
                Some(resources::validate_create(call.body())?)
            } else if call.operation_id() == "deleteOAuthConsent" {
                Some(consent::validate_id(call.body(), "body")?)
            } else if call.operation_id() == "updateOAuthConsent" {
                Some(consent::validate_update(call.body())?)
            } else if call.operation_id() == "oauth2Consent" {
                Some(consent::validate(call.body())?)
            } else if call.operation_id() == "getOAuthClientPublicPrelogin" {
                Some(clients::validate_prelogin(call.body())?)
            } else if call.operation_id() == "adminUpdateOAuthClient" {
                Some(clients::validate_admin_update(call.body())?)
            } else if call.operation_id() == "adminCreateOAuthClient" {
                Some(clients::validate_admin_create(call.body())?)
            } else if call.operation_id() == "updateOAuthClient" {
                Some(clients::validate_update(call.body())?)
            } else if matches!(
                call.operation_id(),
                "deleteOAuthClient" | "rotateClientSecret"
            ) {
                Some(clients::validate_delete(call.body())?)
            } else if call.operation_id() == "createOAuthClient" {
                Some(clients::validate(call.body())?)
            } else {
                call.body().cloned()
            },
            query: if call.operation_id() == "oauth2EndSession" {
                logout::validate(call.query(), "query")?
            } else if call.operation_id() == "getOAuthConsent" {
                Some(consent::validate_id(call.query(), "query")?)
            } else if matches!(
                call.operation_id(),
                "getOAuthClient" | "getOAuthClientPublic"
            ) {
                Some(clients::validate_read(call.query())?)
            } else {
                call.query().cloned()
            },
        })
    }
    async fn on_endpoint(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let registered = self.registered_provider(&ctx.extensions);
        let provider = registered.as_ref().map_or(self, |entry| &entry.0);
        if call.operation_id() == "oauth2EndSessionConfirmation" {
            return Box::pin(provider.confirm_logout(call, ctx)).await;
        }
        if call.operation_id() == "oauth2EndSession" {
            return Box::pin(provider.end_session(call.query(), call.body(), call, ctx)).await;
        }
        if call.operation_id() == "oauth2UserInfo" {
            return Box::pin(provider.user_info(call.body(), call, ctx)).await;
        }
        if call.operation_id() == "oauth2Revoke" {
            return Box::pin(provider.revoke(call.body(), call, ctx)).await;
        }
        if call.operation_id() == "oauth2Introspect" {
            return Box::pin(provider.introspect(call.body(), call, ctx)).await;
        }
        if call.operation_id() == "oauth2Token" {
            return Box::pin(provider.token(call.body(), call, ctx)).await;
        }
        if call.operation_id() == "oauth2Continue" {
            return Box::pin(provider.continue_authorization(call.body_as()?, call, ctx)).await;
        }
        if call.operation_id() == "adminUnlinkClientResource" {
            return Box::pin(provider.unlink_resource(call.params(), call, ctx)).await;
        }
        if call.operation_id() == "adminLinkClientResource" {
            return Box::pin(provider.link_resource(call.params(), call, ctx)).await;
        }
        if call.operation_id() == "adminDeleteOAuthResource" {
            return Box::pin(provider.delete_resource(call.params(), call, ctx)).await;
        }
        if call.operation_id() == "adminUpdateOAuthResource" {
            return Box::pin(provider.update_resource(call.params(), call.body_as()?, call, ctx))
                .await;
        }
        if call.operation_id() == "adminGetOAuthResource" {
            return Box::pin(provider.read_resource(call.params(), call, ctx)).await;
        }
        if call.operation_id() == "adminListOAuthResources" {
            return Box::pin(provider.list_resources(call, ctx)).await;
        }
        if call.operation_id() == "adminCreateOAuthResource" {
            return Box::pin(provider.create_resource(call.body_as()?, call, ctx)).await;
        }
        if call.operation_id() == "deleteOAuthConsent" {
            return Box::pin(provider.delete_consent(call.body_as()?, call, ctx)).await;
        }
        if call.operation_id() == "updateOAuthConsent" {
            return Box::pin(provider.update_consent(call.body_as()?, call, ctx)).await;
        }
        if call.operation_id() == "getOAuthConsent" {
            return Box::pin(provider.read_consent(call.query_as()?, call, ctx)).await;
        }
        if call.operation_id() == "getOAuthConsents" {
            return Box::pin(provider.list_consents(call, ctx)).await;
        }
        if call.operation_id() == "oauth2Consent" {
            return Box::pin(provider.consent(call.body_as()?, call, ctx)).await;
        }
        if call.operation_id() == "getOAuthClientPublicPrelogin" {
            return Box::pin(provider.read_prelogin_client(call.body_as()?, ctx)).await;
        }
        if call.operation_id() == "oauth2Authorize" {
            let value = if call.method() == Some(&HttpMethod::Post) {
                call.body()
            } else {
                call.query()
            };
            return Box::pin(provider.authorize(value.cloned(), call, ctx)).await;
        }
        if call.operation_id() == "adminUpdateOAuthClient" {
            return Box::pin(provider.update_client(call.body_as()?, call, ctx, true)).await;
        }
        if call.operation_id() == "adminCreateOAuthClient" {
            return Box::pin(provider.admin_create_client(call.body_as()?, call, ctx)).await;
        }
        if call.operation_id() == "registerOAuthClient" {
            return Box::pin(provider.register_client(call.body(), call, ctx)).await;
        }
        if call.operation_id() == "updateOAuthClient" {
            return Box::pin(provider.update_client(call.body_as()?, call, ctx, false)).await;
        }
        if call.operation_id() == "rotateClientSecret" {
            return Box::pin(provider.rotate_client_secret(call.body_as()?, call, ctx)).await;
        }
        if call.operation_id() == "rotateClientKeys" {
            return Box::pin(provider.rotate_client_keys(call.body(), call, ctx)).await;
        }
        if call.operation_id() == "deleteOAuthClient" {
            return Box::pin(provider.delete_client(call.body_as()?, call, ctx)).await;
        }
        if call.operation_id() == "getOAuthClients" {
            return Box::pin(provider.list_clients(call, ctx)).await;
        }
        if call.operation_id() == "getOAuthClientPublic" {
            return Box::pin(provider.read_public_client(call.query_as()?, call, ctx)).await;
        }
        if call.operation_id() == "getOAuthClient" {
            return Box::pin(provider.read_client(call.query_as()?, call, ctx)).await;
        }
        if call.operation_id() == "createOAuthClient" {
            return Box::pin(provider.create_client(call.body_as()?, call, ctx)).await;
        }
        if call.operation_id() == "getOpenIdConfig" && !provider.supports_openid() {
            return Ok(EndpointResponse::error(AuthError::Api {
                status: 404,
                code: None,
                message: String::new(),
            })
            .without_error_body()
            .with_header("Content-Type", "application/json"));
        }
        EndpointResponse::json(&provider.metadata(ctx)?)
    }
    async fn on_request(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        let registered = self.registered_provider(&ctx.extensions);
        let provider = registered.as_ref().map_or(self, |entry| &entry.0);
        if req.path() == "/oauth2/end-session/confirm" && *req.method() == HttpMethod::Post {
            let action = url::form_urlencoded::parse(req.body.as_deref().unwrap_or_default())
                .find(|(key, _)| key == "action")
                .map(|(_, value)| value.into_owned());
            if action.as_deref() != Some("confirm") {
                return Ok(Some(
                    AuthError::bad_request("Invalid logout action").to_auth_response(),
                ));
            }
            return Ok(Some(
                Box::pin(provider.confirm_logout(req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/end-session"
            && matches!(req.method(), HttpMethod::Get | HttpMethod::Post)
        {
            let query = alibi_core::utils::json::parse_value(&serde_json::to_string(&req.query)?)?;
            let body = if *req.method() == HttpMethod::Post {
                Some(alibi_core::utils::json::parse_value(
                    &serde_json::to_string(
                        &url::form_urlencoded::parse(req.body.as_deref().unwrap_or_default())
                            .into_owned()
                            .collect::<std::collections::HashMap<_, _>>(),
                    )?,
                )?)
            } else {
                None
            };
            return Ok(Some(
                Box::pin(provider.end_session(Some(&query), body.as_ref(), req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/userinfo"
            && matches!(req.method(), HttpMethod::Get | HttpMethod::Post)
        {
            let body = if *req.method() == HttpMethod::Post {
                Some(req.body_as_json::<alibi_core::utils::json::JsValue>()?)
            } else {
                None
            };
            // The admitted body may now have JSON dispatch bytes. Keep it
            // separate from the genuine Request used for POST/DPoP binding.
            let call = alibi_core::endpoint::current_endpoint_call_context().unwrap_or_else(|| {
                EndpointCall::from_http_request(
                    req,
                    &AuthRoute::get("/oauth2/userinfo", "oauth2UserInfo"),
                )
            });
            return Ok(Some(
                Box::pin(provider.user_info(body.as_ref(), &call, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/token" && *req.method() == HttpMethod::Post {
            // Dispatch has already decoded the admitted form body. Endpoint
            // context patches may rewrite its bytes as JSON, so reparsing those
            // bytes as a form loses the grant and every credential binding.
            let body = req.body_as_json::<alibi_core::utils::json::JsValue>()?;
            // Credential duplicate/method checks still need the original form
            // Request retained by the call, not the rewritten dispatch bytes.
            let call = alibi_core::endpoint::current_endpoint_call_context().unwrap_or_else(|| {
                EndpointCall::from_http_request(
                    req,
                    &AuthRoute::post("/oauth2/token", "oauth2Token"),
                )
            });
            let call = call.handler_context(Some(body.clone()), call.query().cloned());
            return Ok(Some(
                Box::pin(provider.token(Some(&body), &call, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if matches!(req.path(), "/oauth2/introspect" | "/oauth2/revoke")
            && *req.method() == HttpMethod::Post
        {
            // Consume admitted logical input (including form values and hook
            // patches), but authenticate against the original physical Request.
            let body = req.body_as_json::<alibi_core::utils::json::JsValue>()?;
            let revoking = req.path() == "/oauth2/revoke";
            let call = alibi_core::endpoint::current_endpoint_call_context().unwrap_or_else(|| {
                EndpointCall::from_http_request(
                    req,
                    &AuthRoute::post(
                        req.path(),
                        if revoking {
                            "oauth2Revoke"
                        } else {
                            "oauth2Introspect"
                        },
                    ),
                )
            });
            let call = call.handler_context(Some(body.clone()), call.query().cloned());
            let response = if revoking {
                Box::pin(provider.revoke(Some(&body), &call, ctx)).await?
            } else {
                Box::pin(provider.introspect(Some(&body), &call, ctx)).await?
            };
            return Ok(Some(response.to_response()?));
        }
        if req.path() == "/oauth2/authorize"
            && matches!(req.method(), HttpMethod::Get | HttpMethod::Post)
        {
            let value = if *req.method() == HttpMethod::Post {
                req.body_as_json::<alibi_core::utils::json::JsValue>()?
            } else {
                req.query_as_js_value()
            };
            // Legacy HTTP dispatch need not carry a logical endpoint frame.
            // Build it from the admitted route and genuine transport request,
            // not by rewriting that Request to contain resolver parameters.
            let call = alibi_core::endpoint::current_endpoint_call_context().unwrap_or_else(|| {
                EndpointCall::from_http_request(
                    req,
                    &AuthRoute::get("/oauth2/authorize", "oauth2Authorize"),
                )
            });
            let call = call.handler_context(call.body().cloned(), Some(value.clone()));
            return Ok(Some(
                alibi_core::endpoint::with_endpoint_call_context(
                    call,
                    Box::pin(provider.authorize(Some(value), req, ctx)),
                )
                .await?
                .to_response()?,
            ));
        }
        if req.path() == "/oauth2/register" && *req.method() == HttpMethod::Post {
            let body: alibi_core::utils::json::JsValue = req.body_as_json()?;
            return Ok(Some(
                Box::pin(provider.register_client(Some(&body), req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/client/rotate-keys" && *req.method() == HttpMethod::Post {
            let body: alibi_core::utils::json::JsValue = req.body_as_json()?;
            return Ok(Some(
                Box::pin(provider.rotate_client_keys(Some(&body), req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/update-client" && *req.method() == HttpMethod::Post {
            let body: alibi_core::utils::json::JsValue = req.body_as_json()?;
            let input =
                alibi_core::utils::json::from_value(clients::validate_update(Some(&body))?)?;
            return Ok(Some(
                Box::pin(provider.update_client(input, req, ctx, false))
                    .await?
                    .to_response()?,
            ));
        }
        if matches!(
            req.path(),
            "/oauth2/delete-client" | "/oauth2/client/rotate-secret"
        ) && *req.method() == HttpMethod::Post
        {
            let body: alibi_core::utils::json::JsValue = req.body_as_json()?;
            let input =
                alibi_core::utils::json::from_value(clients::validate_delete(Some(&body))?)?;
            if req.path() == "/oauth2/client/rotate-secret" {
                return Ok(Some(
                    Box::pin(provider.rotate_client_secret(input, req, ctx))
                        .await?
                        .to_response()?,
                ));
            }
            return Ok(Some(
                Box::pin(provider.delete_client(input, req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/public-client-prelogin" && *req.method() == HttpMethod::Post {
            let body = req.body_as_json()?;
            let input =
                alibi_core::utils::json::from_value(clients::validate_prelogin(Some(&body))?)?;
            return Ok(Some(
                Box::pin(provider.read_prelogin_client(input, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/continue" && *req.method() == HttpMethod::Post {
            let body = req.body_as_json()?;
            let input = alibi_core::utils::json::from_value(continuation::validate(Some(&body))?)?;
            return Ok(Some(
                Box::pin(provider.continue_authorization(input, req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/consent" && *req.method() == HttpMethod::Post {
            let body = req.body_as_json()?;
            let input = alibi_core::utils::json::from_value(consent::validate(Some(&body))?)?;
            return Ok(Some(
                Box::pin(provider.consent(input, req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/delete-consent" && *req.method() == HttpMethod::Post {
            let body = req.body_as_json()?;
            let input =
                alibi_core::utils::json::from_value(consent::validate_id(Some(&body), "body")?)?;
            return Ok(Some(
                Box::pin(provider.delete_consent(input, req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/update-consent" && *req.method() == HttpMethod::Post {
            let body = req.body_as_json()?;
            let input =
                alibi_core::utils::json::from_value(consent::validate_update(Some(&body))?)?;
            return Ok(Some(
                Box::pin(provider.update_consent(input, req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/get-consent" && *req.method() == HttpMethod::Get {
            let query = alibi_core::utils::json::parse_value(&serde_json::to_string(&req.query)?)?;
            let input =
                alibi_core::utils::json::from_value(consent::validate_id(Some(&query), "query")?)?;
            return Ok(Some(
                Box::pin(provider.read_consent(input, req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/get-consents" && *req.method() == HttpMethod::Get {
            return Ok(Some(
                Box::pin(provider.list_consents(req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/get-clients" && *req.method() == HttpMethod::Get {
            return Ok(Some(
                Box::pin(provider.list_clients(req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if matches!(req.path(), "/oauth2/get-client" | "/oauth2/public-client")
            && *req.method() == HttpMethod::Get
        {
            let query = alibi_core::utils::json::parse_value(&serde_json::to_string(&req.query)?)?;
            let input = alibi_core::utils::json::from_value(clients::validate_read(Some(&query))?)?;
            if req.path() == "/oauth2/public-client" {
                return Ok(Some(
                    Box::pin(provider.read_public_client(input, req, ctx))
                        .await?
                        .to_response()?,
                ));
            }
            return Ok(Some(
                Box::pin(provider.read_client(input, req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        if req.path() == "/oauth2/create-client" && *req.method() == HttpMethod::Post {
            let body: alibi_core::utils::json::JsValue = req.body_as_json()?;
            let input = alibi_core::utils::json::from_value(clients::validate(Some(&body))?)?;
            return Ok(Some(
                Box::pin(provider.create_client(input, req, ctx))
                    .await?
                    .to_response()?,
            ));
        }
        Ok(None)
    }
    fn prepare_init(&self, ctx: &mut alibi_core::AuthInitContext<S>) {
        if ctx
            .extensions
            .get::<extensions::RegisteredOAuthProvider>()
            .is_none()
        {
            ctx.extensions
                .insert(extensions::RegisteredOAuthProvider(self.clone()));
        }
    }

    async fn on_init(&self, ctx: &mut alibi_core::AuthInitContext<S>) -> AuthResult<()> {
        let registered = self.registered_provider(&ctx.extensions);
        let provider = registered.as_ref().map_or(self, |entry| &entry.0);
        provider.validate_extensions()?;
        for scope in provider
            .config
            .client_registration_allowed_scopes
            .iter()
            .flatten()
            .chain(
                provider
                    .config
                    .client_registration_default_scopes
                    .iter()
                    .flatten(),
            )
        {
            if !provider.config.scopes.contains(scope) {
                return Err(AuthError::config(format!(
                    "clientRegistrationAllowedScope {scope} not found in scopes"
                )));
            }
        }
        for scope in provider.config.advertised_scopes.iter().flatten() {
            if !provider.config.scopes.contains(scope) {
                return Err(AuthError::config(format!(
                    "advertisedMetadata.scopes_supported {scope} not found in scopes"
                )));
            }
        }
        if provider.config.require_openid && !provider.supports_openid() {
            return Err(AuthError::config("requireOpenId requires openid in scopes"));
        }
        let configured_resources = provider
            .config
            .resources
            .iter()
            .filter_map(|resource| {
                resource
                    .as_str()
                    .or_else(|| resource.get("identifier").and_then(Value::as_str))
            })
            .collect::<std::collections::HashSet<_>>();
        for (option, identifiers) in [
            (
                "clientRegistrationDefaultResources",
                &provider.config.client_registration_default_resources,
            ),
            (
                "clientRegistrationAllowedResources",
                &provider.config.client_registration_allowed_resources,
            ),
        ] {
            for identifier in identifiers.iter().flatten() {
                if !configured_resources.contains(identifier.as_str()) {
                    return Err(AuthError::config(format!(
                        "{option} resource {identifier} not found in resources"
                    )));
                }
            }
        }
        provider.validate_advertised_auth_methods_shape()?;
        if provider
            .config
            .pairwise_secret
            .as_ref()
            .is_some_and(|secret| !secret.is_empty() && secret.encode_utf16().count() < 32)
        {
            return Err(AuthError::config(
                "pairwiseSecret must be at least 32 characters long for adequate HMAC-SHA256 security",
            ));
        }
        if provider
            .config
            .grant_types
            .iter()
            .any(|grant| grant == "refresh_token")
            && !provider
                .config
                .grant_types
                .iter()
                .any(|grant| grant == "authorization_code")
        {
            return Err(AuthError::config(
                "refresh_token grant requires authorization_code grant",
            ));
        }
        if provider.config.disable_jwt_plugin && provider.config.client_secret_hasher.is_some() {
            return Err(AuthError::config(
                "unable to store hashed secrets because id tokens will be signed with secret",
            ));
        }
        if !provider.config.disable_jwt_plugin && provider.config.client_secret_cipher.is_some() {
            return Err(AuthError::config(
                "encryption method not recommended, please use 'hashed' or the 'hash' function",
            ));
        }
        provider.validate_client_discoveries()?;
        if ctx.config.session.secondary_storage.is_some() && !ctx.config.session.store_in_database {
            return Err(AuthError::config(
                "OAuth Provider requires `session.storeSessionInDatabase: true` when using secondaryStorage",
            ));
        }
        if provider.config.allow_client_key_rotation {
            let gap = if ctx.database.schema_adapter_id() == "memory" {
                Some("the memory adapter")
            } else if ctx.config.advanced.database.serial_ids() {
                Some("`advanced.database.generateId: \"serial\"`")
            } else {
                None
            };
            if let Some(gap) = gap {
                return Err(AuthError::config(format!(
                    "`allowClientKeyRotation` requires single-use client assertions, which {gap} does not enforce"
                )));
            }
        }
        // A failed startup seed must not reject initialization; the first
        // resource lookup retries it.
        let seed_state = resource_seed::SeedState::default();
        if let Err(error) = provider
            .seed_resources(ctx.database.as_ref(), Some(&seed_state))
            .await
        {
            resource_seed::log_startup_seed_failure(&error);
        }
        if !provider.config.disable_jwt_plugin {
            if !ctx.has_plugin("jwt") {
                return Err(AuthError::config("jwt_config"));
            }
            if let Some(jwt) = ctx.extensions.get::<super::jwt::JwtDiscoveryOptions>() {
                ValidateOAuthJwtIssuer::check(&ctx.config, jwt.issuer.as_deref())?;
            }
            ctx.extensions.insert(ValidateOAuthJwtIssuer);
        }
        ctx.extensions.insert(seed_state);
        ctx.extensions.insert(discovery::TrustedClients {
            ids: provider.config.cached_trusted_clients.clone(),
            cache: provider.trusted_clients.clone(),
        });
        if provider
            .config
            .client_discoveries
            .iter()
            .any(|discovery| discovery.id() == "cimd")
        {
            ctx.extensions.insert(provider.clone());
        }
        ctx.extensions.insert(discovery::ClientDiscoveries(
            provider.config.client_discoveries.clone(),
        ));
        ctx.register_session_deletion_hook(std::sync::Arc::new(
            session_retirement::TokenRetirementHook(provider.clone()),
        ));
        Ok(())
    }
}

//! Server-side OAuth and native redirect support for the Better Auth Expo client.
use alibi_core::endpoint::{
    EndpointCall, EndpointDefinition, EndpointHook, EndpointInput, EndpointResponse, ServerEndpoint,
};
use alibi_core::utils::{
    cookie_utils::{create_cookie, related_cookie_name, sign_cookie_value},
    json::JsValue,
};
use alibi_core::{
    AuthContext, AuthError, AuthInitContext, AuthPlugin, AuthRequest, AuthResponse, AuthResult,
    AuthRoute, AuthSchema, CreateVerification, HttpMethod, HttpRequestAction,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::{collections::HashSet, sync::OnceLock};
use url::{Origin, Url};

const PATH: &str = "/expo-authorization-proxy";
const OPERATION: &str = "expoAuthorizationProxy";

#[derive(Clone, Copy, Debug, Default)]
pub struct ExpoPlugin {
    /// Preserve the incoming Origin even if the Expo client supplies expo-origin.
    pub disable_origin_override: bool,
}

#[derive(Default)]
struct ProviderOrigins(OnceLock<HashSet<Origin>>);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxyQuery {
    #[serde(rename = "authorizationURL")]
    authorization_url: String,
    oauth_state: Option<String>,
}

fn validate_query(query: Option<&JsValue>) -> AuthResult<JsValue> {
    use crate::authentication_helpers::JsonField;
    crate::endpoint::validate_fields(
        query,
        "query",
        &[
            JsonField::string("authorizationURL", true),
            JsonField::string("oauthState", false),
        ],
    )
}

impl ExpoPlugin {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            disable_origin_override: false,
        }
    }

    /// Call the Expo browser-authorization endpoint through the trusted server API.
    #[must_use]
    pub const fn authorization_proxy_endpoint() -> ServerEndpoint<JsValue> {
        ServerEndpoint::new("expo", OPERATION)
    }
}

fn issued_origin_identifier(state: &str) -> String {
    format!("expo-authorization-origin:{state}")
}

fn provider_origins<S: AuthSchema>(ctx: &AuthContext<S>) -> HashSet<Origin> {
    let Some(oauth) = ctx.extensions.get::<crate::oauth::OAuthConfig>() else {
        return HashSet::new();
    };
    let base = format!(
        "{}{}",
        ctx.config.base_url.trim_end_matches('/'),
        ctx.config.base_path.trim_end_matches('/')
    );
    oauth
        .providers
        .iter()
        .filter(|(id, _)| !oauth.generic_provider_ids.contains(*id))
        .filter_map(|(id, provider)| {
            let callback = format!("{base}/callback/{id}");
            let url = crate::oauth::handlers::build_authorization_url(
                provider,
                &callback,
                None,
                "state",
                "code-challenge",
                None,
                None,
                None,
            )
            .ok()?;
            Some(Url::parse(&url).ok()?.origin())
        })
        .collect()
}

async fn accepts_origin<S: AuthSchema>(
    ctx: &AuthContext<S>,
    url: &Url,
    state: &str,
) -> AuthResult<bool> {
    let origin = url.origin();
    if let Some(cache) = ctx.extensions.get::<ProviderOrigins>()
        && cache
            .0
            .get_or_init(|| provider_origins(ctx))
            .contains(&origin)
    {
        return Ok(true);
    }
    let issued = ctx
        .verifications()
        .find(&issued_origin_identifier(state))
        .await?;
    let Some(issued) = issued else {
        return Ok(false);
    };
    Ok(issued.expires_at()? >= Utc::now() && issued.value()? == origin.ascii_serialization())
}

async fn proxy<S: AuthSchema>(
    query: ProxyQuery,
    ctx: &AuthContext<S>,
) -> AuthResult<EndpointResponse> {
    let invalid = || AuthError::bad_request("Invalid authorizationURL");
    let url = Url::parse(&query.authorization_url).map_err(|_| invalid())?;
    if url.fragment().is_some()
        || url.scheme() != "https"
        || Url::parse(&ctx.config.base_url).is_ok_and(|base| base.origin() == url.origin())
    {
        return Err(invalid());
    }
    let state = url
        .query_pairs()
        .find_map(|(name, value)| (name == "state").then_some(value))
        .filter(|value| !value.is_empty())
        .ok_or_else(invalid)?;
    if !accepts_origin(ctx, &url, &state).await? {
        return Err(invalid());
    }
    let response = EndpointResponse::redirect(query.authorization_url);
    let config = &ctx.config;
    let cookie = if let Some(value) = query.oauth_state.filter(|value| !value.is_empty()) {
        create_cookie(
            &related_cookie_name(config, "oauth_state"),
            &value,
            600,
            config,
        )?
    } else {
        let issued = ctx
            .verifications()
            .find(&crate::oauth::state::state_verification_identifier(&state))
            .await?;
        let Some(issued) = issued else {
            return Ok(response);
        };
        if issued.expires_at()? < Utc::now() {
            return Ok(response);
        }
        let signed = sign_cookie_value(&state, config.current_secret());
        create_cookie(&related_cookie_name(config, "state"), &signed, 300, config)?
    };
    Ok(response.with_header("set-cookie", cookie))
}

#[async_trait::async_trait]
impl<S: AuthSchema> AuthPlugin<S> for ExpoPlugin {
    route_openapi_metadata!(S);

    fn name(&self) -> &'static str {
        "expo"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        vec![AuthRoute::get(PATH, OPERATION)]
    }

    fn trusted_origins(&self) -> Vec<&'static str> {
        if std::env::var("NODE_ENV").is_ok_and(|value| value == "development") {
            vec!["exp://"]
        } else {
            Vec::new()
        }
    }

    fn server_endpoints(&self) -> Vec<EndpointDefinition> {
        vec![crate::endpoint::definition(
            OPERATION,
            OPERATION,
            Some(PATH),
            HttpMethod::Get,
        )]
    }

    async fn on_init(&self, ctx: &mut AuthInitContext<S>) -> AuthResult<()> {
        ctx.extensions.insert(ProviderOrigins::default());
        Ok(())
    }

    fn instruments_http_request(&self) -> bool {
        true
    }

    async fn on_http_request_action(
        &self,
        request: &AuthRequest,
        _ctx: &AuthContext<S>,
    ) -> AuthResult<Option<HttpRequestAction>> {
        if self.disable_origin_override
            || request
                .header("origin")
                .is_some_and(|value| !value.is_empty())
        {
            return Ok(None);
        }
        let Some(origin) = request
            .header("expo-origin")
            .filter(|value| !value.is_empty())
        else {
            return Ok(None);
        };
        let mut request = request.clone();
        request
            .headers
            .retain(|name, _| !name.eq_ignore_ascii_case("origin"));
        _ = request.headers.insert("origin".into(), origin.clone());
        Ok(Some(HttpRequestAction::ReplaceRequest(Box::new(request))))
    }

    fn validate_endpoint(
        &self,
        call: &EndpointCall,
        _ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointInput> {
        Ok(EndpointInput {
            body: call.body().cloned(),
            query: Some(validate_query(call.query())?),
        })
    }

    async fn on_endpoint(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        proxy(call.query_as()?, ctx).await
    }

    async fn on_request(
        &self,
        request: &AuthRequest,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        if request.path() != PATH || *request.method() != HttpMethod::Get {
            return Ok(None);
        }
        let query = validate_query(Some(&request.query_as_js_value()))?;
        let query = alibi_core::utils::json::from_value(query)?;
        let response = proxy(query, ctx).await?.to_response()?;
        Ok(Some(response))
    }

    fn endpoint_hooks(&self) -> Vec<&dyn EndpointHook<S>> {
        vec![self]
    }

    fn http_endpoint_hooks(&self) -> Vec<&dyn EndpointHook<S>> {
        self.endpoint_hooks()
    }
}

#[async_trait::async_trait]
impl<S: AuthSchema> EndpointHook<S> for ExpoPlugin {
    fn matches_before(&self, _call: &EndpointCall, _ctx: &AuthContext<S>) -> AuthResult<bool> {
        Ok(false)
    }

    fn matches_after(
        &self,
        call: &EndpointCall,
        _ctx: &AuthContext<S>,
        _response: &EndpointResponse,
    ) -> AuthResult<bool> {
        Ok(call
            .path()
            .is_some_and(|path| path == "/sign-in/sso" || transfers_cookie(path)))
    }

    async fn after(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
        response: EndpointResponse,
    ) -> AuthResult<EndpointResponse> {
        if call.path() == Some("/sign-in/sso") {
            note_sso_origin(ctx, &response).await?;
            return Ok(response);
        }
        let Some(location) = response.headers().get("location") else {
            return Ok(response);
        };
        if location.contains("/oauth-proxy-callback") || !ctx.config.is_origin_trusted(location) {
            return Ok(response);
        }
        let Ok(mut url) = Url::parse(location) else {
            return Ok(response);
        };
        if matches!(url.scheme(), "http" | "https") {
            return Ok(response);
        }
        let cookies = response
            .headers()
            .get_all("set-cookie")
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        if cookies.is_empty() {
            return Ok(response);
        }
        let mut existing = url
            .query_pairs()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect::<Vec<_>>();
        let mut replaced = false;
        existing.retain_mut(|(name, value)| {
            if name != "cookie" {
                return true;
            }
            if replaced {
                return false;
            }
            value.clone_from(&cookies);
            replaced = true;
            true
        });
        if !replaced {
            existing.push(("cookie".into(), cookies));
        }
        _ = url.query_pairs_mut().clear().extend_pairs(existing);
        Ok(response.with_header("location", url.to_string()))
    }
}

fn transfers_cookie(path: &str) -> bool {
    ["/callback", "/magic-link/verify", "/verify-email"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

async fn note_sso_origin<S: AuthSchema>(
    ctx: &AuthContext<S>,
    response: &EndpointResponse,
) -> AuthResult<()> {
    let Ok(issued) = response.result() else {
        return Ok(());
    };
    let Some(location) = issued.get("url").and_then(JsValue::as_str) else {
        return Ok(());
    };
    let Ok(url) = Url::parse(location) else {
        return Ok(());
    };
    if !matches!(issued.get("redirect"), Some(JsValue::Bool(true)))
        || url.scheme() != "https"
        || !ctx.config.is_origin_trusted(url.as_str())
    {
        return Ok(());
    }
    if let Some(state) = url
        .query_pairs()
        .find_map(|(name, value)| (name == "state").then_some(value))
        .filter(|state| !state.is_empty())
    {
        _ = ctx
            .verifications()
            .create(CreateVerification {
                identifier: issued_origin_identifier(&state),
                value: url.origin().ascii_serialization(),
                expires_at: Utc::now() + Duration::minutes(10),
            })
            .await?;
    }
    Ok(())
}

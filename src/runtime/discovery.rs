use super::Alibi;
use alibi_core::endpoint::{EndpointError, EndpointOptions, ServerEndpoint};
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthRequest, AuthResponse, AuthSchema, Headers};
use alibi_plugins::oauth_provider::{OAuthProviderPlugin, metadata_response};
use serde_json::Value;

impl<S: AuthSchema> Alibi<S> {
    /// Serve authorization-server discovery from an application-owned route.
    /// The request determines the authority when the base URL is dynamic.
    ///
    /// # Errors
    /// Returns the logical endpoint failure or an error serializing its document.
    pub async fn oauth_provider_auth_server_metadata(
        &self,
        request: AuthRequest,
        headers: Headers,
    ) -> Result<AuthResponse, EndpointError> {
        self.oauth_discovery_response(
            OAuthProviderPlugin::get_oauth_server_config_endpoint(),
            request,
            headers,
        )
        .await
    }

    /// Serve OpenID Provider discovery from an application-owned route.
    /// The request determines the authority when the base URL is dynamic.
    ///
    /// # Errors
    /// Returns the logical endpoint failure, including when `openid` is disabled,
    /// or an error serializing its document.
    pub async fn oauth_provider_open_id_config_metadata(
        &self,
        request: AuthRequest,
        headers: Headers,
    ) -> Result<AuthResponse, EndpointError> {
        self.oauth_discovery_response(
            OAuthProviderPlugin::get_open_id_config_endpoint(),
            request,
            headers,
        )
        .await
    }

    async fn oauth_discovery_response(
        &self,
        endpoint: ServerEndpoint<Value>,
        request: AuthRequest,
        headers: Headers,
    ) -> Result<AuthResponse, EndpointError> {
        let output = self
            .dispatch_endpoint(
                endpoint,
                EndpointOptions {
                    request: Some(request),
                    ..Default::default()
                },
            )
            .await?;
        if output.http_response().is_some() {
            return Ok(metadata_response(
                &JsValue::Object(Default::default()),
                headers,
            )?);
        }
        Ok(metadata_response(output.value(), headers)?)
    }
}

use alibi::plugins::jwt::{JwtPlugin, JwtPluginConfig};
use alibi::plugins::oauth_provider::{OAuthProviderExtension, extend_oauth_provider};
use alibi::plugins::{OAuthProviderConfig, OAuthProviderPlugin};
use alibi::seaorm::DatabaseConnection;
use alibi::{
    AuthBuilder, AuthConfig, AuthContext, AuthInitContext, AuthPlugin, AuthRequest, AuthResponse,
    AuthResult, AuthRoute, AuthSchema, Headers, HttpMethod,
};
use axum::{Json, Router, response::IntoResponse, routing::post};
use serde_json::{Value, json};
use std::sync::Arc;

pub(super) async fn router(
    config: &AuthConfig,
    database: DatabaseConnection,
) -> AuthResult<Router> {
    use alibi::config::{BaseUrlProtocol, DynamicBaseUrl};
    let dynamic_config = config.clone().dynamic_base_url(DynamicBaseUrl {
        allowed_hosts: ["tenant.example.com", "tenant-2.example.com"]
            .map(str::to_owned)
            .into(),
        protocol: Some(BaseUrlProtocol::Https),
        fallback: Some("https://fallback.example.com".to_owned()),
    });
    let auth = Arc::new(
        AuthBuilder::<crate::TestSchema>::new(dynamic_config.clone())
            .store(crate::backend::store(dynamic_config, database.clone()))
            .plugin(OAuthProviderPlugin::new())
            .plugin(JwtPlugin::new())
            .build()
            .await?,
    );
    let config = config.clone();
    Ok(Router::new().route(
        "/__test/server-api/oauth-provider-discovery",
        post(move |Json(input): Json<Value>| {
            let auth = auth.clone();
            let mut config = config.clone();
            let database = database.clone();
            async move {
                if let Some(startup) = input.get("startup") {
                    if let Some(url) = startup["baseURL"].as_str() {
                        config = config.base_url(url);
                    } else if let Some(url) = startup.get("baseURL") {
                        config = config.dynamic_base_url(DynamicBaseUrl {
                            allowed_hosts: serde_json::from_value(url["allowedHosts"].clone())
                                .unwrap(),
                            protocol: url["protocol"].as_str().map(|value| {
                                if value == "http" {
                                    BaseUrlProtocol::Http
                                } else {
                                    BaseUrlProtocol::Https
                                }
                            }),
                            fallback: url["fallback"].as_str().map(str::to_owned),
                        });
                    }
                    if startup["storage"] == "serial" {
                        config.advanced.database.generate_id =
                            Some(alibi::config::DatabaseIdStrategy::Serial);
                    }
                    if startup["secondaryStorage"] == true {
                        config.session.secondary_storage =
                            Some(Arc::new(alibi::store::MemoryCacheAdapter::new()));
                        config.session.store_in_database =
                            startup["session"]["storeSessionInDatabase"] == true;
                    }
                    let plugins = startup["plugins"].as_array().unwrap();
                    let probe = startup["probe"].as_str();
                    let result = if startup["storage"] == "memory" {
                        observe_startup(
                            with_plugins(AuthBuilder::in_memory(config), plugins),
                            probe,
                        )
                        .await
                    } else {
                        let builder = AuthBuilder::<crate::TestSchema>::new(config.clone())
                            .store(crate::backend::store(config, database));
                        observe_startup(with_plugins(builder, plugins), probe).await
                    };
                    return Json(result).into_response();
                }
                let url = url::Url::parse(input["url"].as_str().unwrap()).unwrap();
                let request = AuthRequest::new(
                    HttpMethod::from_name(input["method"].as_str().unwrap_or("GET")),
                    url.path(),
                )
                .with_url(url);
                let mut headers = Headers::new();
                if let Some(fields) = input["headers"].as_array() {
                    for field in fields {
                        headers.append(field[0].as_str().unwrap(), field[1].as_str().unwrap());
                    }
                }
                let result = if input["kind"] == "oauth" {
                    auth.oauth_provider_auth_server_metadata(request, headers)
                        .await
                } else {
                    auth.oauth_provider_open_id_config_metadata(request, headers)
                        .await
                };
                result
                    .unwrap_or_else(|error| error.error.to_auth_response())
                    .into_response()
            }
        }),
    ))
}

async fn observe_startup<S: alibi::AuthSchema>(
    builder: AuthBuilder<S>,
    probe: Option<&str>,
) -> Value {
    let auth = match builder.build().await {
        Ok(auth) => auth,
        Err(error) => {
            let message = match error {
                alibi::AuthError::Config(message) => message,
                error => error.to_string(),
            };
            return if probe.is_some() {
                json!({"ready":false, "phase":"startup", "error":message})
            } else {
                json!({"ready":false, "error":message})
            };
        }
    };
    let Some(probe) = probe else {
        return json!({"ready":true});
    };
    let endpoint = match probe {
        "oauth" => OAuthProviderPlugin::get_oauth_server_config_endpoint(),
        "openid" => OAuthProviderPlugin::get_open_id_config_endpoint(),
        "register" => alibi::endpoint::ServerEndpoint::new("oauth-provider", "registerOAuthClient")
            .with_body(&json!({"redirect_uris":["https://example.com/callback"]}))
            .unwrap(),
        _ => unreachable!("unknown discovery probe"),
    };
    match auth
        .dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions::default())
        .await
    {
        Ok(output) => json!({"ready":true,"document":output.decode().unwrap()}),
        Err(error) => match error.error {
            alibi::AuthError::Config(message) => {
                json!({"ready":false,"phase":"metadata","error":message})
            }
            alibi::AuthError::Api { status, .. } => {
                json!({"ready":false,"phase":"metadata","status":status})
            }
            error => json!({"ready":false,"phase":"metadata","error":error.to_string()}),
        },
    }
}

fn with_plugins<S: alibi::AuthSchema>(
    builder: AuthBuilder<S>,
    plugins: &[Value],
) -> AuthBuilder<S> {
    plugins.iter().fold(builder, |builder, plugin| {
        let options = &plugin["options"];
        if plugin["kind"] == "jwt" {
            let mut config = JwtPluginConfig::default();
            config.claims.issuer = options["jwt"]["issuer"].as_str().map(str::to_owned);
            config.remote_url = options["jwks"]["remoteUrl"].as_str().map(str::to_owned);
            if let Some(algorithm) = options["jwks"]["keyPairConfig"]["alg"].as_str() {
                config.key_pair.algorithm = algorithm.parse().unwrap();
            }
            builder.plugin(JwtPlugin::with_config(config))
        } else if plugin["kind"] == "companion" {
            let extensions = plugin["extensions"].as_array().unwrap().iter().map(|contribution| {
                let mut extension = (*super::extension_authentication::extension(
                    contribution["method"].as_str().unwrap(),
                    serde_json::from_value(contribution["assertionTypes"].clone()).unwrap(),
                )).clone();
                if contribution["discovery"] == true {
                    extension.client_discoveries.push(Arc::new(CompanionDiscovery));
                }
                (Arc::new(extension), contribution["repeated"] == true)
            }).collect();
            builder.plugin(MetadataCompanion(extensions))
        } else {
            let strings = |value: &Value| value.as_array().map(|list| list.iter().map(|value| value.as_str().unwrap().to_owned()).collect());
            let mut config = OAuthProviderConfig {
                disable_jwt_plugin: options["disableJwtPlugin"] == true,
                allow_client_key_rotation: options["allowClientKeyRotation"] == true,
                allow_dynamic_client_registration: options["allowDynamicClientRegistration"] == true,
                allow_unauthenticated_client_registration: options["allowUnauthenticatedClientRegistration"] == true,
                pairwise_secret: options["pairwiseSecret"].as_str().map(str::to_owned),
                require_openid: options["requireOpenId"] == true,
                advertised_scopes: strings(&options["advertisedMetadata"]["scopes_supported"]),
                advertised_claims: strings(&options["advertisedMetadata"]["claims_supported"]),
                advertised_token_endpoint_auth_methods: strings(&options["advertisedMetadata"]["token_endpoint_auth_methods_supported"]),
                ..Default::default()
            };
            if let Some(scopes) = strings(&options["scopes"]) {
                config.scopes = scopes;
            }
            for extension in options["extensions"].as_array().into_iter().flatten() {
                if extension.get("clientDiscovery").is_some() {
                    config.client_discoveries.push(Arc::new(super::MetadataDiscovery { id: "metadata-fixture", empty: true }));
                }
                if let Some(methods) = extension["clientAuthentication"].as_object() {
                    for (method, strategy) in methods {
                        config.extensions.push(super::extension_authentication::extension(method, strings(&strategy["assertionTypes"])));
                    }
                }
            }
            builder.plugin(OAuthProviderPlugin::with_config(config))
        }
    })
}

struct MetadataCompanion(Vec<(Arc<OAuthProviderExtension>, bool)>);

#[async_trait::async_trait]
impl<S: AuthSchema> AuthPlugin<S> for MetadataCompanion {
    fn name(&self) -> &'static str {
        "metadata-companion"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        Vec::new()
    }

    async fn on_request(
        &self,
        _: &AuthRequest,
        _: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        Ok(None)
    }

    async fn on_init(&self, context: &mut AuthInitContext<S>) -> AuthResult<()> {
        for (extension, repeated) in &self.0 {
            extend_oauth_provider(context, extension.clone())?;
            if *repeated {
                extend_oauth_provider(context, extension.clone())?;
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct CompanionDiscovery;

#[async_trait::async_trait]
impl alibi::plugins::OAuthClientDiscovery for CompanionDiscovery {
    fn id(&self) -> &str {
        "metadata-fixture"
    }
    fn matches(&self, _: &str) -> bool {
        false
    }
    fn discovery_metadata(&self) -> serde_json::Map<String, Value> {
        [("companion_discovery".into(), json!(true))]
            .into_iter()
            .collect()
    }
    async fn resolve(
        &self,
        _: &alibi::CallbackContext,
        _: &str,
        _: Option<alibi::store::OAuthClient>,
    ) -> AuthResult<Option<alibi::store::OAuthClient>> {
        Ok(None)
    }
}

use alibi::config::{BaseUrlProtocol, DynamicBaseUrl};
use alibi::plugins::jwt::{JwtPlugin, JwtPluginConfig};
use alibi::plugins::oauth_provider::{
    OAuthProviderConfig, OAuthProviderPlugin, protected_resource_metadata,
};
use alibi::{AuthBuilder, AuthConfig, AuthError, AuthResult};
use axum::{Json, Router, routing::post};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

pub(super) async fn router(config: &AuthConfig) -> AuthResult<Router> {
    let mut instances = HashMap::new();
    for mode in [
        "default",
        "base",
        "configured",
        "dynamic",
        "disabled",
        "empty-algorithms",
    ] {
        let plugin = OAuthProviderPlugin::with_config(OAuthProviderConfig {
            disable_jwt_plugin: mode == "disabled",
            scopes: ["openid", "profile", "email", "offline_access", "read:posts"]
                .map(str::to_owned)
                .into(),
            dpop_signing_algorithms: match mode {
                "configured" => Some(vec!["ES256".into()]),
                "empty-algorithms" => Some(Vec::new()),
                _ => None,
            },
            ..Default::default()
        });
        let config = if mode == "dynamic" {
            config.clone().dynamic_base_url(DynamicBaseUrl {
                allowed_hosts: vec!["tenant.example.com".into()],
                protocol: Some(BaseUrlProtocol::Https),
                fallback: None,
            })
        } else {
            config.clone()
        };
        let mut builder = AuthBuilder::in_memory(config.clone()).plugin(plugin.clone());
        if mode != "disabled" {
            let mut jwt = JwtPluginConfig::default();
            jwt.claims.issuer = match mode {
                "default" => Some(config.base_url.clone()),
                "configured" => Some("https://issuer.example.com/tenant/?keep=true".into()),
                _ => None,
            };
            builder = builder.plugin(JwtPlugin::with_config(jwt));
        }
        _ = instances.insert(mode, (plugin, builder.build().await?));
    }
    let instances = Arc::new(instances);
    Ok(Router::new().route(
        "/__test/oauth-provider/resource-metadata",
        post(move |Json(input): Json<Value>| {
            let instances = instances.clone();
            async move {
                let overrides = input["overrides"].as_object().cloned().unwrap_or_default();
                let external_scopes: Option<Vec<String>> =
                    serde_json::from_value(input["externalScopes"].clone()).unwrap();
                let result = if input["mode"] == "standalone" {
                    protected_resource_metadata(overrides, external_scopes.as_deref())
                } else {
                    let (provider, auth) = &instances[input["mode"].as_str().unwrap()];
                    provider.protected_resource_metadata(
                        auth.context(),
                        overrides,
                        external_scopes.as_deref(),
                    )
                };
                Json(match result {
                    Ok(document) => json!({"document":document}),
                    Err(AuthError::Config(error)) => {
                        json!({"error":error,"configuration":error != "missing required resource"})
                    }
                    Err(error) => json!({"error":error.to_string(),"configuration":false}),
                })
            }
        }),
    ))
}

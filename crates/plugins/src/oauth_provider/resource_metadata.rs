use super::{OAuthProviderPlugin, endpoint_url};
use alibi_core::{AuthContext, AuthError, AuthResult, AuthSchema};
use serde_json::{Map, Value, json};

struct MetadataDefaults<'a> {
    base_url: Option<&'a str>,
    authorization_server: AuthResult<Option<&'a str>>,
    scopes: Option<&'a [String]>,
    signing_algorithms: Option<&'a [String]>,
}

/// Construct protected-resource discovery metadata for an independent resource server.
/// The application supplies the resource and may provide its authorization servers,
/// scopes, and any other RFC 9728 metadata fields.
///
/// # Errors
/// Returns a configuration error for a missing resource or an invalid scope.
pub fn protected_resource_metadata(
    overrides: Map<String, Value>,
    external_scopes: Option<&[String]>,
) -> AuthResult<Value> {
    build_metadata(
        overrides,
        external_scopes,
        MetadataDefaults {
            base_url: None,
            authorization_server: Ok(None),
            scopes: None,
            signing_algorithms: None,
        },
    )
}

impl OAuthProviderPlugin {
    /// Construct protected-resource metadata using the installed provider's policy.
    /// The resolved base URL supplies the default resource, and the JWT issuer
    /// override supplies the default authorization server when configured.
    ///
    /// # Errors
    /// Returns a configuration error for a missing resource, unavailable JWT policy,
    /// or scopes incompatible with the resource's authorization servers.
    pub fn protected_resource_metadata<S: AuthSchema>(
        &self,
        ctx: &AuthContext<S>,
        overrides: Map<String, Value>,
        external_scopes: Option<&[String]>,
    ) -> AuthResult<Value> {
        let base = (!ctx.config.base_url.is_empty()).then(|| endpoint_url(ctx, ""));
        let jwt = ctx.extensions.get::<crate::jwt::JwtDiscoveryOptions>();
        let authorization_server = if self.config.disable_jwt_plugin {
            Ok(base.as_deref())
        } else {
            jwt.as_ref()
                .map(|jwt| jwt.issuer.as_deref().or(base.as_deref()))
                .ok_or_else(|| AuthError::config("jwt_config"))
        };
        build_metadata(
            overrides,
            external_scopes,
            MetadataDefaults {
                base_url: base.as_deref(),
                authorization_server,
                scopes: Some(&self.config.scopes),
                signing_algorithms: self.config.dpop_signing_algorithms.as_deref(),
            },
        )
    }
}

fn build_metadata(
    overrides: Map<String, Value>,
    external_scopes: Option<&[String]>,
    defaults: MetadataDefaults<'_>,
) -> AuthResult<Value> {
    let resource = overrides
        .get("resource")
        .and_then(Value::as_str)
        .or(defaults.base_url)
        .filter(|resource| !resource.is_empty())
        .ok_or_else(|| AuthError::config("missing required resource"))?;
    if defaults.scopes.is_some()
        && external_scopes.is_some()
        && overrides
            .get("authorization_servers")
            .and_then(Value::as_array)
            .is_none_or(|servers| servers.len() <= 1)
    {
        return Err(AuthError::config(
            "external scopes should not be provided with one authorization server",
        ));
    }
    if let Some(scopes) = overrides
        .get("scopes_supported")
        .filter(|scopes| !scopes.is_null())
    {
        let scopes = scopes
            .as_array()
            .ok_or_else(|| AuthError::config("scopes_supported must be an array"))?;
        for scope in scopes {
            let scope = scope
                .as_str()
                .ok_or_else(|| AuthError::config("scopes_supported must contain strings"))?;
            if scope == "openid" {
                return Err(AuthError::config(
                    "Only the Auth Server should utilize the openid scope",
                ));
            }
            if !defaults
                .scopes
                .unwrap_or_default()
                .iter()
                .chain(external_scopes.unwrap_or_default())
                .any(|supported| supported == scope)
            {
                return Err(AuthError::config(format!(
                    "Unsupported scope {scope}. If external, please add to \"externalScopes\""
                )));
            }
        }
    }

    let mut metadata = Map::new();
    _ = metadata.insert("resource".into(), json!(resource));
    if let Some(issuer) = defaults
        .authorization_server?
        .filter(|issuer| !issuer.is_empty())
    {
        _ = metadata.insert("authorization_servers".into(), json!([issuer]));
    }
    _ = metadata.insert(
        "dpop_signing_alg_values_supported".into(),
        defaults.signing_algorithms.map_or_else(
            || json!(crate::oauth2::DPOP_SIGNING_ALGORITHMS),
            |algorithms| json!(algorithms),
        ),
    );
    metadata.extend(overrides);
    Ok(Value::Object(metadata))
}

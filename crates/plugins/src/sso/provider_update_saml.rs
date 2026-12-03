//! Manual SAML configuration merge and effective authentication authority.
use super::{AuthError, AuthResult, SsoProvider, Value, api, json};
/// A merged SAML configuration and the boundaries its update crosses.
pub(super) struct PreparedSamlUpdate {
    pub(super) config: String,
    pub(super) identity_changed: bool,
    /// Signing certificates change who can sign assertions, not which
    /// identity-provider identities linked accounts belong to.
    pub(super) trust_anchors_changed: bool,
}
pub(super) fn prepare(
    existing: &SsoProvider,
    updates: &Value,
    issuer: Option<&str>,
    max_metadata_size: usize,
) -> AuthResult<PreparedSamlUpdate> {
    let current: Value = existing
        .saml_config
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .filter(|value: &Value| value.is_object())
        .ok_or_else(|| {
            api(
                400,
                "Cannot update SAML config for a provider that doesn't have SAML configured",
            )
        })?;
    let issuer = issuer
        .or_else(|| {
            current
                .get("issuer")
                .and_then(Value::as_str)
                .filter(|issuer| !issuer.is_empty())
        })
        .unwrap_or(&existing.issuer);
    let mut merged = current
        .as_object()
        .cloned()
        .ok_or_else(|| api(400, "Invalid SAML configuration"))?;
    for (name, value) in updates
        .as_object()
        .ok_or_else(|| api(400, "Invalid SAML configuration"))?
    {
        if name == "idpInitiatedCallbackUrl" && value.is_null() {
            _ = merged.remove(name);
        } else if matches!(name.as_str(), "idpMetadata" | "spMetadata") {
            let mut metadata = current
                .get(name)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if let Some(fields) = value.as_object() {
                metadata.extend(
                    fields
                        .iter()
                        .map(|(name, value)| (name.clone(), value.clone())),
                );
            }
            _ = merged.insert(name.clone(), Value::Object(metadata));
        } else {
            _ = merged.insert(name.clone(), value.clone());
        }
    }
    _ = merged.insert("issuer".into(), json!(issuer));
    let updated = Value::Object(merged);
    let raw = super::registration_saml::prepare(&updated, issuer, max_metadata_size)?;
    if updated
        .get("idpMetadata")
        .and_then(|idp| idp.get("metadata"))
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
        && updated
            .get("idpMetadata")
            .and_then(|metadata| metadata.get("entityID"))
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(api(
            400,
            "SAML manual IdP configuration requires idpMetadata.entityID; issuer identifies the service provider and cannot identify the IdP",
        ));
    }
    let (current_identity, current_anchors) = boundary(&current)?;
    let (updated_identity, updated_anchors) = boundary(&updated)?;
    Ok(PreparedSamlUpdate {
        config: raw,
        identity_changed: current_identity != updated_identity,
        trust_anchors_changed: current_anchors != updated_anchors,
    })
}
fn boundary(config: &Value) -> AuthResult<(Value, Vec<String>)> {
    let effective = super::idp_metadata_xml::effective(config)?;
    let config = &effective;
    let certs = config
        .get("idpMetadata")
        .and_then(|idp| idp.get("cert"))
        .filter(|cert| !cert.is_null())
        .or_else(|| config.get("cert"));
    let mut anchors = certs.map_or_else(
        || Ok(Vec::new()),
        |certs| {
            certs
                .as_array()
                .map_or_else(|| vec![certs], |certs| certs.iter().collect())
                .into_iter()
                .filter_map(Value::as_str)
                .map(certificate_body)
                .collect::<AuthResult<Vec<_>>>()
        },
    )?;
    anchors.sort();
    let sp = config.get("spMetadata");
    let metadata = super::sp_metadata_xml::from_config(config).ok().flatten();
    Ok((
        json!({"audience":config.get("audience"),
        "idpEntityId":config.get("idpMetadata").and_then(|idp|idp.get("entityID")),
        "idpRedirectService":super::idp_services::identity(config,"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"),
        "idpPostService":super::idp_services::identity(config,"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"),
        "spEntityId":metadata.as_ref().map(|sp|json!(sp.entity_id)).or_else(||sp.and_then(|sp|sp.get("entityID")).or_else(||config.get("issuer")).cloned()),
        "spNameIDFormat":metadata.as_ref().and_then(|sp|sp.name_id_formats.first().map(|name|json!(name))).or_else(||config.get("identifierFormat").cloned()),
        // Without SP metadata, the ACS is always the providerId-derived route.
        "spPostServices":metadata.as_ref().map_or_else(Vec::new, |sp|sp.post_services.clone()),
        "wantAssertionsSigned":metadata.as_ref().map_or_else(||config.get("wantAssertionsSigned")==Some(&json!(true)),|sp|sp.want_assertions_signed)}),
        anchors,
    ))
}

fn certificate_body(cert: &str) -> AuthResult<String> {
    let body: String = cert
        .replacen("-----BEGIN CERTIFICATE-----", "", 1)
        .replacen("-----END CERTIFICATE-----", "", 1)
        .chars()
        .filter(|character| !alibi_core::utils::javascript::is_whitespace(*character))
        .collect();
    let unpadded = body.trim_end_matches('=');
    if unpadded.is_empty()
        || body.len() - unpadded.len() > 2
        || !unpadded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    {
        return Err(AuthError::CallbackFailure(Box::new(AuthError::internal(
            "ERR_INVALID_CERTIFICATE",
        ))));
    }
    Ok(body)
}

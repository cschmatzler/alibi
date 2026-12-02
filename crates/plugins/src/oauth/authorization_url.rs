//! Compose OAuth authorization URLs without re-encoding unrelated endpoint query text.

use alibi_core::{AuthError, AuthResult};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};
use url::Url;

pub const RESERVED_AUTHORIZATION_PARAMS: [&str; 8] = [
    "state",
    "client_id",
    "redirect_uri",
    "response_type",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "scope",
];

/// Inputs to the core OAuth authorization URL composer.
#[derive(Default)]
pub struct AuthorizationUrl<'a> {
    pub client_id: &'a str,
    pub authorization_endpoint: &'a str,
    pub authorization_endpoint_override: Option<&'a str>,
    pub state: &'a str,
    pub redirect_uri: &'a str,
    pub redirect_uri_override: Option<&'a str>,
    pub code_verifier: Option<&'a str>,
    pub scopes: &'a [&'a str],
    pub scope_joiner: Option<&'a str>,
    pub claims: Option<&'a [&'a str]>,
    pub duration: Option<&'a str>,
    pub prompt: Option<&'a str>,
    pub access_type: Option<&'a str>,
    pub response_type: Option<&'a str>,
    pub display: Option<&'a str>,
    pub login_hint: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub hosted_domain: Option<&'a str>,
    pub response_mode: Option<&'a str>,
    pub additional_params: &'a [(String, String)],
}

impl AuthorizationUrl<'_> {
    /// Compose the provider redirect using the pinned parameter order and replacement rules.
    ///
    /// # Errors
    /// Returns an error for an empty client ID or invalid authorization endpoint.
    pub fn build(&self) -> AuthResult<Url> {
        let nonempty = |value: &str| !value.is_empty();
        if self.client_id.is_empty() {
            return Err(AuthError::internal("OAuth provider requires clientId"));
        }
        let endpoint = self
            .authorization_endpoint_override
            .filter(|value| nonempty(value))
            .unwrap_or(self.authorization_endpoint);
        let mut url = Url::parse(endpoint).map_err(|_| AuthError::internal("Invalid URL"))?;
        let mut query = vec![
            (
                "response_type".into(),
                self.response_type
                    .filter(|value| nonempty(value))
                    .unwrap_or("code")
                    .into(),
            ),
            ("client_id".into(), self.client_id.into()),
            ("state".into(), self.state.into()),
        ];
        if !self.scopes.is_empty() {
            query.push((
                "scope".into(),
                self.scopes.join(
                    self.scope_joiner
                        .filter(|value| nonempty(value))
                        .unwrap_or(" "),
                ),
            ));
        }
        query.push((
            "redirect_uri".into(),
            self.redirect_uri_override
                .filter(|value| nonempty(value))
                .unwrap_or(self.redirect_uri)
                .into(),
        ));
        for (key, value) in [
            ("duration", self.duration),
            ("display", self.display),
            ("login_hint", self.login_hint),
            ("nonce", self.nonce),
            ("prompt", self.prompt),
            ("hd", self.hosted_domain),
            ("access_type", self.access_type),
            ("response_mode", self.response_mode),
        ] {
            if let Some(value) = value.filter(|value| nonempty(value)) {
                query.push((key.into(), value.into()));
            }
        }
        if let Some(verifier) = self.code_verifier.filter(|value| nonempty(value)) {
            query.push(("code_challenge_method".into(), "S256".into()));
            query.push((
                "code_challenge".into(),
                URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            ));
        }
        if let Some(claims) = self.claims {
            use alibi_core::utils::json::{JsObject, JsValue};
            let mut id_token = JsObject::new();
            for claim in ["email", "email_verified"]
                .into_iter()
                .chain(claims.iter().copied())
            {
                if claim != "__proto__" {
                    _ = id_token.insert(claim.into(), JsValue::Null);
                }
            }
            let mut claim_request = JsObject::new();
            _ = claim_request.insert("id_token".into(), JsValue::Object(id_token));
            query.push((
                "claims".into(),
                alibi_core::utils::json::to_string(&JsValue::Object(claim_request))?,
            ));
        }
        for (name, value) in self.additional_params {
            if !RESERVED_AUTHORIZATION_PARAMS.contains(&name.as_str()) {
                set_authorization_param(&mut query, name, value);
            }
        }
        with_query_params(&mut url, &query, false);
        Ok(url)
    }
}

// URLSearchParams.set replaces duplicate values at the first occurrence.
pub(crate) fn set_authorization_param(params: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some((_, previous)) = params.iter_mut().find(|(name, _)| name == key) {
        value.clone_into(previous);
    } else {
        params.push((key.to_owned(), value.to_owned()));
    }
}

/// Adds `params` to the endpoint's query and removes the pairs they replace.
/// The rest of the query keeps its original text, including empty segments,
/// because re-serializing it would change its encoding, such as `%20` to `+`,
/// and break providers that sign the query.
pub(crate) fn with_query_params(
    url: &mut url::Url,
    params: &[(String, String)],
    encode_scope: bool,
) {
    let mut segments: Vec<String> = url
        .query()
        .filter(|query| !query.is_empty())
        .map(|query| {
            query
                .split('&')
                .filter(|pair| {
                    pair.is_empty()
                        || !url::form_urlencoded::parse(pair.as_bytes())
                            .next()
                            .is_some_and(|(name, _)| params.iter().any(|(key, _)| *key == name))
                })
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let uri_scope = |key: &str, value: &str| encode_scope && key == "scope" && !value.is_empty();
    let added = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter().filter(|(key, value)| !uri_scope(key, value)))
        .finish();
    if !added.is_empty() {
        segments.push(added);
    }
    if let Some((_, scope)) = params.iter().find(|(key, value)| uri_scope(key, value)) {
        let encoded = alibi_core::utils::javascript::encode_uri_component(scope);
        segments.push(format!("scope={encoded}"));
    }
    let search = segments.join("&");
    url.set_query((!search.is_empty()).then_some(search.as_str()));
}

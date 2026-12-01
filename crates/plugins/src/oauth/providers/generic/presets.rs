use super::GenericOAuthConfig;
use alibi_core::{AuthError, AuthResult};

const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

impl GenericOAuthConfig {
    /// Configure the Auth0 generic OAuth preset with its hosted discovery authority.
    ///
    /// # Errors
    /// Returns an error if the configured Auth0 domain cannot be parsed.
    pub fn auth0(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        domain: &str,
    ) -> AuthResult<Self> {
        let url = if domain.starts_with("http://") || domain.starts_with("https://") {
            std::borrow::Cow::Borrowed(domain)
        } else {
            std::borrow::Cow::Owned(format!("https://{domain}"))
        };
        let authority =
            url::Url::parse(&url).map_err(|_| AuthError::config("Invalid Auth0 domain"))?;
        let host = authority
            .host_str()
            .ok_or_else(|| AuthError::config("Invalid Auth0 domain"))?;
        let port = authority
            .port()
            .map_or_else(String::new, |port| format!(":{port}"));
        Ok(Self::oidc_preset(
            client_id,
            client_secret,
            format!("https://{host}{port}{DISCOVERY_PATH}"),
        ))
    }

    /// Configure the Keycloak generic OAuth preset for an issuer such as a realm URL.
    #[must_use]
    pub fn keycloak(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        issuer: &str,
    ) -> Self {
        Self::issuer_preset(client_id, client_secret, issuer)
    }

    /// Configure the Okta generic OAuth preset for the application's authorization-server issuer.
    #[must_use]
    pub fn okta(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        issuer: &str,
    ) -> Self {
        Self::issuer_preset(client_id, client_secret, issuer)
    }

    fn issuer_preset(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        issuer: &str,
    ) -> Self {
        let issuer = issuer.strip_suffix('/').unwrap_or(issuer);
        Self::oidc_preset(
            client_id,
            client_secret,
            format!("{issuer}{DISCOVERY_PATH}"),
        )
    }

    fn oidc_preset(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        discovery_url: String,
    ) -> Self {
        let mut config = Self::new(client_id, client_secret);
        config.discovery_url = Some(discovery_url);
        config.provider.scopes = ["openid", "profile", "email"].map(str::to_owned).into();
        config
    }
}

use super::super::remaining_profile::{
    ProfileResponseExt as _, bearer_access_token, decode_grant_jwt, has_access_token,
    object_spread, profile_exception, raw_subject, truthy,
};
use super::super::{OAuthUserInfoHandler, OAuthUserInfoRequest, OAuthUserInfoResponse};
use alibi_core::utils::json::{JsObject, JsString, JsValue};
use std::sync::Arc;

#[derive(Clone, Copy)]
enum GenericProfile {
    Gumroad,
    HubSpot,
    Line,
    MicrosoftEntraId,
    Patreon,
    Slack,
    Yandex,
}

impl GenericOAuthConfig {
    #[must_use]
    pub fn gumroad(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self::new(client_id, client_secret).with_preset(
            GenericProfile::Gumroad,
            "https://gumroad.com/oauth/authorize",
            "https://api.gumroad.com/oauth/token",
            None,
            &["view_profile"],
        )
    }

    #[must_use]
    pub fn hubspot(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self::new(client_id, client_secret).with_preset(
            GenericProfile::HubSpot,
            "https://app.hubspot.com/oauth/authorize",
            "https://api.hubapi.com/oauth/v1/token",
            None,
            &["oauth"],
        )
    }

    #[must_use]
    pub fn line(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self::new(client_id, client_secret).with_preset(
            GenericProfile::Line,
            "https://access.line.me/oauth2/v2.1/authorize",
            "https://api.line.me/oauth2/v2.1/token",
            Some("https://api.line.me/oauth2/v2.1/userinfo"),
            &["openid", "profile", "email"],
        )
    }

    /// Configure the Microsoft Entra ID preset for a concrete tenant.
    ///
    /// # Errors
    /// Returns an error if the tenant is not a GUID.
    pub fn microsoft_entra_id(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        tenant: &str,
    ) -> AuthResult<Self> {
        let guid = uuid::Uuid::try_parse(tenant)
            .ok()
            .map(|guid| guid.hyphenated().to_string())
            .filter(|guid| guid.eq_ignore_ascii_case(tenant))
            .ok_or_else(|| {
                AuthError::config("The Microsoft Entra ID preset requires a concrete tenant GUID")
            })?;
        let authority = format!("https://login.microsoftonline.com/{guid}");
        let mut config = Self::oidc_preset(
            client_id,
            client_secret,
            format!("{authority}/v2.0{DISCOVERY_PATH}"),
        )
        .with_preset(
            GenericProfile::MicrosoftEntraId,
            &format!("{authority}/oauth2/v2.0/authorize"),
            &format!("{authority}/oauth2/v2.0/token"),
            Some("https://graph.microsoft.com/oidc/userinfo"),
            &["openid", "profile", "email"],
        );
        config.require_id_token_verification = true;
        Ok(config)
    }

    #[must_use]
    pub fn patreon(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self::new(client_id, client_secret).with_preset(
            GenericProfile::Patreon,
            "https://www.patreon.com/oauth2/authorize",
            "https://www.patreon.com/api/oauth2/token",
            None,
            &["identity[email]"],
        )
    }

    #[must_use]
    pub fn slack(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self::new(client_id, client_secret).with_preset(
            GenericProfile::Slack,
            "https://slack.com/openid/connect/authorize",
            "https://slack.com/api/openid.connect.token",
            Some("https://slack.com/api/openid.connect.userInfo"),
            &["openid", "profile", "email"],
        )
    }

    #[must_use]
    pub fn yandex(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self::new(client_id, client_secret).with_preset(
            GenericProfile::Yandex,
            "https://oauth.yandex.com/authorize",
            "https://oauth.yandex.com/token",
            None,
            &["login:info", "login:email", "login:avatar"],
        )
    }

    fn with_preset(
        mut self,
        profile: GenericProfile,
        authorization_url: &str,
        token_url: &str,
        user_info_url: Option<&str>,
        scopes: &[&str],
    ) -> Self {
        self.authorization_url = Some(authorization_url.to_owned());
        self.token_url = Some(token_url.to_owned());
        self.user_info_url = user_info_url.map(str::to_owned);
        self.provider.scopes = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        self.provider.get_user_info = Some(Arc::new(profile));
        self.provider.account_subject = Some(match profile {
            GenericProfile::Line | GenericProfile::Slack => |value| raw_subject(value.get("sub")),
            GenericProfile::MicrosoftEntraId => |value| raw_subject(value.get("oid")),
            _ => |value| raw_subject(value.get("id")),
        });
        self
    }
}

fn present(value: Option<&JsValue>) -> Option<&JsValue> {
    value.filter(|value| !matches!(value, JsValue::Null | JsValue::Undefined))
}

fn first<'a>(value: &'a JsValue, names: &[&str]) -> JsValue {
    names
        .iter()
        .find_map(|name| present(value.get(*name)))
        .cloned()
        .unwrap_or(JsValue::Undefined)
}

fn field(value: &JsValue, name: &str) -> JsValue {
    value.get(name).cloned().unwrap_or(JsValue::Undefined)
}

fn profile_property(value: &JsValue, property: &str) -> Result<JsValue, String> {
    let receiver = match value {
        JsValue::Null => "null",
        JsValue::Undefined => "undefined",
        _ => return Ok(field(value, property)),
    };
    Err(profile_exception(format!(
        "Cannot read properties of {receiver} (reading '{property}')"
    )))
}

fn profile(
    key: &str,
    id: JsValue,
    name: JsValue,
    email: JsValue,
    image: JsValue,
    verified: JsValue,
) -> JsObject {
    [
        (key.into(), id),
        ("name".into(), name),
        ("email".into(), email),
        ("image".into(), image),
        ("emailVerified".into(), verified),
    ]
    .into_iter()
    .collect()
}

fn entra_name(claims: &JsValue) -> Result<JsValue, String> {
    if let Some(name) = present(claims.get("name")) {
        return Ok(name.clone());
    }
    let name_part = |names: &[&str]| -> Result<JsString, String> {
        let value = first(claims, names);
        if matches!(value, JsValue::Undefined) {
            return Ok("".into());
        }
        value.coerce_js_string().map_err(profile_exception)
    };
    let name = name_part(&["given_name", "givenname"])?
        .concat(&" ".into())
        .concat(&name_part(&["family_name", "familyname"])?);
    let name = name.trim_matches(alibi_core::utils::javascript::is_whitespace);
    Ok(if name.is_empty() {
        JsValue::Undefined
    } else {
        JsValue::String(name)
    })
}

fn entra_token_profile(token: &JsValue) -> Result<JsObject, String> {
    let oid = token
        .get("oid")
        .and_then(JsValue::as_js_string)
        .filter(|oid| {
            !oid.trim_matches(alibi_core::utils::javascript::is_whitespace)
                .is_empty()
        })
        .ok_or("Microsoft profile has no object ID")?;
    let name = entra_name(token)?;
    let email_claim = present(token.get("email"));
    let email = if let Some(email) = email_claim {
        email.clone()
    } else {
        let oid = oid
            .as_str()
            .ok_or_else(|| profile_exception("Invalid placeholder email"))?;
        let generated = format!("{oid}@microsoft-entra-id.placeholder.invalid");
        if !crate::authentication_helpers::is_valid_email(&generated) {
            return Err(profile_exception("Invalid placeholder email"));
        }
        JsValue::String(generated.into())
    };
    let verified = if email_claim.is_some_and(truthy) {
        present(token.get("email_verified"))
            .cloned()
            .unwrap_or(JsValue::Bool(false))
    } else {
        JsValue::Bool(false)
    };
    let mut data = object_spread(token.clone());
    data.extend(profile(
        "oid",
        JsValue::String(oid.clone()),
        name,
        email,
        field(token, "picture"),
        verified,
    ));
    Ok(data)
}

fn entra_profile_with_remote(
    token: &JsValue,
    mut token_profile: JsObject,
    remote: Option<JsValue>,
) -> Result<JsObject, String> {
    let Some(remote) = remote.filter(|remote| {
        token
            .get("sub")
            .and_then(JsValue::as_js_string)
            .is_some_and(|sub| remote.get("sub").and_then(JsValue::as_js_string) == Some(sub))
    }) else {
        return Ok(token_profile);
    };
    let email_claim = present(token.get("email")).or_else(|| present(remote.get("email")));
    if let Some(email) = email_claim {
        let verified = present(token.get("email_verified"))
            .or_else(|| present(remote.get("email_verified")))
            .cloned()
            .unwrap_or(JsValue::Bool(false));
        token_profile.insert("email".into(), email.clone());
        token_profile.insert("emailVerified".into(), verified);
    }
    if present(token_profile.get("name")).is_none() {
        token_profile.insert("name".into(), entra_name(&remote)?);
    }
    let image = present(token.get("picture"))
        .cloned()
        .unwrap_or_else(|| field(&remote, "picture"));
    token_profile.insert("image".into(), image);
    let mut data = object_spread(remote);
    data.extend(token_profile);
    Ok(data)
}

fn display_profile(kind: GenericProfile, raw: JsValue) -> Result<JsObject, String> {
    let (key, id, name, email, image, verified) = match kind {
        GenericProfile::Gumroad => {
            let user = raw
                .get("user")
                .filter(|user| truthy(user))
                .filter(|_| raw.get("success").is_some_and(truthy))
                .ok_or("Gumroad profile unavailable")?;
            (
                "id",
                field(user, "user_id"),
                field(user, "name"),
                field(user, "email"),
                field(user, "profile_url"),
                JsValue::Bool(false),
            )
        }
        GenericProfile::HubSpot => {
            let id = present(raw.get("user_id"))
                .or_else(|| present(raw.pointer("/signed_access_token/userId")))
                .filter(|id| truthy(id))
                .ok_or("HubSpot profile has no user ID")?;
            (
                "id",
                id.clone(),
                field(&raw, "user"),
                field(&raw, "user"),
                JsValue::Undefined,
                JsValue::Bool(false),
            )
        }
        GenericProfile::Line => (
            "sub",
            field(&raw, "sub"),
            field(&raw, "name"),
            field(&raw, "email"),
            field(&raw, "picture"),
            JsValue::Bool(false),
        ),
        GenericProfile::MicrosoftEntraId => return entra_token_profile(&raw),
        GenericProfile::Patreon => {
            let data = field(&raw, "data");
            let id = profile_property(&data, "id")?;
            let attributes = field(&data, "attributes");
            (
                "id",
                id,
                profile_property(&attributes, "full_name")?,
                field(&attributes, "email"),
                field(&attributes, "image_url"),
                field(&attributes, "is_email_verified"),
            )
        }
        GenericProfile::Slack => (
            "sub",
            field(&raw, "sub"),
            field(&raw, "name"),
            field(&raw, "email"),
            present(raw.get("picture"))
                .cloned()
                .unwrap_or_else(|| field(&raw, "https://slack.com/user_image_512")),
            present(raw.get("email_verified"))
                .cloned()
                .unwrap_or(JsValue::Bool(false)),
        ),
        GenericProfile::Yandex => {
            let email = present(raw.get("default_email"))
                .cloned()
                .unwrap_or_else(|| {
                    field(&raw, "emails")
                        .property("0")
                        .unwrap_or(JsValue::Undefined)
                });
            if !truthy(&email) {
                return Err("Yandex profile has no email".into());
            }
            let avatar = raw.get("default_avatar_id").filter(|avatar| truthy(avatar));
            let image = match avatar {
                Some(avatar) if !raw.get("is_avatar_empty").is_some_and(truthy) => JsValue::String(
                    JsString::from("https://avatars.yandex.net/get-yapic/")
                        .concat(&super::super::remaining_profile::js_string(avatar)?)
                        .concat(&"/islands-200".into()),
                ),
                _ => JsValue::Undefined,
            };
            let name = first(&raw, &["display_name", "real_name", "first_name"]);
            let name = if matches!(name, JsValue::Undefined) {
                field(&raw, "login")
            } else {
                name
            };
            (
                "id",
                field(&raw, "id"),
                name,
                email,
                image,
                JsValue::Bool(false),
            )
        }
    };
    Ok(profile(key, id, name, email, image, verified))
}

fn textual_profile(content_type: &str) -> bool {
    static JSON_MIME: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)^application/(?:[\w!#$%&*.^`~\-]*\+)?json$").ok()
    });
    let mime = content_type.split(';').next().unwrap_or_default();
    content_type.is_empty()
        || mime.starts_with("text/")
        || matches!(
            mime,
            "image/svg" | "application/xml" | "application/xhtml" | "application/html"
        )
        || JSON_MIME
            .as_ref()
            .is_some_and(|pattern| pattern.is_match(mime))
}

async fn fetch_profile(request: reqwest::RequestBuilder) -> Result<Option<JsValue>, String> {
    let response = request
        .send()
        .await
        .map_err(|_| profile_exception("fetch failed"))?;
    let success = response.status().is_success();
    let textual = textual_profile(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default(),
    );
    let body = response
        .bytes()
        .await
        .map_err(|_| profile_exception("terminated"))?;
    if !success {
        return Ok(None);
    }
    let value = if textual {
        let text = String::from_utf8_lossy(&body);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        alibi_core::utils::json::parse_value(text).unwrap_or_else(|_| JsValue::String(text.into()))
    } else {
        // Better Fetch returns a Blob here. It is truthy and has none of the profile fields.
        JsValue::Object(JsObject::new())
    };
    Ok(truthy(&value).then_some(value))
}

impl GenericProfile {
    async fn source(&self, request: OAuthUserInfoRequest) -> Result<JsObject, String> {
        let claims = request
            .id_token
            .as_deref()
            .and_then(|token| decode_grant_jwt(token).ok());
        if matches!(self, Self::Line)
            && let Some(claims) = claims
        {
            return display_profile(*self, claims);
        }
        if matches!(self, Self::MicrosoftEntraId) {
            let Some(claims) = claims else {
                return Err("Microsoft ID token unavailable".into());
            };
            let token_profile = entra_token_profile(&claims)?;
            let remote = if has_access_token(&request) {
                fetch_profile(
                    reqwest::Client::new()
                        .get("https://graph.microsoft.com/oidc/userinfo")
                        .bearer_auth(bearer_access_token(&request)?),
                )
                .await?
            } else {
                None
            };
            return entra_profile_with_remote(&claims, token_profile, remote);
        }

        let access_token = bearer_access_token(&request)?;
        let client = reqwest::Client::new();
        let request = match self {
            Self::Gumroad => client.get("https://api.gumroad.com/v2/user").bearer_auth(access_token),
            Self::HubSpot => {
                if !has_access_token(&request) { return Err("HubSpot token unavailable".into()); }
                let token = alibi_core::utils::javascript::encode_uri_component(&access_token);
                client
                    .get(format!("https://api.hubapi.com/oauth/v1/access-tokens/{token}"))
                    .header("Content-Type", "application/json")
            }
            Self::Line => client.get("https://api.line.me/oauth2/v2.1/userinfo").bearer_auth(access_token),
            Self::Patreon => client.get("https://www.patreon.com/api/oauth2/v2/identity?fields%5Buser%5D=email%2Cfull_name%2Cimage_url%2Cis_email_verified").bearer_auth(access_token),
            Self::Slack => client.get("https://slack.com/api/openid.connect.userInfo").bearer_auth(access_token),
            Self::Yandex => client.get("https://login.yandex.ru/info?format=json").header("Authorization", format!("OAuth {access_token}")),
            Self::MicrosoftEntraId => unreachable!(),
        };
        let raw = fetch_profile(request)
            .await?
            .ok_or("Generic OAuth provider profile unavailable")?;
        display_profile(*self, raw)
    }
}

#[async_trait::async_trait]
impl OAuthUserInfoHandler for GenericProfile {
    fn errors_are_exceptions(&self) -> bool {
        false
    }

    async fn get_user_info(
        &self,
        request: OAuthUserInfoRequest,
    ) -> Result<OAuthUserInfoResponse, String> {
        let profile = JsValue::Object(self.source(request).await?);
        let user = ["email", "name", "image"]
            .into_iter()
            .map(|key| (key.into(), field(&profile, key)))
            .chain([(
                "emailVerified".into(),
                JsValue::Bool(super::super::email_verified_claim(
                    profile.get("emailVerified"),
                )),
            )])
            .collect();
        Ok(OAuthUserInfoResponse {
            user,
            data: profile,
            account_subject: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::recording_server;
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn preset_profile_fetch_requires_success_status() {
        let (base, _) = recording_server(|_, path| {
            let (status, body) = match path {
                "/multiple-choices" => (300, r#"{"id":"fixture"}"#),
                "/empty" => (204, ""),
                "/invalid-json" => (200, "wow"),
                _ => (200, r#"{"id":"fixture"}"#),
            };
            (status, None, body.to_owned())
        })
        .await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        assert!(
            fetch_profile(client.get(format!("{base}/multiple-choices")))
                .await
                .unwrap()
                .is_none()
        );
        let profile = fetch_profile(client.get(format!("{base}/profile")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(profile.get("id").and_then(JsValue::as_str), Some("fixture"));
        assert!(
            fetch_profile(client.get(format!("{base}/empty")))
                .await
                .unwrap()
                .is_none()
        );
        let malformed = fetch_profile(client.get(format!("{base}/invalid-json")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(malformed.as_str(), Some("wow"));
        let slack = display_profile(GenericProfile::Slack, malformed.clone()).unwrap();
        assert_eq!(slack.get("emailVerified"), Some(&JsValue::Bool(false)));
        assert_eq!(
            display_profile(GenericProfile::Patreon, malformed).unwrap_err(),
            profile_exception("Cannot read properties of undefined (reading 'id')"),
        );
    }

    #[test]
    fn profile_content_type_matches_better_fetch() {
        for (content_type, expected) in [
            ("", true),
            ("application/json", true),
            ("Application/Problem+JSON; charset=utf-8", true),
            ("text/plain", true),
            ("application/xml", true),
            ("application/octet-stream", false),
            ("application/json ", false),
            ("image/svg+xml", false),
            ("Text/plain", false),
        ] {
            assert_eq!(textual_profile(content_type), expected, "{content_type}");
        }
    }

    #[tokio::test]
    async fn profile_request_and_body_failures_keep_the_fetch_exception() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{}",
            ).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        assert_eq!(
            fetch_profile(client.get(&base)).await.unwrap_err(),
            profile_exception("terminated"),
        );
        server.await.unwrap();
        assert_eq!(
            fetch_profile(client.get(&base)).await.unwrap_err(),
            profile_exception("fetch failed"),
        );
    }

    #[test]
    fn defaults_match_the_published_generic_oauth_helpers() {
        let auth0 =
            GenericOAuthConfig::auth0("id", "secret", "http://tenant.example:444/oauth").unwrap();
        assert_eq!(
            auth0.discovery_url.as_deref(),
            Some("https://tenant.example:444/.well-known/openid-configuration")
        );
        let keycloak =
            GenericOAuthConfig::keycloak("id", "secret", "https://issuer.example/realm/");
        assert_eq!(
            keycloak.discovery_url.as_deref(),
            Some("https://issuer.example/realm/.well-known/openid-configuration")
        );
        let okta =
            GenericOAuthConfig::okta("id", "secret", "https://issuer.example/oauth2/default");
        assert_eq!(
            okta.discovery_url.as_deref(),
            Some("https://issuer.example/oauth2/default/.well-known/openid-configuration")
        );
        let entra = GenericOAuthConfig::microsoft_entra_id(
            "id",
            "secret",
            "ABCDEF00-0123-4567-8901-ABCDEF012345",
        )
        .unwrap();
        assert_eq!(
            entra.discovery_url.as_deref(),
            Some(
                "https://login.microsoftonline.com/abcdef00-0123-4567-8901-abcdef012345/v2.0/.well-known/openid-configuration"
            )
        );
        assert!(entra.require_id_token_verification);
        assert!(GenericOAuthConfig::microsoft_entra_id("id", "secret", "common").is_err());
        for config in [
            auth0,
            keycloak,
            okta,
            entra,
            GenericOAuthConfig::line("id", "secret"),
            GenericOAuthConfig::slack("id", "secret"),
        ] {
            assert_eq!(config.provider.scopes, ["openid", "profile", "email"]);
            assert!(config.provider.authorization.unwrap().pkce);
        }
        assert_eq!(
            GenericOAuthConfig::hubspot("id", "secret").provider.scopes,
            ["oauth"]
        );
        assert_eq!(
            GenericOAuthConfig::gumroad("id", "secret").provider.scopes,
            ["view_profile"]
        );
        assert_eq!(
            GenericOAuthConfig::patreon("id", "secret").provider.scopes,
            ["identity[email]"]
        );
        assert_eq!(
            GenericOAuthConfig::yandex("id", "secret").provider.scopes,
            ["login:info", "login:email", "login:avatar"]
        );
    }

    #[test]
    fn patreon_reports_missing_or_null_profile_objects() {
        for (raw, property, receiver) in [
            (json!({}), "id", "undefined"),
            (json!({"data": null}), "id", "null"),
            (
                json!({"data": {"id": "public-id"}}),
                "full_name",
                "undefined",
            ),
            (
                json!({"data": {"id": "public-id", "attributes": null}}),
                "full_name",
                "null",
            ),
        ] {
            assert_eq!(
                display_profile(GenericProfile::Patreon, raw.into()).unwrap_err(),
                profile_exception(format!(
                    "Cannot read properties of {receiver} (reading '{property}')"
                ))
            );
        }
        let empty = display_profile(
            GenericProfile::Patreon,
            json!({"data": {"id": "public-id", "attributes": {}}}).into(),
        )
        .unwrap();
        assert_eq!(empty.get("id").and_then(JsValue::as_str), Some("public-id"));
        assert!(matches!(empty.get("email"), Some(JsValue::Undefined)));
    }

    #[test]
    fn non_discovery_helpers_project_their_published_source_fields() {
        let cases = [
            (
                GenericProfile::Gumroad,
                json!({"success": true,"user":{"user_id":"g", "name":"Gumroad","email":"g@example.com","profile_url":"https://profile.example/g"}}),
                "id",
                json!("g"),
                "Gumroad",
                "g@example.com",
                Some("https://profile.example/g"),
                false,
            ),
            (
                GenericProfile::HubSpot,
                json!({"signed_access_token":{"userId":7}, "user":"h@example.com"}),
                "id",
                json!(7),
                "h@example.com",
                "h@example.com",
                None,
                false,
            ),
            (
                GenericProfile::Line,
                json!({"sub":"l","name":"Line","email":"l@example.com","picture":"https://profile.example/l","email_verified":true}),
                "sub",
                json!("l"),
                "Line",
                "l@example.com",
                Some("https://profile.example/l"),
                false,
            ),
            (
                GenericProfile::Patreon,
                json!({"data":{"id":"p","attributes":{"full_name":"Patreon","email":"p@example.com","image_url":"https://profile.example/p","is_email_verified":true}}}),
                "id",
                json!("p"),
                "Patreon",
                "p@example.com",
                Some("https://profile.example/p"),
                true,
            ),
            (
                GenericProfile::Slack,
                json!({"sub":"s","name":"Slack","email":"s@example.com","picture":null,"https://slack.com/user_image_512":"https://profile.example/s","email_verified":true}),
                "sub",
                json!("s"),
                "Slack",
                "s@example.com",
                Some("https://profile.example/s"),
                true,
            ),
            (
                GenericProfile::Yandex,
                json!({"id":"y","emails":["y@example.com"],"first_name":"Yandex","default_avatar_id":"avatar","is_avatar_empty":false}),
                "id",
                json!("y"),
                "Yandex",
                "y@example.com",
                Some("https://avatars.yandex.net/get-yapic/avatar/islands-200"),
                false,
            ),
        ];
        for (kind, raw, key, id, name, email, image, verified) in cases {
            let result = JsValue::Object(display_profile(kind, JsValue::from(raw)).unwrap());
            assert_eq!(result.get(key), Some(&JsValue::from(id)));
            assert_eq!(result.get("name").and_then(JsValue::as_str), Some(name));
            assert_eq!(result.get("email").and_then(JsValue::as_str), Some(email));
            assert_eq!(result.get("image").and_then(JsValue::as_str), image);
            assert_eq!(result.get("emailVerified"), Some(&JsValue::Bool(verified)));
        }
    }

    #[test]
    fn generic_profile_fallbacks_preserve_terminal_null_and_js_string_indices() {
        let slack = display_profile(
            GenericProfile::Slack,
            json!({"sub":"slack","picture":null,"https://slack.com/user_image_512":null}).into(),
        )
        .unwrap();
        assert_eq!(slack.get("image"), Some(&JsValue::Null));

        let yandex = display_profile(
            GenericProfile::Yandex,
            json!({"id":"yandex","default_email":"yandex@example.test","display_name":null,
                "real_name":null,"first_name":null,"login":null})
            .into(),
        )
        .unwrap();
        assert_eq!(yandex.get("name"), Some(&JsValue::Null));

        for (emails, first_unit) in [
            ("local@example.test", u16::from(b'l')),
            ("😀suffix", 0xd83d),
        ] {
            let yandex = display_profile(
                GenericProfile::Yandex,
                json!({"id":"yandex","emails":emails}).into(),
            )
            .unwrap();
            assert_eq!(
                yandex
                    .get("email")
                    .and_then(JsValue::as_js_string)
                    .map(JsString::code_units),
                Some([first_unit].as_slice()),
            );
        }
        assert!(
            display_profile(
                GenericProfile::Yandex,
                json!({"default_email":"","emails":["fallback@example.test"]}).into(),
            )
            .is_err()
        );
    }

    #[test]
    fn entra_preserves_js_strings_and_resolves_token_fallback_before_userinfo() {
        let token = alibi_core::utils::json::parse_value(
            r#"{"oid":"known","picture":null,"given_name":"  \ud800 ","familyname":" "}"#,
        )
        .unwrap();
        let data = entra_token_profile(&token).unwrap();
        assert_eq!(data.get("image"), Some(&JsValue::Null));
        assert_eq!(
            data.get("name")
                .and_then(JsValue::as_js_string)
                .map(JsString::code_units),
            Some([0xd800].as_slice()),
        );

        let token = JsValue::from(json!({"oid":"known","picture":null,"name":"","email":"",
            "email_verified":true,"sub":"same"}));
        let data = entra_token_profile(&token).unwrap();
        assert_eq!(data.get("emailVerified"), Some(&JsValue::Bool(false)));
        let merged = entra_profile_with_remote(
            &token,
            data,
            Some(json!({"sub":"same","picture":null,"name":"Remote Name"}).into()),
        )
        .unwrap();
        assert_eq!(merged.get("image"), Some(&JsValue::Null));
        assert_eq!(merged.get("name").and_then(JsValue::as_str), Some(""));
        assert_eq!(merged.get("email").and_then(JsValue::as_str), Some(""));
        assert_eq!(merged.get("emailVerified"), Some(&JsValue::Bool(true)));

        assert_eq!(
            entra_token_profile(&json!({"oid":"bad id","sub":"same"}).into()).unwrap_err(),
            profile_exception("Invalid placeholder email"),
        );
    }

    #[test]
    fn entra_uses_object_id_and_only_merges_same_subject_profiles() {
        let token = JsValue::from(
            json!({"oid":"object-id","sub":"pairwise-subject","givenname":"Example","familyname":"Person"}),
        );
        let foreign = JsValue::from(
            json!({"sub":"foreign","email":"other@example.com","email_verified":true}),
        );
        let matched = JsValue::from(
            json!({"sub":"pairwise-subject","email":"confirmed@example.com","email_verified":true,"picture":"https://profile.example/image"}),
        );
        let fallback = JsValue::Object(
            entra_profile_with_remote(&token, entra_token_profile(&token).unwrap(), Some(foreign))
                .unwrap(),
        );
        assert_eq!(
            fallback.get("email").and_then(JsValue::as_str),
            Some("object-id@microsoft-entra-id.placeholder.invalid")
        );
        assert_eq!(fallback.get("emailVerified"), Some(&JsValue::Bool(false)));
        let merged = JsValue::Object(
            entra_profile_with_remote(&token, entra_token_profile(&token).unwrap(), Some(matched))
                .unwrap(),
        );
        assert_eq!(
            merged.get("oid").and_then(JsValue::as_str),
            Some("object-id")
        );
        assert_eq!(
            merged.get("name").and_then(JsValue::as_str),
            Some("Example Person")
        );
        assert_eq!(
            merged.get("email").and_then(JsValue::as_str),
            Some("confirmed@example.com")
        );
        assert_eq!(merged.get("emailVerified"), Some(&JsValue::Bool(true)));
    }
}

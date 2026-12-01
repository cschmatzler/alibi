//! Localize coded endpoint errors using Better Auth dictionaries.
mod array_sort;
use alibi_core::endpoint::{EndpointCall, EndpointHook, EndpointResponse};
use alibi_core::utils::javascript::trim;
use alibi_core::utils::json::{JsObject, JsValue};
use alibi_core::{
    AuthContext, AuthError, AuthPlugin, AuthRequest, AuthResponse, AuthResult, AuthRoute,
    AuthSchema,
};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

pub type TranslationDictionary = BTreeMap<String, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocaleDetectionStrategy {
    Header,
    Cookie,
    Session,
    Callback,
}

#[async_trait]
pub trait GetLocale<S: AuthSchema>: Send + Sync {
    async fn get_locale(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Option<String>>;
}

/// The translations bundled with `@better-auth/i18n@1.7.29`.
#[must_use]
pub fn locales() -> BTreeMap<String, TranslationDictionary> {
    static LOCALES: LazyLock<BTreeMap<String, TranslationDictionary>> = LazyLock::new(|| {
        #[expect(
            clippy::expect_used,
            reason = "shipped locale data is validated in tests"
        )]
        serde_json::from_str(include_str!("i18n/locales.json")).expect("valid bundled locale data")
    });
    LOCALES.clone()
}

pub struct I18nPlugin<S: AuthSchema> {
    pub translations: BTreeMap<String, TranslationDictionary>,
    pub default_locale: String,
    pub detection: Vec<LocaleDetectionStrategy>,
    pub locale_cookie: String,
    pub user_locale_field: String,
    pub get_locale: Option<Arc<dyn GetLocale<S>>>,
}

impl<S: AuthSchema> I18nPlugin<S> {
    /// Configure translations with header detection and English fallback.
    ///
    /// # Errors
    /// Returns a configuration error when there are no dictionaries.
    pub fn new(translations: BTreeMap<String, TranslationDictionary>) -> AuthResult<Self> {
        if translations.is_empty() {
            return Err(AuthError::internal(
                "i18n plugin: translations object is empty. At least one locale must be provided.",
            ));
        }
        Ok(Self {
            translations,
            default_locale: "en".to_owned(),
            detection: vec![LocaleDetectionStrategy::Header],
            locale_cookie: "locale".to_owned(),
            user_locale_field: "locale".to_owned(),
            get_locale: None,
        })
    }

    async fn detect(&self, call: &EndpointCall, ctx: &AuthContext<S>) -> AuthResult<String> {
        for strategy in &self.detection {
            let locale = match strategy {
                LocaleDetectionStrategy::Header => header(call, "accept-language")
                    .and_then(|value| preferred_locale(value, &self.translations))
                    .map(str::to_owned),
                LocaleDetectionStrategy::Cookie => header(call, "cookie").and_then(|value| {
                    alibi_core::utils::cookie_utils::parse_cookie_header(value)
                        .swap_remove(&self.locale_cookie)
                }),
                LocaleDetectionStrategy::Session => call.session().and_then(|(user, _)| {
                    alibi_core::utils::json::to_js_value(&user)
                        .ok()
                        .and_then(|value| {
                            value
                                .get(self.user_locale_field.as_str())
                                .and_then(JsValue::as_str)
                                .map(str::to_owned)
                        })
                }),
                LocaleDetectionStrategy::Callback => match self.get_locale.as_ref() {
                    Some(callback) => callback.get_locale(call, ctx).await?,
                    None => None,
                },
            };
            if let Some(locale) =
                locale.filter(|locale| !locale.is_empty() && self.translations.contains_key(locale))
            {
                return Ok(locale);
            }
        }
        Ok(self.default_locale.clone())
    }
}

fn header<'a>(call: &'a EndpointCall, name: &str) -> Option<&'a str> {
    call.headers()?
        .iter()
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.as_str()))
}

fn preferred_locale<'a>(
    value: &'a str,
    translations: &BTreeMap<String, TranslationDictionary>,
) -> Option<&'a str> {
    static NUMBER_PREFIX: LazyLock<regex::Regex> = LazyLock::new(|| {
        #[expect(clippy::expect_used, reason = "constant JavaScript decimal grammar")]
        regex::Regex::new(r"^[+-]?(?:Infinity|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)")
            .expect("valid grammar")
    });
    let mut preferences = Vec::new();
    for part in value.split(',') {
        let mut fields = trim(part).split(';');
        let locale = trim(fields.next().unwrap_or_default())
            .split('-')
            .next()
            .unwrap_or_default();
        if locale.is_empty() {
            continue;
        }
        let weight = fields.next().unwrap_or("q=1").replacen("q=", "", 1);
        let weight = NUMBER_PREFIX
            .find(trim(&weight))
            .and_then(|value| value.as_str().parse::<f64>().ok());
        preferences.push((locale, weight));
    }
    sort_preferences(&mut preferences);
    preferences
        .into_iter()
        .find_map(|(locale, _)| translations.contains_key(locale).then_some(locale))
}

fn sort_preferences(preferences: &mut [(&str, Option<f64>)]) {
    let descending = |left: &Option<f64>, right: &Option<f64>| {
        right.partial_cmp(left).unwrap_or(std::cmp::Ordering::Equal)
    };
    if preferences.iter().all(|(_, weight)| weight.is_some()) {
        preferences.sort_by(|(_, left), (_, right)| descending(left, right));
        return;
    }
    array_sort::sort(preferences, |(_, left), (_, right)| {
        left.zip(right).is_some_and(|(left, right)| left > right)
    });
}

#[async_trait]
impl<S: AuthSchema> AuthPlugin<S> for I18nPlugin<S> {
    fn name(&self) -> &'static str {
        "i18n"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        Vec::new()
    }

    fn endpoint_hooks(&self) -> Vec<&dyn EndpointHook<S>> {
        vec![self]
    }

    fn http_endpoint_hooks(&self) -> Vec<&dyn EndpointHook<S>> {
        self.endpoint_hooks()
    }

    async fn on_request(
        &self,
        _req: &AuthRequest,
        _ctx: &AuthContext<S>,
    ) -> AuthResult<Option<AuthResponse>> {
        Ok(None)
    }
}

#[async_trait]
impl<S: AuthSchema> EndpointHook<S> for I18nPlugin<S> {
    async fn after(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
        mut response: EndpointResponse,
    ) -> AuthResult<EndpointResponse> {
        let Err(error) = response.result() else {
            return Ok(response);
        };
        if response.error_body_is_absent() {
            return Ok(response);
        }
        let (status, code, original) = error.error_payload();
        let code = match response.error_body() {
            Some(body) => body
                .get("code")
                .and_then(JsValue::as_str)
                .map(str::to_owned),
            None => code,
        };
        let Some(code) = code else {
            return Ok(response);
        };
        let locale = self.detect(call, ctx).await?;
        let Some(message) = self
            .translations
            .get(&locale)
            .and_then(|dict| dict.get(&code))
            .filter(|text| !text.is_empty())
        else {
            return Ok(response);
        };
        let fields: JsObject = [
            ("code".into(), JsValue::String(code.clone().into())),
            ("message".into(), JsValue::String(message.clone().into())),
            ("originalMessage".into(), JsValue::String(original.into())),
        ]
        .into_iter()
        .collect();
        response.replace_error(AuthError::Api {
            status,
            code: Some(code),
            message: message.clone(),
        });
        Ok(response.with_error_body(JsValue::Object(fields)))
    }
}

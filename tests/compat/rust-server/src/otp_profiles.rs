//! Local delivery, configuration and server-only OTP fixture interfaces.
use crate::fixtures::passwordless_numeric_fixture::numeric_setting;
use crate::{CompatVerificationSender, EmailOutboxRecord, TestSchema};
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::email_otp::{
    EmailOtpCodec, EmailOtpConfig, EmailOtpDelivery, EmailOtpPlugin, EmailOtpStorage, EmailOtpType,
    OtpResendStrategy, SendEmailOtp,
};
use alibi::plugins::{
    EmailPasswordPlugin, EmailVerificationPlugin, PasswordManagementPlugin, SessionManagementPlugin,
};
use alibi::seaorm::{
    sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder},
    store::entities::verification,
};
use alibi::{Alibi, AuthBuilder, AuthConfig, AuthError, AuthResult};
use alibi::{AuthRequest, CreateVerification, DatabaseError, HttpMethod, wire::VerificationView};
use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::Query,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::Mutex;

static EMAIL_CHANGE_HOOK_MODE: std::sync::Mutex<(String, String)> =
    std::sync::Mutex::new((String::new(), String::new()));
static EMAIL_CHANGE_HOOK_EVENTS: std::sync::Mutex<Vec<Value>> = std::sync::Mutex::new(Vec::new());
fn email_change_hook(
    stage: &'static str,
) -> alibi::plugins::email_verification::EmailVerificationHook {
    Arc::new(move |user| {
        let request=alibi::hooks::current_request_hook_context().map(|request| json!({"path":request.url.as_ref().map(|url|url.path().to_owned()).unwrap_or(request.path),"method":format!("{:?}",request.method).to_uppercase(),"marker":request.headers.get("x-email-change-marker")}));
        EMAIL_CHANGE_HOOK_EVENTS.lock().unwrap().push(json!({"stage":stage,"user":{"id":user.id,"email":user.email,"emailVerified":user.email_verified},"request":request}));
        let (selected, error) = EMAIL_CHANGE_HOOK_MODE.lock().unwrap().clone();
        Box::pin(async move {
            if selected == stage {
                if error == "coded" {
                    return Err(AuthError::Api {
                        status: 403,
                        code: Some("EMAIL_CHANGE_HOOK_VETO".to_owned()),
                        message: "Application verification hook rejected".to_owned(),
                    });
                }
                return Err(AuthError::internal("Private verification hook failure"));
            }
            Ok(())
        })
    })
}
struct ApplicationCodec {
    hash: bool,
    reject: bool,
}
impl ApplicationCodec {
    fn encode(&self, otp: &str) -> String {
        if self.hash {
            use sha2::Digest;
            format!(
                "application:{}",
                sha2::Sha256::digest(otp.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            )
        } else {
            format!(
                "application:{}",
                otp.bytes()
                    .map(|byte| format!("{:02x}", byte ^ 0x5a))
                    .collect::<String>()
            )
        }
    }
    fn decode(&self, stored: &str) -> AuthResult<String> {
        if self.reject {
            return Err(AuthError::CallbackFailure(Box::new(AuthError::internal(
                "Application OTP decryption failed",
            ))));
        }
        let encoded = stored
            .strip_prefix("application:")
            .ok_or_else(|| AuthError::bad_request("Malformed application cipher"))?;
        let bytes = (0..encoded.len())
            .step_by(2)
            .map(|offset| {
                u8::from_str_radix(&encoded[offset..offset + 2], 16).map(|byte| byte ^ 0x5a)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| AuthError::internal(error.to_string()))?;
        String::from_utf8(bytes).map_err(|error| AuthError::internal(error.to_string()))
    }
}
#[async_trait]
impl EmailOtpCodec for ApplicationCodec {
    async fn store(&self, otp: &str) -> AuthResult<String> {
        Ok(self.encode(otp))
    }
    async fn verify(&self, stored: &str, otp: &str) -> AuthResult<bool> {
        Ok(if self.hash {
            stored == self.encode(otp)
        } else {
            self.decode(stored)? == otp
        })
    }
    async fn retrieve(&self, stored: &str) -> AuthResult<Option<String>> {
        if self.hash {
            Ok(None)
        } else {
            self.decode(stored).map(Some)
        }
    }
}
pub(super) type Outbox = Arc<Mutex<HashMap<String, Value>>>;
#[derive(Clone)]
pub(super) struct Sender(pub Outbox);
#[async_trait]
impl SendEmailOtp for Sender {
    async fn send(
        &self,
        delivery: &EmailOtpDelivery,
        _context: &alibi::CallbackContext,
    ) -> AuthResult<()> {
        let identifier = if delivery.otp_type == EmailOtpType::ChangeEmail
            && _context.request.as_ref().is_some_and(|request| {
                request
                    .headers
                    .get("x-callback-probe")
                    .is_some_and(|value| value == "issue207")
            }) {
            let auth = _context.context::<TestSchema>().unwrap();
            let proof = auth
                .database
                .get_verification_by_value(&format!("{}:0", delivery.otp))
                .await?
                .ok_or_else(|| AuthError::internal("missing issued change proof"))?;
            alibi::AuthVerification::identifier(&proof).to_string()
        } else {
            format!("{}-otp-{}", delivery.otp_type.as_str(), delivery.email)
        };
        let context =
            crate::fixtures::passwordless_context::snapshot(_context, &identifier).await?;
        let key = format!("{}:{}", delivery.otp_type.as_str(), delivery.email);
        let generator = self
            .0
            .lock()
            .await
            .get(&key)
            .and_then(|value| value.get("generator"))
            .cloned();
        let mut value = json!({"otp":delivery.otp});
        if let Some(context) = context {
            value["context"] = context;
        }
        if let Some(generator) = generator {
            value["generator"] = generator;
        }
        _ = self.0.lock().await.insert(
            format!("{}:{}", delivery.otp_type.as_str(), delivery.email),
            value,
        );
        Ok(())
    }
}
#[async_trait]
impl alibi::plugins::email_otp::EmailOtpGenerator for Sender {
    async fn generate(
        &self,
        email: &str,
        kind: EmailOtpType,
        context: &alibi::CallbackContext,
    ) -> AuthResult<Option<String>> {
        if let Some(mut snapshot) = crate::fixtures::passwordless_context::snapshot(
            context,
            &format!("{}-otp-{email}", kind.as_str()),
        )
        .await?
        {
            _ = snapshot.as_object_mut().unwrap().remove("proofExists");
            _ = self.0.lock().await.insert(
                format!("{}:{email}", kind.as_str()),
                json!({"generator":snapshot}),
            );
        }
        Ok(None)
    }
}
struct FixedPinnedOtp;

#[async_trait]
impl alibi::plugins::email_otp::EmailOtpGenerator for FixedPinnedOtp {
    async fn generate(
        &self,
        _: &str,
        _: EmailOtpType,
        _: &alibi::CallbackContext,
    ) -> AuthResult<Option<String>> {
        Ok(Some("123456".to_owned()))
    }
}

#[derive(Clone)]
struct Runtime {
    auth: Arc<Alibi<TestSchema>>,
    otp: EmailOtpPlugin,
}
#[derive(Deserialize)]
struct CodeQuery {
    email: String,
    #[serde(rename = "type")]
    kind: String,
}
#[derive(Deserialize)]
struct VerificationQuery {
    identifier: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationAction {
    action: String,
    identifier: String,
    value: Option<String>,
    expires_at: String,
}
#[derive(Deserialize)]
struct Operation {
    operation: String,
    profile: Option<String>,
    email: String,
    #[serde(rename = "type")]
    kind: EmailOtpType,
    otp: Option<String>,
}
fn response(result: AuthResult<Value>) -> Response {
    match result {
        Ok(value) => Json(value).into_response(),
        Err(AuthError::CallbackFailure(_)) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"message":"Internal server error"})),
        )
            .into_response(),
        Err(error) => {
            let auth_response = error.to_auth_response();
            let mut response = auth_response.body.into_response();
            *response.status_mut() =
                axum::http::StatusCode::from_u16(auth_response.status).unwrap();
            for (name, value) in auth_response.headers {
                _ = response.headers_mut().insert(
                    name.parse::<axum::http::HeaderName>().unwrap(),
                    value.parse().unwrap(),
                );
            }
            response
        }
    }
}

pub(super) fn plugin(outbox: Outbox) -> EmailOtpPlugin {
    EmailOtpPlugin::new(EmailOtpConfig {
        generate_otp: Some(Arc::new(Sender(outbox.clone()))),
        send_verification_otp: Some(Arc::new(Sender(outbox))),
        change_email_enabled: true,
        ..Default::default()
    })
}

pub(super) async fn router(
    config: &AuthConfig,
    database: DatabaseConnection,
    outbox: Outbox,
    verification_outbox: Arc<Mutex<HashMap<String, EmailOutboxRecord>>>,
    default_auth: Arc<Alibi<TestSchema>>,
    default_otp: EmailOtpPlugin,
) -> AuthResult<Router> {
    let mut router = Router::new();
    let mut runtimes = HashMap::new();
    _ = runtimes.insert(
        "default".to_string(),
        Runtime {
            auth: default_auth.clone(),
            otp: default_otp,
        },
    );
    for name in [
        "passwordless-no-sender",
        "otp-change-hooks",
        "otp-change-disabled-omitted",
        "otp-change-disabled-false",
        "passwordless-rate-policy",
        "otp-signup-verification",
        "otp-pinned",
        "otp-pinned-consumption",
        "passwordless-hashed",
        "passwordless-custom-hash",
        "passwordless-custom-cipher",
        "passwordless-custom-cipher-failure",
        "passwordless-encrypted-reuse",
        "passwordless-proof",
        "passwordless-proof-explicit",
        "passwordless-disabled",
        "verification-cleanup",
        "verification-no-cleanup",
        "passwordless-numeric-length-zero",
        "passwordless-numeric-length-fraction",
        "passwordless-numeric-length-negative",
        "passwordless-numeric-length-nan",
        "passwordless-numeric-length-negative-infinity",
        "passwordless-numeric-attempts-zero",
        "passwordless-numeric-attempts-fraction",
        "passwordless-numeric-attempts-negative",
        "passwordless-numeric-attempts-nan",
        "passwordless-numeric-attempts-infinity",
        "passwordless-numeric-attempts-negative-infinity",
        "passwordless-numeric-lifetime-zero",
        "passwordless-numeric-lifetime-fraction",
        "passwordless-numeric-lifetime-negative",
        "passwordless-numeric-lifetime-nan",
        "passwordless-numeric-lifetime-infinity",
        "passwordless-numeric-lifetime-negative-infinity",
    ] {
        let proof = name.starts_with("passwordless-proof");
        let mut config = config
            .clone()
            .base_path(format!("/__test/profiles/{name}/api/auth"));
        config.verification.disable_cleanup = name == "verification-no-cleanup";
        let otp = EmailOtpPlugin::new(EmailOtpConfig {
            rate_limit: if name == "passwordless-rate-policy" {
                alibi::EndpointRateLimit {
                    window_seconds: 1.0,
                    max_requests: 2.0,
                }
            } else if name.starts_with("passwordless-custom-") {
                alibi::EndpointRateLimit {
                    window_seconds: 1.0,
                    max_requests: 3.0,
                }
            } else {
                EmailOtpConfig::default().rate_limit
            },
            generate_otp: if name.starts_with("otp-pinned") {
                Some(Arc::new(FixedPinnedOtp))
            } else {
                Some(Arc::new(Sender(outbox.clone())))
            },
            send_verification_otp: (name != "passwordless-no-sender")
                .then(|| Arc::new(Sender(outbox.clone())) as Arc<dyn SendEmailOtp>),
            change_email_enabled: !name.starts_with("otp-change-disabled-"),
            storage: match name {
                "passwordless-hashed" => EmailOtpStorage::Hashed,
                "passwordless-custom-hash"
                | "passwordless-custom-cipher"
                | "passwordless-custom-cipher-failure" => {
                    EmailOtpStorage::Custom(Arc::new(ApplicationCodec {
                        hash: name.ends_with("hash"),
                        reject: name.ends_with("failure"),
                    }))
                }
                "passwordless-encrypted-reuse" => EmailOtpStorage::Encrypted,
                _ => EmailOtpStorage::Plain,
            },
            resend_strategy: if name == "passwordless-encrypted-reuse"
                || name.starts_with("passwordless-custom-")
            {
                OtpResendStrategy::Reuse
            } else {
                OtpResendStrategy::Rotate
            },
            override_default_email_verification: proof,
            send_verification_on_sign_up: matches!(name, "otp-signup-verification" | "otp-pinned"),
            verify_current_email: proof,
            disable_sign_up: name == "passwordless-disabled",
            otp_length: numeric_setting(name, "length", 6.0),
            allowed_attempts: numeric_setting(name, "attempts", 3.0),
            expires_in: numeric_setting(name, "lifetime", 300.0),
            ..Default::default()
        });
        let verification = EmailVerificationPlugin::new()
            .send_on_sign_up(false)
            .auto_sign_in_after_verification(proof || name == "otp-pinned");
        let verification = if name == "passwordless-proof" {
            verification
        } else {
            verification.custom_send_verification_email(Arc::new(CompatVerificationSender {
                outbox: verification_outbox.clone(),
            }))
        };
        let verification = if name == "otp-change-hooks" {
            verification
                .before_email_verification(email_change_hook("before"))
                .after_email_verification(email_change_hook("after"))
        } else {
            verification
        };
        let auth = Arc::new(
            AuthBuilder::new(config.clone())
                .store(crate::backend::store::<TestSchema>(
                    config.clone(),
                    database.clone(),
                ))
                .rate_limit(
                    RateLimitConfig::new()
                        .enabled(
                            name == "passwordless-rate-policy"
                                || name.starts_with("passwordless-custom-"),
                        )
                        .default_limit(std::time::Duration::from_secs(60), 10000),
                )
                .plugin(
                    EmailPasswordPlugin::new()
                        .enable_username(false)
                        .password_min_length(8),
                )
                .plugin(PasswordManagementPlugin::new())
                .plugin(verification)
                .plugin(SessionManagementPlugin::new())
                .plugin(otp.clone())
                .build()
                .await?,
        );
        router = router.nest(
            &config.base_path,
            auth.clone().axum_router().with_state(auth.clone()),
        );
        _ = runtimes.insert(name.to_string(), Runtime { auth, otp });
    }
    let runtimes = Arc::new(runtimes);
    let outbox_for_get = outbox.clone();
    let read_database = database.clone();
    let write_database = database.clone();
    let signup_runtimes = runtimes.clone();
    router = router.route("/__test/server-api/email-otp-signup",post(move |Json(input):Json<Value>| {
        let runtimes=signup_runtimes.clone();
        async move {
            let selected=runtimes.get(input.get("profile").and_then(Value::as_str).unwrap_or("default")).unwrap();
            let endpoint=alibi::endpoint::ServerEndpoint::<Value>::new("email-password","signUpEmail").with_body(&input["body"]).unwrap();
            let options=alibi::endpoint::EndpointOptions{headers:input.get("headers").map(|headers|serde_json::from_value(headers.clone()).unwrap()),..Default::default()};
            match selected.auth.dispatch_endpoint(endpoint,options).await {Ok(output)=>output.into_response().unwrap().into_response(),Err(error)=>error.error.to_auth_response().into_response()}
        }
    }));
    let sending_runtimes = runtimes.clone();
    router = router.route(
        "/__test/server-api/email-otp-send",
        post(move |request: axum::extract::Request| {
            let runtimes = sending_runtimes.clone();
            async move {
                let (parts, body) = request.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let input: Value = serde_json::from_slice(&bytes).unwrap();
                let selected = runtimes
                    .get(input["profile"].as_str().unwrap_or("default"))
                    .unwrap();
                let mut endpoint = alibi::endpoint::ServerEndpoint::<Value>::new(
                    "email-otp",
                    "sendVerificationOTP",
                );
                if let Some(body) = input.get("body") {
                    endpoint = endpoint.with_body(body).unwrap();
                }
                let original = if input["physicalRequest"].as_bool() == Some(true) {
                    let host = parts.headers.get("host").unwrap().to_str().unwrap();
                    let url = url::Url::parse(&format!("http://{host}{}", parts.uri)).unwrap();
                    Some(
                        AuthRequest::from_parts(
                            HttpMethod::Post,
                            parts.uri.path().into(),
                            parts
                                .headers
                                .iter()
                                .filter_map(|(name, value)| {
                                    value
                                        .to_str()
                                        .ok()
                                        .map(|value| (name.to_string(), value.to_owned()))
                                })
                                .collect(),
                            Some(bytes.to_vec()),
                            url.query_pairs()
                                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                                .collect(),
                        )
                        .with_url(url),
                    )
                } else {
                    None
                };
                match selected
                    .auth
                    .dispatch_endpoint(
                        endpoint,
                        alibi::endpoint::EndpointOptions {
                            request: original,
                            headers: input
                                .get("headers")
                                .map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body {
                            response.body = serde_json::to_vec(&*body).unwrap();
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    let checking_runtimes = runtimes.clone();
    router = router.route(
        "/__test/server-api/email-otp-check",
        post(move |Json(input): Json<Value>| {
            let runtimes = checking_runtimes.clone();
            async move {
                let selected = runtimes
                    .get(input["profile"].as_str().unwrap_or("default"))
                    .unwrap();
                let mut endpoint = alibi::endpoint::ServerEndpoint::<Value>::new(
                    "email-otp",
                    "checkVerificationOTP",
                );
                if let Some(body) = input.get("body") {
                    endpoint = endpoint.with_body(body).unwrap();
                }
                match selected
                    .auth
                    .dispatch_endpoint(endpoint, Default::default())
                    .await
                {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body {
                            response.body = serde_json::to_vec(&*body).unwrap();
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    let verifying_runtimes = runtimes.clone();
    router = router.route(
        "/__test/server-api/email-otp-verify",
        post(move |Json(input): Json<Value>| {
            let runtimes = verifying_runtimes.clone();
            async move {
                let selected = runtimes
                    .get(input["profile"].as_str().unwrap_or("default"))
                    .unwrap();
                let mut endpoint =
                    alibi::endpoint::ServerEndpoint::<Value>::new("email-otp", "verifyEmailOTP");
                if let Some(body) = input.get("body") {
                    endpoint = endpoint.with_body(body).unwrap();
                }
                match selected
                    .auth
                    .dispatch_endpoint(
                        endpoint,
                        alibi::endpoint::EndpointOptions {
                            headers: input
                                .get("headers")
                                .map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body {
                            response.body = serde_json::to_vec(&*body).unwrap();
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    let signing_runtimes = runtimes.clone();
    router = router.route(
        "/__test/server-api/email-otp-sign-in",
        post(move |Json(input): Json<Value>| {
            let runtimes = signing_runtimes.clone();
            async move {
                let selected = runtimes
                    .get(input["profile"].as_str().unwrap_or("default"))
                    .unwrap();
                let mut endpoint =
                    alibi::endpoint::ServerEndpoint::<Value>::new("email-otp", "signInEmailOTP");
                if let Some(body) = input.get("body") {
                    endpoint = endpoint.with_body(body).unwrap();
                }
                match selected
                    .auth
                    .dispatch_endpoint(
                        endpoint,
                        alibi::endpoint::EndpointOptions {
                            headers: input
                                .get("headers")
                                .map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body {
                            response.body = serde_json::to_vec(&*body).unwrap();
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    let reset_request_runtimes = runtimes.clone();
    router = router.route(
        "/__test/server-api/email-otp-reset-request",
        post(move |Json(input): Json<Value>| {
            let runtimes = reset_request_runtimes.clone();
            async move {
                let selected = runtimes
                    .get(input["profile"].as_str().unwrap_or("default"))
                    .unwrap();
                let operation = if input["operation"].as_str() == Some("forgetPasswordEmailOTP") {
                    "forgetPasswordEmailOTP"
                } else {
                    "requestPasswordResetEmailOTP"
                };
                let mut endpoint =
                    alibi::endpoint::ServerEndpoint::<Value>::new("email-otp", operation);
                if let Some(body) = input.get("body") {
                    endpoint = endpoint.with_body(body).unwrap();
                }
                match selected
                    .auth
                    .dispatch_endpoint(endpoint, Default::default())
                    .await
                {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) if matches!(error.error, AuthError::CallbackFailure(_)) => {
                        // Match the reference host's treatment of thrown application errors.
                        let mut response = (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"message":"Internal server error"})),
                        )
                            .into_response();
                        response.headers_mut().insert(
                            axum::http::header::CONTENT_TYPE,
                            axum::http::HeaderValue::from_static("application/json"),
                        );
                        response
                    }
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body {
                            response.body = serde_json::to_vec(&*body).unwrap();
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    let reset_runtimes = runtimes.clone();
    router = router.route(
        "/__test/server-api/email-otp-reset",
        post(move |Json(input): Json<Value>| {
            let runtimes = reset_runtimes.clone();
            async move {
                let selected = runtimes.get("default").unwrap();
                let mut endpoint = alibi::endpoint::ServerEndpoint::<Value>::new(
                    "email-otp",
                    "resetPasswordEmailOTP",
                );
                if let Some(body) = input.get("body") {
                    endpoint = endpoint.with_body(body).unwrap();
                }
                match selected
                    .auth
                    .dispatch_endpoint(endpoint, Default::default())
                    .await
                {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body {
                            response.body = serde_json::to_vec(&*body).unwrap();
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    let change_request_runtimes = runtimes.clone();
    router = router.route(
        "/__test/server-api/email-otp-request-change",
        post(move |Json(input): Json<Value>| {
            let runtimes = change_request_runtimes.clone();
            async move {
                let selected = runtimes
                    .get(input["profile"].as_str().unwrap_or("passwordless-disabled"))
                    .unwrap();
                let mut endpoint = alibi::endpoint::ServerEndpoint::<Value>::new(
                    "email-otp",
                    "requestEmailChangeEmailOTP",
                );
                if let Some(body) = input.get("body") {
                    endpoint = endpoint.with_body(body).unwrap();
                }
                match selected
                    .auth
                    .dispatch_endpoint(
                        endpoint,
                        alibi::endpoint::EndpointOptions {
                            headers: input
                                .get("headers")
                                .map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body {
                            response.body = serde_json::to_vec(&*body).unwrap();
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    let change_runtimes = runtimes.clone();
    router = router.route(
        "/__test/server-api/email-otp-change",
        post(move |Json(input): Json<Value>| {
            let runtimes = change_runtimes.clone();
            async move {
                let selected = runtimes
                    .get(input["profile"].as_str().unwrap_or("passwordless-disabled"))
                    .unwrap();
                let mut endpoint = alibi::endpoint::ServerEndpoint::<Value>::new(
                    "email-otp",
                    "changeEmailEmailOTP",
                );
                if let Some(body) = input.get("body") {
                    endpoint = endpoint.with_body(body).unwrap();
                }
                match selected
                    .auth
                    .dispatch_endpoint(
                        endpoint,
                        alibi::endpoint::EndpointOptions {
                            headers: input
                                .get("headers")
                                .map(|headers| serde_json::from_value(headers.clone()).unwrap()),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body {
                            response.body = serde_json::to_vec(&*body).unwrap();
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    let retrieval_runtimes = runtimes.clone();
    router = router.route(
        "/__test/server-api/email-otp-get",
        post(move |Json(input): Json<Value>| {
            let runtimes = retrieval_runtimes.clone();
            async move {
                let selected = runtimes
                    .get(input["profile"].as_str().unwrap_or("default"))
                    .unwrap();
                let mut endpoint =
                    alibi::endpoint::ServerEndpoint::<alibi::utils::json::JsValue>::new(
                        "email-otp",
                        "getVerificationOTP",
                    );
                if let Some(query) = input.get("query") {
                    endpoint = endpoint.with_query(query).unwrap();
                }
                match selected
                    .auth
                    .dispatch_endpoint(endpoint, alibi::endpoint::EndpointOptions::default())
                    .await
                {
                    Ok(output) => output.into_response().unwrap().into_response(),
                    // The TS host catches thrown application codec errors outside better-call.
                    Err(error) if matches!(error.error, AuthError::CallbackFailure(_)) => {
                        let mut response = (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"message":"Internal server error"})),
                        )
                            .into_response();
                        response.headers_mut().insert(
                            axum::http::header::CONTENT_TYPE,
                            axum::http::HeaderValue::from_static("application/json"),
                        );
                        response
                    }
                    Err(error) => {
                        let mut response = error.error.to_auth_response();
                        if let Some(body) = error.body {
                            response.body = serde_json::to_vec(&*body).unwrap();
                        }
                        response.into_response()
                    }
                }
            }
        }),
    );
    let server_runtimes = runtimes.clone();
    router=router.route("/__test/email-otp",get(move |Query(query):Query<CodeQuery>| {
        let outbox=outbox_for_get.clone();async move {Json(outbox.lock().await.get(&format!("{}:{}",query.kind,query.email)).cloned().unwrap_or(Value::Null))}
    })).route("/__test/verification-state",get(move |Query(query):Query<VerificationQuery>| {
        let database=read_database.clone();async move {response(async {
            let rows=verification::Entity::find().filter(verification::Column::Identifier.eq(query.identifier)).order_by_desc(verification::Column::CreatedAt).all(&database).await.map_err(|error|DatabaseError::Query(error.to_string()))?;
            Ok(json!(rows.iter().map(VerificationView::from).collect::<Vec<_>>()))
        }.await)}
    }).post(move |Json(body):Json<VerificationAction>| {
        let database=write_database.clone();let auth=default_auth.clone();async move {response(async {
            let expires_at:DateTime<Utc>=body.expires_at.parse().map_err(|_|AuthError::bad_request("invalid expiresAt"))?;
            if body.action=="seed" {
                let _=auth.store().create_verification(CreateVerification {identifier:body.identifier,value:body.value.ok_or_else(||AuthError::bad_request("value is required"))?,expires_at}).await?;
            } else if body.action=="expire" {
                use alibi::seaorm::sea_orm::sea_query::Expr;
                let _=verification::Entity::update_many().col_expr(verification::Column::ExpiresAt,Expr::value(expires_at)).col_expr(verification::Column::UpdatedAt,Expr::value(Utc::now())).filter(verification::Column::Identifier.eq(body.identifier)).exec(&database).await.map_err(|error|DatabaseError::Query(error.to_string()))?;
            } else {return Err(AuthError::bad_request("unknown verification action"));}
            Ok(json!({"status":true}))
        }.await)}
    })).route("/__test/server-api",post(move |Json(body):Json<Operation>| {
        let runtimes=server_runtimes.clone();async move {response(async {
            let selected=runtimes.get(body.profile.as_deref().unwrap_or("default")).ok_or_else(||AuthError::bad_request("unknown fixture profile"))?;
            match body.operation.as_str() {
                "create-email-otp"=>Ok(json!(selected.otp.create_verification_otp(selected.auth.context(),&body.email,body.kind).await?)),
                "get-email-otp"=>Ok(json!({"otp":selected.otp.get_verification_otp(selected.auth.context(),&body.email,body.kind).await?})),
                "race-email-otp"=> {
                    let mut request=AuthRequest::new(HttpMethod::Post,format!("{}/sign-in/email-otp",selected.auth.config().base_path));
                    request.body=Some(serde_json::to_vec(&json!({"email":body.email,"otp":body.otp.ok_or_else(||AuthError::bad_request("otp is required"))?}))?);
                    _ = request.headers.insert("content-type".into(),"application/json".into());
                    let (left,right)=tokio::join!(selected.auth.handle_request(request.clone()),selected.auth.handle_request(request));
                    let mut results=vec![left,right].into_iter().map(|result| {let response=result.unwrap_or_else(|error|error.to_auth_response());json!({"status":response.status,"body":serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null)})}).collect::<Vec<_>>();
                    results.sort_by_key(|value|value["status"].as_u64().unwrap_or_default());
                    Ok(json!({"results":results}))
                },
                _=>Err(AuthError::bad_request("unknown server operation"))
            }
        }.await)}
    }));
    router = router.route(
        "/__test/email-change-hooks",
        get(|| async { Json(json!({"events":*EMAIL_CHANGE_HOOK_EVENTS.lock().unwrap()})) }).post(
            |Json(body): Json<Value>| async move {
                *EMAIL_CHANGE_HOOK_MODE.lock().unwrap() = (
                    body["stage"].as_str().unwrap().to_owned(),
                    body["error"].as_str().unwrap().to_owned(),
                );
                EMAIL_CHANGE_HOOK_EVENTS.lock().unwrap().clear();
                Json(json!({"events":[]}))
            },
        ),
    );
    Ok(router)
}

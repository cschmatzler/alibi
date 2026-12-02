use super::{
    EmailOtpDelivery, EmailOtpPlugin, EmailOtpType, OtpResendStrategy,
    helpers::{expired_otp, invalid_otp, too_many_attempts, user_not_found},
    types::{
        ChangeEmailRequest, CheckRequest, ConfirmChangeRequest, EmailRequest, PasswordRequest,
        SendRequest, SignInRequest, VerifyRequest, identifier, split_value,
    },
};
use crate::authentication_helpers::{
    find_verification, parse_body, parse_email, prepare_additional_user_fields,
    revoke_unproven_access, session_response,
};
use alibi_core::error::codes;
use alibi_core::{
    AuthContext, AuthError, AuthRequest, AuthResponse, AuthResult, AuthSchema, AuthUser,
    CreateUser, CreateVerification, UpdateUser,
};
use serde_json::{Value, json};

pub(super) enum PreparationError {
    Auth(AuthError),
    InvalidDate,
}
impl From<AuthError> for PreparationError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}
impl From<PreparationError> for AuthError {
    fn from(error: PreparationError) -> Self {
        match error {
            PreparationError::Auth(error) => error,
            PreparationError::InvalidDate => Self::internal("Invalid Date"),
        }
    }
}

impl EmailOtpPlugin {
    pub(super) async fn prepare_code(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        request: Option<&AuthRequest>,
        email: &str,
        otp_type: EmailOtpType,
        identifier_override: Option<String>,
    ) -> Result<(String, CreateVerification), PreparationError> {
        let generated = match &self.config.generate_otp {
            Some(generator) => {
                generator
                    .generate(
                        email,
                        otp_type,
                        &alibi_core::CallbackContext::new(ctx, request),
                    )
                    .await?
            }
            None => None,
        };
        let otp = match generated.filter(|value| !value.is_empty()) {
            Some(value) => value,
            None => super::super::passwordless_numeric::generate_code(self.config.otp_length)?,
        };
        let stored = self.config.storage.store(&otp, &ctx.config).await?;
        let verification = CreateVerification {
            identifier: identifier_override.unwrap_or_else(|| identifier(otp_type, email)),
            value: format!("{stored}:0"),
            expires_at: super::super::passwordless_numeric::expires_at(
                self.config.expires_in,
                false,
            )
            .ok_or(PreparationError::InvalidDate)?,
        };
        Ok((otp, verification))
    }

    pub(super) async fn issue_code(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        request: Option<&AuthRequest>,
        email: &str,
        otp_type: EmailOtpType,
        identifier_override: Option<String>,
    ) -> AuthResult<Option<String>> {
        let key = identifier_override.unwrap_or_else(|| identifier(otp_type, email));
        let (otp, data) = match self
            .prepare_code(ctx, request, email, otp_type, Some(key.clone()))
            .await
        {
            Ok(prepared) => prepared,
            Err(PreparationError::InvalidDate) => {
                ctx.verifications().delete(&key).await?;
                return Err(AuthError::internal("Invalid Date"));
            }
            Err(error) => return Err(error.into()),
        };
        let verifications = ctx.verifications();
        verifications.delete(&data.identifier).await?;
        let Some(stored) = verifications.create_or_find(data.clone()).await? else {
            return Ok(None);
        };
        if stored.value()? == data.value {
            return Ok((!otp.is_empty()).then_some(otp));
        }
        if let Some(reused) = self.reuse_code(ctx, &data.identifier).await? {
            return Ok(Some(reused));
        }
        Ok(verifications
            .update(
                &data.identifier,
                alibi_core::UpdateVerification {
                    additional_fields: Default::default(),
                    value: Some(data.value),
                    expires_at: Some(data.expires_at),
                },
            )
            .await?
            .and_then(|_| (!otp.is_empty()).then_some(otp)))
    }

    async fn reuse_code(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        key: &str,
    ) -> AuthResult<Option<String>> {
        let Some(value) = find_verification(ctx, key)
            .await?
            .filter(|value| !value.is_expired())
        else {
            return Ok(None);
        };
        let (stored, attempts) = split_value(value.value()?);
        if super::super::passwordless_numeric::attempts_number(attempts) >= self.allowed_attempts()
        {
            return Ok(None);
        }
        let Some(otp) = self
            .config
            .storage
            .reusable(stored, &ctx.config)
            .await?
            .filter(|otp| !otp.is_empty())
        else {
            return Ok(None);
        };
        let expires_at =
            super::super::passwordless_numeric::expires_at(self.config.expires_in, false)
                .ok_or_else(|| AuthError::internal("Invalid Date"))?;
        Ok(ctx
            .verifications()
            .update(
                key,
                alibi_core::UpdateVerification {
                    additional_fields: Default::default(),
                    expires_at: Some(expires_at),
                    ..Default::default()
                },
            )
            .await?
            .filter(|updated| {
                updated
                    .value()
                    .is_ok_and(|value| split_value(value).0 == stored)
            })
            .map(|_| otp))
    }

    async fn resolve_code(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        request: Option<&AuthRequest>,
        email: &str,
        otp_type: EmailOtpType,
    ) -> AuthResult<Option<String>> {
        let key = identifier(otp_type, email);
        if self.config.resend_strategy == OtpResendStrategy::Reuse
            && let Some(otp) = self.reuse_code(ctx, &key).await?
        {
            return Ok(Some(otp));
        }
        self.issue_code(ctx, request, email, otp_type, Some(key))
            .await
    }

    pub(super) async fn deliver(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        request: Option<&AuthRequest>,
        email: &str,
        otp: String,
        otp_type: EmailOtpType,
    ) -> AuthResult<()> {
        let sender = self.config.send_verification_otp.as_ref().ok_or_else(|| {
            AuthError::CallbackFailure(Box::new(AuthError::internal(
                "sendVerificationOTP is not a function",
            )))
        })?;
        let sender = sender.clone();
        let context = alibi_core::CallbackContext::new(ctx, request);
        let delivery = EmailOtpDelivery {
            email: email.to_owned(),
            otp,
            otp_type,
        };
        crate::authentication_helpers::run_owned_notification(
            ctx,
            async move { sender.send(&delivery, &context).await },
            ctx.config.awaited_notification_errors,
        )
        .await
    }

    fn allowed_attempts(&self) -> f64 {
        if self.config.allowed_attempts == 0.0 || self.config.allowed_attempts.is_nan() {
            3.0
        } else {
            self.config.allowed_attempts
        }
    }

    /// Consume is the authorization gate. A wrong code recreates the record
    /// with its original deadline and incremented budget, matching 1.7.6.
    async fn consume_code(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        key: &str,
        otp: &str,
    ) -> AuthResult<()> {
        self.verify_code(ctx, key, otp, false).await
    }

    async fn verify_code(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        key: &str,
        otp: &str,
        restore: bool,
    ) -> AuthResult<()> {
        if let Some(existing) = find_verification(ctx, key).await?
            && existing.is_expired()
        {
            return Err(expired_otp());
        }
        let value = ctx
            .verifications()
            .consume(key)
            .await?
            .ok_or_else(invalid_otp)?;
        let (stored, attempts) = split_value(value.value()?);
        if super::super::passwordless_numeric::attempts_number(attempts) >= self.allowed_attempts()
        {
            return Err(too_many_attempts());
        }
        if !self.config.storage.verify(stored, otp, &ctx.config).await? {
            _ = ctx
                .verifications()
                .restore(
                    CreateVerification {
                        identifier: key.to_owned(),
                        value: format!("{stored}:{}", attempts + 1),
                        expires_at: value.expires_at()?,
                    }
                    .into(),
                    &value,
                )
                .await?;
            return Err(invalid_otp());
        }
        if restore {
            let restored = ctx
                .verifications()
                .restore(
                    CreateVerification {
                        identifier: key.to_owned(),
                        value: value.value()?.to_owned(),
                        expires_at: value.expires_at()?,
                    }
                    .into(),
                    &value,
                )
                .await?
                .ok_or_else(|| AuthError::Api {
                    status: 500,
                    code: None,
                    message: "Unable to complete OTP verification".into(),
                })?;
            if restored.value()? != value.value()? {
                return Err(invalid_otp());
            }
        }
        Ok(())
    }

    /// Spend a checked reset code inside the reset transaction when codes live
    /// in the database, otherwise now. A code another reset spent or changed
    /// meanwhile no longer matches and rolls the reset back.
    async fn reset_proof(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        key: &str,
        otp: &str,
    ) -> AuthResult<super::super::helpers::ResetProof> {
        let Some(consumption) = ctx.verifications().transactional_consumption(key).await? else {
            self.consume_code(ctx, key, otp).await?;
            return Ok(super::super::helpers::ResetProof::Spent);
        };
        let existing = find_verification(ctx, key).await?.ok_or_else(invalid_otp)?;
        let checked = split_value(existing.value()?).0.to_owned();
        let allowed_attempts = self.allowed_attempts();
        Ok(super::super::helpers::ResetProof::InTransaction {
            consumption,
            check: Box::new(move |consumed| {
                let consumed = consumed.ok_or_else(invalid_otp)?;
                let (stored, attempts) = split_value(consumed.value()?);
                if super::super::passwordless_numeric::attempts_number(attempts) >= allowed_attempts
                {
                    return Err(too_many_attempts());
                }
                if stored != checked {
                    return Err(invalid_otp());
                }
                Ok(())
            }),
        })
    }

    pub(super) async fn send_verification(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        let body: SendRequest = match parse_body(req) {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
        self.send_verification_core(Some(req), ctx, body).await
    }

    pub(super) async fn send_verification_core(
        &self,
        request: Option<&AuthRequest>,
        ctx: &AuthContext<impl AuthSchema>,
        body: SendRequest,
    ) -> AuthResult<AuthResponse> {
        if self.config.send_verification_otp.is_none() {
            return Err(AuthError::bad_request(
                "send email verification is not implemented",
            ));
        }
        let email = parse_email(&body.email)?;
        if body.otp_type == EmailOtpType::ChangeEmail {
            return Err(AuthError::bad_request("Invalid OTP type"));
        }
        let otp = match self.resolve_code(ctx, request, &email, body.otp_type).await {
            Ok(otp) => otp,
            Err(AuthError::Internal(_)) => return Ok(AuthResponse::new(500)),
            Err(error) => return Err(error),
        };
        let should_send = body.otp_type == EmailOtpType::SignIn && !self.config.disable_sign_up;
        let user = ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&email))
            .await?;
        if user.is_none() && !should_send {
            ctx.verifications()
                .delete(&identifier(body.otp_type, &email))
                .await?;
            return AuthResponse::json(200, &json!({"success":true})).map_err(AuthError::from);
        }
        let Some(otp) = otp else {
            if should_send {
                return Err(AuthError::verification_creation_failed());
            }
            return AuthResponse::json(200, &json!({"success":true})).map_err(AuthError::from);
        };
        self.deliver(
            ctx,
            request,
            user.as_ref().and_then(AuthUser::email).unwrap_or(&email),
            otp,
            body.otp_type,
        )
        .await?;
        AuthResponse::json(200, &json!({"success":true})).map_err(AuthError::from)
    }

    pub(super) async fn check_verification(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        let body: CheckRequest = match parse_body(req) {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
        self.check_verification_core(ctx, body).await
    }

    pub(super) async fn check_verification_core(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        body: CheckRequest,
    ) -> AuthResult<AuthResponse> {
        let email = parse_email(&body.email)?;
        let key = identifier(body.otp_type, &email);
        self.verify_code(ctx, &key, &body.otp, true).await?;
        if ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&email))
            .await?
            .is_none()
        {
            return Err(user_not_found());
        }
        AuthResponse::json(200, &json!({"success":true})).map_err(AuthError::from)
    }

    pub(super) async fn verify_email(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        let body: VerifyRequest = match parse_body(req) {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
        self.verify_email_core(req, ctx, body).await
    }

    pub(super) async fn verify_email_core(
        &self,
        req: &impl alibi_core::session::SessionRequest,
        ctx: &AuthContext<impl AuthSchema>,
        body: VerifyRequest,
    ) -> AuthResult<AuthResponse> {
        let email = parse_email(&body.email)?;
        self.consume_code(
            ctx,
            &identifier(EmailOtpType::EmailVerification, &email),
            &body.otp,
        )
        .await?;
        let user = ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&email))
            .await?
            .ok_or_else(user_not_found)?;
        let settings = self.verification_settings(ctx);
        if let Some(hook) = &settings.before {
            hook(&ctx.user_view(&user)?).await?;
        }
        let updated = ctx
            .database
            .update_user_record(
                &user.id(),
                UpdateUser {
                    email: Some(email),
                    email_verified: Some(true),
                    ..Default::default()
                },
            )
            .await?;
        if let Some(hook) = &settings.after {
            hook(&ctx.user_view(&updated)?).await?;
        }
        if settings.auto_sign_in {
            let (payload, mut response) = session_response(ctx, req, updated).await?;
            response.body = serde_json::to_vec(
                &json!({"status":true,"token":payload.get("token"),"user":payload.get("user")}),
            )?;
            return Ok(response);
        }
        AuthResponse::json(
            200,
            &json!({"status":true,"token":null,"user":ctx.user_view(&updated)?}),
        )
        .map_err(AuthError::from)
    }

    pub(super) async fn sign_in(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        // Additional user inputs apply only when creating a new identity.
        let ignored = &["username", "displayUsername"][..];
        let body: SignInRequest =
            match crate::authentication_helpers::parse_body_with_ignored_fields(req, ignored) {
                Ok(value) => value,
                Err(response) => return Ok(response),
            };
        self.sign_in_core(req, ctx, body, req.body_as_json()?).await
    }

    pub(super) async fn sign_in_core(
        &self,
        req: &impl alibi_core::session::SessionRequest,
        ctx: &AuthContext<impl AuthSchema>,
        body: SignInRequest,
        raw: alibi_core::utils::json::JsValue,
    ) -> AuthResult<AuthResponse> {
        let username_enabled = ctx
            .get_metadata("username.enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let email = body.email.to_lowercase();
        self.consume_code(ctx, &identifier(EmailOtpType::SignIn, &email), &body.otp)
            .await?;
        let user = match ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&email))
            .await?
        {
            Some(user) if !user.email_verified() => revoke_unproven_access(ctx, &user.id())
                .await?
                .ok_or_else(invalid_otp)?,
            Some(user) => user,
            None if self.config.disable_sign_up => return Err(invalid_otp()),
            None => {
                let mut body = body;
                if username_enabled {
                    body.username = raw
                        .get("username")
                        .filter(|value| !matches!(value, alibi_core::utils::json::JsValue::Null))
                        .cloned();
                    body.display_username = raw
                        .get("displayUsername")
                        .filter(|value| !matches!(value, alibi_core::utils::json::JsValue::Null))
                        .cloned();
                }
                let mut data = CreateUser::new()
                    .with_email(email)
                    .with_name(body.name.unwrap_or_default())
                    .with_email_verified(true);
                data.image = body.image;
                if let Some(fields) = raw.as_object() {
                    for (key, value) in fields {
                        if !matches!(
                            key.as_str(),
                            Some(
                                "email" | "otp" | "name" | "image" | "username" | "displayUsername"
                            )
                        ) {
                            _ = data
                                .additional_fields
                                .insert(key.require_str()?.to_owned(), value.clone());
                        }
                    }
                }
                if let Some(username) = body.username {
                    _ = data.additional_fields.insert("username".into(), username);
                }
                if let Some(display) = body.display_username {
                    _ = data
                        .additional_fields
                        .insert("displayUsername".into(), display);
                }
                super::super::helpers::apply_default_role(ctx, &mut data);
                prepare_additional_user_fields(ctx, &mut data)?;
                ctx.database
                    .create_user_with_source_record(
                        data,
                        alibi_core::user_validation::UserValidationSource::creation("email-otp"),
                    )
                    .await?
            }
        };
        session_response(ctx, req, user)
            .await
            .map(|(_, response)| response)
    }

    pub(super) async fn request_password_reset(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        let body: EmailRequest = match parse_body(req) {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
        self.request_password_reset_core(Some(req), ctx, body).await
    }

    pub(super) async fn request_password_reset_core(
        &self,
        request: Option<&AuthRequest>,
        ctx: &AuthContext<impl AuthSchema>,
        body: EmailRequest,
    ) -> AuthResult<AuthResponse> {
        let email = parse_email(&body.email)?;
        let otp = match self
            .resolve_code(ctx, request, &email, EmailOtpType::ForgetPassword)
            .await
        {
            Ok(otp) => otp,
            Err(AuthError::Internal(_)) => return Ok(AuthResponse::new(500)),
            Err(error) => return Err(error),
        };
        if let Some(user) = ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&email))
            .await?
        {
            if let Some(otp) = otp {
                self.deliver(
                    ctx,
                    request,
                    user.email().unwrap_or(&email),
                    otp,
                    EmailOtpType::ForgetPassword,
                )
                .await?;
            }
        } else {
            ctx.verifications()
                .delete(&identifier(EmailOtpType::ForgetPassword, &email))
                .await?;
        }
        AuthResponse::json(200, &json!({"success":true})).map_err(AuthError::from)
    }

    pub(super) async fn reset_password(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        let body: PasswordRequest = match parse_body(req) {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
        self.reset_password_core(ctx, body).await
    }

    pub(super) async fn reset_password_core(
        &self,
        ctx: &AuthContext<impl AuthSchema>,
        body: PasswordRequest,
    ) -> AuthResult<AuthResponse> {
        let email = parse_email(&body.email)?;
        let settings = self.password_settings(ctx);
        alibi_core::utils::password::validate_password(
            &body.password,
            settings.minimum,
            settings.maximum,
            ctx,
        )?;
        let key = identifier(EmailOtpType::ForgetPassword, &email);
        self.verify_code(ctx, &key, &body.otp, true).await?;
        let user = ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&email))
            .await?
            .ok_or_else(user_not_found)?;
        let password = ctx
            .hash_password(settings.hasher.as_ref(), &body.password)
            .await?;
        let proof = self.reset_proof(ctx, &key, &body.otp).await?;
        super::super::helpers::reset_credential_password(
            ctx,
            &user.id(),
            password,
            settings.revoke_sessions,
            proof,
        )
        .await?;
        if let Some(hook) = &settings.on_reset {
            hook(serde_json::to_value(ctx.user_view(&user)?)?).await?;
        }
        if !user.email_verified() {
            _ = ctx
                .database
                .update_user_record(
                    &user.id(),
                    UpdateUser {
                        email_verified: Some(true),
                        ..Default::default()
                    },
                )
                .await?;
        }
        AuthResponse::json(200, &json!({"success":true})).map_err(AuthError::from)
    }

    pub(super) async fn request_email_change(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        let body: ChangeEmailRequest = match parse_body(req) {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
        self.request_email_change_core(req, ctx, body).await
    }

    pub(super) async fn request_email_change_core(
        &self,
        req: &impl alibi_core::session::SessionRequest,
        ctx: &AuthContext<impl AuthSchema>,
        body: ChangeEmailRequest,
    ) -> AuthResult<AuthResponse> {
        let (user, _) = require_authoritative_session(ctx, req).await?;
        if !self.config.change_email_enabled {
            return Err(AuthError::bad_request("Change email with OTP is disabled"));
        }
        let email = user.email().unwrap_or_default().to_lowercase();
        let new_email = parse_email(&body.new_email)?;
        if new_email == email {
            return Err(AuthError::bad_request("Email is the same"));
        }
        if self.config.verify_current_email {
            let otp = body
                .otp
                .filter(|value| !value.is_empty())
                .ok_or_else(|| AuthError::bad_request("OTP is required to verify current email"))?;
            self.consume_code(
                ctx,
                &identifier(EmailOtpType::EmailVerification, &email),
                &otp,
            )
            .await?;
        }
        let key = identifier(
            EmailOtpType::ChangeEmail,
            &format!("{}:{new_email}", user.id()),
        );
        let otp = match self
            .issue_code(
                ctx,
                req.physical_request(),
                &new_email,
                EmailOtpType::ChangeEmail,
                Some(key.clone()),
            )
            .await
        {
            Ok(otp) => otp,
            Err(AuthError::Internal(_)) => return Ok(AuthResponse::new(500)),
            Err(error) => return Err(error),
        };
        if ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&new_email))
            .await?
            .is_some()
        {
            ctx.verifications().delete(&key).await?;
        } else if let Some(otp) = otp {
            self.deliver(
                ctx,
                req.physical_request(),
                &new_email,
                otp,
                EmailOtpType::ChangeEmail,
            )
            .await?;
        }
        AuthResponse::json(200, &json!({"success":true})).map_err(AuthError::from)
    }

    pub(super) async fn change_email(
        &self,
        req: &AuthRequest,
        ctx: &AuthContext<impl AuthSchema>,
    ) -> AuthResult<AuthResponse> {
        let body: ConfirmChangeRequest = match parse_body(req) {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
        self.change_email_core(req, ctx, body).await
    }

    pub(super) async fn change_email_core(
        &self,
        req: &impl alibi_core::session::SessionRequest,
        ctx: &AuthContext<impl AuthSchema>,
        body: ConfirmChangeRequest,
    ) -> AuthResult<AuthResponse> {
        let otp = body.otp;
        let (user, session) = require_authoritative_session(ctx, req).await?;
        if !self.config.change_email_enabled {
            return Err(AuthError::bad_request("Change email with OTP is disabled"));
        }
        let email = user.email().unwrap_or_default().to_lowercase();
        let new_email = parse_email(&body.new_email)?;
        if new_email == email {
            return Err(AuthError::bad_request("Email is the same"));
        }
        self.consume_code(
            ctx,
            &identifier(
                EmailOtpType::ChangeEmail,
                &format!("{}:{new_email}", user.id()),
            ),
            &otp,
        )
        .await?;
        let current = ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&email))
            .await?
            .ok_or_else(user_not_found)?;
        if ctx
            .database
            .get_user_by_email_record(&alibi_core::utils::json::JsString::from(&new_email))
            .await?
            .is_some()
        {
            return Err(AuthError::bad_request("Email already in use"));
        }
        let settings = self.verification_settings(ctx);
        if let Some(hook) = &settings.before {
            hook(&ctx.user_view(&current)?)
                .await
                .map_err(crate::helpers::callback_failure)?;
        }
        let updated = ctx
            .database
            .update_user_record(
                &current.id(),
                UpdateUser {
                    email: Some(new_email),
                    email_verified: Some(true),
                    ..Default::default()
                },
            )
            .await?;
        if let Some(hook) = &settings.after {
            hook(&ctx.user_view(&updated)?)
                .await
                .map_err(crate::helpers::callback_failure)?;
        }
        Ok(AuthResponse::json(200, &json!({"success":true}))
            .map_err(AuthError::from)?
            .with_header(
                "Set-Cookie",
                alibi_core::utils::cookie_utils::create_session_cookie(
                    &session.token,
                    &ctx.config,
                )?,
            ))
    }
}

async fn require_authoritative_session<S: AuthSchema>(
    ctx: &AuthContext<S>,
    req: &impl alibi_core::session::SessionRequest,
) -> AuthResult<(S::User, alibi_core::wire::SessionView)> {
    ctx.require_session(req).await.map_err(|error| match error {
        AuthError::Unauthenticated | AuthError::SessionNotFound => AuthError::Upstream {
            status: 401,
            code: codes::UNAUTHORIZED,
            message: "Unauthorized",
        },
        error => error,
    })
}

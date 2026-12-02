use alibi_core::AuthContext;
use alibi_core::AuthResponse;
use alibi_core::AuthResult;
use alibi_core::utils::url::append_query_params;

pub(in crate::oauth::handlers) fn redirect_response(location: &str) -> AuthResponse {
    AuthResponse::new(302)
        .with_header("content-type", "application/json")
        .with_header("Location", location)
}

pub(in crate::oauth::handlers) fn redirect_error_response(
    target: &str,
    code: &str,
    description: Option<&str>,
) -> AuthResult<AuthResponse> {
    let description = description
        .filter(|value| !value.is_empty())
        .map(|value| ("error_description", value));
    let location = append_query_params(target, [("error", code)].into_iter().chain(description))?;
    Ok(redirect_response(&location))
}

pub(in crate::oauth::handlers) fn auth_base_url(
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> String {
    format!(
        "{}{}",
        ctx.config.base_url.trim_end_matches('/'),
        ctx.config.base_path
    )
}

pub(in crate::oauth::handlers) fn build_default_error_url(
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> String {
    ctx.config
        .api_error_url
        .as_ref()
        .filter(|value| !value.is_empty())
        .cloned()
        .unwrap_or_else(|| format!("{}/error", auth_base_url(ctx)))
}

pub(in crate::oauth) fn callback_failure_redirect(
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
    error: &str,
) -> AuthResult<AuthResponse> {
    redirect_error_response(&build_default_error_url(ctx), error, None)
}

pub(crate) fn ambiguous_account_sign_in_response(
    ctx: &AuthContext<impl alibi_core::AuthSchema>,
) -> AuthResult<AuthResponse> {
    callback_failure_redirect(ctx, "internal_server_error")
}

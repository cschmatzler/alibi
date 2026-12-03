//! Per-capability fixture profiles, mirroring `reference-server/fixtures`.

pub(crate) mod additional_fields_fixture;
pub(crate) mod admin_banned_message_fixture;
pub(crate) mod admin_permission_fixture;
pub(crate) mod anonymous_fixture;
pub(crate) mod api_key_background_fixture;
pub(crate) mod api_key_generation_fixture;
pub(crate) mod api_key_hook_fixture;
pub(crate) mod api_key_options_fixture;
pub(crate) mod api_key_schema_fixture;
pub(crate) mod api_key_storage_fixture;
pub(crate) mod apple_provider_fixture;
pub(crate) mod atlassian_provider_fixture;
pub(crate) mod bearer_fixture;
pub(crate) mod captcha_fixture;
pub(crate) mod cimd_discovery_fixture;
pub(crate) mod cimd_validation_fixture;
pub(crate) mod client_ip_fixture;
pub(crate) mod cloudflare_provider_fixture;
pub(crate) mod cognito_provider_fixture;
pub(crate) mod compromised_password_fixture;
pub(crate) mod custom_session_fixture;
pub(crate) mod database_limits_fixture;
pub(crate) mod device_fixture;
pub(crate) mod dispatch_fixture;
pub(crate) mod dropbox_provider_fixture;
pub(crate) mod electron_fixture;
pub(crate) mod expo_fixture;
pub(crate) mod facebook_provider_fixture;
pub(crate) mod figma_provider_fixture;
pub(crate) mod framework_fixture;
pub(crate) mod google_id_token_fixture;
pub(crate) mod huggingface_provider_fixture;
pub(crate) mod invitation_fixture;
pub(crate) mod jwt_fixture;
pub(crate) mod jwt_keyring_fixture;
pub(crate) mod jwt_remote_fixture;
pub(crate) mod kakao_provider_fixture;
pub(crate) mod kick_provider_fixture;
pub(crate) mod last_login_method_fixture;
pub(crate) mod lifecycle_fixture;
pub(crate) mod line_provider_fixture;
pub(crate) mod mcp_admission_fixture;
pub(crate) mod memory_adapter_fixture;
pub(crate) mod multiple_session_fixture;
pub(crate) mod oauth_proxy_fixture;
pub(crate) mod one_tap_fixture;
pub(crate) mod one_time_token_fixture;
pub(crate) mod open_api_fixture;
pub(crate) mod organization_creation_fixture;
pub(crate) mod organization_creation_hooks_fixture;
pub(crate) mod organization_deletion_hooks_fixture;
pub(crate) mod organization_invitation_acceptance_fixture;
pub(crate) mod organization_invitation_lifecycle_fixture;
pub(crate) mod organization_member_addition_fixture;
pub(crate) mod organization_member_removal_hooks_fixture;
pub(crate) mod organization_member_role_hooks_fixture;
pub(crate) mod organization_membership_policy_fixture;
pub(crate) mod organization_timestamp_fixture;
pub(crate) mod organization_transport_probe;
pub(crate) mod organization_update_hooks_fixture;
pub(crate) mod passkey_authentication_fixture;
pub(crate) mod passkey_fixture;
pub(crate) mod passkey_registration_fixture;
pub(crate) mod passwordless_context;
pub(crate) mod passwordless_numeric_fixture;
pub(crate) mod physical_cookie_fixture;
pub(crate) mod rate_limit_fixture;
pub(crate) mod server_endpoint_fixture;
pub(crate) mod session_cookie_cache_fixture;
pub(crate) mod session_fields_fixture;
pub(crate) mod set_password_fixture;
pub(crate) mod signup_policy_fixture;
pub(crate) mod siwe_fixture;
pub(crate) mod social_provider_fixture;
pub(crate) mod team_config_fixture;
pub(crate) mod team_fixture;
pub(crate) mod two_factor_delivery_fixture;
pub(crate) mod two_factor_otp_fixture;
pub(crate) mod two_factor_pending_lookup_fixture;
pub(crate) mod two_factor_policy_fixture;
pub(crate) mod two_factor_totp_fixture;
pub(crate) mod user_lifecycle_fixture;
pub(crate) mod user_validation_fixture;
pub(crate) mod verification_storage_fixture;

pub(crate) mod managed_secrets_fixture;

pub(crate) mod linear_provider_fixture;
pub(crate) mod linkedin_provider_fixture;
pub(crate) mod microsoft_provider_fixture;

pub(crate) mod naver_provider_fixture;

pub(crate) mod notion_provider_fixture;
pub(crate) mod paybin_provider_fixture;

pub(crate) mod polar_provider_fixture;

pub(crate) mod paypal_provider_fixture;
pub(crate) mod railway_provider_fixture;
pub(crate) mod reddit_provider_fixture;

pub(crate) mod provider_batch_fixture;

pub(crate) mod generic_token_params_fixture;
pub(crate) mod oauth_memory_fixture;
pub(crate) mod oauth_popup_fixture;

pub(crate) mod generic_discovery_fixture;
pub(crate) mod session_adapter_failure_fixture;

pub(crate) mod api_error_fixture;
pub(crate) mod error_page_fixture;
pub(crate) mod delete_hooks_fixture;
pub(crate) mod postgres_schema_fixture;
pub(crate) mod two_factor_table_fixture;

pub(crate) mod application_device_grant_fixture;

pub(crate) mod server_error_fixture;

pub(crate) mod oauth_provider_fixture;
pub(crate) mod oauth_authorization_urls_fixture;
pub(crate) mod oauth_request_values_fixture;
pub(crate) mod secret_rotation_fixture;

pub(crate) mod sso_fixture;
pub(crate) mod sso_memory_fixture;
pub(crate) mod request_state_fixture;
pub(crate) mod startup_diagnostics_fixture;
pub(crate) mod context_defaults_fixture;
pub(crate) mod stripe_fixture;

#[path = "../../../../support/sso_dns.rs"]
pub(crate) mod sso_dns_fixture;

pub(crate) mod scim_fixture;
pub(crate) mod scim_memory_fixture;

pub(crate) mod sso_date_fixture;

fn native_json(value: &(impl serde::Serialize + ?Sized)) -> axum::response::Response {
    use axum::response::IntoResponse;

    match alibi::utils::json::to_vec(value) {
        Ok(body) => (
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response(),
        Err(error) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            error.to_string(),
        )
            .into_response(),
    }
}

fn mapper_receipt_json(
    receipts: &std::sync::Mutex<Vec<alibi::utils::json::JsValue>>,
) -> axum::response::Response {
    let values = receipts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    native_json(&values)
}
pub(crate) mod cli_info_fixture;
pub(crate) mod cli_secret_fixture;
pub(crate) mod instrumentation_fixture;
pub(crate) mod redis_storage_fixture;
pub(crate) mod schema_validation_fixture;
pub(crate) mod telemetry_fixture;
pub(crate) mod test_utils_fixture;
pub(crate) mod base_url_fixture;
pub(crate) mod utility_fixture;

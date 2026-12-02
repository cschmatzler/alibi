//! Refresh grants bind retained authority to its client and atomically rotate it.
use super::OAuthProviderPlugin;
use alibi_core::endpoint::EndpointResponse;
use alibi_core::session::SessionRequest;
use alibi_core::store::{OAuthToken, OAuthTokenKind};
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthContext, AuthResult, AuthSchema, AuthSession};
use serde_json::{Value, json};
impl OAuthProviderPlugin {
    pub(super) async fn refresh_grant<S: AuthSchema>(
        &self,
        body: &Value,
        req: &impl SessionRequest,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let credentials =
            match Box::pin(super::credentials::extract(body, req, ctx, self, "token")).await? {
                Ok(credentials) => credentials,
                Err(response) => return Ok(no_store(response)),
            };
        if credentials.client_id.is_empty() {
            return error("invalid_request", "Missing required client_id");
        }
        let token = body
            .get("refresh_token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if token.is_empty() {
            return error(
                "invalid_request",
                "Missing a required refresh_token for refresh_token grant",
            );
        }
        // RFC 6749 §5.2: an unknown or unauthenticated client is
        // `invalid_client`, so resolve it before the refresh token lookup can
        // report `invalid_grant`.
        let client = match Box::pin(credentials.authenticate(ctx, self)).await? {
            Ok(client) => client,
            Err(response) => return Ok(no_store(response)),
        };
        if !super::authentication::client_allows_grant(&client, "refresh_token") {
            return error(
                "unauthorized_client",
                "client is not authorized to use grant type refresh_token",
            );
        }
        let Some(decoded) = Box::pin(self.decode_refresh_token(token)).await? else {
            return error("invalid_token", "refresh token not found");
        };
        let protected = Box::pin(self.hash_token(&decoded.token, "refresh_token")).await?;
        let Some(original) = Box::pin(
            ctx.database
                .get_oauth_token(OAuthTokenKind::Refresh, &protected),
        )
        .await?
        else {
            return error("invalid_grant", "session not found");
        };
        if original.client_id != credentials.client_id || original.expires_at < chrono::Utc::now() {
            return error("invalid_grant", "invalid refresh token");
        }
        let requested_resources = super::resource_policy::resource_list(body.get("resource"))
            .into_iter()
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        let original_resources =
            super::resource_policy::resource_list(original.metadata.get("resources"));
        if !requested_resources.is_empty()
            && original
                .metadata
                .get("resources")
                .is_some_and(|value| !value.is_null())
            && requested_resources
                .iter()
                .any(|resource| !original_resources.contains(resource))
        {
            return error("invalid_target", "requested resource invalid");
        }
        let requested_resource_value =
            (!requested_resources.is_empty()).then(|| json!(requested_resources));
        let original_scopes = original
            .metadata
            .get("scopes")
            .and_then(Value::as_array)
            .map(|values| values.iter().filter_map(Value::as_str).collect::<Vec<_>>())
            .unwrap_or_default();
        let scopes = body.get("scope").and_then(Value::as_str).map_or_else(
            || original_scopes.clone(),
            |value| value.split(' ').collect(),
        );
        for scope in &scopes {
            if !original_scopes.contains(scope) {
                return error("invalid_scope", &format!("unable to issue scope {scope}"));
            }
        }
        let ceiling = client
            .metadata
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .split(' ')
            .collect::<Vec<_>>();
        let invalid = scopes
            .iter()
            .filter(|scope| !ceiling.contains(scope))
            .copied()
            .collect::<Vec<_>>();
        if !invalid.is_empty() {
            return error(
                "invalid_scope",
                &format!("The following scopes are invalid: {}", invalid.join(", ")),
            );
        }
        // A session-bound refresh token is never rotated, so presenting one
        // that was retired with its session is not replay and must not tear
        // down the client's other grants.
        let active_session = Box::pin(active_session_id(ctx, &original)).await?;
        if active_session.is_none() && is_session_bound(&original, &original_scopes) {
            return error("invalid_grant", "invalid refresh token");
        }
        if original
            .metadata
            .get("revoked")
            .is_some_and(|value| !value.is_null())
        {
            let within = original
                .metadata
                .get("rotatedAt")
                .is_some_and(|value| !value.is_null())
                && original
                    .metadata
                    .get("rotationReplayExpiresAt")
                    .and_then(Value::as_str)
                    .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                    .is_some_and(|deadline| deadline >= chrono::Utc::now());
            if within {
                let resource = requested_resource_value
                    .as_ref()
                    .or_else(|| original.metadata.get("resources"));
                let policy = match Box::pin(self.admit_resources(
                    ctx,
                    &original.client_id,
                    &scopes,
                    resource,
                ))
                .await
                {
                    Ok(policy) => policy,
                    Err(error) => {
                        let mut response = EndpointResponse::error(error.error);
                        if let Some(body) = error.body {
                            response = response.with_error_body(*body);
                        }
                        return Ok(no_store(response));
                    }
                };
                let scopes = policy.scopes.iter().map(String::as_str).collect::<Vec<_>>();
                let mut replay_params =
                    super::OAuthTokenIssueParams::new(client.clone(), policy.scopes.clone());
                replay_params.refresh_token = Some(original.clone());
                let confirmation =
                    match Box::pin(self.resolve_dpop_binding(ctx, req, &replay_params, &policy))
                        .await
                    {
                        Ok(value) => value,
                        Err(error) => {
                            let mut response = EndpointResponse::error(error.error);
                            if let Some(body) = error.body {
                                response = response.with_error_body(*body);
                            }
                            return Ok(no_store(response));
                        }
                    };

                if let Some(ciphertext) = original
                    .metadata
                    .get("rotationReplayResponse")
                    .and_then(Value::as_str)
                {
                    let decoded = crate::token_crypto::decrypt_with_config(ciphertext, &ctx.config)
                        .and_then(|plain| {
                            serde_json::from_str::<Value>(&plain)
                                .map_err(alibi_core::AuthError::from)
                        });
                    if let Ok(replay) = decoded
                        && replay.get("request")
                            == Some(&replay_request(
                                &scopes,
                                body,
                                original.metadata.get("resources"),
                                confirmation.as_ref(),
                            ))
                        && let Some(mut response) = replay
                            .get("response")
                            .filter(|value| valid_replay_response(value))
                            .and_then(Value::as_object)
                            .cloned()
                        && let Some(expires) = response.get("expires_at").and_then(Value::as_f64)
                    {
                        let now =
                            json!(chrono::Utc::now().timestamp())
                                .as_f64()
                                .ok_or_else(|| {
                                    alibi_core::AuthError::internal("Invalid refresh replay time")
                                })?;
                        _ = response.insert("expires_in".into(), json!((expires - now).max(0.0)));
                        return Ok(no_store(EndpointResponse::json(&response)?));
                    }
                }
                return error("invalid_grant", "invalid refresh token");
            }
            if let Some(user) = &original.user_id {
                Box::pin(
                    ctx.database
                        .delete_oauth_refresh_family(&original.client_id, user),
                )
                .await?;
            }
            return error("invalid_grant", "invalid refresh token");
        }
        let Some(user_id) = original.user_id.as_deref() else {
            return error("invalid_request", "user not found");
        };
        let Some(user) = Box::pin(ctx.database.get_user_by_id(user_id)).await? else {
            return error("invalid_request", "user not found");
        };
        let requested_scopes = scopes.clone();
        let resource = requested_resource_value
            .as_ref()
            .or_else(|| original.metadata.get("resources"));
        let admission =
            match Box::pin(self.admit_resources(ctx, &original.client_id, &scopes, resource)).await
            {
                Ok(policy) => policy,
                Err(error) => {
                    let mut response = EndpointResponse::error(error.error);
                    if let Some(body) = error.body {
                        response = response.with_error_body(*body);
                    }
                    return Ok(no_store(response));
                }
            };
        let scopes = admission
            .scopes
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        // Dropping `offline_access` after the session ended would ask for a
        // session-bound grant that can no longer start. Refuse before rotation
        // so the presented token stays usable.
        if active_session.is_none() && is_session_bound(&original, &scopes) {
            return error("invalid_grant", "invalid refresh token");
        }
        let mut params =
            super::OAuthTokenIssueParams::new(client.clone(), admission.scopes.clone());
        params.user = Some(ctx.trusted_user_view(&user)?);
        params.session_id = active_session.clone();
        params.refresh_token = Some(original.clone());
        params.auth_time = original
            .metadata
            .get("authTime")
            .and_then(|value| {
                super::request_values::normalize_timestamp_millis(&JsValue::from(value.clone()))
            })
            .and_then(chrono::DateTime::from_timestamp_millis);
        params.authorization_code_id = original.authorization_code_id.clone();
        params.reference_id = original
            .metadata
            .get("referenceId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        params.requested_user_info_claims = original
            .metadata
            .get("requestedUserInfoClaims")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });
        let resources = super::resource_policy::resource_list(resource);
        params.resources = (!resources.is_empty()).then_some(resources);
        Box::pin(self.extend_id_token_claims(ctx, req, &mut params, "refresh_token")).await?;
        if let Err(error) =
            Box::pin(self.extend_token_response_fields(ctx, req, &mut params, "refresh_token"))
                .await
        {
            return super::issuance::error_response(error);
        }
        params.confirmation =
            match Box::pin(self.resolve_dpop_binding(ctx, req, &params, &admission)).await {
                Ok(value) => value,
                Err(error) => {
                    let mut response = EndpointResponse::error(error.error);
                    if let Some(body) = error.body {
                        response = response.with_error_body(*body);
                    }
                    return Ok(no_store(response));
                }
            };
        if !self.config.disable_jwt_plugin && !admission.audiences.is_empty() {
            Box::pin(self.extend_access_token_claims(ctx, req, &mut params, "refresh_token"))
                .await?;
        }
        let issued = chrono::DateTime::from_timestamp(chrono::Utc::now().timestamp(), 0)
            .ok_or_else(|| alibi_core::AuthError::internal("Invalid token issuance time"))?;
        let rotate =
            original_scopes.contains(&"offline_access") || scopes.contains(&"offline_access");
        let next_refresh =
            match Box::pin(self.create_refresh_token(ctx, &params, &admission, issued, rotate))
                .await
            {
                Ok(value) => value,
                Err(error) => {
                    let mut response = EndpointResponse::error(error.error);
                    if let Some(body) = error.body {
                        response = response.with_error_body(*body);
                    }
                    return Ok(no_store(response));
                }
            };
        let expires_claim = self.access_expiration(issued.timestamp(), true, &requested_scopes)?;
        let expires_claim = admission.access_expiration(issued.timestamp(), &expires_claim)?;
        let access = match Box::pin(self.create_access_token(
            ctx,
            req,
            super::issuance::AccessTokenIssuance {
                params: &params,
                issued,
                expires: &expires_claim,
                policy: &admission,
                refresh: next_refresh.as_ref(),
            },
        ))
        .await
        {
            Ok(token) => token,
            Err(error) => {
                let mut response = EndpointResponse::error(error.error);
                if let Some(body) = error.body {
                    response = response.with_error_body(*body);
                }
                return Ok(no_store(response));
            }
        };
        let mut response = super::issuance::access_token_response(
            &params,
            &access,
            issued.timestamp(),
            expires_claim,
            next_refresh.map(|refresh| refresh.token),
        )?;
        if scopes.contains(&"openid") {
            let auth_time = params.auth_time.map(|value| value.timestamp_millis());
            let proof = json!({"userId":user_id,"sessionId":active_session,"authTime":auth_time,"query":{},"idTokenClaims":params.id_token_claims});
            match Box::pin(self.issue_id_token(&params, "refresh_token", &proof, &access, req, ctx))
                .await?
            {
                Ok(Some(token)) => {
                    _ = response.insert("id_token".into(), json!(token));
                }
                Ok(None) => {}
                Err(response) => return Ok(no_store(response)),
            }
        }
        let response = Value::Object(response);
        if rotate {
            let request = replay_request(
                &scopes,
                body,
                original.metadata.get("resources"),
                original.metadata.get("confirmation"),
            );
            Box::pin(self.store_rotation_replay(ctx, &original, request, &response)).await;
        }
        Ok(no_store(EndpointResponse::json(&response)?))
    }
    pub(super) async fn store_rotation_replay<S: AuthSchema>(
        &self,
        ctx: &AuthContext<S>,
        original: &OAuthToken,
        request: Value,
        response: &Value,
    ) {
        if self.config.refresh_token_reuse_interval <= 0.0 {
            return;
        }
        let replay = json!({"request":request,"response":response});
        let saved = serde_json::to_string(&replay)
            .map_err(alibi_core::AuthError::from)
            .and_then(|value| crate::token_crypto::encrypt_with_config(&value, &ctx.config));
        match saved {
            Ok(ciphertext) => {
                if let Err(error) = ctx
                    .database
                    .store_oauth_refresh_replay(&original.id, &ciphertext)
                    .await
                {
                    tracing::error!(%error,"Unable to store refresh rotation replay");
                }
            }
            Err(error) => {
                tracing::error!(%error,"Unable to encrypt refresh rotation replay");
            }
        }
    }
}
/// The session a token row was issued in, while that session is still active.
/// Refresh tokens outlive their session, so tokens they mint must not name one
/// that has ended.
pub(super) async fn active_session_id<S: AuthSchema>(
    ctx: &AuthContext<S>,
    row: &OAuthToken,
) -> AuthResult<Option<String>> {
    let Some(id) = row.session_id.as_deref() else {
        return Ok(None);
    };
    Ok(ctx.database.get_session_by_id(id).await?
        .filter(|session| session.expires_at() >= chrono::Utc::now())
        .map(|_| id.to_owned()))
}
/// Without `offline_access`, a grant issued in a session ends with it (OIDC
/// Back-Channel Logout §2.7). A code-issued row without a session lost it to
/// the foreign key when the session was deleted; device-code rows never had one.
pub(super) fn is_session_bound(row: &OAuthToken, scopes: &[&str]) -> bool {
    !scopes.contains(&"offline_access")
        && (row.session_id.as_deref().is_some_and(|id| !id.is_empty())
            || row
                .authorization_code_id
                .as_deref()
                .is_some_and(|id| !id.is_empty()))
}
fn no_store(response: EndpointResponse) -> EndpointResponse {
    response
        .with_header("cache-control", "no-store")
        .with_header("pragma", "no-cache")
}
fn error(code: &str, description: &str) -> AuthResult<EndpointResponse> {
    super::clients::status_protocol_error(400, code, description).map(no_store)
}

pub(super) fn replay_request(
    scopes: &[&str],
    body: &Value,
    original_resources: Option<&Value>,
    confirmation: Option<&Value>,
) -> Value {
    let mut scopes = scopes.to_vec();
    scopes.sort_unstable();
    scopes.dedup();
    let mut request = serde_json::Map::from_iter([("effectiveScopes".into(), json!(scopes))]);
    let resources = body.get("resource").or(original_resources);
    let values = resources.and_then(|value| {
        value
            .as_array()
            .map(|values| values.iter().filter_map(Value::as_str).collect::<Vec<_>>())
            .or_else(|| value.as_str().map(|value| vec![value]))
    });
    if let Some(mut values) = values {
        values.sort_unstable();
        values.dedup();
        _ = request.insert("requestedResources".into(), json!(values));
    }
    if let Some(value) = confirmation.filter(|value| !value.is_null()) {
        _ = request.insert("confirmation".into(), value.clone());
    }
    Value::Object(request)
}
pub(super) fn replay_deadline(
    issued: chrono::DateTime<chrono::Utc>,
    interval: f64,
) -> AuthResult<Option<chrono::DateTime<chrono::Utc>>> {
    if interval <= 0.0 {
        return Ok(None);
    }
    let seconds = json!(issued.timestamp())
        .as_f64()
        .ok_or_else(|| alibi_core::AuthError::internal("Invalid rotation timestamp"))?;
    let milliseconds = ((seconds + interval) * 1000.0)
        .trunc()
        .to_string()
        .parse::<i64>()
        .map_err(|_| alibi_core::AuthError::internal("Invalid refresh reuse interval"))?;
    chrono::DateTime::from_timestamp_millis(milliseconds)
        .map(Some)
        .ok_or_else(|| alibi_core::AuthError::internal("Invalid refresh reuse deadline"))
}

fn valid_replay_response(value: &Value) -> bool {
    value.is_object()
        && ["access_token", "scope"]
            .iter()
            .all(|field| value.get(*field).is_some_and(Value::is_string))
        && ["expires_in", "expires_at"]
            .iter()
            .all(|field| value.get(*field).is_some_and(Value::is_number))
        && value
            .get("token_type")
            .and_then(Value::as_str)
            .is_some_and(|kind| matches!(kind, "Bearer" | "DPoP"))
        && ["refresh_token", "id_token"]
            .iter()
            .all(|field| value.get(*field).is_none_or(Value::is_string))
}

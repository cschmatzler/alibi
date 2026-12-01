//! Connection-authenticated canonical SCIM reads.
use super::{ScimPlugin, Value};
use alibi_core::endpoint::{EndpointCall, EndpointResponse};
use alibi_core::store::scim::keys;
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthContext, AuthError, AuthResult, AuthSchema, HttpMethod};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{SecondsFormat, SubsecRound};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::json;
use sha2::Sha256;
use subtle::ConstantTimeEq;
const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const MARKER: &str = "x-better-auth-scim-response";
pub(super) fn error(status: u16, detail: &str, scim_type: Option<&str>) -> EndpointResponse {
    let mut body = serde_json::json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":status.to_string(),"detail":detail});
    if let Some(scim_type) = scim_type {
        _ = body
            .as_object_mut()
            .map(|body| body.insert("scimType".into(), Value::String(scim_type.into())));
    }
    EndpointResponse::error(AuthError::Api {
        status,
        code: None,
        message: detail.into(),
    })
    .with_error_body(JsValue::from(body))
    .with_header(MARKER, "1")
}
fn unauthorized(detail: &str) -> EndpointResponse {
    error(401, detail, None).with_header("www-authenticate", "Bearer realm=\"SCIM\"")
}
fn identifier(value: &str) -> bool {
    let length = value.encode_utf16().count();
    (1..=255).contains(&length) && alibi_core::utils::javascript::trim(value) == value
}
fn valid_scopes(scopes: &[String]) -> bool {
    !scopes.is_empty()
        && scopes.iter().enumerate().all(|(index, scope)| {
            matches!(
                scope.as_str(),
                "scim.users.read" | "scim.users.write" | "scim.groups.read" | "scim.groups.write"
            ) && !scopes.iter().take(index).any(|previous| previous == scope)
        })
}
struct ResolvedConnection {
    id: String,
    domain: String,
    scopes: Option<Vec<String>>,
}
impl ScimPlugin {
    async fn verify_managed_bearer<S: AuthSchema>(
        &self,
        token: &str,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Option<ResolvedConnection>> {
        let Some(options) = &self.managed_connections else {
            return Ok(None);
        };
        let Some((id, secret)) = token.split_once('.') else {
            return Ok(None);
        };
        let Some(suffix) = id.strip_prefix("ba_scim_credential_") else {
            return Ok(None);
        };
        let valid = |value: &str| {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        };
        if !valid(suffix) || !valid(secret) {
            return Ok(None);
        }
        let Some(credential) = ctx.database.find_scim_managed_credential(id).await? else {
            return Ok(None);
        };
        if credential.hash_version != "v1"
            || credential.status != "active"
            || credential.expires_at.timestamp_millis() <= chrono::Utc::now().timestamp_millis()
        {
            return Ok(None);
        }
        let Ok(digest) = URL_SAFE_NO_PAD.decode(&credential.token_digest) else {
            return Ok(None);
        };
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(options.credential_hash_secret.as_bytes())
                .map_err(|error| AuthError::internal(error.to_string()))?;
        mac.update(token.as_bytes());
        if mac.verify_slice(&digest).is_err() {
            return Ok(None);
        }
        let Some(connection) = ctx
            .database
            .find_scim_active_managed_connection(&credential.connection_record_id)
            .await?
        else {
            return Ok(None);
        };
        let now = chrono::Utc::now().trunc_subsecs(3);
        let due = credential.last_used_at.is_none_or(|previous| {
            i128::from(previous.timestamp_millis())
                + i128::from(options.last_used_write_interval_seconds) * 1000
                <= i128::from(now.timestamp_millis())
        });
        if due {
            let _accounting = ctx
                .database
                .record_scim_credential_use(&credential.id, credential.last_used_at, now)
                .await;
        }
        // The reference accounts for use before parsing the persisted scope policy.
        let scopes: Vec<String> =
            serde_json::from_str(&credential.serialized_scopes).map_err(|_| AuthError::Api {
                status: 500,
                code: None,
                message: "Managed SCIM credential scope policy is invalid".into(),
            })?;
        if !valid_scopes(&scopes) {
            return Err(AuthError::Api {
                status: 500,
                code: None,
                message: "Managed SCIM credential scope policy is invalid".into(),
            });
        }
        Ok(Some(ResolvedConnection {
            id: connection.connection_id,
            domain: connection.provisioning_domain_id,
            scopes: Some(scopes),
        }))
    }
    fn resolve_verified_connection(&self, claims: &JsValue) -> Option<ResolvedConnection> {
        let has_id = claims.get("connectionId").is_some();
        let has_connection = claims.get("connection").is_some();
        if has_id == has_connection {
            return None;
        }
        if !identifier(claims.get("credentialId")?.as_str()?) {
            return None;
        }
        let JsValue::Array(raw_scopes) = claims.get("scopes")? else {
            return None;
        };
        let scopes = raw_scopes
            .iter()
            .map(|scope| scope.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        if !valid_scopes(&scopes) {
            return None;
        }
        if let Some(expiry) = claims.get("expiresAt") {
            let JsValue::Date(expiry) = expiry else {
                return None;
            };
            if expiry.timestamp_millis() <= chrono::Utc::now().timestamp_millis() {
                return None;
            }
        }
        let (id, domain) = if has_id {
            let id = claims.get("connectionId")?.as_str()?;
            if !identifier(id) {
                return None;
            }
            let connection = self
                .connections
                .iter()
                .find(|connection| connection.id == id)?;
            (
                connection.id.clone(),
                connection
                    .provisioning_domain_id
                    .clone()
                    .unwrap_or_else(|| connection.id.clone()),
            )
        } else {
            let connection = claims.get("connection")?;
            let id = connection.get("id")?.as_str()?;
            let domain = connection.get("provisioningDomainId")?.as_str()?;
            if !identifier(id)
                || !identifier(domain)
                || id.starts_with("ba_scim_connection_")
                || self
                    .connections
                    .iter()
                    .any(|connection| connection.id == id)
            {
                return None;
            }
            (id.into(), domain.into())
        };
        Some(ResolvedConnection {
            id,
            domain,
            scopes: Some(scopes),
        })
    }
    pub(super) fn validate_connections(&self) -> AuthResult<()> {
        if self.connections.is_empty()
            && !self.has_token_verifier
            && self.managed_connections.is_none()
        {
            return Err(AuthError::config(
                "The scim plugin requires a provisioning connection, bearer token verifier, or managed connection catalog.",
            ));
        }
        let mut ids = std::collections::HashSet::new();
        let mut tokens = std::collections::HashSet::new();
        for connection in &self.connections {
            if !identifier(&connection.id) {
                return Err(AuthError::config(
                    "SCIM connection ids must be trimmed and contain between 1 and 255 characters.",
                ));
            }
            if connection.id.starts_with("ba_scim_connection_") {
                return Err(AuthError::config(
                    "Static SCIM connection ids cannot use the reserved \"ba_scim_connection_\" prefix.",
                ));
            }
            if connection.credentials.is_empty() && !self.has_token_verifier {
                return Err(AuthError::config(
                    "SCIM connections require a static credential or bearer token verifier.",
                ));
            }
            if connection
                .provisioning_domain_id
                .as_deref()
                .is_some_and(|domain| !identifier(domain))
            {
                return Err(AuthError::config(
                    "SCIM provisioning domain ids must be trimmed and contain between 1 and 255 characters.",
                ));
            }
            if !ids.insert(&connection.id) {
                return Err(AuthError::config("SCIM connection ids must be unique."));
            }
            let mut credentials = std::collections::HashSet::new();
            for credential in &connection.credentials {
                if !identifier(&credential.id) {
                    return Err(AuthError::config(
                        "SCIM credential ids must be trimmed and contain between 1 and 255 characters.",
                    ));
                }
                if !credentials.insert(&credential.id) {
                    return Err(AuthError::config(
                        "SCIM credential ids must be unique within a connection.",
                    ));
                }
                if credential.token.is_empty()
                    || credential
                        .token
                        .chars()
                        .any(alibi_core::utils::javascript::is_whitespace)
                {
                    return Err(AuthError::config(
                        "SCIM bearer tokens cannot be empty or contain whitespace.",
                    ));
                }
                if credential
                    .scopes
                    .as_ref()
                    .is_some_and(|scopes| !valid_scopes(scopes))
                {
                    return Err(AuthError::config(
                        "SCIM credential scopes must be non-empty, unique, and supported.",
                    ));
                }
                if !tokens.insert(&credential.token) {
                    return Err(AuthError::config("SCIM bearer tokens must be unique."));
                }
            }
        }
        Ok(())
    }
    async fn authenticate_connection<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<Result<ResolvedConnection, Box<EndpointResponse>>> {
        // Query shape validation precedes authentication in the TS endpoint.
        if !matches!(call.operation_id(), "deleteSCIMGroup" | "deleteSCIMUser")
            && let Some(detail) = query_shape_error(
                call.query(),
                matches!(call.operation_id(), "listSCIMGroups" | "listSCIMUsers"),
            )
        {
            return Ok(Err(Box::new(error(400, &detail, Some("invalidValue")))));
        }
        let authorization = call
            .headers()
            .and_then(|headers| headers.get("authorization"));
        let bearer = authorization.and_then(|header| bearer_token(header));
        let Some(bearer) = bearer else {
            return Ok(Err(Box::new(unauthorized("SCIM bearer token is required"))));
        };
        let mut principal = None;
        // Continue comparing all configured credentials after finding a principal.
        for connection in &self.connections {
            for credential in &connection.credentials {
                let matches = bool::from(credential.token.as_bytes().ct_eq(bearer.as_bytes()));
                let active = credential.expires_at.is_none_or(|expiry| {
                    expiry.timestamp_millis() > chrono::Utc::now().timestamp_millis()
                });
                if principal.is_none() && matches && active {
                    principal = Some((connection, credential));
                }
            }
        }
        let mut principal = principal.map(|(connection, credential)| ResolvedConnection {
            id: connection.id.clone(),
            domain: connection
                .provisioning_domain_id
                .clone()
                .unwrap_or_else(|| connection.id.clone()),
            scopes: credential.scopes.clone(),
        });
        if principal.is_none() && bearer.starts_with("ba_scim_credential_") {
            principal = match self.verify_managed_bearer(bearer, ctx).await {
                Ok(principal) => principal,
                Err(AuthError::Api {
                    status, message, ..
                }) => return Ok(Err(Box::new(error(status, &message, None)))),
                Err(error) => return Err(error),
            };
        }
        if principal.is_none()
            && !bearer.starts_with("ba_scim_credential_")
            && let Some(verifier) = ctx
                .extensions
                .get::<super::authentication::ScimBearerVerifierHandle<S>>()
        {
            let path = call
                .path()
                .unwrap_or("")
                .split('/')
                .map(|part| {
                    part.strip_prefix('{')
                        .and_then(|part| part.strip_suffix('}'))
                        .map_or_else(|| part.to_owned(), |name| format!(":{name}"))
                })
                .collect::<Vec<_>>()
                .join("/");
            let input = super::ScimBearerTokenVerificationInput {
                token: bearer.into(),
                method: call.method().cloned().unwrap_or(HttpMethod::Get),
                path,
                headers: call
                    .headers()
                    .into_iter()
                    .flat_map(|headers| headers.iter())
                    .map(|(name, value)| {
                        (
                            name.to_ascii_lowercase(),
                            value
                                .trim_matches(|character| matches!(character, ' ' | '\t'))
                                .to_owned(),
                        )
                    })
                    .collect(),
            };
            if let Some(claims) = verifier
                .0
                .verify_bearer_token(&input, ctx.database.as_ref())
                .await?
            {
                principal = self.resolve_verified_connection(&claims);
            }
        }
        let Some(connection) = principal else {
            return Ok(Err(Box::new(unauthorized("Invalid SCIM bearer token"))));
        };
        let resource = if call.path().is_some_and(|path| path.contains("/Groups")) {
            "groups"
        } else {
            "users"
        };
        let operation = if call
            .method()
            .is_none_or(|method| matches!(method, HttpMethod::Get | HttpMethod::Head))
        {
            "read"
        } else {
            "write"
        };
        let required = format!("scim.{resource}.{operation}");
        if connection
            .scopes
            .as_ref()
            .is_some_and(|scopes| !scopes.contains(&required))
        {
            return Ok(Err(Box::new(error(
                403,
                &format!("The SCIM bearer token is missing the {required} scope"),
                None,
            ))));
        }
        let domain = connection.domain.as_str();
        let key = keys::connection(&connection.id)?;
        let binding = ctx
            .database
            .active_scim_connection_binding(&connection.id, domain, &key)
            .await?;
        if binding.connection_id != connection.id || binding.provisioning_domain_id != domain {
            return Ok(Err(Box::new(error(
                409,
                "The connection provisioningDomainId changed after the connection was first used",
                None,
            ))));
        }
        if binding.decommission_status != "active" {
            return Ok(Err(Box::new(unauthorized(
                "SCIM connection is decommissioned",
            ))));
        }
        Ok(Ok(connection))
    }
    pub(super) async fn get_user<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(connection) => connection,
            Err(response) => return Ok(*response),
        };
        let id = call
            .params()
            .and_then(|params| params.get("userId"))
            .and_then(JsValue::as_str)
            .unwrap_or("");
        let Some(user) = ctx.database.get_scim_user(id, &connection.id).await? else {
            return Ok(error(404, "SCIM User not found", None));
        };
        if user.provisioning_domain_id != connection.domain {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        let projection = match Projection::parse(call.query(), super::user_attributes::USER_SCHEMA)
        {
            Ok(projection) => projection,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        match Self::render_user(ctx, user, &projection) {
            Ok(resource) => Ok(EndpointResponse::json(&resource)?.with_header(MARKER, "1")),
            Err(AuthError::Api {
                status, message, ..
            }) => Ok(error(status, &message, None)),
            Err(error) => Err(error),
        }
    }
    fn render_user<S: AuthSchema>(
        ctx: &AuthContext<S>,
        user: alibi_core::store::ScimUserRecord,
        projection: &Projection,
    ) -> AuthResult<Value> {
        let Some(mut attributes) = super::user_attributes::read(&user) else {
            return Err(AuthError::Api {
                status: 500,
                code: None,
                message: "Stored SCIM User attribute state is invalid".into(),
            });
        };
        let base = format!(
            "{}{}",
            ctx.config.base_url.trim_end_matches('/'),
            ctx.config.base_path.trim_end_matches('/')
        );
        if let Some(object) = attributes.as_object_mut() {
            if let Some(enterprise) = object.remove("enterprise") {
                _ = object.insert(super::user_attributes::ENTERPRISE_SCHEMA.into(), enterprise);
            }
            _ = object.insert("id".into(), Value::String(user.id.clone()));
            if let Some(external) = user.external_id.filter(|value| !value.is_empty()) {
                _ = object.insert("externalId".into(), Value::String(external));
            }
            _ = object.insert("userName".into(), Value::String(user.user_name));
            _ = object.insert("displayName".into(), Value::String(user.display_name));
            _ = object.insert("active".into(), Value::Bool(user.active));
            _=object.insert("meta".into(),serde_json::json!({"resourceType":"User","created":user.created_at.to_rfc3339_opts(SecondsFormat::Millis,true),"lastModified":user.updated_at.to_rfc3339_opts(SecondsFormat::Millis,true),"location":resource_url(&base,"Users",&user.id)?}));
        }
        Ok(projection.apply(attributes))
    }
    pub(super) async fn patch_user<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        use alibi_core::AuthUser;
        let operations = match patch_body(call.body()) {
            Ok(operations) => operations,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(value) => value,
            Err(response) => return Ok(*response),
        };
        let projection = match Projection::parse(call.query(), super::user_attributes::USER_SCHEMA)
        {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let id = call
            .params()
            .and_then(|params| params.get("userId"))
            .and_then(JsValue::as_str)
            .unwrap_or("");
        let Some(source) = ctx.database.get_scim_user(id, &connection.id).await? else {
            return Ok(error(404, "SCIM User not found", None));
        };
        if source.provisioning_domain_id != connection.domain {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        let configured = ctx
            .extensions
            .get::<super::projection::ScimProjectionHandle<S>>();
        let roles = configured.as_ref().is_some_and(|handle| handle.1.is_some());
        let identity = ctx
            .extensions
            .get::<super::projection::ScimIdentityHandle<S>>();
        let cid = connection.id;
        let domain = connection.domain;
        let id = id.to_owned();
        let retry_id = id.clone();
        let retry_connection = cid.clone();
        // The keys the update tried to claim, so a storage failure can be
        // rechecked against committed state.
        let attempted = std::sync::Arc::new(std::sync::Mutex::new(None));
        let tried = attempted.clone();
        let key = keys::connection(&cid)?;
        let result =
            alibi_core::store::transaction::<S, _, _>(ctx.database.as_ref(), move |database| {
                Box::pin(async move {
                    let now = chrono::Utc::now().trunc_subsecs(3);
                    let locked = database
                        .lock_scim_user(&id, &cid, &domain, None, now)
                        .await?;
                    let Some(profile) = super::user_patch::apply(&locked.source, &operations)?
                    else {
                        database.fence_scim_connection(&cid, &key).await?;
                        return Ok(locked.source);
                    };
                    let attributes = profile.prepare(&cid)?;
                    if let Ok(mut keys) = attempted.lock() {
                        *keys = Some((
                            (
                                attributes.user_name_key.clone(),
                                attributes.external_id_key.clone(),
                            ),
                            locked.user_id.clone(),
                            profile.primary_email.clone(),
                        ));
                    }
                    database
                        .check_scim_user_attributes(&id, &cid, &attributes)
                        .await?;
                    if locked.manage_profile {
                        let user =
                            database
                                .get_user_by_id(&locked.user_id)
                                .await?
                                .ok_or_else(|| AuthError::Api {
                                    status: 409,
                                    code: None,
                                    message: "The linked Better Auth User no longer exists".into(),
                                })?;
                        if let Some(existing) = database
                            .get_user_by_email(&alibi_core::utils::json::JsString::from(
                                &profile.primary_email,
                            ))
                            .await?
                            && existing.id() != user.id()
                        {
                            return Err(user_uniqueness(
                                "A Better Auth User already uses this email",
                            ));
                        }
                        let changed_email = user.email() != Some(profile.primary_email.as_str());
                        _ = database
                            .update_user(
                                &locked.user_id,
                                alibi_core::UpdateUser {
                                    email: Some(profile.primary_email),
                                    name: Some(profile.display_name),
                                    email_verified: changed_email.then_some(false),
                                    ..Default::default()
                                },
                            )
                            .await?;
                    }
                    let (source, states) = database
                        .replace_scim_user(
                            &id,
                            alibi_core::store::ReplaceScimUser {
                                connection_id: cid.clone(),
                                provisioning_domain_id: domain.clone(),
                                attributes,
                                updated_at: now,
                            },
                            roles,
                        )
                        .await?;
                    reconcile_projected_users(database, &domain, states, configured).await?;
                    let state = database.reconcile_scim_identity(&locked.user_id).await?;
                    if let Some(identity) = identity {
                        identity
                            .0
                            .reconcile_user(&state, database)
                            .await
                            .map_err(|error| {
                                super::projection::application_callback_error(
                                    error,
                                    "SCIM identity reconciliation failed",
                                )
                            })?;
                    }
                    if !state.active {
                        database.delete_user_sessions(&locked.user_id).await?;
                    }
                    database.fence_scim_connection(&cid, &key).await?;
                    Ok(source)
                })
            })
            .await;
        let source = match result {
            Ok(source) => source,
            Err(AuthError::Api {
                status,
                code,
                message,
            }) => return Ok(error(status, &message, code.as_deref())),
            Err(AuthError::CallbackFailure(cause)) => {
                return Ok(error(
                    500,
                    match cause.as_ref() {
                        AuthError::Api { message, .. } => message,
                        _ => "SCIM identity reconciliation failed",
                    },
                    None,
                ));
            }
            Err(cause) => {
                let attempted = tried.lock().ok().and_then(|keys| keys.clone());
                if let Some((keys, user_id, email)) = attempted
                    && let Ok(Some(response)) = committed_user_update_conflict(
                        ctx,
                        &retry_connection,
                        &retry_id,
                        &keys,
                        Some((&user_id, &email)),
                    )
                    .await
                {
                    return Ok(response);
                }
                return Err(cause);
            }
        };
        let location = resource_url(
            &format!(
                "{}{}",
                ctx.config.base_url.trim_end_matches('/'),
                ctx.config.base_path.trim_end_matches('/')
            ),
            "Users",
            &source.id,
        )?;
        Ok(
            EndpointResponse::json(&Self::render_user(ctx, source, &projection)?)?
                .with_header("location", location)
                .with_header(MARKER, "1"),
        )
    }
    pub(super) async fn replace_user<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        if let Some(detail) =
            super::user_input::validation_error(call.body().unwrap_or(&JsValue::Null))
        {
            return Ok(error(400, &detail, Some("invalidValue")));
        }
        let Some(profile) = call
            .body()
            .and_then(|value| value.to_json_value().ok())
            .and_then(|value| super::user_profile::parse(&value))
        else {
            return Ok(error(
                400,
                &super::user_input::detail(call.body().unwrap_or(&JsValue::Null)),
                Some("invalidValue"),
            ));
        };
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(value) => value,
            Err(response) => return Ok(*response),
        };
        let projection = match Projection::parse(call.query(), super::user_attributes::USER_SCHEMA)
        {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let id = call
            .params()
            .and_then(|params| params.get("userId"))
            .and_then(JsValue::as_str)
            .unwrap_or("");
        let Some(source) = ctx.database.get_scim_user(id, &connection.id).await? else {
            return Ok(error(404, "SCIM User not found", None));
        };
        if source.provisioning_domain_id != connection.domain {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        let attributes = match profile.prepare(&connection.id) {
            Ok(attributes) => attributes,
            Err(AuthError::Api {
                status, message, ..
            }) => return Ok(error(status, &message, None)),
            Err(error) => return Err(error),
        };
        let source = match self
            .replace_in_place(ctx, &connection, id, attributes, profile, false)
            .await?
        {
            Ok(source) => source,
            Err(response) => return Ok(*response),
        };
        let location = resource_url(
            &format!(
                "{}{}",
                ctx.config.base_url.trim_end_matches('/'),
                ctx.config.base_path.trim_end_matches('/')
            ),
            "Users",
            &source.id,
        )?;
        Ok(
            EndpointResponse::json(&Self::render_user(ctx, source, &projection)?)?
                .with_header("location", location)
                .with_header(MARKER, "1"),
        )
    }
    /// Replace a SCIM User's writable state in place, keeping its resource ID
    /// and Better Auth User link. `reprovision` requires the locked source to be
    /// the inactive owner of the submitted `externalId`.
    async fn replace_in_place<S: AuthSchema>(
        &self,
        ctx: &AuthContext<S>,
        connection: &ResolvedConnection,
        id: &str,
        attributes: alibi_core::store::ScimUserAttributes,
        profile: super::user_profile::Profile,
        reprovision: bool,
    ) -> AuthResult<Result<alibi_core::store::ScimUserRecord, Box<EndpointResponse>>> {
        use alibi_core::AuthUser;
        for (field, key, label) in [
            (
                "userNameKey",
                Some(attributes.user_name_key.clone()),
                "userName",
            ),
            (
                "externalIdKey",
                attributes.external_id_key.clone(),
                "externalId",
            ),
        ] {
            if let Some(key) = key {
                let existing = ctx
                    .database
                    .list_scim_users(&connection.id, &[(field.into(), key)], 0, 1)
                    .await?;
                if existing.users.iter().any(|source| source.id != id) {
                    return Ok(Err(Box::new(error(
                        409,
                        &format!("SCIM User {label} already exists"),
                        Some("uniqueness"),
                    ))));
                }
            }
        }
        let configured = ctx
            .extensions
            .get::<super::projection::ScimProjectionHandle<S>>();
        let roles = configured.as_ref().is_some_and(|handle| handle.1.is_some());
        let identity = ctx
            .extensions
            .get::<super::projection::ScimIdentityHandle<S>>();
        let retry_id = id.to_owned();
        let retry_keys = (
            attributes.user_name_key.clone(),
            attributes.external_id_key.clone(),
        );
        let retry_email = profile.primary_email.clone();
        let attempted_user = std::sync::Arc::new(std::sync::Mutex::new(None));
        let observed_user = attempted_user.clone();
        let cid = connection.id.clone();
        let domain = connection.domain.clone();
        let id = id.to_owned();
        let key = keys::connection(&cid)?;
        let result =
            alibi_core::store::transaction::<S, _, _>(ctx.database.as_ref(), move |database| {
                Box::pin(async move {
                    let now = chrono::Utc::now().trunc_subsecs(3);
                    let locked = database
                        .lock_scim_user(&id, &cid, &domain, Some(&attributes), now)
                        .await?;
                    if let Ok(mut attempted) = attempted_user.lock() {
                        *attempted = Some(locked.user_id.clone());
                    }
                    // A reprovisioned source must still be inactive under the same
                    // externalId; an active owner keeps it unique.
                    if reprovision
                        && (locked.source.active
                            || locked.source.external_id != attributes.external_id)
                    {
                        return Err(user_uniqueness("SCIM User externalId already exists"));
                    }
                    if locked.manage_profile {
                        let user =
                            database
                                .get_user_by_id(&locked.user_id)
                                .await?
                                .ok_or_else(|| AuthError::Api {
                                    status: 409,
                                    code: None,
                                    message: "The linked Better Auth User no longer exists".into(),
                                })?;
                        if let Some(existing) = database
                            .get_user_by_email(&alibi_core::utils::json::JsString::from(
                                &profile.primary_email,
                            ))
                            .await?
                            && existing.id() != user.id()
                        {
                            return Err(user_uniqueness(
                                "A Better Auth User already uses this email",
                            ));
                        }
                        let changed_email = user.email() != Some(profile.primary_email.as_str());
                        _ = database
                            .update_user(
                                &locked.user_id,
                                alibi_core::UpdateUser {
                                    email: Some(profile.primary_email),
                                    name: Some(profile.display_name),
                                    email_verified: changed_email.then_some(false),
                                    ..Default::default()
                                },
                            )
                            .await?;
                    }
                    let (source, states) = database
                        .replace_scim_user(
                            &id,
                            alibi_core::store::ReplaceScimUser {
                                connection_id: cid.clone(),
                                provisioning_domain_id: domain.clone(),
                                attributes,
                                updated_at: now,
                            },
                            roles,
                        )
                        .await?;
                    reconcile_projected_users(database, &domain, states, configured).await?;
                    let state = database.reconcile_scim_identity(&locked.user_id).await?;
                    if let Some(identity) = identity {
                        identity
                            .0
                            .reconcile_user(&state, database)
                            .await
                            .map_err(|error| {
                                super::projection::application_callback_error(
                                    error,
                                    "SCIM identity reconciliation failed",
                                )
                            })?;
                    }
                    if !state.active {
                        database.delete_user_sessions(&locked.user_id).await?;
                    }
                    database.fence_scim_connection(&cid, &key).await?;
                    Ok(source)
                })
            })
            .await;
        let source = match result {
            Ok(source) => source,
            Err(AuthError::Api {
                status,
                code,
                message,
            }) => return Ok(Err(Box::new(error(status, &message, code.as_deref())))),
            Err(cause) if !matches!(cause, AuthError::CallbackFailure(_)) => {
                let user_id = observed_user.lock().ok().and_then(|value| value.clone());
                return match committed_user_update_conflict(
                    ctx,
                    &connection.id,
                    &retry_id,
                    &retry_keys,
                    user_id.as_deref().map(|id| (id, retry_email.as_str())),
                )
                .await
                {
                    Ok(Some(response)) => Ok(Err(Box::new(response))),
                    _ => Err(cause),
                };
            }
            Err(AuthError::CallbackFailure(cause)) => {
                return Ok(Err(Box::new(error(
                    500,
                    match cause.as_ref() {
                        AuthError::Api { message, .. } => message,
                        _ => "SCIM identity reconciliation failed",
                    },
                    None,
                ))));
            }
            Err(error) => return Err(error),
        };
        Ok(Ok(source))
    }
    pub(super) async fn create_user<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        use super::projection::{ScimIdentityResolution, ScimIdentityResolutionInput};
        use alibi_core::AuthUser;
        if let Some(detail) =
            super::user_input::validation_error(call.body().unwrap_or(&JsValue::Null))
        {
            return Ok(error(400, &detail, Some("invalidValue")));
        }
        let Some(profile) = call
            .body()
            .and_then(|value| value.to_json_value().ok())
            .and_then(|value| super::user_profile::parse(&value))
        else {
            return Ok(error(
                400,
                &super::user_input::detail(call.body().unwrap_or(&JsValue::Null)),
                Some("invalidValue"),
            ));
        };
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(value) => value,
            Err(response) => return Ok(*response),
        };
        let projection = match Projection::parse(call.query(), super::user_attributes::USER_SCHEMA)
        {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        if !ctx
            .database
            .scim_user_domain_stable(&connection.id, &connection.domain)
            .await?
        {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        let attributes = match profile.prepare(&connection.id) {
            Ok(attributes) => attributes,
            Err(AuthError::Api {
                status, message, ..
            }) => return Ok(error(status, &message, None)),
            Err(error) => return Err(error),
        };
        let name_key = attributes.user_name_key.clone();
        let external_key = attributes.external_id_key.clone();
        // An inactive SCIM User that owns the submitted externalId is
        // reprovisioned in place without consulting the identity resolver.
        if let Some(key) = &external_key
            && let Some(retained) = ctx
                .database
                .list_scim_users(
                    &connection.id,
                    &[("externalIdKey".into(), key.clone())],
                    0,
                    1,
                )
                .await?
                .users
                .into_iter()
                .next()
            && !retained.active
        {
            if retained.provisioning_domain_id != connection.domain {
                return Ok(error(
                    409,
                    "The connection provisioningDomainId changed after resources were created",
                    None,
                ));
            }
            let source = match self
                .replace_in_place(ctx, &connection, &retained.id, attributes, profile, true)
                .await?
            {
                Ok(source) => source,
                Err(response) => return Ok(*response),
            };
            let location = resource_url(
                &format!(
                    "{}{}",
                    ctx.config.base_url.trim_end_matches('/'),
                    ctx.config.base_path.trim_end_matches('/')
                ),
                "Users",
                &source.id,
            )?;
            return Ok(
                EndpointResponse::json(&Self::render_user(ctx, source, &projection)?)?
                    .with_status(201)
                    .with_header("location", location.clone())
                    .with_header("content-location", location)
                    .with_header(MARKER, "1"),
            );
        }
        for (field, value, label) in [
            ("userNameKey", Some(name_key.clone()), "userName"),
            ("externalIdKey", external_key.clone(), "externalId"),
        ] {
            if let Some(value) = value
                && ctx
                    .database
                    .list_scim_users(&connection.id, &[(field.into(), value)], 0, 1)
                    .await?
                    .total_results
                    > 0
            {
                return Ok(error(
                    409,
                    &format!("SCIM User {label} already exists"),
                    Some("uniqueness"),
                ));
            }
        }
        let identity = ctx
            .extensions
            .get::<super::projection::ScimIdentityHandle<S>>();
        let tombstone = if let Some(key) = &external_key {
            ctx.database
                .find_scim_identity_tombstone(&connection.id, key)
                .await?
        } else {
            None
        };
        let resolution = if let Some(tombstone) = &tombstone {
            if tombstone.provisioning_domain_id != connection.domain {
                return Ok(error(
                    409,
                    "The connection provisioningDomainId changed after this User was deleted",
                    None,
                ));
            }
            ScimIdentityResolution::Link {
                user_id: tombstone.user_id.clone(),
                manage_profile: tombstone.profile == "manage",
            }
        } else if let Some(identity) = &identity {
            let mut resource = profile.attributes.as_object().cloned().unwrap_or_default();
            for (key, value) in [
                ("userName", json!(profile.user_name)),
                ("primaryEmail", json!(profile.primary_email)),
                ("displayName", json!(profile.display_name)),
                ("active", json!(profile.active)),
            ] {
                _ = resource.insert(key.into(), value);
            }
            if let Some(external) = &profile.external_id {
                _ = resource.insert("externalId".into(), json!(external));
            }
            match identity
                .0
                .resolve_user(
                    &ScimIdentityResolutionInput {
                        connection_id: connection.id.clone(),
                        provisioning_domain_id: connection.domain.clone(),
                        resource: Value::Object(resource),
                    },
                    ctx.database.as_ref(),
                )
                .await
            {
                Ok(value) => value,
                Err(cause) => {
                    return Ok(error(
                        500,
                        match &cause {
                            AuthError::Api { message, .. } => message,
                            _ => "SCIM identity resolution failed",
                        },
                        None,
                    ));
                }
            }
        } else {
            ScimIdentityResolution::Create
        };
        let configured = ctx
            .extensions
            .get::<super::projection::ScimProjectionHandle<S>>();
        let roles = configured.as_ref().is_some_and(|handle| handle.1.is_some());
        let retries = match &resolution {
            ScimIdentityResolution::Create => None,
            ScimIdentityResolution::Link { user_id, .. } => {
                Some(keys::connection_user(&connection.id, user_id)?)
            }
        };
        let email = profile.primary_email.clone();
        let cid = connection.id.clone();
        let domain = connection.domain;
        let key = keys::connection(&cid)?;
        let result =
            alibi_core::store::transaction::<S, _, _>(ctx.database.as_ref(), move |database| {
                Box::pin(async move {
                    let (user, manage, linked) = match resolution {
                        ScimIdentityResolution::Create => {
                            if database
                                .get_user_by_email(&alibi_core::utils::json::JsString::from(
                                    &profile.primary_email,
                                ))
                                .await?
                                .is_some()
                            {
                                return Err(user_uniqueness(
                                    "A Better Auth User already uses this email",
                                ));
                            }
                            (
                                database
                                    .create_user_with_source(
                                        alibi_core::CreateUser {
                                            email: Some(profile.primary_email.clone()),
                                            name: Some(profile.display_name.clone()),
                                            ..Default::default()
                                        },
                                        alibi_core::user_validation::UserValidationSource::creation(
                                            "scim",
                                        ),
                                    )
                                    .await?,
                                true,
                                false,
                            )
                        }
                        ScimIdentityResolution::Link {
                            user_id,
                            manage_profile,
                        } => (
                            database.get_user_by_id(&user_id).await?.ok_or_else(|| {
                                AuthError::Api {
                                    status: 409,
                                    code: None,
                                    message: "The resolved Better Auth User does not exist".into(),
                                }
                            })?,
                            manage_profile,
                            true,
                        ),
                    };
                    let user_id = user.id().to_string();
                    let now = chrono::Utc::now().trunc_subsecs(3);
                    let data = alibi_core::store::CreateScimUser {
                        connection_id: cid.clone(),
                        provisioning_domain_id: domain.clone(),
                        connection_user_key: keys::connection_user(&cid, &user_id)?,
                        user_id: user_id.clone(),
                        attributes,
                        order_key: format!(
                            "{:015}:{}",
                            now.timestamp_millis(),
                            alibi_core::utils::id::generate_id(16)
                        ),
                        created_at: now,
                        manage_profile: manage,
                        tombstone_id: tombstone.map(|value| value.id),
                    };
                    let (source, states) = database.create_scim_user(data, roles).await?;
                    if manage && linked {
                        if let Some(existing) = database
                            .get_user_by_email(&alibi_core::utils::json::JsString::from(
                                &profile.primary_email,
                            ))
                            .await?
                            && existing.id() != user.id()
                        {
                            return Err(user_uniqueness(
                                "A Better Auth User already uses this email",
                            ));
                        }
                        let changed_email = user.email() != Some(profile.primary_email.as_str());
                        _ = database
                            .update_user(
                                &user_id,
                                alibi_core::UpdateUser {
                                    email: Some(profile.primary_email),
                                    name: Some(profile.display_name),
                                    email_verified: changed_email.then_some(false),
                                    ..Default::default()
                                },
                            )
                            .await?;
                    }
                    reconcile_projected_users(database, &domain, states, configured).await?;
                    let state = database.reconcile_scim_identity(&user_id).await?;
                    if let Some(identity) = identity {
                        identity
                            .0
                            .reconcile_user(&state, database)
                            .await
                            .map_err(|error| {
                                super::projection::application_callback_error(
                                    error,
                                    "SCIM identity reconciliation failed",
                                )
                            })?;
                    }
                    if !state.active {
                        database.delete_user_sessions(&user_id).await?;
                    }
                    database.fence_scim_connection(&cid, &key).await?;
                    Ok(source)
                })
            })
            .await;
        let source = match result {
            Ok(value) => value,
            Err(AuthError::Api {
                status,
                code,
                message,
            }) => return Ok(error(status, &message, code.as_deref())),
            Err(AuthError::CallbackFailure(cause)) => {
                return Ok(error(
                    500,
                    match cause.as_ref() {
                        AuthError::Api { message, .. } => message,
                        _ => "SCIM identity reconciliation failed",
                    },
                    None,
                ));
            }
            Err(cause) => {
                if let Ok(Some(response)) = committed_user_create_conflict(
                    ctx,
                    &connection.id,
                    &(name_key, external_key),
                    &email,
                    retries.as_deref(),
                )
                .await
                {
                    return Ok(response);
                }
                return Err(cause);
            }
        };
        let location = resource_url(
            &format!(
                "{}{}",
                ctx.config.base_url.trim_end_matches('/'),
                ctx.config.base_path.trim_end_matches('/')
            ),
            "Users",
            &source.id,
        )?;
        Ok(
            EndpointResponse::json(&Self::render_user(ctx, source, &projection)?)?
                .with_status(201)
                .with_header("location", location.clone())
                .with_header("content-location", location)
                .with_header(MARKER, "1"),
        )
    }
    pub(super) async fn delete_user<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(connection) => connection,
            Err(response) => return Ok(*response),
        };
        let id = call
            .params()
            .and_then(|params| params.get("userId"))
            .and_then(JsValue::as_str)
            .unwrap_or("");
        let Some(source) = ctx.database.get_scim_user(id, &connection.id).await? else {
            return Ok(error(404, "SCIM User not found", None));
        };
        if source.provisioning_domain_id != connection.domain {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        let projection = ctx
            .extensions
            .get::<super::projection::ScimProjectionHandle<S>>();
        let roles = projection.as_ref().is_some_and(|handle| handle.1.is_some());
        let identity = ctx
            .extensions
            .get::<super::projection::ScimIdentityHandle<S>>();
        for attempt in 0..3 {
            let id = id.to_owned();
            let cid = connection.id.clone();
            let domain = connection.domain.clone();
            let key = keys::connection(&cid)?;
            let projection = projection.clone();
            let identity = identity.clone();
            let result = alibi_core::store::transaction::<S, (), _>(
                ctx.database.as_ref(),
                move |database| {
                    Box::pin(async move {
                        let (user_id, states) =
                            database.delete_scim_user(&id, &cid, &domain, roles).await?;
                        reconcile_projected_users(database, &domain, states, projection).await?;
                        let state = database.reconcile_scim_identity(&user_id).await?;
                        if let Some(identity) = identity {
                            identity
                                .0
                                .reconcile_user(&state, database)
                                .await
                                .map_err(|error| {
                                    super::projection::application_callback_error(
                                        error,
                                        "SCIM identity reconciliation failed",
                                    )
                                })?;
                        }
                        if !state.active {
                            database.delete_user_sessions(&user_id).await?;
                        }
                        database.fence_scim_connection(&cid, &key).await
                    })
                },
            )
            .await;
            match result {
                Ok(()) => {
                    let mut response = EndpointResponse::empty()
                        .with_status(204)
                        .with_header("content-type", "application/json")
                        .with_header(MARKER, "1");
                    if let Some(http) = response.http_response_mut() {
                        http.status = 204;
                    }
                    return Ok(response);
                }
                Err(AuthError::Internal(message))
                    if matches!(
                        message.as_str(),
                        "The SCIM identity changed concurrently; retry the request"
                            | "The SCIM User identity changed concurrently; retry the request."
                            | "The SCIM Group changed concurrently; retry the request."
                            | "The SCIM projection subject changed concurrently; retry the request."
                    ) =>
                {
                    if attempt == 2 {
                        return Ok(error(
                            409,
                            "The SCIM Group changed concurrently; retry the request",
                            None,
                        ));
                    }
                }
                Err(AuthError::Api {
                    status, message, ..
                }) => return Ok(error(status, &message, None)),
                Err(AuthError::CallbackFailure(cause)) => {
                    let detail = match cause.as_ref() {
                        AuthError::Api { message, .. } => message.as_str(),
                        _ => "SCIM identity reconciliation failed",
                    };
                    return Ok(error(500, detail, None));
                }
                Err(error) => return Err(error),
            }
        }
        Err(AuthError::internal(
            "SCIM mutation retry loop completed without a result",
        ))
    }
    pub(super) async fn patch_group<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let operations = match patch_body(call.body()) {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(connection) => connection,
            Err(response) => return Ok(*response),
        };
        let projection = match Projection::parse(call.query(), GROUP_SCHEMA) {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let id = call
            .params()
            .and_then(|params| params.get("groupId"))
            .and_then(JsValue::as_str)
            .unwrap_or("");
        let Some(group) = ctx.database.get_scim_group(id, &connection.id).await? else {
            return Ok(error(404, "SCIM Group not found", None));
        };
        if group.provisioning_domain_id != connection.domain {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        let operations =
            super::null_attributes::expand(&operations, super::null_attributes::group_target)?;
        let patch = match alibi_core::store::prepare_scim_group_patch(operations) {
            Ok(value) => value,
            Err(AuthError::Api {
                status,
                message,
                code,
            }) => return Ok(error(status, &message, code.as_deref())),
            Err(error) => return Err(error),
        };
        let configured = ctx
            .extensions
            .get::<super::projection::ScimProjectionHandle<S>>();
        let roles = configured.as_ref().is_some_and(|handle| handle.1.is_some());
        for attempt in 0..3 {
            let id = id.to_owned();
            let cid = connection.id.clone();
            let domain = connection.domain.clone();
            let key = keys::connection(&cid)?;
            let configured = configured.clone();
            let patch = patch.clone();
            let claims = std::sync::Arc::new(std::sync::Mutex::new(None));
            let observed = claims.clone();
            let result =
                alibi_core::store::transaction::<S, _, _>(ctx.database.as_ref(), move |database| {
                    Box::pin(async move {
                        let mut keys = None;
                        let result = database
                            .patch_scim_group_recording_claims(
                                &id, &cid, &domain, patch, roles, &mut keys,
                            )
                            .await;
                        *claims
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = keys;
                        let (group, states) = result?;
                        reconcile_projected_users(database, &domain, states, configured).await?;
                        database.fence_scim_connection(&cid, &key).await?;
                        Ok(group)
                    })
                })
                .await;
            match result {
                Ok(group) => {
                    let base = format!(
                        "{}{}",
                        ctx.config.base_url.trim_end_matches('/'),
                        ctx.config.base_path.trim_end_matches('/')
                    );
                    let location = resource_url(&base, "Groups", &group.id)?;
                    let value = Self::render_group(ctx, group, &projection).await?;
                    return Ok(EndpointResponse::json(&value)?
                        .with_header("location", location)
                        .with_header(MARKER, "1"));
                }
                Err(AuthError::Internal(message))
                    if matches!(
                        message.as_str(),
                        "The SCIM Group changed concurrently; retry the request."
                            | "The SCIM projection subject changed concurrently; retry the request."
                    ) =>
                {
                    if attempt == 2 {
                        return Ok(error(
                            409,
                            "The SCIM Group changed concurrently; retry the request",
                            None,
                        ));
                    }
                }
                Err(AuthError::Api {
                    status,
                    message,
                    code,
                }) => {
                    return Ok(error(
                        status,
                        &message,
                        code.as_deref().or_else(|| {
                            if status == 409 && message.ends_with("already exists") {
                                Some("uniqueness")
                            } else if status == 400 {
                                Some("invalidValue")
                            } else {
                                None
                            }
                        }),
                    ));
                }
                Err(AuthError::CallbackFailure(cause)) => {
                    let detail = match cause.as_ref() {
                        AuthError::Api { message, .. } => message.as_str(),
                        _ => "SCIM projection reconciliation failed",
                    };
                    return Ok(error(500, detail, None));
                }
                Err(cause) => {
                    let keys = observed.lock().ok().and_then(|keys| keys.clone());
                    if let Some(keys) = keys
                        && let Ok(Some(response)) =
                            group_key_conflict(ctx, &connection.id, Some(&group.id), &keys).await
                    {
                        return Ok(response);
                    }
                    return Err(cause);
                }
            }
        }
        Err(AuthError::internal(
            "SCIM mutation retry loop completed without a result",
        ))
    }
    pub(super) async fn replace_group<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let (name, external, members) = match group_creation_body(call.body()) {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(connection) => connection,
            Err(response) => return Ok(*response),
        };
        let projection = match Projection::parse(call.query(), GROUP_SCHEMA) {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let id = call
            .params()
            .and_then(|params| params.get("groupId"))
            .and_then(JsValue::as_str)
            .unwrap_or("");
        let Some(group) = ctx.database.get_scim_group(id, &connection.id).await? else {
            return Ok(error(404, "SCIM Group not found", None));
        };
        if group.provisioning_domain_id != connection.domain {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        if members
            .iter()
            .any(|value| alibi_core::utils::javascript::trim(value).is_empty())
        {
            return Ok(error(
                400,
                "Group members must reference a SCIM User",
                Some("invalidValue"),
            ));
        }
        let name_key = keys::group_display_name(&connection.id, &name)?;
        let external_key = external
            .as_ref()
            .map(|value| keys::group_external_id(&connection.id, value))
            .transpose()?;
        let data = alibi_core::store::ReplaceScimGroup {
            connection_id: connection.id.clone(),
            provisioning_domain_id: connection.domain.clone(),
            display_name: name,
            display_name_key: name_key,
            external_id: external,
            external_id_key: external_key,
            member_ids: members,
        };
        let claims = alibi_core::store::ScimGroupKeyClaims::from(&data);
        if let Some(response) = group_key_conflict(ctx, &connection.id, Some(id), &claims).await? {
            return Ok(response);
        }
        let configured = ctx
            .extensions
            .get::<super::projection::ScimProjectionHandle<S>>();
        let roles = configured.as_ref().is_some_and(|handle| handle.1.is_some());
        for attempt in 0..3 {
            let id = id.to_owned();
            let domain = connection.domain.clone();
            let cid = connection.id.clone();
            let key = keys::connection(&cid)?;
            let configured = configured.clone();
            let data = data.clone();
            let result =
                alibi_core::store::transaction::<S, _, _>(ctx.database.as_ref(), move |database| {
                    Box::pin(async move {
                        let (group, states) = database.replace_scim_group(&id, data, roles).await?;
                        reconcile_projected_users(database, &domain, states, configured).await?;
                        database.fence_scim_connection(&cid, &key).await?;
                        Ok(group)
                    })
                })
                .await;
            match result {
                Ok(group) => {
                    let base = format!(
                        "{}{}",
                        ctx.config.base_url.trim_end_matches('/'),
                        ctx.config.base_path.trim_end_matches('/')
                    );
                    let location = resource_url(&base, "Groups", &group.id)?;
                    let value = Self::render_group(ctx, group, &projection).await?;
                    return Ok(EndpointResponse::json(&value)?
                        .with_header("location", location)
                        .with_header(MARKER, "1"));
                }
                Err(AuthError::Internal(message))
                    if matches!(
                        message.as_str(),
                        "The SCIM Group changed concurrently; retry the request."
                            | "The SCIM projection subject changed concurrently; retry the request."
                    ) =>
                {
                    if attempt == 2 {
                        return Ok(error(
                            409,
                            "The SCIM Group changed concurrently; retry the request",
                            None,
                        ));
                    }
                }
                Err(AuthError::Api {
                    status, message, ..
                }) => {
                    return Ok(error(
                        status,
                        &message,
                        if status == 409 && message.ends_with("already exists") {
                            Some("uniqueness")
                        } else if status == 400 {
                            Some("invalidValue")
                        } else {
                            None
                        },
                    ));
                }
                Err(AuthError::CallbackFailure(cause)) => {
                    let detail = match cause.as_ref() {
                        AuthError::Api { message, .. } => message.as_str(),
                        _ => "SCIM projection reconciliation failed",
                    };
                    return Ok(error(500, detail, None));
                }
                Err(cause) => {
                    if let Ok(Some(response)) =
                        group_key_conflict(ctx, &connection.id, Some(&group.id), &claims).await
                    {
                        return Ok(response);
                    }
                    return Err(cause);
                }
            }
        }
        Err(AuthError::internal(
            "SCIM mutation retry loop completed without a result",
        ))
    }
    pub(super) async fn delete_group<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(connection) => connection,
            Err(response) => return Ok(*response),
        };
        let id = call
            .params()
            .and_then(|params| params.get("groupId"))
            .and_then(JsValue::as_str)
            .unwrap_or("");
        let Some(group) = ctx.database.get_scim_group(id, &connection.id).await? else {
            return Ok(error(404, "SCIM Group not found", None));
        };
        if group.provisioning_domain_id != connection.domain {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        let configured = ctx
            .extensions
            .get::<super::projection::ScimProjectionHandle<S>>();
        let with_roles = configured.as_ref().is_some_and(|handle| handle.1.is_some());
        for attempt in 0..3 {
            let id = id.to_owned();
            let cid = connection.id.clone();
            let domain = connection.domain.clone();
            let key = keys::connection(&cid)?;
            let configured = configured.clone();
            let result = alibi_core::store::transaction::<S, (), _>(
                ctx.database.as_ref(),
                move |database| {
                    Box::pin(async move {
                        let states = database
                            .delete_scim_group(&id, &cid, &domain, with_roles)
                            .await?;
                        reconcile_projected_users(database, &domain, states, configured).await?;
                        database.fence_scim_connection(&cid, &key).await
                    })
                },
            )
            .await;
            match result {
                Ok(()) => {
                    let mut response = EndpointResponse::empty()
                        .with_status(204)
                        .with_header("content-type", "application/json")
                        .with_header(MARKER, "1");
                    if let Some(http) = response.http_response_mut() {
                        http.status = 204;
                    }
                    return Ok(response);
                }
                Err(AuthError::Internal(message))
                    if matches!(
                        message.as_str(),
                        "The SCIM Group changed concurrently; retry the request."
                            | "The SCIM projection subject changed concurrently; retry the request."
                    ) =>
                {
                    if attempt == 2 {
                        return Ok(error(
                            409,
                            "The SCIM Group changed concurrently; retry the request",
                            None,
                        ));
                    }
                }
                Err(AuthError::Api {
                    status, message, ..
                }) => return Ok(error(status, &message, None)),
                Err(AuthError::CallbackFailure(cause)) => {
                    let detail = match cause.as_ref() {
                        AuthError::Api { message, .. } => message.as_str(),
                        _ => "SCIM projection reconciliation failed",
                    };
                    return Ok(error(500, detail, None));
                }
                Err(error) => return Err(error),
            }
        }
        Err(AuthError::internal(
            "SCIM mutation retry loop completed without a result",
        ))
    }
    pub(super) async fn create_group<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let (name, external, members) = match group_creation_body(call.body()) {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(connection) => connection,
            Err(response) => return Ok(*response),
        };
        let projection = match Projection::parse(call.query(), GROUP_SCHEMA) {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        if !ctx
            .database
            .scim_group_domain_stable(&connection.id, &connection.domain)
            .await?
        {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        if members
            .iter()
            .any(|value| alibi_core::utils::javascript::trim(value).is_empty())
        {
            return Ok(error(
                400,
                "Group members must reference a SCIM User",
                Some("invalidValue"),
            ));
        }
        let name_key = keys::group_display_name(&connection.id, &name)?;
        let external_key = external
            .as_ref()
            .map(|value| keys::group_external_id(&connection.id, value))
            .transpose()?;
        let claims = alibi_core::store::ScimGroupKeyClaims {
            display_name_key: name_key.clone(),
            external_id_key: external_key.clone(),
        };
        if let Some(response) = group_key_conflict(ctx, &connection.id, None, &claims).await? {
            return Ok(response);
        }
        let now = chrono::Utc::now().trunc_subsecs(3);
        let data = alibi_core::store::CreateScimGroup {
            display_name_key: name_key,
            external_id_key: external_key,
            connection_id: connection.id.clone(),
            provisioning_domain_id: connection.domain.clone(),
            display_name: name,
            external_id: external,
            order_key: format!(
                "{:015}:{}",
                now.timestamp_millis(),
                alibi_core::utils::id::generate_id(16)
            ),
            member_ids: members,
            created_at: now,
        };
        let configured = ctx
            .extensions
            .get::<super::projection::ScimProjectionHandle<S>>();
        let with_roles = configured.as_ref().is_some_and(|handle| handle.1.is_some());
        let domain = connection.domain;
        let cid = connection.id.clone();
        let key = keys::connection(&cid)?;
        let result =
            alibi_core::store::transaction::<S, _, _>(ctx.database.as_ref(), move |database| {
                Box::pin(async move {
                    let (group, states) = database.create_scim_group(data, with_roles).await?;
                    reconcile_projected_users(database, &domain, states, configured).await?;
                    database.fence_scim_connection(&cid, &key).await?;
                    Ok(group)
                })
            })
            .await;
        let group = match result {
            Ok(group) => group,
            Err(AuthError::Api {
                status, message, ..
            }) => {
                return Ok(error(
                    status,
                    &message,
                    if status == 409 {
                        Some("uniqueness")
                    } else if status == 400 {
                        Some("invalidValue")
                    } else {
                        None
                    },
                ));
            }
            Err(AuthError::CallbackFailure(cause)) => {
                let detail = match cause.as_ref() {
                    AuthError::Api { message, .. } => message.as_str(),
                    _ => "SCIM projection reconciliation failed",
                };
                return Ok(error(500, detail, None));
            }
            Err(cause) => {
                if let Ok(Some(response)) =
                    group_key_conflict(ctx, &connection.id, None, &claims).await
                {
                    return Ok(response);
                }
                return Err(cause);
            }
        };
        let base = format!(
            "{}{}",
            ctx.config.base_url.trim_end_matches('/'),
            ctx.config.base_path.trim_end_matches('/')
        );
        let location = resource_url(&base, "Groups", &group.id)?;
        let resource = Self::render_group(ctx, group, &projection).await?;
        Ok(EndpointResponse::json(&resource)?
            .with_status(201)
            .with_header("location", &location)
            .with_header("content-location", &location)
            .with_header(MARKER, "1"))
    }
    pub(super) async fn list_users<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(connection) => connection,
            Err(response) => return Ok(*response),
        };
        if !ctx
            .database
            .scim_user_domain_stable(&connection.id, &connection.domain)
            .await?
        {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        let query = match super::collection::parse_user(call.query(), &connection.id) {
            Ok(query) => query,
            Err(error_value) => return Ok(error(400, &error_value.detail, Some(error_value.kind))),
        };
        let projection = match Projection::parse(call.query(), super::user_attributes::USER_SCHEMA)
        {
            Ok(projection) => projection,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let page = ctx
            .database
            .list_scim_users(
                &connection.id,
                &query.filters,
                query.start_index - 1,
                query.count,
            )
            .await?;
        let mut resources = Vec::new();
        for user in page.users {
            match Self::render_user(ctx, user, &projection) {
                Ok(resource) => resources.push(resource),
                Err(AuthError::Api {
                    status, message, ..
                }) => return Ok(error(status, &message, None)),
                Err(error) => return Err(error),
            }
        }
        Ok(EndpointResponse::json(&serde_json::json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":page.total_results,"startIndex":query.start_index,"itemsPerPage":resources.len(),"Resources":resources}))?.with_header(MARKER,"1"))
    }
    pub(super) async fn get_group<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(connection) => connection,
            Err(response) => return Ok(*response),
        };
        let domain = connection.domain.as_str();
        let id = call
            .params()
            .and_then(|params| params.get("groupId"))
            .and_then(JsValue::as_str)
            .unwrap_or("");
        let group = ctx.database.get_scim_group(id, &connection.id).await?;
        let Some(group) = group else {
            return Ok(error(404, "SCIM Group not found", None));
        };
        if group.provisioning_domain_id != domain {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        // Semantic projection errors intentionally follow resource lookup.
        let projection = match Projection::parse(call.query(), GROUP_SCHEMA) {
            Ok(value) => value,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        match Self::render_group(ctx, group, &projection).await {
            Ok(resource) => Ok(EndpointResponse::json(&resource)?.with_header(MARKER, "1")),
            Err(AuthError::Api {
                status, message, ..
            }) => Ok(error(status, &message, None)),
            Err(error) => Err(error),
        }
    }
    async fn render_group<S: AuthSchema>(
        ctx: &AuthContext<S>,
        group: alibi_core::store::ScimGroupRecord,
        projection: &Projection,
    ) -> AuthResult<Value> {
        let base = format!(
            "{}{}",
            ctx.config.base_url.trim_end_matches('/'),
            ctx.config.base_path.trim_end_matches('/')
        );
        let mut output = serde_json::json!({"schemas":[GROUP_SCHEMA],"id":group.id,"displayName":group.display_name,
            "meta":{"resourceType":"Group","created":group.created_at.to_rfc3339_opts(SecondsFormat::Millis,true),"lastModified":group.updated_at.to_rfc3339_opts(SecondsFormat::Millis,true),"location":resource_url(&base,"Groups",&group.id)?}});
        if let Some(external_id) = group.external_id.filter(|value| !value.is_empty()) {
            _ = output
                .as_object_mut()
                .map(|object| object.insert("externalId".into(), Value::String(external_id)));
        }
        if projection.members_requested() {
            let memberships = ctx
                .database
                .scim_group_members(&group.id, &group.connection_id)
                .await?;
            if memberships.persisted_count > 1000 {
                return Err(AuthError::Api {
                    status: 500,
                    code: None,
                    message: "Persisted SCIM Group membership exceeds the server limit".into(),
                });
            }
            let mut members = Vec::new();
            for member in memberships.members {
                members.push(serde_json::json!({"value":member.id,"$ref":resource_url(&base,"Users",&member.id)?,"display":member.display_name,"type":"User"}));
            }
            _ = output
                .as_object_mut()
                .map(|object| object.insert("members".into(), Value::Array(members)));
        }
        Ok(projection.apply(output))
    }
    pub(super) async fn list_groups<S: AuthSchema>(
        &self,
        call: &EndpointCall,
        ctx: &AuthContext<S>,
    ) -> AuthResult<EndpointResponse> {
        let connection = match self.authenticate_connection(call, ctx).await? {
            Ok(connection) => connection,
            Err(response) => return Ok(*response),
        };
        if !ctx
            .database
            .scim_group_domain_stable(&connection.id, &connection.domain)
            .await?
        {
            return Ok(error(
                409,
                "The connection provisioningDomainId changed after resources were created",
                None,
            ));
        }
        let query = match super::collection::parse_group(call.query(), &connection.id) {
            Ok(query) => query,
            Err(error_value) => return Ok(error(400, &error_value.detail, Some(error_value.kind))),
        };
        let projection = match Projection::parse(call.query(), GROUP_SCHEMA) {
            Ok(projection) => projection,
            Err(detail) => return Ok(error(400, &detail, Some("invalidValue"))),
        };
        let page = ctx
            .database
            .list_scim_groups(
                &connection.id,
                &query.filters,
                query.start_index - 1,
                query.count,
            )
            .await?;
        let mut resources = Vec::new();
        for group in page.groups {
            match Self::render_group(ctx, group, &projection).await {
                Ok(resource) => resources.push(resource),
                Err(AuthError::Api {
                    status, message, ..
                }) => return Ok(error(status, &message, None)),
                Err(error) => return Err(error),
            }
        }
        Ok(EndpointResponse::json(&serde_json::json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":page.total_results,"startIndex":query.start_index,"itemsPerPage":resources.len(),"Resources":resources}))?.with_header(MARKER,"1"))
    }
}
fn bearer_token(header: &str) -> Option<&str> {
    // JS RegExp uses its own whitespace set and excludes line terminators from '.'.
    let header = header.trim_matches(|character| matches!(character, ' ' | '\t'));
    let prefix = header.get(..6)?;
    if !prefix.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let tail = header.get(6..)?;
    if !tail
        .chars()
        .next()
        .is_some_and(alibi_core::utils::javascript::is_whitespace)
    {
        return None;
    }
    let token = tail.trim_start_matches(alibi_core::utils::javascript::is_whitespace);
    if token.is_empty()
        || token
            .chars()
            .any(|character| matches!(character, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
    {
        return None;
    }
    Some(token)
}
fn resource_url(base: &str, kind: &str, id: &str) -> AuthResult<String> {
    let encoded = alibi_core::utils::javascript::encode_uri_component(id);
    let base = url::Url::parse(&format!("{base}/"))
        .map_err(|error| AuthError::internal(error.to_string()))?;
    Ok(base
        .join(&format!("scim/v2/{kind}/{encoded}"))
        .map_err(|error| AuthError::internal(error.to_string()))?
        .to_string())
}
fn query_shape_error(query: Option<&JsValue>, collection: bool) -> Option<String> {
    let query = query?;
    let JsValue::Object(_) = query else {
        return Some(format!(
            "[query] Invalid input: expected object, received {}",
            crate::authentication_helpers::json_type(Some(query))
        ));
    };
    let mut errors = Vec::new();
    for name in ["attributes", "excludedAttributes"] {
        if let Some(value) = query.get(name) {
            let valid = matches!(value, JsValue::String(_))
                || matches!(value,JsValue::Array(values) if values.iter().all(|value| matches!(value,JsValue::String(_))));
            if !valid {
                errors.push(format!("[query.{name}] Invalid input"));
            }
        }
    }
    if collection {
        if let Some(value) = query.get("filter")
            && !matches!(value, JsValue::String(_))
        {
            errors.push(format!(
                "[query.filter] Invalid input: expected string, received {}",
                crate::authentication_helpers::json_type(Some(value))
            ));
        }
        for name in ["startIndex", "count"] {
            if let Some(value) = query.get(name)
                && !(matches!(value, JsValue::String(_))
                    || matches!(value,JsValue::Number(number) if number.is_finite()))
            {
                errors.push(format!("[query.{name}] Invalid input"));
            }
        }
    }
    (!errors.is_empty()).then(|| errors.join("; "))
}
struct Projection {
    include: bool,
    paths: Vec<Vec<String>>,
}
impl Projection {
    fn parse(query: Option<&JsValue>, schema: &str) -> Result<Self, String> {
        let attributes = attribute_paths(
            query.and_then(|query| query.get("attributes")),
            "attributes",
            schema,
        )?;
        let excluded = attribute_paths(
            query.and_then(|query| query.get("excludedAttributes")),
            "excludedAttributes",
            schema,
        )?;
        if !attributes.is_empty() && !excluded.is_empty() {
            return Err("attributes and excludedAttributes cannot be used together".into());
        }
        Ok(Self {
            include: !attributes.is_empty(),
            paths: if attributes.is_empty() {
                excluded
            } else {
                attributes
            },
        })
    }
    fn members_requested(&self) -> bool {
        if self.include {
            self.paths
                .iter()
                .any(|path| path.first().is_some_and(|name| name == "members"))
        } else {
            !self
                .paths
                .iter()
                .any(|path| path.len() == 1 && path.first().is_some_and(|name| name == "members"))
        }
    }
    fn apply(&self, mut value: Value) -> Value {
        if self.paths.is_empty() {
            return value;
        }
        // The reference traverses a Date as an object with no enumerable keys.
        // Excluding a subattribute consequently turns that metadata Date into {}.
        if !self.include {
            for path in &self.paths {
                if path.len() > 2
                    && path.first().is_some_and(|name| name == "meta")
                    && let Some(name) = path.get(1)
                    && matches!(name.as_str(), "created" | "lastmodified")
                    && let Some(meta) = value.get_mut("meta").and_then(Value::as_object_mut)
                {
                    let name = if name == "lastmodified" {
                        "lastModified"
                    } else {
                        "created"
                    };
                    _ = meta.insert(name.into(), serde_json::json!({}));
                }
            }
        }
        let schemas = value.get("schemas").cloned();
        let id = value.get("id").cloned();
        let mut selected = select_value(&value, &self.paths, self.include)
            .unwrap_or_else(|| serde_json::json!({}));
        if let Some(object) = selected.as_object_mut() {
            if let Some(schemas) = schemas {
                _ = object.insert("schemas".into(), schemas);
            }
            if let Some(id) = id {
                _ = object.insert("id".into(), id);
            }
        }
        selected
    }
}
fn attribute_paths(
    input: Option<&JsValue>,
    parameter: &str,
    schema: &str,
) -> Result<Vec<Vec<String>>, String> {
    let values = match input {
        Some(JsValue::String(value)) => value.as_str().into_iter().collect(),
        Some(JsValue::Array(values)) => values.iter().filter_map(JsValue::as_str).collect(),
        _ => Vec::new(),
    };
    let mut paths = Vec::new();
    for value in values {
        if alibi_core::utils::javascript::trim(value).is_empty() {
            continue;
        }
        for part in value.split(',') {
            let path = alibi_core::utils::javascript::trim(part);
            if path.is_empty()
                || path
                    .chars()
                    .any(alibi_core::utils::javascript::is_whitespace)
            {
                return Err(format!(
                    "{parameter} must be a comma-separated list of attribute paths"
                ));
            }
            let lower = path.to_lowercase();
            let enterprise = super::user_attributes::ENTERPRISE_SCHEMA.to_lowercase();
            let mut normalized = lower
                .strip_prefix(&format!("{}:", schema.to_lowercase()))
                .unwrap_or(&lower)
                .to_owned();
            if schema == super::user_attributes::USER_SCHEMA {
                if let Some(relative) = lower.strip_prefix(&format!("{enterprise}:")) {
                    normalized = format!("{enterprise}.{relative}");
                } else if lower == "manager" || lower.starts_with("manager.") {
                    normalized = format!("{enterprise}.{lower}");
                }
            }
            let segments = if schema == super::user_attributes::USER_SCHEMA
                && (normalized == enterprise || normalized.starts_with(&format!("{enterprise}.")))
            {
                std::iter::once(enterprise.clone())
                    .chain(
                        normalized
                            .strip_prefix(&enterprise)
                            .unwrap_or("")
                            .trim_start_matches('.')
                            .split('.')
                            .filter(|part| !part.is_empty())
                            .map(str::to_owned),
                    )
                    .collect::<Vec<_>>()
            } else {
                normalized.split('.').map(str::to_owned).collect::<Vec<_>>()
            };
            if !paths.contains(&segments) {
                paths.push(segments);
            }
        }
    }
    Ok(paths)
}
fn select_value(value: &Value, paths: &[Vec<String>], include: bool) -> Option<Value> {
    if paths.iter().any(Vec::is_empty) {
        return include.then(|| value.clone());
    }
    match value {
        Value::Array(values) => {
            let values = values
                .iter()
                .filter_map(|value| select_value(value, paths, include))
                .collect::<Vec<_>>();
            (!include || !values.is_empty()).then_some(Value::Array(values))
        }
        Value::Object(object) => {
            let mut selected = serde_json::Map::new();
            for (key, value) in object {
                let children = paths
                    .iter()
                    .filter(|path| path.first().is_some_and(|name| name == &key.to_lowercase()))
                    .map(|path| path.iter().skip(1).cloned().collect())
                    .collect::<Vec<_>>();
                let value = if children.is_empty() {
                    (!include).then(|| value.clone())
                } else {
                    select_value(value, &children, include)
                };
                if let Some(value) = value {
                    _ = selected.insert(key.clone(), value);
                }
            }
            (!include || !selected.is_empty()).then_some(Value::Object(selected))
        }
        _ => (!include).then(|| value.clone()),
    }
}

fn group_creation_body(
    body: Option<&JsValue>,
) -> Result<(String, Option<String>, Vec<String>), String> {
    use alibi_core::utils::javascript::trim;
    let Some(JsValue::Object(body)) = body else {
        return Err(format!(
            "[body] Invalid input: expected object, received {}",
            crate::authentication_helpers::json_type(body)
        ));
    };
    let mut errors = Vec::new();
    match body.get("schemas") {
        Some(JsValue::Array(schemas)) => {
            for (index, value) in schemas.iter().enumerate() {
                if value.as_str() != Some(GROUP_SCHEMA) {
                    errors.push(format!(
                        "[body.schemas.{index}] Invalid input: expected \"{GROUP_SCHEMA}\""
                    ));
                }
            }
            if schemas.len() != 1 {
                errors.push(
                    "[body.schemas] schemas must contain only the core SCIM Group schema".into(),
                );
            }
        }
        value => errors.push(format!(
            "[body.schemas] Invalid input: expected array, received {}",
            crate::authentication_helpers::json_type(value)
        )),
    }
    let external = match body.get("externalId") {
        None => None,
        Some(JsValue::String(value)) => {
            if value.is_empty() {
                errors.push(
                    "[body.externalId] Too small: expected string to have >=1 characters".into(),
                );
            }
            match value.to_utf8() {
                Ok(value) => Some(value),
                Err(error) => {
                    errors.push(error.to_string());
                    None
                }
            }
        }
        value => {
            errors.push(format!(
                "[body.externalId] Invalid input: expected string, received {}",
                crate::authentication_helpers::json_type(value)
            ));
            None
        }
    };
    let name = if let Some(value) = body.get("displayName").and_then(JsValue::as_str) {
        let name = trim(value);
        if name.is_empty() {
            errors.push(
                "[body.displayName] Too small: expected string to have >=1 characters".into(),
            );
        }
        name.to_owned()
    } else {
        errors.push(format!(
            "[body.displayName] Invalid input: expected string, received {}",
            crate::authentication_helpers::json_type(body.get("displayName"))
        ));
        String::new()
    };
    let mut members = Vec::new();
    match body.get("members") {
        None => {}
        Some(JsValue::Array(values)) => {
            for (index, member) in values.iter().enumerate() {
                let Some(JsValue::Object(member)) = Some(member) else {
                    errors.push(format!(
                        "[body.members.{index}] Invalid input: expected object, received {}",
                        crate::authentication_helpers::json_type(Some(member))
                    ));
                    continue;
                };
                match member.get("value").and_then(JsValue::as_str) {
                    Some(value) if !value.is_empty() => {
                        if !members.iter().any(|id|id==value) {
                            members.push(value.into());
                        }
                    }
                    Some(_) => errors.push(format!("[body.members.{index}.value] Too small: expected string to have >=1 characters")),
                    None => errors.push(format!("[body.members.{index}.value] Invalid input: expected string, received {}",crate::authentication_helpers::json_type(member.get("value")))),
                }

                if let Some(value) = member.get("type") {
                    match value.as_str() {
                        Some(value) if value.eq_ignore_ascii_case("user") => {}
                        Some(_) => errors.push(format!("[body.members.{index}.type] Invalid input")),
                        None => errors.push(format!(
                            "[body.members.{index}.type] Invalid input: expected string, received {}",
                            crate::authentication_helpers::json_type(Some(value))
                        )),
                    }
                }
            }
            if values.len() > 1000 {
                errors.push("[body.members] Too big: expected array to have <=1000 items".into());
            }
        }
        value => errors.push(format!(
            "[body.members] Invalid input: expected array, received {}",
            crate::authentication_helpers::json_type(value)
        )),
    }
    if errors.is_empty() {
        Ok((name, external, members))
    } else {
        Err(errors.join("; "))
    }
}

async fn reconcile_projected_users<S: AuthSchema>(
    database: &dyn alibi_core::store::AuthTransaction<S>,
    domain: &str,
    states: Vec<alibi_core::store::ScimProjectionPreparedUser>,
    configured: Option<std::sync::Arc<super::projection::ScimProjectionHandle<S>>>,
) -> AuthResult<()> {
    for mut state in states {
        if let Some(roles) = configured.as_ref().and_then(|handle| handle.1.as_ref()) {
            super::projection::apply_roles(database, roles.as_ref(), &mut state).await?;
        }
        database
            .remove_scim_projection_grants(domain, &state.state.user_id, &state.removed_grant_ids)
            .await?;
        if let Some(callback) = &configured {
            callback
                .0
                .reconcile_user(&state.state, database)
                .await
                .map_err(|error| {
                    super::projection::application_callback_error(
                        error,
                        "SCIM projection reconciliation failed",
                    )
                })?;
        }
    }
    Ok(())
}

pub(super) fn mutation_request_error(
    req: &alibi_core::AuthRequest,
    call: &EndpointCall,
) -> Option<EndpointResponse> {
    let media = req
        .headers
        .get("content-type")
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if !media.is_some_and(|value| {
        value.eq_ignore_ascii_case("application/json")
            || value.eq_ignore_ascii_case("application/scim+json")
    }) {
        Some(error(
            415,
            "SCIM requests must use application/scim+json or application/json",
            None,
        ))
    } else if call.body().is_none() {
        Some(error(
            400,
            "SCIM request body must contain valid JSON",
            Some("invalidSyntax"),
        ))
    } else {
        None
    }
}
pub(super) fn to_http_response(
    response: &EndpointResponse,
) -> AuthResult<alibi_core::AuthResponse> {
    let mut response = response.to_response()?;
    let mut headers = alibi_core::Headers::new();
    for (name, value) in response.headers {
        if !name.eq_ignore_ascii_case(MARKER) {
            headers.append(name, value);
        }
    }
    response.headers = headers;
    Ok(response.with_header("content-type", "application/scim+json"))
}

fn patch_body(
    body: Option<&JsValue>,
) -> Result<Vec<alibi_core::store::ScimGroupPatchOperation>, String> {
    use alibi_core::store::{ScimGroupPatchKind, ScimGroupPatchOperation};
    let Some(JsValue::Object(body)) = body else {
        return Err(format!(
            "[body] Invalid input: expected object, received {}",
            crate::authentication_helpers::json_type(body)
        ));
    };
    let mut errors = Vec::new();
    let schema = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    match body.get("schemas") {
        Some(JsValue::Array(schemas)) => {
            for (index, value) in schemas.iter().enumerate() {
                if value.as_str() != Some(schema) {
                    errors.push(format!(
                        "[body.schemas.{index}] Invalid input: expected \"{schema}\""
                    ));
                }
            }
            if schemas.len() != 1 {
                errors.push("[body.schemas] schemas must contain only the PatchOp schema".into());
            }
        }
        value => errors.push(format!(
            "[body.schemas] Invalid input: expected array, received {}",
            crate::authentication_helpers::json_type(value)
        )),
    }
    let mut output = Vec::new();
    match body.get("Operations") {
        Some(JsValue::Array(operations)) => {
            for (index, value) in operations.iter().enumerate() {
                let JsValue::Object(operation) = value else {
                    errors.push(format!(
                        "[body.Operations.{index}] Invalid input: expected object, received {}",
                        crate::authentication_helpers::json_type(Some(value))
                    ));
                    continue;
                };
                let op = match operation.get("op") {
                    None => ScimGroupPatchKind::Replace,
                    Some(JsValue::String(value)) => match value
                        .to_utf8()
                        .map_err(|error| error.to_string())?
                        .to_lowercase()
                        .as_str()
                    {
                        "replace" => ScimGroupPatchKind::Replace,
                        "add" => ScimGroupPatchKind::Add,
                        "remove" => ScimGroupPatchKind::Remove,
                        _ => {
                            errors.push(format!("[body.Operations.{index}.op] Invalid option: expected one of \"replace\"|\"add\"|\"remove\""));
                            ScimGroupPatchKind::Replace
                        }
                    },
                    value => {
                        errors.push(format!("[body.Operations.{index}.op] Invalid input: expected string, received {}",crate::authentication_helpers::json_type(value)));
                        ScimGroupPatchKind::Replace
                    }
                };
                let path = match operation.get("path") {
                    None => None,
                    Some(JsValue::String(path)) => {
                        Some(path.to_utf8().map_err(|error| error.to_string())?)
                    }
                    value => {
                        errors.push(format!("[body.Operations.{index}.path] Invalid input: expected string, received {}",crate::authentication_helpers::json_type(value)));
                        None
                    }
                };
                output.push(ScimGroupPatchOperation {
                    op,
                    path,
                    value: operation.get("value").cloned(),
                });
            }
        }
        value => errors.push(format!(
            "[body.Operations] Invalid input: expected array, received {}",
            crate::authentication_helpers::json_type(value)
        )),
    }
    if errors.is_empty() {
        Ok(output)
    } else {
        Err(errors.join("; "))
    }
}

async fn group_key_conflict<S: AuthSchema>(
    ctx: &AuthContext<S>,
    connection: &str,
    current: Option<&str>,
    claims: &alibi_core::store::ScimGroupKeyClaims,
) -> AuthResult<Option<EndpointResponse>> {
    for (field, key, label) in [
        (
            "displayNameKey",
            Some(&claims.display_name_key),
            "displayName",
        ),
        (
            "externalIdKey",
            claims.external_id_key.as_ref(),
            "externalId",
        ),
    ] {
        if let Some(key) = key
            && ctx
                .database
                .list_scim_groups(connection, &[(field.into(), key.clone())], 0, 1)
                .await?
                .groups
                .iter()
                .any(|group| current != Some(group.id.as_str()))
        {
            return Ok(Some(error(
                409,
                &format!("SCIM Group {label} already exists"),
                Some("uniqueness"),
            )));
        }
    }
    Ok(None)
}

/// Recheck a failed User write against committed state, so a concurrent
/// `userName` or `externalId` claim surfaces as SCIM uniqueness instead of a
/// storage error.
async fn committed_key_conflict<S: AuthSchema>(
    ctx: &AuthContext<S>,
    connection: &str,
    current: Option<&str>,
    (user_name_key, external_id_key): &(String, Option<String>),
) -> AuthResult<Option<EndpointResponse>> {
    for (field, key, label) in [
        ("userNameKey", Some(user_name_key), "userName"),
        ("externalIdKey", external_id_key.as_ref(), "externalId"),
    ] {
        if let Some(key) = key
            && ctx
                .database
                .list_scim_users(connection, &[(field.into(), key.clone())], 0, 1)
                .await?
                .users
                .iter()
                .any(|source| current != Some(source.id.as_str()))
        {
            return Ok(Some(error(
                409,
                &format!("SCIM User {label} already exists"),
                Some("uniqueness"),
            )));
        }
    }
    Ok(None)
}

async fn committed_user_update_conflict<S: AuthSchema>(
    ctx: &AuthContext<S>,
    connection: &str,
    source_id: &str,
    keys: &(String, Option<String>),
    email_claim: Option<(&str, &str)>,
) -> AuthResult<Option<EndpointResponse>> {
    use alibi_core::AuthUser as _;
    if let Some(response) = committed_key_conflict(ctx, connection, Some(source_id), keys).await? {
        return Ok(Some(response));
    }
    if let Some((user_id, email)) = email_claim
        && ctx.database.scim_profile_source(user_id).await?.as_deref() == Some(source_id)
        && ctx
            .database
            .get_user_by_email(&email.into())
            .await?
            .is_some_and(|user| user.id() != user_id)
    {
        return Ok(Some(error(
            409,
            "A Better Auth User already uses this email",
            Some("uniqueness"),
        )));
    }
    Ok(None)
}

async fn committed_user_create_conflict<S: AuthSchema>(
    ctx: &AuthContext<S>,
    connection: &str,
    keys: &(String, Option<String>),
    email: &str,
    connection_user_key: Option<&str>,
) -> AuthResult<Option<EndpointResponse>> {
    if let Some(response) = committed_key_conflict(ctx, connection, None, keys).await? {
        return Ok(Some(response));
    }
    let detail = if let Some(key) = connection_user_key {
        (ctx.database
            .list_scim_users(
                connection,
                &[("connectionUserKey".into(), key.to_owned())],
                0,
                1,
            )
            .await?
            .total_results
            > 0)
        .then_some("This connection already provisions the resolved Better Auth User")
    } else {
        ctx.database
            .get_user_by_email(&email.into())
            .await?
            .is_some()
            .then_some("A Better Auth User already uses this email")
    };
    Ok(detail.map(|detail| error(409, detail, Some("uniqueness"))))
}

fn user_uniqueness(detail: &str) -> AuthError {
    AuthError::Api {
        status: 409,
        code: Some("uniqueness".into()),
        message: detail.into(),
    }
}

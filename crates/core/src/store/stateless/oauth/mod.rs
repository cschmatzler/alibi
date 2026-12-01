use super::StatelessStore;
use crate::store::oauth_clients::{
    CreateOAuthClient, CreateOAuthClientResource, CreateOAuthConsent, CreateOAuthResource,
    CreateOAuthToken, OAuthClient, OAuthClientRegistrationWriteError, OAuthClientResource,
    OAuthClientStore, OAuthConsent, OAuthResource, OAuthToken, OAuthTokenKind,
    PersistOAuthClientRegistration, metadata_from_columns, metadata_to_columns,
};
use crate::utils::json::JsValue;
use crate::{AuthError, AuthResult, DatabaseError};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

#[derive(Clone, Default)]
pub(super) struct OAuthState {
    clients: IndexMap<String, ClientRow>,
    resources: IndexMap<String, OAuthResource>,
    links: IndexMap<(String, String), OAuthClientResource>,
    consents: IndexMap<String, OAuthConsent>,
    access: IndexMap<String, OAuthToken>,
    refresh: IndexMap<String, OAuthToken>,
    assertions: IndexMap<String, DateTime<Utc>>,
}

#[derive(Clone)]
struct ClientRow {
    client: OAuthClient,
    columns: Map<String, Value>,
}

impl ClientRow {
    fn new(id: String, data: CreateOAuthClient, updated_at: DateTime<Utc>) -> AuthResult<Self> {
        let columns = client_columns(data.metadata, false)?;
        Ok(Self {
            client: OAuthClient {
                id,
                client_id: data.client_id,
                user_id: data.user_id,
                client_secret: data.client_secret,
                metadata: metadata_from_columns(&Value::Object(columns.clone()))?,
                created_at: Some(data.created_at),
                updated_at: Some(updated_at),
            },
            columns,
        })
    }

    fn patch(&mut self, fields: Map<String, Value>, updated_at: DateTime<Utc>) -> AuthResult<()> {
        let mut columns = self.columns.clone();
        columns.extend(fields);
        self.client.metadata = metadata_from_columns(&Value::Object(columns.clone()))?;
        self.client.updated_at = Some(updated_at);
        self.columns = columns;
        Ok(())
    }
}

fn object(value: Value) -> AuthResult<Map<String, Value>> {
    match value {
        Value::Object(object) => Ok(object),
        _ => Err(AuthError::bad_request("OAuth fields must be an object")),
    }
}

fn client_columns(data: Value, patch: bool) -> AuthResult<Map<String, Value>> {
    let redirects = data.get("redirect_uris").is_some();
    let mut columns = object(metadata_to_columns(data)?)?;
    if patch {
        if !redirects {
            _ = columns.remove("redirectUris");
        }
        if columns.get("metadata") == Some(&Value::Null) {
            _ = columns.remove("metadata");
        }
    }
    Ok(columns)
}

fn duplicate(model: &str) -> AuthError {
    DatabaseError::Constraint(format!("duplicate key for {model}")).into()
}

fn missing_resource() -> AuthError {
    DatabaseError::Constraint("FOREIGN KEY constraint failed for OAuth resource".into()).into()
}

fn filtered_fields(data: Value, names: &[&str]) -> AuthResult<Map<String, Value>> {
    let mut data = object(data)?;
    data.retain(|name, _| names.contains(&name.as_str()));
    Ok(data)
}

const RESOURCE_FIELDS: &[&str] = &[
    "name",
    "accessTokenTtl",
    "refreshTokenTtl",
    "signingAlgorithm",
    "signingKeyId",
    "allowedScopes",
    "customClaims",
    "dpopBoundAccessTokensRequired",
    "disabled",
    "policyVersion",
    "metadata",
];
const CONSENT_FIELDS: &[&str] = &[
    "referenceId",
    "resources",
    "requestedUserInfoClaims",
    "scopes",
];

impl OAuthState {
    fn insert_client(&mut self, row: ClientRow) -> AuthResult<OAuthClient> {
        if self.clients.contains_key(&row.client.client_id)
            || self
                .clients
                .values()
                .any(|existing| existing.client.id == row.client.id)
        {
            return Err(duplicate("oauthClient"));
        }
        let client = row.client.clone();
        _ = self.clients.insert(client.client_id.clone(), row);
        Ok(client)
    }

    fn insert_link(&mut self, link: OAuthClientResource) -> AuthResult<OAuthClientResource> {
        let key = (link.client_id.clone(), link.resource_id.clone());
        if self.links.contains_key(&key) || self.links.values().any(|row| row.id == link.id) {
            return Err(duplicate("oauthClientResource"));
        }
        _ = self.links.insert(key, link.clone());
        Ok(link)
    }

    fn remove_client(&mut self, client_id: &str) {
        _ = self.clients.shift_remove(client_id);
        self.links.retain(|(client, _), _| client != client_id);
        self.consents.retain(|_, row| row.client_id != client_id);
        self.access.retain(|_, row| row.client_id != client_id);
        self.refresh.retain(|_, row| row.client_id != client_id);
    }

    pub(in crate::store::stateless) fn remove_user(&mut self, user_id: &str) {
        let clients: Vec<_> = self
            .clients
            .values()
            .filter(|row| row.client.user_id.as_deref() == Some(user_id))
            .map(|row| row.client.client_id.clone())
            .collect();
        for client_id in clients {
            self.remove_client(&client_id);
        }
        self.consents
            .retain(|_, row| row.user_id.as_deref() != Some(user_id));
        self.access
            .retain(|_, row| row.user_id.as_deref() != Some(user_id));
        self.refresh
            .retain(|_, row| row.user_id.as_deref() != Some(user_id));
    }

    // Only the two session-retirement reads use snapshots. Merging a user deletion
    // into the live state also removes grants issued while deletion was in flight.
    pub(in crate::store::stateless) fn remove_deleted_users(
        &mut self,
        base: &super::IdentityState,
        changed: &super::IdentityState,
    ) {
        if base
            .users
            .iter()
            .map(|(key, _)| key)
            .eq(changed.users.iter().map(|(key, _)| key))
        {
            return;
        }
        let remaining: std::collections::HashSet<_> =
            changed.users.iter().map(|(key, _)| key).collect();
        for (key, user) in &base.users {
            if !remaining.contains(key) {
                self.remove_user(&user.id);
            }
        }
    }
}

impl StatelessStore {
    fn new_oauth_link(&self, data: CreateOAuthClientResource) -> AuthResult<OAuthClientResource> {
        Ok(OAuthClientResource {
            id: self.generate_model_id("oauthClientResource")?,
            client_id: data.client_id,
            resource_id: data.resource_id,
            metadata: JsValue::Null,
            created_at: Some(data.created_at),
        })
    }

    pub(super) fn oauth_client_snapshot(&self, client_id: &str) -> AuthResult<Option<OAuthClient>> {
        Ok(self
            .lock()?
            .oauth
            .clients
            .get(client_id)
            .map(|row| row.client.clone()))
    }
}

#[async_trait]
impl OAuthClientStore for StatelessStore {
    async fn persist_oauth_client_registration(
        &self,
        data: PersistOAuthClientRegistration,
    ) -> Result<Option<OAuthClient>, OAuthClientRegistrationWriteError> {
        use OAuthClientRegistrationWriteError as WriteError;

        let PersistOAuthClientRegistration {
            client,
            replacement,
            resources,
            updated_at,
        } = data;
        let client_id = client.client_id.clone();
        let create = replacement
            .is_none()
            .then(|| {
                ClientRow::new(
                    self.generate_model_id("oauthClient")?,
                    client.clone(),
                    updated_at,
                )
            })
            .transpose()?;
        let patch = replacement
            .is_some()
            .then(|| client_columns(client.metadata, true))
            .transpose()?;

        let mut prepared = IndexMap::<String, OAuthClientResource>::new();
        let linked_at = Utc::now();
        loop {
            let mut identity = self.lock()?;
            let state = &mut identity.oauth;
            if let Some(replacement) = &replacement
                && state
                    .clients
                    .get(&client_id)
                    .and_then(|row| row.columns.get("clientDiscoveryId"))
                    .and_then(Value::as_str)
                    != Some(replacement.discovery_id.as_str())
            {
                return Ok(None);
            }

            let mut links = IndexMap::new();
            let mut pending = None;
            for resource_id in &resources {
                let key = (client_id.clone(), resource_id.clone());
                if state.links.contains_key(&key) || links.contains_key(&key) {
                    continue;
                }
                if !state.resources.contains_key(resource_id) {
                    return Err(missing_resource().into());
                }
                let Some(link) = prepared.get(resource_id) else {
                    pending = Some(resource_id);
                    break;
                };
                if state
                    .links
                    .values()
                    .chain(links.values())
                    .any(|row: &OAuthClientResource| row.id == link.id)
                {
                    return Err(WriteError::classify(
                        duplicate("oauthClientResource"),
                        Some(resource_id.clone()),
                    ));
                }
                _ = links.insert(key, link.clone());
            }
            if let Some(resource_id) = pending {
                // ID generation can call application code. Release the lock, then
                // revalidate ownership and resources before applying either write.
                drop(identity);
                let link = self.new_oauth_link(CreateOAuthClientResource {
                    client_id: client_id.clone(),
                    resource_id: resource_id.clone(),
                    created_at: linked_at,
                })?;
                _ = prepared.insert(resource_id.clone(), link);
                continue;
            }

            let client = if let Some(row) = create {
                state
                    .insert_client(row)
                    .map_err(|error| WriteError::classify(error, None))?
            } else if let (Some(replacement), Some(fields), Some(row)) =
                (replacement, patch, state.clients.get_mut(&client_id))
            {
                row.patch(fields, updated_at)?;
                if replacement.existing_created_at.is_some() {
                    row.client.created_at = replacement.existing_created_at;
                }
                row.client.clone()
            } else {
                return Ok(None);
            };
            state.links.extend(links);
            return Ok(Some(client));
        }
    }

    async fn create_oauth_client(&self, data: CreateOAuthClient) -> AuthResult<OAuthClient> {
        let id = self.generate_model_id("oauthClient")?;
        let updated_at = data.created_at;
        self.lock()?
            .oauth
            .insert_client(ClientRow::new(id, data, updated_at)?)
    }

    async fn get_oauth_client(&self, client_id: &str) -> AuthResult<Option<OAuthClient>> {
        self.oauth_client_snapshot(client_id)
    }

    async fn list_oauth_clients_by_user(&self, user_id: &str) -> AuthResult<Vec<OAuthClient>> {
        let identity = self.lock()?;
        Ok(self.find_many_limit.collect(
            identity
                .oauth
                .clients
                .values()
                .filter(|row| row.client.user_id.as_deref() == Some(user_id))
                .map(|row| row.client.clone()),
        ))
    }

    async fn delete_oauth_client(&self, client_id: &str) -> AuthResult<()> {
        self.lock()?.oauth.remove_client(client_id);
        Ok(())
    }

    async fn update_oauth_client_secret(
        &self,
        client_id: &str,
        secret: String,
        updated_at: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthClient>> {
        Ok(self.lock()?.oauth.clients.get_mut(client_id).map(|row| {
            row.client.client_secret = Some(secret);
            row.client.updated_at = Some(updated_at);
            row.client.clone()
        }))
    }

    async fn update_oauth_client_metadata(
        &self,
        client_id: &str,
        metadata: Value,
        updated_at: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthClient>> {
        let mut state = self.lock()?;
        let Some(row) = state.oauth.clients.get_mut(client_id) else {
            return Ok(None);
        };
        row.patch(client_columns(metadata, true)?, updated_at)?;
        Ok(Some(row.client.clone()))
    }

    async fn replace_oauth_client_jwks(
        &self,
        client_id: &str,
        expected_jwks: &str,
        jwks: String,
        updated_at: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthClient>> {
        let mut state = self.lock()?;
        let Some(row) =
            state.oauth.clients.get_mut(client_id).filter(|row| {
                row.columns.get("jwks").and_then(Value::as_str) == Some(expected_jwks)
            })
        else {
            return Ok(None);
        };
        row.patch(
            Map::from_iter([("jwks".into(), Value::String(jwks))]),
            updated_at,
        )?;
        Ok(Some(row.client.clone()))
    }

    async fn claim_oauth_client_assertion(
        &self,
        id: &str,
        expires_at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut state = self.lock()?;
        let indexmap::map::Entry::Vacant(slot) = state.oauth.assertions.entry(id.into()) else {
            return Ok(false);
        };
        _ = slot.insert(expires_at);
        Ok(true)
    }

    async fn create_oauth_resource(&self, data: CreateOAuthResource) -> AuthResult<OAuthResource> {
        let id = self.generate_model_id("oauthResource")?;
        let metadata = filtered_fields(data.metadata, RESOURCE_FIELDS)?;
        let mut state = self.lock()?;
        let rows = &mut state.oauth.resources;
        if rows.contains_key(&data.identifier) || rows.values().any(|row| row.id == id) {
            return Err(duplicate("oauthResource"));
        }
        let row = OAuthResource {
            id,
            identifier: data.identifier,
            metadata: Value::Object(metadata),
            created_at: Some(data.created_at),
            updated_at: Some(data.created_at),
        };
        _ = rows.insert(row.identifier.clone(), row.clone());
        Ok(row)
    }

    async fn get_oauth_resource(&self, identifier: &str) -> AuthResult<Option<OAuthResource>> {
        Ok(self.lock()?.oauth.resources.get(identifier).cloned())
    }

    async fn list_oauth_resources(&self) -> AuthResult<Vec<OAuthResource>> {
        Ok(self
            .find_many_limit
            .collect(self.lock()?.oauth.resources.values().cloned()))
    }

    async fn update_oauth_resource(
        &self,
        identifier: &str,
        metadata: Value,
        updated_at: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthResource>> {
        let mut state = self.lock()?;
        let Some(row) = state.oauth.resources.get_mut(identifier) else {
            return Ok(None);
        };
        let mut metadata = filtered_fields(metadata, RESOURCE_FIELDS)?;
        if let Some(old) = row.metadata.as_object() {
            for (name, value) in old {
                _ = metadata
                    .entry(name.clone())
                    .or_insert_with(|| value.clone());
            }
        }
        row.metadata = Value::Object(metadata);
        row.updated_at = Some(updated_at);
        Ok(Some(row.clone()))
    }

    async fn delete_oauth_resource(&self, identifier: &str) -> AuthResult<()> {
        let mut state = self.lock()?;
        _ = state.oauth.resources.shift_remove(identifier);
        state
            .oauth
            .links
            .retain(|(_, resource), _| resource != identifier);
        Ok(())
    }

    async fn has_oauth_client_resource(
        &self,
        client_id: &str,
        resource_id: &str,
    ) -> AuthResult<bool> {
        Ok(self
            .lock()?
            .oauth
            .links
            .contains_key(&(client_id.into(), resource_id.into())))
    }

    async fn create_oauth_client_resource(
        &self,
        data: CreateOAuthClientResource,
    ) -> AuthResult<OAuthClientResource> {
        let link = self.new_oauth_link(data)?;
        let mut state = self.lock()?;
        if !state.oauth.clients.contains_key(&link.client_id) {
            return Err(DatabaseError::Constraint(
                "FOREIGN KEY constraint failed for OAuth client".into(),
            )
            .into());
        }
        if !state.oauth.resources.contains_key(&link.resource_id) {
            return Err(missing_resource());
        }
        state.oauth.insert_link(link)
    }

    async fn list_oauth_client_resources(
        &self,
        client_id: &str,
    ) -> AuthResult<Vec<OAuthClientResource>> {
        Ok(self.find_many_limit.collect(
            self.lock()?
                .oauth
                .links
                .values()
                .filter(|row| row.client_id == client_id)
                .cloned(),
        ))
    }

    async fn delete_oauth_client_resource(
        &self,
        client_id: &str,
        resource_id: &str,
    ) -> AuthResult<()> {
        _ = self
            .lock()?
            .oauth
            .links
            .shift_remove(&(client_id.into(), resource_id.into()));
        Ok(())
    }

    async fn create_oauth_consent(&self, data: CreateOAuthConsent) -> AuthResult<OAuthConsent> {
        let id = self.generate_model_id("oauthConsent")?;
        let row = OAuthConsent {
            id: id.clone(),
            client_id: data.client_id,
            user_id: data.user_id,
            metadata: Value::Object(filtered_fields(data.metadata, CONSENT_FIELDS)?),
            created_at: data.created_at,
            updated_at: data.created_at,
        };
        let mut state = self.lock()?;
        let indexmap::map::Entry::Vacant(slot) = state.oauth.consents.entry(id) else {
            return Err(duplicate("oauthConsent"));
        };
        _ = slot.insert(row.clone());
        Ok(row)
    }

    async fn list_oauth_consents_by_user(&self, user_id: &str) -> AuthResult<Vec<OAuthConsent>> {
        Ok(self.find_many_limit.collect(
            self.lock()?
                .oauth
                .consents
                .values()
                .filter(|row| row.user_id.as_deref() == Some(user_id))
                .cloned(),
        ))
    }

    async fn get_oauth_consent(&self, id: &str) -> AuthResult<Option<OAuthConsent>> {
        Ok(self.lock()?.oauth.consents.get(id).cloned())
    }

    async fn update_oauth_consent_metadata(
        &self,
        id: &str,
        metadata: Value,
        updated_at: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthConsent>> {
        let mut state = self.lock()?;
        let metadata = Value::Object(filtered_fields(metadata, CONSENT_FIELDS)?);
        Ok(state.oauth.consents.get_mut(id).map(|row| {
            row.metadata = metadata;
            row.updated_at = updated_at;
            row.clone()
        }))
    }

    async fn delete_oauth_consent(&self, id: &str) -> AuthResult<()> {
        _ = self.lock()?.oauth.consents.shift_remove(id);
        Ok(())
    }

    async fn create_oauth_token(
        &self,
        kind: OAuthTokenKind,
        data: CreateOAuthToken,
    ) -> AuthResult<OAuthToken> {
        let model = match kind {
            OAuthTokenKind::Access => "oauthAccessToken",
            OAuthTokenKind::Refresh => "oauthRefreshToken",
        };
        let id = self.generate_model_id(model)?;
        let mut metadata = filtered_fields(data.metadata, TOKEN_FIELDS)?;
        match kind {
            OAuthTokenKind::Access => {
                for field in REFRESH_FIELDS {
                    _ = metadata.remove(*field);
                }
            }
            OAuthTokenKind::Refresh => {
                _ = metadata.remove("refreshId");
            }
        }
        let row = OAuthToken {
            id,
            token: data.token,
            client_id: data.client_id,
            user_id: data.user_id,
            session_id: data.session_id,
            authorization_code_id: data.authorization_code_id,
            metadata: Value::Object(metadata),
            created_at: data.created_at,
            expires_at: data.expires_at,
        };
        let mut state = self.lock()?;
        // The memory adapter permits this insert even after concurrent refresh
        // revocation. The issuer rechecks the parent and deletes the access
        // token before returning a revoked-grant error.
        let rows = state.oauth.tokens_mut(kind);
        if rows.contains_key(&row.token) || rows.values().any(|existing| existing.id == row.id) {
            return Err(duplicate(model));
        }
        _ = rows.insert(row.token.clone(), row.clone());
        Ok(row)
    }

    async fn get_oauth_token(
        &self,
        kind: OAuthTokenKind,
        token: &str,
    ) -> AuthResult<Option<OAuthToken>> {
        Ok(self.lock()?.oauth.tokens(kind).get(token).cloned())
    }

    async fn list_oauth_tokens_for_session(
        &self,
        kind: OAuthTokenKind,
        session_id: &str,
    ) -> AuthResult<Vec<OAuthToken>> {
        self.oauth_session_tokens_snapshot(kind, session_id)
    }

    async fn store_oauth_refresh_replay(&self, id: &str, ciphertext: &str) -> AuthResult<()> {
        if let Some(row) = self
            .lock()?
            .oauth
            .refresh
            .values_mut()
            .find(|row| row.id == id)
        {
            row.metadata["rotationReplayResponse"] = Value::String(ciphertext.into());
        }
        Ok(())
    }

    async fn claim_oauth_refresh_rotation_by_id(
        &self,
        id: &str,
        at: DateTime<Utc>,
        replay_expires: Option<DateTime<Utc>>,
    ) -> AuthResult<bool> {
        let mut state = self.lock()?;
        Ok(rotate_refresh(
            state.oauth.refresh.values_mut().find(|row| row.id == id),
            at,
            replay_expires,
        ))
    }

    async fn claim_oauth_refresh_rotation(
        &self,
        token: &str,
        at: DateTime<Utc>,
        replay_expires: Option<DateTime<Utc>>,
    ) -> AuthResult<bool> {
        let mut state = self.lock()?;
        Ok(rotate_refresh(
            state.oauth.refresh.get_mut(token),
            at,
            replay_expires,
        ))
    }

    async fn revoke_oauth_refresh_token(
        &self,
        token: &str,
        revoked_at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        Ok(claim_refresh(self.lock()?.oauth.refresh.get_mut(token), revoked_at).is_some())
    }

    async fn mark_oauth_token_revoked(
        &self,
        kind: OAuthTokenKind,
        id: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        if let Some(row) = self
            .lock()?
            .oauth
            .tokens_mut(kind)
            .values_mut()
            .find(|row| row.id == id)
        {
            row.metadata["revoked"] = json!(at);
        }
        Ok(())
    }

    async fn delete_oauth_token(&self, kind: OAuthTokenKind, token: &str) -> AuthResult<()> {
        _ = self.lock()?.oauth.tokens_mut(kind).shift_remove(token);
        Ok(())
    }

    async fn delete_oauth_access_tokens_for_refresh(&self, refresh_id: &str) -> AuthResult<()> {
        self.lock()?.oauth.remove_access_for_refresh(refresh_id);
        Ok(())
    }

    async fn delete_oauth_refresh_family(&self, client_id: &str, user_id: &str) -> AuthResult<()> {
        let mut identity = self.lock()?;
        let state = &mut identity.oauth;
        let in_family = |row: &OAuthToken| {
            row.client_id == client_id && row.user_id.as_deref() == Some(user_id)
        };
        state
            .access
            .retain(|_, row| !in_family(row) || token_refresh_id(row).is_none());
        state.refresh.retain(|_, row| !in_family(row));
        Ok(())
    }

    async fn delete_oauth_tokens_for_code(&self, code: &str) -> AuthResult<()> {
        let mut state = self.lock()?;
        let matches = |row: &OAuthToken| row.authorization_code_id.as_deref() == Some(code);
        state.oauth.access.retain(|_, row| !matches(row));
        state.oauth.refresh.retain(|_, row| !matches(row));
        Ok(())
    }
}

const TOKEN_FIELDS: &[&str] = &[
    "referenceId",
    "resources",
    "requestedUserInfoClaims",
    "refreshId",
    "revoked",
    "rotatedAt",
    "rotationReplayResponse",
    "rotationReplayExpiresAt",
    "authTime",
    "confirmation",
    "scopes",
];
const REFRESH_FIELDS: &[&str] = &[
    "rotatedAt",
    "rotationReplayResponse",
    "rotationReplayExpiresAt",
    "authTime",
];

fn token_refresh_id(row: &OAuthToken) -> Option<&str> {
    row.metadata.get("refreshId").and_then(Value::as_str)
}

fn claim_refresh(row: Option<&mut OAuthToken>, at: DateTime<Utc>) -> Option<&mut OAuthToken> {
    let row = row.filter(|row| row.metadata.get("revoked").is_none_or(Value::is_null))?;
    row.metadata["revoked"] = json!(at);
    Some(row)
}

fn rotate_refresh(
    row: Option<&mut OAuthToken>,
    at: DateTime<Utc>,
    replay_expires: Option<DateTime<Utc>>,
) -> bool {
    let Some(row) = claim_refresh(row, at) else {
        return false;
    };
    row.metadata["rotatedAt"] = json!(at);
    if let Some(expires) = replay_expires {
        row.metadata["rotationReplayExpiresAt"] = json!(expires);
    }
    true
}

impl OAuthState {
    fn tokens(&self, kind: OAuthTokenKind) -> &IndexMap<String, OAuthToken> {
        match kind {
            OAuthTokenKind::Access => &self.access,
            OAuthTokenKind::Refresh => &self.refresh,
        }
    }

    fn tokens_mut(&mut self, kind: OAuthTokenKind) -> &mut IndexMap<String, OAuthToken> {
        match kind {
            OAuthTokenKind::Access => &mut self.access,
            OAuthTokenKind::Refresh => &mut self.refresh,
        }
    }

    fn remove_access_for_refresh(&mut self, id: &str) {
        self.access
            .retain(|_, row| token_refresh_id(row) != Some(id));
    }
}

impl StatelessStore {
    pub(super) fn oauth_session_tokens_snapshot(
        &self,
        kind: OAuthTokenKind,
        session_id: &str,
    ) -> AuthResult<Vec<OAuthToken>> {
        Ok(self.find_many_limit.collect(
            self.lock()?
                .oauth
                .tokens(kind)
                .values()
                .filter(|row| row.session_id.as_deref() == Some(session_id))
                .cloned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::oauth_clients::OAuthClientRegistrationReplacement;

    #[tokio::test]
    async fn registration_replacement_keeps_links_and_rolls_back_on_invalid_link() {
        let store = StatelessStore::with_in_memory_sessions(1);
        let at = Utc::now();
        for identifier in ["first", "second"] {
            store
                .create_oauth_resource(CreateOAuthResource {
                    identifier: identifier.into(),
                    metadata: json!({"name": identifier}),
                    created_at: at,
                })
                .await
                .unwrap();
        }
        let register = |name, resources, replacement| PersistOAuthClientRegistration {
            client: CreateOAuthClient {
                client_id: "example".into(),
                user_id: None,
                client_secret: None,
                metadata: json!({"client_name": name, "client_discovery_id": "test-provider"}),
                created_at: at,
            },
            replacement,
            resources,
            updated_at: at,
        };
        let original = store
            .persist_oauth_client_registration(register("original", vec!["first".into()], None))
            .await
            .unwrap()
            .unwrap();
        let first = store.list_oauth_client_resources("example").await.unwrap();
        let replace = || {
            Some(OAuthClientRegistrationReplacement {
                discovery_id: "test-provider".into(),
                existing_created_at: Some(at),
            })
        };
        let failure = store
            .persist_oauth_client_registration(register(
                "never stored",
                vec!["second".into(), "missing".into()],
                replace(),
            ))
            .await;
        assert!(failure.is_err());
        let saved = store.get_oauth_client("example").await.unwrap().unwrap();
        assert_eq!(saved.metadata, original.metadata);
        assert!(
            !store
                .has_oauth_client_resource("example", "second")
                .await
                .unwrap()
        );

        let changed = store
            .persist_oauth_client_registration(register(
                "updated",
                vec!["first".into(), "second".into(), "second".into()],
                replace(),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(changed.id, original.id);
        assert_eq!(changed.metadata["client_name"], "updated");
        let page = store.list_oauth_client_resources("example").await.unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, first[0].id);
        assert!(
            store
                .has_oauth_client_resource("example", "second")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn refresh_rotation_has_one_winner_and_keeps_replay_fields() {
        let store = StatelessStore::with_in_memory_sessions(100);
        let at = Utc::now();
        let expires = at + chrono::Duration::minutes(1);
        let data = |token, metadata| CreateOAuthToken {
            token,
            client_id: "example".into(),
            user_id: Some("user".into()),
            session_id: Some("session".into()),
            authorization_code_id: Some("code".into()),
            metadata,
            created_at: at,
            expires_at: expires,
        };
        let refresh = store
            .create_oauth_token(
                OAuthTokenKind::Refresh,
                data("refresh".into(), json!({"scopes": ["email"]})),
            )
            .await
            .unwrap();
        _ = store
            .create_oauth_token(
                OAuthTokenKind::Access,
                data(
                    "access".into(),
                    json!({"scopes": ["email"], "refreshId": refresh.id}),
                ),
            )
            .await
            .unwrap();

        let (a, b) = tokio::join!(
            store.claim_oauth_refresh_rotation_by_id(&refresh.id, at, Some(expires)),
            store.claim_oauth_refresh_rotation("refresh", at, Some(expires)),
        );
        assert_ne!(a.unwrap(), b.unwrap());
        store
            .store_oauth_refresh_replay(&refresh.id, "ciphertext")
            .await
            .unwrap();
        let row = store
            .get_oauth_token(OAuthTokenKind::Refresh, "refresh")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.metadata["revoked"], json!(at));
        assert_eq!(row.metadata["rotatedAt"], json!(at));
        assert_eq!(row.metadata["rotationReplayExpiresAt"], json!(expires));
        assert_eq!(row.metadata["rotationReplayResponse"], "ciphertext");
        store.delete_oauth_tokens_for_code("code").await.unwrap();
        assert!(
            store
                .get_oauth_token(OAuthTokenKind::Refresh, "refresh")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_oauth_token(OAuthTokenKind::Access, "access")
                .await
                .unwrap()
                .is_none()
        );
    }
}

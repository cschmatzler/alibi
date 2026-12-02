mod commit;
mod groups;
mod projection;
mod reads;
mod storage;
mod users;

use super::StatelessStore;
use crate::store::scim::{
    CreateScimManagedConnection, DecommissionScimManagedConnection, RevokeScimManagedCredential,
    RotateScimManagedCredential, ScimConnectionBinding, ScimManagedConnection,
    ScimManagedConnectionEvent, ScimManagedConnectionEventPage, ScimManagedConnectionEventQuery,
    ScimManagedConnectionState, ScimManagedCreation, ScimManagedCredential, ScimManagedStore,
    ScimProjectionCandidate, scim_creation_conflict, scim_managed_conflict,
};
use crate::store::scim::{
    ScimGroupMemberships, ScimGroupPage, ScimGroupRecord, ScimIdentityTombstone, ScimUserPage,
    ScimUserRecord,
};
use crate::{AuthError, AuthResult, DatabaseError};
use async_trait::async_trait;
use chrono::{DateTime, SubsecRound, Utc};
use indexmap::IndexMap;
use std::collections::{HashMap, HashSet};
use std::sync::MutexGuard;
pub(super) use storage::ScimData;
use storage::{lease_expiry, next_revision, scim_now};

#[derive(Default)]
pub(super) struct ManagedRecords {
    connections: IndexMap<String, ScimManagedConnection>,
    credentials: IndexMap<String, ScimManagedCredential>,
    events: HashMap<String, Vec<ScimManagedConnectionEvent>>,
    event_ids: HashSet<String>,
}

impl StatelessStore {
    fn managed_scim(&self) -> AuthResult<MutexGuard<'_, ManagedRecords>> {
        self.scim_managed
            .lock()
            .map_err(|_| AuthError::internal("In-memory SCIM managed state poisoned"))
    }

    fn scim_event_id(&self) -> AuthResult<String> {
        self.generate_model_id("scimManagedConnectionEvent")
    }

    fn scim_credential_id(&self) -> AuthResult<String> {
        self.generate_model_id("scimManagedCredential")
    }
}

fn missing_connection() -> AuthError {
    AuthError::Api {
        status: 404,
        code: None,
        message: "Managed SCIM connection not found".into(),
    }
}

fn duplicate(model: &str) -> AuthError {
    DatabaseError::Constraint(format!("duplicate key for {model}")).into()
}

fn next_sequence(connection: &ScimManagedConnection) -> AuthResult<i64> {
    connection
        .revision
        .checked_add(1)
        .ok_or_else(|| AuthError::internal("SCIM managed connection revision overflow"))
}

struct CredentialInput {
    id: String,
    credential_id: String,
    token_digest: String,
    serialized_scopes: String,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

impl CredentialInput {
    fn build(
        self,
        connection: &ScimManagedConnection,
        actor: &str,
        slot: usize,
    ) -> ScimManagedCredential {
        ScimManagedCredential {
            id: self.id,
            connection_record_id: connection.id.clone(),
            credential_id: self.credential_id,
            token_digest: self.token_digest,
            hash_version: "v1".into(),
            active_slot_key: format!("{}:active:{slot}", connection.id),
            status: "active".into(),
            serialized_scopes: self.serialized_scopes,
            expires_at: self.expires_at,
            created_at: self.created_at,
            created_by: actor.into(),
            last_used_at: None,
            revoked_at: None,
            revoked_by: None,
            decommissioned_at: None,
        }
    }
}

impl ManagedRecords {
    fn connection(&self, id: &str, domain: &str) -> AuthResult<&ScimManagedConnection> {
        self.connections
            .get(id)
            .filter(|row| row.provisioning_domain_id == domain)
            .ok_or_else(missing_connection)
    }

    fn check_connection_creation(&self, id: &str, request_id: &str) -> AuthResult<()> {
        if self
            .connections
            .values()
            .any(|row| row.creation_request_id == request_id)
        {
            return Err(scim_creation_conflict());
        }
        if self.connections.contains_key(id) {
            return Err(duplicate("scimManagedConnection"));
        }
        Ok(())
    }

    fn check_credential(&self, id: &str, credential_id: &str) -> AuthResult<()> {
        if self.credentials.contains_key(credential_id)
            || self.credentials.values().any(|row| row.id == id)
        {
            return Err(duplicate("scimManagedCredential"));
        }
        Ok(())
    }

    fn check_event(&self, id: &str) -> AuthResult<()> {
        if self.event_ids.contains(id) {
            return Err(duplicate("scimManagedConnectionEvent"));
        }
        Ok(())
    }

    fn push_event(
        &mut self,
        id: String,
        connection: &ScimManagedConnection,
        sequence: i64,
        kind: &'static str,
        actor: String,
        credential_id: Option<String>,
        at: DateTime<Utc>,
    ) {
        _ = self.event_ids.insert(id);
        self.events
            .entry(connection.id.clone())
            .or_default()
            .push(ScimManagedConnectionEvent {
                sequence,
                kind: kind.into(),
                actor_id: actor,
                credential_id,
                created_at: at,
            });
    }

    fn rotation_slot(
        &self,
        connection: &ScimManagedConnection,
        data: &RotateScimManagedCredential,
    ) -> AuthResult<usize> {
        if connection.status != "active" {
            return Err(scim_managed_conflict(
                "Managed SCIM connection is not active",
            ));
        }
        let slots: HashSet<_> = self
            .credentials
            .values()
            .filter(|row| {
                row.connection_record_id == connection.id
                    && row.status == "active"
                    && row.expires_at > data.created_at
            })
            .map(|row| row.active_slot_key.as_str())
            .collect();
        if slots.len() < data.max_active_credentials
            && let Some(slot) = (0..data.max_active_credentials)
                .find(|slot| !slots.contains(format!("{}:active:{slot}", connection.id).as_str()))
        {
            return Ok(slot);
        }
        Err(scim_managed_conflict(
            "Managed SCIM connection has the maximum number of active credentials",
        ))
    }

    fn revocable(
        &self,
        connection: &ScimManagedConnection,
        credential_id: &str,
    ) -> AuthResult<bool> {
        let row = self
            .credentials
            .get(credential_id)
            .filter(|row| row.connection_record_id == connection.id)
            .ok_or_else(missing_connection)?;
        if row.status == "revoked" {
            return Ok(false);
        }
        if connection.status != "active" || row.status != "active" {
            return Err(scim_managed_conflict(
                "Managed SCIM credential is not active",
            ));
        }
        Ok(true)
    }
}

fn decommission_transition(connection: &ScimManagedConnection, complete: bool) -> AuthResult<bool> {
    if connection.status == "decommissioned"
        || (!complete && connection.status == "decommissioning")
    {
        return Ok(false);
    }
    if complete && connection.status != "decommissioning" {
        return Err(scim_managed_conflict(
            "Managed SCIM connection did not begin decommissioning",
        ));
    }
    Ok(connection.status
        == if complete {
            "decommissioning"
        } else {
            "active"
        })
}

#[async_trait]
impl ScimManagedStore for StatelessStore {
    fn supports_scim_transactions(&self) -> bool {
        true
    }

    async fn create_scim_managed_connection(
        &self,
        data: CreateScimManagedConnection,
    ) -> AuthResult<ScimManagedCreation> {
        self.managed_scim()?
            .check_connection_creation(&data.connection_id, &data.creation_request_id)?;
        // Application ID callbacks run outside the storage lock. Recheck all
        // predicates before applying the complete set of rows.
        let id = self.generate_model_id("scimManagedConnection")?;
        let credential_id = self.scim_credential_id()?;
        let created_event = self.scim_event_id()?;
        let issued_event = self.scim_event_id()?;
        let mut state = self.managed_scim()?;
        state.check_connection_creation(&data.connection_id, &data.creation_request_id)?;
        if state.connections.values().any(|row| row.id == id) {
            return Err(duplicate("scimManagedConnection"));
        }
        state.check_credential(&credential_id, &data.credential_id)?;
        state.check_event(&created_event)?;
        state.check_event(&issued_event)?;
        if created_event == issued_event {
            return Err(duplicate("scimManagedConnectionEvent"));
        }
        let connection = ScimManagedConnection {
            id,
            connection_id: data.connection_id,
            creation_request_id: data.creation_request_id,
            provisioning_domain_id: data.provisioning_domain_id,
            status: "active".into(),
            revision: 2,
            created_at: data.created_at,
            created_by: data.actor_id.clone(),
            decommission_started_at: None,
            decommission_started_by: None,
            decommissioned_at: None,
            decommissioned_by: None,
        };
        let credential = CredentialInput {
            id: credential_id,
            credential_id: data.credential_id,
            token_digest: data.token_digest,
            serialized_scopes: data.serialized_scopes,
            expires_at: data.expires_at,
            created_at: data.created_at,
        }
        .build(&connection, &data.actor_id, 0);
        state.push_event(
            created_event,
            &connection,
            1,
            "connection.created",
            data.actor_id.clone(),
            None,
            data.created_at,
        );
        state.push_event(
            issued_event,
            &connection,
            2,
            "credential.issued",
            data.actor_id,
            Some(credential.credential_id.clone()),
            data.created_at,
        );
        _ = state
            .connections
            .insert(connection.connection_id.clone(), connection.clone());
        _ = state
            .credentials
            .insert(credential.credential_id.clone(), credential.clone());
        Ok(ScimManagedCreation {
            connection,
            credential,
        })
    }

    async fn get_scim_managed_connection(
        &self,
        id: &str,
        domain: &str,
    ) -> AuthResult<Option<ScimManagedConnectionState>> {
        let state = self.managed_scim()?;
        let Ok(connection) = state.connection(id, domain) else {
            return Ok(None);
        };
        let mut credentials: Vec<_> = state
            .credentials
            .values()
            .filter(|row| row.connection_record_id == connection.id)
            .cloned()
            .collect();
        credentials.sort_by_key(|row| std::cmp::Reverse(row.created_at));
        Ok(Some(ScimManagedConnectionState {
            connection: connection.clone(),
            credentials,
        }))
    }

    async fn list_scim_managed_connections(
        &self,
        domain: &str,
    ) -> AuthResult<Vec<ScimManagedConnection>> {
        let mut rows: Vec<_> = self
            .managed_scim()?
            .connections
            .values()
            .filter(|row| row.provisioning_domain_id == domain)
            .cloned()
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.created_at));
        Ok(rows)
    }

    async fn list_scim_managed_connection_events(
        &self,
        id: &str,
        domain: &str,
        page: ScimManagedConnectionEventQuery,
    ) -> AuthResult<Option<ScimManagedConnectionEventPage>> {
        let state = self.managed_scim()?;
        let Ok(connection) = state.connection(id, domain) else {
            return Ok(None);
        };
        let rows = state
            .events
            .get(&connection.id)
            .map_or([].as_slice(), Vec::as_slice);
        let (offset, limit) = page_size(page.offset, page.limit)?;
        let events = if page.descending {
            rows.iter()
                .rev()
                .skip(offset)
                .take(limit)
                .cloned()
                .collect()
        } else {
            rows.iter().skip(offset).take(limit).cloned().collect()
        };
        Ok(Some(ScimManagedConnectionEventPage {
            events,
            total: i64::try_from(rows.len())
                .map_err(|error| AuthError::internal(error.to_string()))?,
        }))
    }

    async fn find_scim_managed_credential(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimManagedCredential>> {
        Ok(self.managed_scim()?.credentials.get(id).cloned())
    }

    async fn find_scim_active_managed_connection(
        &self,
        id: &str,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        Ok(self
            .managed_scim()?
            .connections
            .values()
            .find(|row| row.id == id && row.status == "active")
            .cloned())
    }

    async fn record_scim_credential_use(
        &self,
        id: &str,
        previous: Option<DateTime<Utc>>,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        if let Some(row) = self
            .managed_scim()?
            .credentials
            .values_mut()
            .find(|row| row.id == id && row.status == "active" && row.last_used_at == previous)
        {
            row.last_used_at = Some(at);
        }
        Ok(())
    }

    async fn rotate_scim_managed_credential(
        &self,
        data: RotateScimManagedCredential,
    ) -> AuthResult<Option<ScimManagedCreation>> {
        {
            let state = self.managed_scim()?;
            let connection = state.connection(&data.connection_id, &data.provisioning_domain_id)?;
            _ = state.rotation_slot(connection, &data)?;
        }
        let id = self.scim_credential_id()?;
        let event_id = self.scim_event_id()?;
        let mut state = self.managed_scim()?;
        let mut connection = state
            .connection(&data.connection_id, &data.provisioning_domain_id)?
            .clone();
        let slot = state.rotation_slot(&connection, &data)?;
        state.check_credential(&id, &data.credential_id)?;
        state.check_event(&event_id)?;
        connection.revision = next_sequence(&connection)?;
        let credential = CredentialInput {
            id,
            credential_id: data.credential_id,
            token_digest: data.token_digest,
            serialized_scopes: data.serialized_scopes,
            expires_at: data.expires_at,
            created_at: data.created_at,
        }
        .build(&connection, &data.actor_id, slot);
        for row in state.credentials.values_mut().filter(|row| {
            row.connection_record_id == connection.id
                && row.status == "active"
                && row.expires_at <= data.created_at
        }) {
            row.status = "expired".into();
            row.active_slot_key = format!("{}:inactive", row.credential_id);
        }
        state.push_event(
            event_id,
            &connection,
            connection.revision,
            "credential.rotated",
            data.actor_id,
            Some(credential.credential_id.clone()),
            data.created_at,
        );
        _ = state
            .connections
            .insert(data.connection_id, connection.clone());
        _ = state
            .credentials
            .insert(credential.credential_id.clone(), credential.clone());
        Ok(Some(ScimManagedCreation {
            connection,
            credential,
        }))
    }

    async fn revoke_scim_managed_credential(
        &self,
        data: RevokeScimManagedCredential,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        {
            let state = self.managed_scim()?;
            let connection = state.connection(&data.connection_id, &data.provisioning_domain_id)?;
            if !state.revocable(connection, &data.credential_id)? {
                return Ok(Some(connection.clone()));
            }
        }
        let event_id = self.scim_event_id()?;
        let mut state = self.managed_scim()?;
        let mut connection = state
            .connection(&data.connection_id, &data.provisioning_domain_id)?
            .clone();
        if !state.revocable(&connection, &data.credential_id)? {
            return Ok(Some(connection));
        }
        state.check_event(&event_id)?;
        connection.revision = next_sequence(&connection)?;
        let revoked_at = Utc::now().trunc_subsecs(3);
        let row = state
            .credentials
            .get_mut(&data.credential_id)
            .ok_or_else(missing_connection)?;
        row.status = "revoked".into();
        row.active_slot_key = format!("{}:inactive", row.credential_id);
        row.revoked_at = Some(revoked_at);
        row.revoked_by = Some(data.actor_id.clone());
        state.push_event(
            event_id,
            &connection,
            connection.revision,
            "credential.revoked",
            data.actor_id,
            Some(data.credential_id),
            revoked_at,
        );
        _ = state
            .connections
            .insert(data.connection_id, connection.clone());
        Ok(Some(connection))
    }

    async fn decommission_scim_managed_connection(
        &self,
        data: DecommissionScimManagedConnection,
        complete: bool,
    ) -> AuthResult<Option<ScimManagedConnection>> {
        {
            let state = self.managed_scim()?;
            let connection = state.connection(&data.connection_id, &data.provisioning_domain_id)?;
            if !decommission_transition(connection, complete)? {
                return Ok(Some(connection.clone()));
            }
        }
        let event_id = self.scim_event_id()?;
        let mut state = self.managed_scim()?;
        let mut connection = state
            .connection(&data.connection_id, &data.provisioning_domain_id)?
            .clone();
        if !decommission_transition(&connection, complete)? {
            return Ok(Some(connection));
        }
        state.check_event(&event_id)?;
        connection.revision = next_sequence(&connection)?;
        let now = Utc::now().trunc_subsecs(3);
        let kind =
            if complete {
                connection.status = "decommissioned".into();
                connection.decommissioned_at = Some(now);
                connection.decommissioned_by = Some(data.actor_id.clone());
                "connection.decommissioned"
            } else {
                connection.status = "decommissioning".into();
                connection.decommission_started_at = Some(now);
                connection.decommission_started_by = Some(data.actor_id.clone());
                for row in state.credentials.values_mut().filter(|row| {
                    row.connection_record_id == connection.id && row.status == "active"
                }) {
                    row.status = "decommissioned".into();
                    row.active_slot_key = format!("{}:inactive", row.credential_id);
                    row.decommissioned_at = Some(now);
                }
                "connection.decommissioning"
            };
        state.push_event(
            event_id,
            &connection,
            connection.revision,
            kind,
            data.actor_id,
            None,
            now,
        );
        _ = state
            .connections
            .insert(data.connection_id, connection.clone());
        Ok(Some(connection))
    }
    async fn terminal_scim_connection_binding(
        &self,
        id: &str,
        domain: Option<&str>,
        key: &str,
    ) -> AuthResult<ScimConnectionBinding> {
        self.ensure_scim_binding(id, domain, key, true)
    }

    async fn active_scim_connection_binding(
        &self,
        id: &str,
        domain: &str,
        key: &str,
    ) -> AuthResult<ScimConnectionBinding> {
        self.ensure_scim_binding(id, Some(domain), key, false)
    }

    async fn acquire_scim_decommission_lease(
        &self,
        snapshot: ScimConnectionBinding,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        let mut state = self.lock()?;
        let state = &mut state.scim;
        let Some(row) = state.binding_by_id_mut(&snapshot.id).filter(|row| {
            row.decommission_revision == snapshot.decommission_revision
                && row.decommission_status == snapshot.decommission_status
        }) else {
            return Ok(None);
        };
        let now = scim_now();
        row.decommission_revision = next_revision(row.decommission_revision)?;
        row.decommission_status = "reconciling".into();
        row.decommissioned_at = Some(snapshot.decommissioned_at.unwrap_or(now));
        row.decommission_completed_at = None;
        row.decommission_lease_id = Some(uuid::Uuid::new_v4().simple().to_string());
        row.decommission_lease_expires_at = Some(lease_expiry(now));
        let result = row.clone();
        state.changed();
        Ok(Some(result))
    }

    async fn release_scim_decommission_lease(&self, id: &str, lease: &str) -> AuthResult<()> {
        let mut state = self.lock()?;
        let state = &mut state.scim;
        if let Some(row) = state.binding_by_id_mut(id).filter(|row| {
            row.decommission_status != "complete"
                && row.decommission_lease_id.as_deref() == Some(lease)
        }) {
            row.decommission_revision = next_revision(row.decommission_revision)?;
            row.decommission_lease_id = None;
            row.decommission_lease_expires_at = None;
            state.changed();
        }
        Ok(())
    }

    async fn scim_projection_candidates(
        &self,
        domain: &str,
        cursor: Option<&str>,
    ) -> AuthResult<Vec<ScimProjectionCandidate>> {
        Ok(self.lock()?.scim.candidates(domain, cursor))
    }
    async fn find_scim_identity_tombstone(
        &self,
        connection: &str,
        key: &str,
    ) -> AuthResult<Option<ScimIdentityTombstone>> {
        Ok(self
            .lock()?
            .scim
            .tombstones
            .get(&(connection.into(), key.into()))
            .cloned())
    }

    async fn scim_user_domain_stable(&self, connection: &str, domain: &str) -> AuthResult<bool> {
        Ok(!self
            .lock()?
            .scim
            .users
            .values()
            .any(|row| row.connection_id == connection && row.provisioning_domain_id != domain))
    }

    async fn scim_group_domain_stable(&self, connection: &str, domain: &str) -> AuthResult<bool> {
        Ok(!self.lock()?.scim.groups.values().any(|row| {
            row.record.connection_id == connection && row.record.provisioning_domain_id != domain
        }))
    }

    async fn get_scim_user(
        &self,
        id: &str,
        connection: &str,
    ) -> AuthResult<Option<ScimUserRecord>> {
        Ok(self
            .lock()?
            .scim
            .users
            .get(id)
            .filter(|row| row.connection_id == connection)
            .map(storage::ScimUserRow::record))
    }

    async fn get_scim_group(
        &self,
        id: &str,
        connection: &str,
    ) -> AuthResult<Option<ScimGroupRecord>> {
        Ok(self
            .lock()?
            .scim
            .groups
            .get(id)
            .filter(|row| row.record.connection_id == connection)
            .map(|row| row.record.clone()))
    }

    async fn scim_group_members(
        &self,
        id: &str,
        connection: &str,
    ) -> AuthResult<ScimGroupMemberships> {
        Ok(self.lock()?.scim.group_members(id, connection))
    }

    async fn scim_profile_source(&self, user: &str) -> AuthResult<Option<String>> {
        Ok(self
            .lock()?
            .scim
            .subjects
            .get(user)
            .and_then(|row| row.profile_source_id.clone()))
    }

    async fn list_scim_users(
        &self,
        connection: &str,
        filters: &[(String, String)],
        offset: i64,
        count: i64,
    ) -> AuthResult<ScimUserPage> {
        self.lock()?
            .scim
            .list_users(connection, filters, offset, count)
    }

    async fn list_scim_groups(
        &self,
        connection: &str,
        filters: &[(String, String)],
        offset: i64,
        count: i64,
    ) -> AuthResult<ScimGroupPage> {
        self.lock()?
            .scim
            .list_groups(connection, filters, offset, count)
    }
}

fn page_size(offset: i64, limit: i64) -> AuthResult<(usize, usize)> {
    let count =
        |value: i64| usize::try_from(value).map_err(|error| AuthError::internal(error.to_string()));
    Ok((count(offset)?, count(limit)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AdvancedDatabaseConfig, DatabaseIdStrategy};
    use crate::store::scim::{CreateScimUser, ScimUserAttributes, keys};
    use crate::store::stateless::StatelessSchema;
    use crate::store::{UserStore, transaction};
    use crate::{CreateUser, UserView};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    fn connection(at: DateTime<Utc>) -> CreateScimManagedConnection {
        CreateScimManagedConnection {
            creation_request_id: "request".into(),
            connection_id: "connection".into(),
            provisioning_domain_id: "tenant".into(),
            actor_id: "operator".into(),
            credential_id: "credential".into(),
            token_digest: "stored-digest".into(),
            serialized_scopes: r#"["scim.users.read"]"#.into(),
            expires_at: at + chrono::Duration::days(1),
            created_at: at,
        }
    }

    #[tokio::test]
    async fn a_failed_second_event_leaves_the_creation_request_available() {
        let events = Arc::new(AtomicUsize::new(0));
        let store = StatelessStore::with_in_memory_sessions(100).with_database_id_policy(
            AdvancedDatabaseConfig {
                generate_id: Some(DatabaseIdStrategy::Custom(Arc::new(
                    move |model: &str, _: Option<usize>| {
                        if model != "scimManagedConnectionEvent" {
                            return Ok(Some(model.into()));
                        }
                        let n = events.fetch_add(1, Ordering::SeqCst) + 1;
                        Ok((n != 2).then(|| format!("event-{n}")))
                    },
                ))),
                ..Default::default()
            },
        );
        let at = scim_now();
        assert!(
            store
                .create_scim_managed_connection(connection(at))
                .await
                .is_err()
        );
        assert!(
            store
                .list_scim_managed_connections("tenant")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .find_scim_managed_credential("credential")
                .await
                .unwrap()
                .is_none()
        );

        _ = store
            .create_scim_managed_connection(connection(at))
            .await
            .unwrap();
        let page = store
            .list_scim_managed_connection_events(
                "connection",
                "tenant",
                ScimManagedConnectionEventQuery {
                    limit: 10,
                    offset: 0,
                    descending: false,
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(
            page.events
                .iter()
                .map(|event| event.kind.as_str())
                .collect::<Vec<_>>(),
            ["connection.created", "credential.issued",]
        );
    }

    #[tokio::test]
    async fn a_connection_retired_during_transaction_rolls_back_the_scim_user() {
        let store = Arc::new(StatelessStore::with_in_memory_sessions(100));
        let key = keys::connection("connection").unwrap();
        let binding = store
            .active_scim_connection_binding("connection", "tenant", &key)
            .await
            .unwrap();
        let (staged, reached_fence) = oneshot::channel();
        let (retired, resume) = oneshot::channel();
        let running = {
            let store = Arc::clone(&store);
            tokio::spawn(async move {
                transaction::<StatelessSchema, _, _>(store.as_ref(), move |tx| {
                    Box::pin(async move {
                        let email = "provisioned@example.test";
                        let user = tx.create_user(CreateUser::new().with_email(email)).await?;
                        let data = CreateScimUser {
                            attributes: ScimUserAttributes {
                                user_name: email.into(),
                                user_name_key: keys::user_name("connection", email)?,
                                primary_email: email.into(),
                                work_email_value_index: "".into(),
                                email_value_index: "".into(),
                                display_name: "Provisioned".into(),
                                formatted_name: "Provisioned".into(),
                                given_name: None,
                                family_name: None,
                                serialized_emails: "[]".into(),
                                serialized_attributes: None,
                                external_id: None,
                                external_id_key: None,
                                active: true,
                            },
                            connection_id: "connection".into(),
                            provisioning_domain_id: "tenant".into(),
                            connection_user_key: keys::connection_user("connection", &user.id)?,
                            order_key: "order".into(),
                            user_id: user.id.clone(),
                            created_at: scim_now(),
                            manage_profile: true,
                            tombstone_id: None,
                        };
                        _ = tx.create_scim_user(data, false).await?;
                        tx.fence_scim_connection("connection", &key).await?;
                        staged.send(user).unwrap();
                        resume.await.unwrap();
                        Ok(())
                    })
                })
                .await
            })
        };
        let user: UserView = reached_fence.await.unwrap();
        let current = store
            .acquire_scim_decommission_lease(binding)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.decommission_status, "reconciling");
        retired.send(()).unwrap();
        assert_eq!(running.await.unwrap().unwrap_err().status_code(), 401);
        assert!(
            UserStore::<StatelessSchema>::get_user_by_id(store.as_ref(), &user.id)
                .await
                .unwrap()
                .is_none()
        );
        let page = store
            .list_scim_users("connection", &[], 0, 100)
            .await
            .unwrap();
        assert_eq!(page.total_results, 0);
    }

    #[tokio::test]
    async fn independent_transaction_fences_keep_both_revisions() {
        let store = Arc::new(StatelessStore::with_in_memory_sessions(100));
        let key = keys::connection("connection").unwrap();
        let _ = store
            .active_scim_connection_binding("connection", "tenant", &key)
            .await
            .unwrap();
        let (staged, reached_fence) = oneshot::channel();
        let (committed, resume) = oneshot::channel();
        let older = {
            let store = Arc::clone(&store);
            let key = key.clone();
            tokio::spawn(async move {
                transaction::<StatelessSchema, _, _>(store.as_ref(), move |tx| {
                    Box::pin(async move {
                        tx.fence_scim_connection("connection", &key).await?;
                        staged.send(()).unwrap();
                        resume.await.unwrap();
                        Ok(())
                    })
                })
                .await
            })
        };
        reached_fence.await.unwrap();
        let newer = key.clone();
        transaction::<StatelessSchema, _, _>(store.as_ref(), move |tx| {
            Box::pin(async move { tx.fence_scim_connection("connection", &newer).await })
        })
        .await
        .unwrap();
        committed.send(()).unwrap();
        older.await.unwrap().unwrap();
        let binding = store
            .active_scim_connection_binding("connection", "tenant", &key)
            .await
            .unwrap();
        assert_eq!(binding.decommission_revision, 2);
        assert_eq!(binding.decommission_status, "active");
    }
}

use super::StatelessStore;
use crate::store::scim::{
    CreateScimProjectionGrant, ScimConnectionBinding, ScimGroupRecord, ScimIdentityTombstone,
    ScimProjectionCandidate, ScimUserAttributes, ScimUserRecord, validate_scim_binding_domain,
};
use crate::{AuthError, AuthResult};
use chrono::{DateTime, Duration, SubsecRound, Utc};
use indexmap::IndexMap;

#[derive(Clone, Default)]
pub(in crate::store::stateless) struct ScimData {
    pub(in crate::store::stateless) generation: u64,
    pub(super) bindings: IndexMap<String, ScimConnectionBinding>,
    pub(super) users: IndexMap<String, ScimUserRow>,
    pub(super) groups: IndexMap<String, ScimGroupRow>,
    pub(super) subjects: IndexMap<String, ScimSubject>,
    pub(super) tombstones: IndexMap<(String, String), ScimIdentityTombstone>,
    pub(super) grants: IndexMap<String, CreateScimProjectionGrant>,
}

#[derive(Clone, PartialEq)]
pub(super) struct ScimUserRow {
    pub(super) id: String,
    pub(super) connection_id: String,
    pub(super) provisioning_domain_id: String,
    pub(super) user_id: String,
    pub(super) connection_user_key: String,
    pub(super) order_key: String,
    pub(super) created_at: DateTime<Utc>,
    pub(super) updated_at: DateTime<Utc>,
    pub(super) attributes: ScimUserAttributes,
}

impl ScimUserRow {
    pub(super) fn record(&self) -> ScimUserRecord {
        let attributes = &self.attributes;
        ScimUserRecord {
            id: self.id.clone(),
            connection_id: self.connection_id.clone(),
            provisioning_domain_id: self.provisioning_domain_id.clone(),
            user_name: attributes.user_name.clone(),
            primary_email: attributes.primary_email.clone(),
            display_name: attributes.display_name.clone(),
            active: attributes.active,
            external_id: attributes.external_id.clone(),
            formatted_name: attributes.formatted_name.clone(),
            given_name: attributes.given_name.clone(),
            family_name: attributes.family_name.clone(),
            serialized_emails: attributes.serialized_emails.clone(),
            serialized_attributes: attributes.serialized_attributes.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct ScimGroupRow {
    pub(super) record: ScimGroupRecord,
    pub(super) display_name_key: String,
    pub(super) external_id_key: Option<String>,
    pub(super) order_key: String,
    /// Map a canonical user identifier to its membership row.
    pub(super) members: IndexMap<String, ScimGroupMemberRow>,
}

#[derive(Clone, PartialEq)]
pub(super) struct ScimGroupMemberRow {
    pub(super) id: String,
    pub(super) insertion_order: Option<u64>,
}

#[derive(Clone, PartialEq)]
pub(super) struct ScimSubject {
    pub(super) id: String,
    pub(super) revision: u64,
    pub(super) profile_source_id: Option<String>,
}

impl ScimData {
    pub(in crate::store::stateless) fn concurrent_change(
        &self,
        before: &Self,
        staged: &Self,
    ) -> AuthError {
        if staged.bindings.iter().any(|(key, changed)| {
            changed.decommission_status == "active"
                && before
                    .bindings
                    .get(key)
                    .is_some_and(|old| changed.decommission_revision != old.decommission_revision)
                && self
                    .bindings
                    .get(key)
                    .is_some_and(|live| live.decommission_status != "active")
        }) {
            return decommissioned();
        }
        AuthError::internal("The SCIM state changed concurrently; retry the request")
    }

    pub(in crate::store::stateless) fn changed(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    pub(in crate::store::stateless) fn candidates(
        &self,
        domain: &str,
        cursor: Option<&str>,
    ) -> Vec<ScimProjectionCandidate> {
        let mut rows: Vec<_> = self
            .users
            .values()
            .filter(|row| {
                row.provisioning_domain_id == domain
                    && cursor.is_none_or(|cursor| compare_keys(&row.user_id, cursor).is_gt())
            })
            .collect();
        rows.sort_by(|left, right| compare_keys(&left.user_id, &right.user_id));
        rows.into_iter()
            .take(51)
            .map(|row| ScimProjectionCandidate {
                id: row.id.clone(),
                user_id: row.user_id.clone(),
            })
            .collect()
    }

    pub(super) fn connection_participates(&self, id: &str) -> bool {
        !self
            .bindings
            .values()
            .any(|binding| binding.connection_id == id && binding.decommission_status != "active")
    }

    pub(in crate::store::stateless) fn binding_by_id(
        &self,
        id: &str,
    ) -> Option<&ScimConnectionBinding> {
        self.bindings.values().find(|row| row.id == id)
    }

    pub(super) fn binding_by_id_mut(&mut self, id: &str) -> Option<&mut ScimConnectionBinding> {
        self.bindings.values_mut().find(|row| row.id == id)
    }

    pub(in crate::store::stateless) fn fence(&mut self, id: &str, key: &str) -> AuthResult<()> {
        let row = self
            .bindings
            .get_mut(key)
            .filter(|row| row.connection_id == id && row.decommission_status == "active")
            .ok_or_else(decommissioned)?;
        row.decommission_revision = next_revision(row.decommission_revision)?;
        self.changed();
        Ok(())
    }

    pub(in crate::store::stateless) fn renew_lease(
        &mut self,
        snapshot: &ScimConnectionBinding,
        lease: &str,
    ) -> bool {
        let Some(row) = self.lease_binding(snapshot, lease) else {
            return false;
        };
        row.decommission_lease_expires_at = Some(lease_expiry(scim_now()));
        self.changed();
        true
    }

    pub(in crate::store::stateless) fn advance_decommission(
        &mut self,
        snapshot: &ScimConnectionBinding,
        lease: &str,
        cursor: Option<&str>,
        count: usize,
        more: bool,
    ) -> AuthResult<Option<ScimConnectionBinding>> {
        let Some(row) = self.lease_binding(snapshot, lease) else {
            return Ok(None);
        };
        let revision = next_revision(row.decommission_revision)?;
        let now = scim_now();
        if let Some(cursor) = cursor {
            let count =
                i64::try_from(count).map_err(|error| AuthError::internal(error.to_string()))?;
            let reconciled = row
                .decommission_reconciled_user_count
                .checked_add(count)
                .ok_or_else(|| AuthError::internal("SCIM reconciled user count overflow"))?;
            let batches = row
                .decommission_batch_count
                .checked_add(1)
                .ok_or_else(|| AuthError::internal("SCIM decommission batch count overflow"))?;
            row.decommission_cursor_user_id = Some(cursor.into());
            row.decommission_reconciled_user_count = reconciled;
            row.decommission_batch_count = batches;
        }
        row.decommission_revision = revision;
        if more {
            row.decommission_lease_expires_at = Some(lease_expiry(now));
        } else {
            row.decommission_status = "complete".into();
            row.decommission_completed_at = Some(now);
            row.decommission_lease_id = None;
            row.decommission_lease_expires_at = None;
        }
        let result = row.clone();
        self.changed();
        Ok(Some(result))
    }

    pub(super) fn lease_binding(
        &mut self,
        snapshot: &ScimConnectionBinding,
        lease: &str,
    ) -> Option<&mut ScimConnectionBinding> {
        self.binding_by_id_mut(&snapshot.id).filter(|row| {
            row.decommission_revision == snapshot.decommission_revision
                && row.decommission_status == "reconciling"
                && row.decommission_lease_id.as_deref() == Some(lease)
        })
    }
}

fn decommissioned() -> AuthError {
    AuthError::Api {
        status: 401,
        code: None,
        message: "SCIM connection is decommissioned".into(),
    }
}

/// The memory adapter compares sortable strings by their UTF-16 code units.
pub(super) fn compare_keys(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

pub(super) fn scim_now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(3)
}

pub(super) fn lease_expiry(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::minutes(5)
}

pub(super) fn next_revision(revision: i64) -> AuthResult<i64> {
    revision
        .checked_add(1)
        .ok_or_else(|| AuthError::internal("SCIM connection revision overflow"))
}

impl StatelessStore {
    pub(super) fn ensure_scim_binding(
        &self,
        id: &str,
        domain: Option<&str>,
        key: &str,
        terminal: bool,
    ) -> AuthResult<ScimConnectionBinding> {
        let existing = |row: &ScimConnectionBinding| {
            if terminal {
                validate_scim_binding_domain(row, domain)?;
            }
            Ok(row.clone())
        };
        if let Some(row) = self.lock()?.scim.bindings.get(key).cloned() {
            return existing(&row);
        }
        let domain = domain.ok_or_else(|| {
            AuthError::internal(format!(
                "SCIM connection \"{id}\" has no persisted binding."
            ))
        })?;
        let row_id = self.generate_model_id("scimConnectionBinding")?;
        let mut state = self.lock()?;
        let state = &mut state.scim;
        if let Some(row) = state.bindings.get(key) {
            return existing(row);
        }
        if state.binding_by_id(&row_id).is_some() {
            return Err(super::duplicate("scimConnectionBinding"));
        }
        let now = scim_now();
        let row = ScimConnectionBinding {
            id: row_id,
            connection_id: id.into(),
            connection_key: key.into(),
            provisioning_domain_id: domain.into(),
            created_at: now,
            decommission_status: if terminal { "complete" } else { "active" }.into(),
            decommission_cursor_user_id: None,
            decommission_reconciled_user_count: 0,
            decommission_batch_count: 0,
            decommission_revision: 0,
            decommissioned_at: terminal.then_some(now),
            decommission_completed_at: terminal.then_some(now),
            decommission_lease_id: None,
            decommission_lease_expires_at: None,
        };
        _ = state.bindings.insert(key.into(), row.clone());
        state.changed();
        Ok(row)
    }
}

use super::{
    StatelessStore, duplicate,
    storage::{ScimData, ScimGroupMemberRow, ScimGroupRow, scim_now},
    users::domain_conflict,
};
use crate::store::{
    ScimGroupPatch, apply_scim_group_patch, check_scim_group_cardinality,
    scim::{
        CreateScimGroup, ReplaceScimGroup, ScimGroupKeyClaims, ScimGroupRecord,
        ScimProjectionPreparedUser,
    },
};
use crate::{AuthError, AuthResult};
use indexmap::{IndexMap, IndexSet};
use std::collections::HashSet;

type GroupWrite = (ScimGroupRecord, Vec<ScimProjectionPreparedUser>);

impl ScimData {
    fn save_group(&mut self, id: String, mut row: ScimGroupRow) {
        for member in row.members.values_mut() {
            _ = member.insertion_order.get_or_insert(self.generation);
        }
        _ = self.groups.insert(id, row);
        self.changed();
    }

    fn owned_group(&self, id: &str, connection: &str, domain: &str) -> AuthResult<&ScimGroupRow> {
        let row = self
            .groups
            .get(id)
            .filter(|row| row.record.connection_id == connection)
            .ok_or_else(|| AuthError::Api {
                status: 404,
                code: None,
                message: "SCIM Group not found".into(),
            })?;
        if row.record.provisioning_domain_id != domain {
            return Err(domain_conflict());
        }
        Ok(row)
    }

    fn check_group_keys(&self, row: &ScimGroupRow) -> AuthResult<()> {
        let candidates = self.groups.values().filter(|existing| {
            existing.record.id != row.record.id
                && existing.record.connection_id == row.record.connection_id
        });
        let name_exists = candidates
            .clone()
            .any(|existing| existing.display_name_key == row.display_name_key);
        let external_exists = row.external_id_key.as_ref().is_some_and(|key| {
            candidates
                .clone()
                .any(|existing| existing.external_id_key.as_ref() == Some(key))
        });
        let duplicate = if name_exists {
            "displayName"
        } else if external_exists {
            "externalId"
        } else {
            return Ok(());
        };
        Err(AuthError::Api {
            status: 409,
            code: None,
            message: format!("SCIM Group {duplicate} already exists"),
        })
    }

    fn check_group_members(&self, connection: &str, ids: &[String]) -> AuthResult<()> {
        let mut seen = HashSet::new();
        if ids.iter().any(|id| {
            !seen.insert(id)
                || self
                    .users
                    .get(id)
                    .is_none_or(|row| row.connection_id != connection)
        }) {
            return Err(AuthError::Api {
                status: 400,
                code: None,
                message: "One or more Group members are invalid".into(),
            });
        }
        Ok(())
    }

    fn check_member_row_ids(&self, group: &ScimGroupRow) -> AuthResult<()> {
        let mut ids = HashSet::new();
        if group.members.values().any(|row| !ids.insert(&row.id))
            || self
                .groups
                .values()
                .filter(|row| row.record.id != group.record.id)
                .any(|row| row.members.values().any(|member| ids.contains(&member.id)))
        {
            return Err(duplicate("scimGroupMember"));
        }
        Ok(())
    }
}

impl StatelessStore {
    fn group_memberships(
        &self,
        old: &IndexMap<String, ScimGroupMemberRow>,
        wanted: &[String],
    ) -> AuthResult<IndexMap<String, ScimGroupMemberRow>> {
        // Keep surviving rows in insertion order. New rows are appended in the
        // order supplied by the request, just as on the persistent adapters.
        let mut members = old.clone();
        members.retain(|id, _| wanted.contains(id));
        for id in wanted {
            if !members.contains_key(id) {
                _ = members.insert(
                    id.clone(),
                    ScimGroupMemberRow {
                        id: self.generate_model_id("scimGroupMember")?,
                        insertion_order: None,
                    },
                );
            }
        }
        Ok(members)
    }

    pub(in crate::store::stateless) fn create_scim_group_row(
        &self,
        data: CreateScimGroup,
        roles: bool,
    ) -> AuthResult<GroupWrite> {
        check_scim_group_cardinality(data.member_ids.len())?;
        self.lock()?
            .scim
            .check_group_members(&data.connection_id, &data.member_ids)?;
        let id = self.generate_model_id("scimGroup")?;
        let row = ScimGroupRow {
            record: ScimGroupRecord {
                id: id.clone(),
                connection_id: data.connection_id,
                provisioning_domain_id: data.provisioning_domain_id,
                display_name: data.display_name,
                external_id: data.external_id,
                created_at: data.created_at,
                updated_at: data.created_at,
            },
            display_name_key: data.display_name_key,
            external_id_key: data.external_id_key,
            order_key: data.order_key,
            members: self.group_memberships(&IndexMap::new(), &data.member_ids)?,
        };
        let mut state = self.lock()?;
        let state = &mut state.scim;
        state.check_group_keys(&row)?;
        if state.groups.contains_key(&id)
            || state
                .groups
                .values()
                .any(|other| other.order_key == row.order_key)
        {
            return Err(duplicate("scimGroup"));
        }
        state.check_group_members(&row.record.connection_id, &data.member_ids)?;
        state.check_member_row_ids(&row)?;
        let record = row.record.clone();
        state.save_group(id, row);
        let projection =
            state.prepare_projection(&record.provisioning_domain_id, &data.member_ids, roles)?;
        Ok((record, projection))
    }

    pub(in crate::store::stateless) fn replace_scim_group_row(
        &self,
        id: &str,
        data: ReplaceScimGroup,
        roles: bool,
    ) -> AuthResult<GroupWrite> {
        let row = self
            .lock()?
            .scim
            .owned_group(id, &data.connection_id, &data.provisioning_domain_id)?
            .clone();
        self.replace_group(row, data, roles, false)
    }

    fn replace_group(
        &self,
        mut row: ScimGroupRow,
        data: ReplaceScimGroup,
        roles: bool,
        patch: bool,
    ) -> AuthResult<GroupWrite> {
        check_scim_group_cardinality(data.member_ids.len())?;
        self.lock()?
            .scim
            .check_group_members(&data.connection_id, &data.member_ids)?;
        let metadata_changed = row.record.display_name != data.display_name
            || row.record.external_id != data.external_id;
        let wanted = self.group_memberships(&row.members, &data.member_ids)?;
        let changed_members = wanted
            .keys()
            .filter(|id| !row.members.contains_key(*id))
            .chain(row.members.keys().filter(|id| !wanted.contains_key(*id)));
        let affected: IndexSet<_> = if !patch || metadata_changed {
            data.member_ids
                .iter()
                .chain(changed_members)
                .cloned()
                .collect()
        } else {
            changed_members.cloned().collect()
        };
        if patch && !metadata_changed && affected.is_empty() {
            return Ok((row.record, Vec::new()));
        }
        row.record.display_name = data.display_name;
        row.record.external_id = data.external_id;
        row.display_name_key = data.display_name_key;
        row.external_id_key = data.external_id_key;
        row.members = wanted;
        self.save_scim_group(row, affected.into_iter().collect(), roles)
    }

    fn save_scim_group(
        &self,
        mut row: ScimGroupRow,
        affected: Vec<String>,
        roles: bool,
    ) -> AuthResult<GroupWrite> {
        let mut state = self.lock()?;
        let state = &mut state.scim;
        let record = &row.record;
        _ = state.owned_group(
            &record.id,
            &record.connection_id,
            &record.provisioning_domain_id,
        )?;
        state.check_group_keys(&row)?;
        state.check_member_row_ids(&row)?;
        row.record.updated_at = scim_now();
        let record = row.record.clone();
        state.save_group(record.id.clone(), row);
        let projection =
            state.prepare_projection(&record.provisioning_domain_id, &affected, roles)?;
        Ok((record, projection))
    }

    pub(in crate::store::stateless) fn patch_scim_group_row(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        patch: ScimGroupPatch,
        roles: bool,
        claims: &mut Option<ScimGroupKeyClaims>,
    ) -> AuthResult<GroupWrite> {
        let mut row = self
            .lock()?
            .scim
            .owned_group(id, connection, domain)?
            .clone();
        match patch {
            ScimGroupPatch::Full(operations) => {
                let current = row.members.keys().cloned().collect::<Vec<_>>();
                let data = apply_scim_group_patch(&row.record, &current, &operations)?;
                *claims = Some((&data).into());
                self.replace_group(row, data, roles, true)
            }
            ScimGroupPatch::Incremental { desired, validate } => {
                self.lock()?
                    .scim
                    .check_group_members(connection, &validate)?;
                let desired: IndexMap<_, _> = desired.into_iter().collect();
                let mut wanted: Vec<_> = row
                    .members
                    .keys()
                    .filter(|id| desired.get(*id).copied().unwrap_or(true))
                    .cloned()
                    .collect();
                let added: Vec<_> = desired
                    .iter()
                    .filter(|(id, want)| **want && !row.members.contains_key(*id))
                    .map(|(id, _)| id.clone())
                    .collect();
                wanted.extend(added.iter().cloned());
                check_scim_group_cardinality(wanted.len())?;
                let affected: Vec<_> = added
                    .into_iter()
                    .chain(
                        row.members
                            .keys()
                            .filter(|id| desired.get(*id) == Some(&false))
                            .cloned(),
                    )
                    .collect();
                if affected.is_empty() {
                    return Ok((row.record, Vec::new()));
                }
                row.members = self.group_memberships(&row.members, &wanted)?;
                self.save_scim_group(row, affected, roles)
            }
        }
    }

    pub(in crate::store::stateless) fn delete_scim_group_row(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        let mut state = self.lock()?;
        let state = &mut state.scim;
        let members: Vec<_> = state
            .owned_group(id, connection, domain)?
            .members
            .keys()
            .cloned()
            .collect();
        _ = state.groups.shift_remove(id);
        state.changed();
        state.prepare_projection(domain, &members, roles)
    }
}

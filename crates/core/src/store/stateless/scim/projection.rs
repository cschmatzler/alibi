use super::storage::{ScimData, ScimUserRow};
use crate::store::scim::{
    ScimAuthorizationSource, ScimIdentitySource, ScimIdentityState, ScimProjectedUserState,
    ScimProjectionPreparedUser, ScimRoleMappingInput, sort_scim_sources,
};
use crate::{AuthError, AuthResult};
use indexmap::IndexSet;

impl ScimUserRow {
    fn source(&self) -> ScimIdentitySource {
        ScimIdentitySource {
            id: self.id.clone(),
            connection_id: self.connection_id.clone(),
            provisioning_domain_id: self.provisioning_domain_id.clone(),
            active: self.attributes.active,
        }
    }
}

impl ScimData {
    pub(in crate::store::stateless) fn prepare_projection(
        &mut self,
        domain: &str,
        ids: &[String],
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        let user_ids: IndexSet<_> = ids
            .iter()
            .filter_map(|id| self.users.get(id))
            .filter(|row| row.provisioning_domain_id == domain)
            .map(|row| row.user_id.clone())
            .collect();
        if user_ids.iter().any(|id| !self.subjects.contains_key(id)) {
            return Err(AuthError::internal(
                "A SCIM User selected for projection has no subject aggregate.",
            ));
        }
        let result = self.project_users(domain, user_ids.iter().map(String::as_str), roles)?;
        if !result.is_empty() {
            // Commit the projection only against the source state handed to callbacks.
            for id in &user_ids {
                if let Some(subject) = self.subjects.get_mut(id) {
                    subject.revision = subject.revision.wrapping_add(1);
                }
            }
            self.changed();
        }
        Ok(result)
    }

    pub(super) fn project_users<'a>(
        &self,
        domain: &str,
        user_ids: impl Iterator<Item = &'a str>,
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        user_ids
            .map(|user_id| {
                let users: Vec<_> = self
                    .users
                    .values()
                    .filter(|row| {
                        row.user_id == user_id
                            && row.provisioning_domain_id == domain
                            && self.connection_participates(&row.connection_id)
                    })
                    .collect();
                let mut sources: Vec<_> = users.iter().map(|row| row.source()).collect();
                sort_scim_sources(&mut sources)?;
                let existing_grants: Vec<_> = self
                    .grants
                    .iter()
                    .filter(|(_, row)| {
                        row.user_id == user_id && row.provisioning_domain_id == domain
                    })
                    .map(|(id, row)| (id.clone(), row.grant_key.clone()))
                    .collect();
                let role_sources = if roles {
                    self.role_sources(domain, &users)
                } else {
                    Vec::new()
                };
                Ok(ScimProjectionPreparedUser {
                    state: ScimProjectedUserState {
                        provisioning_domain_id: domain.into(),
                        user_id: user_id.into(),
                        active: sources.iter().any(|row| row.active),
                        sources,
                        grants: Vec::new(),
                    },
                    removed_grant_ids: existing_grants.iter().map(|(id, _)| id.clone()).collect(),
                    existing_grants,
                    role_sources,
                })
            })
            .collect()
    }

    fn role_sources(&self, domain: &str, users: &[&ScimUserRow]) -> Vec<ScimRoleMappingInput> {
        let mut sources = Vec::new();
        for group in self
            .groups
            .values()
            .filter(|row| row.record.provisioning_domain_id == domain)
        {
            for (id, member) in &group.members {
                let Some(user) = users.iter().find(|row| {
                    row.id == *id
                        && row.attributes.active
                        && row.connection_id == group.record.connection_id
                }) else {
                    continue;
                };
                sources.push((
                    member.insertion_order,
                    ScimRoleMappingInput {
                        connection_id: user.connection_id.clone(),
                        provisioning_domain_id: domain.into(),
                        scim_user_id: user.id.clone(),
                        user_id: user.user_id.clone(),
                        source: ScimAuthorizationSource::Group {
                            id: group.record.id.clone(),
                            external_id: group
                                .record
                                .external_id
                                .clone()
                                .filter(|value| !value.is_empty()),
                            display_name: group.record.display_name.clone(),
                        },
                    },
                ));
            }
        }
        sources.sort_by_key(|(order, _)| *order);
        sources.into_iter().map(|(_, source)| source).collect()
    }

    pub(in crate::store::stateless) fn reconcile_identity(
        &mut self,
        user_id: &str,
    ) -> AuthResult<ScimIdentityState> {
        let mut sources: Vec<_> = self
            .users
            .values()
            .filter(|row| {
                row.user_id == user_id && self.connection_participates(&row.connection_id)
            })
            .map(ScimUserRow::source)
            .collect();
        sort_scim_sources(&mut sources)?;
        let mut profile_source_id = self
            .subjects
            .get(user_id)
            .and_then(|row| row.profile_source_id.clone());
        if let Some(subject) = self.subjects.get_mut(user_id) {
            if profile_source_id
                .as_ref()
                .is_some_and(|id| !sources.iter().any(|row| &row.id == id))
            {
                subject.profile_source_id = None;
                profile_source_id = None;
            }
            subject.revision = subject.revision.wrapping_add(1);
            self.changed();
        }
        Ok(ScimIdentityState {
            user_id: user_id.into(),
            active: sources.iter().any(|row| row.active),
            profile_source_id: profile_source_id.filter(|id| !id.is_empty()),
            sources,
        })
    }
}

impl super::StatelessStore {
    pub(in crate::store::stateless) fn insert_scim_projection_grant(
        &self,
        data: crate::store::CreateScimProjectionGrant,
    ) -> AuthResult<()> {
        let id = self.generate_model_id("scimProjectionGrant")?;
        let mut state = self.lock()?;
        let state = &mut state.scim;
        if state.grants.contains_key(&id)
            || state
                .grants
                .values()
                .any(|row| row.grant_key == data.grant_key)
        {
            return Err(super::duplicate("scimProjectionGrant"));
        }
        let source = state.users.get(&data.scim_user_id).filter(|row| {
            row.user_id == data.user_id
                && row.connection_id == data.connection_id
                && row.provisioning_domain_id == data.provisioning_domain_id
        });
        if source.is_none() {
            return Err(AuthError::internal(
                "SCIM projection grant has no matching User source",
            ));
        }
        _ = state.grants.insert(id, data);
        state.changed();
        Ok(())
    }

    pub(in crate::store::stateless) fn delete_scim_projection_grants(
        &self,
        domain: &str,
        user_id: &str,
        ids: &[String],
    ) -> AuthResult<()> {
        let mut state = self.lock()?;
        let state = &mut state.scim;
        let before = state.grants.len();
        state.grants.retain(|id, row| {
            row.provisioning_domain_id != domain || row.user_id != user_id || !ids.contains(id)
        });
        if state.grants.len() != before {
            state.changed();
        }
        Ok(())
    }
}

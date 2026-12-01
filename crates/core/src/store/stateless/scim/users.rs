use super::{
    StatelessStore, duplicate,
    storage::{ScimData, ScimSubject, ScimUserRow, scim_now},
};
use crate::store::scim::{
    CreateScimUser, ReplaceScimUser, ScimIdentityTombstone, ScimProjectionPreparedUser,
    ScimUserAttributes, ScimUserMutationContext, ScimUserRecord,
};
use crate::{AuthError, AuthResult};

fn uniqueness(detail: &str) -> AuthError {
    AuthError::Api {
        status: 409,
        code: Some("uniqueness".into()),
        message: detail.into(),
    }
}

pub(super) fn domain_conflict() -> AuthError {
    AuthError::Api {
        status: 409,
        code: None,
        message: "The connection provisioningDomainId changed after resources were created".into(),
    }
}

fn missing_subject() -> AuthError {
    AuthError::Api {
        status: 500,
        code: None,
        message: "The SCIM User subject is missing".into(),
    }
}

impl ScimData {
    pub(in crate::store::stateless) fn check_user_keys(
        &self,
        id: Option<&str>,
        connection: &str,
        data: &ScimUserAttributes,
        connection_user_key: Option<&str>,
    ) -> AuthResult<()> {
        let scoped = self
            .users
            .values()
            .filter(|row| row.connection_id == connection && id != Some(row.id.as_str()));
        if scoped
            .clone()
            .any(|row| row.attributes.user_name_key == data.user_name_key)
        {
            return Err(uniqueness("SCIM User userName already exists"));
        }
        if let Some(key) = &data.external_id_key
            && scoped
                .clone()
                .any(|row| row.attributes.external_id_key.as_ref() == Some(key))
        {
            return Err(uniqueness("SCIM User externalId already exists"));
        }
        if let Some(key) = connection_user_key
            && scoped.clone().any(|row| row.connection_user_key == key)
        {
            return Err(uniqueness(
                "This connection already provisions the resolved Better Auth User",
            ));
        }
        Ok(())
    }

    fn owned_user(&self, id: &str, connection: &str, domain: &str) -> AuthResult<&ScimUserRow> {
        let row = self
            .users
            .get(id)
            .filter(|row| row.connection_id == connection)
            .ok_or_else(|| AuthError::Api {
                status: 404,
                code: None,
                message: "SCIM User not found".into(),
            })?;
        if row.provisioning_domain_id != domain {
            return Err(domain_conflict());
        }
        Ok(row)
    }

    fn ensure_subject(
        &mut self,
        user_id: &str,
        new_id: Option<String>,
    ) -> AuthResult<&mut ScimSubject> {
        if let Some(id) = new_id
            && !self.subjects.contains_key(user_id)
        {
            if self.subjects.values().any(|row| row.id == id) {
                return Err(duplicate("scimSubject"));
            }
            _ = self.subjects.insert(
                user_id.into(),
                ScimSubject {
                    id,
                    revision: 0,
                    profile_source_id: None,
                },
            );
        }
        let row = self.subjects.get_mut(user_id).ok_or_else(missing_subject)?;
        row.revision = row.revision.wrapping_add(1);
        Ok(row)
    }
}

impl StatelessStore {
    fn new_scim_subject_id(&self, user: &str) -> AuthResult<Option<String>> {
        let missing = !self.lock()?.scim.subjects.contains_key(user);
        missing
            .then(|| self.generate_model_id("scimSubject"))
            .transpose()
    }

    pub(in crate::store::stateless) fn lock_scim_user_row(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        attributes: Option<&ScimUserAttributes>,
    ) -> AuthResult<ScimUserMutationContext> {
        let user_id = self
            .lock()?
            .scim
            .owned_user(id, connection, domain)?
            .user_id
            .clone();
        let new_subject = match attributes {
            Some(_) => self.new_scim_subject_id(&user_id)?,
            None => None,
        };
        let mut state = self.lock()?;
        let state = &mut state.scim;
        let row = state.owned_user(id, connection, domain)?.record();
        if let Some(attrs) = attributes {
            state.check_user_keys(Some(id), connection, attrs, None)?;
        }
        let subject = state.ensure_subject(&user_id, new_subject)?;
        let manages = subject.profile_source_id.as_deref() == Some(id);
        state.changed();
        Ok(ScimUserMutationContext {
            user_id,
            source: row,
            manage_profile: manages,
        })
    }

    pub(in crate::store::stateless) fn create_scim_user_row(
        &self,
        data: CreateScimUser,
        roles: bool,
    ) -> AuthResult<(ScimUserRecord, Vec<ScimProjectionPreparedUser>)> {
        self.lock()?.scim.check_user_keys(
            None,
            &data.connection_id,
            &data.attributes,
            Some(&data.connection_user_key),
        )?;
        let subject_id = self.new_scim_subject_id(&data.user_id)?;
        let id = self.generate_model_id("scimUser")?;
        let mut state = self.lock()?;
        let state = &mut state.scim;
        state.check_user_keys(
            None,
            &data.connection_id,
            &data.attributes,
            Some(&data.connection_user_key),
        )?;
        if state.users.contains_key(&id)
            || state
                .users
                .values()
                .any(|row| row.order_key == data.order_key)
        {
            return Err(duplicate("scimUser"));
        }
        let subject = state.ensure_subject(&data.user_id, subject_id)?;
        if data.manage_profile {
            if subject
                .profile_source_id
                .as_ref()
                .is_some_and(|id| !id.is_empty())
            {
                return Err(uniqueness(
                    "Another SCIM source already manages this User profile",
                ));
            }
            subject.profile_source_id = Some(id.clone());
        }
        let row = ScimUserRow {
            id: id.clone(),
            connection_id: data.connection_id,
            provisioning_domain_id: data.provisioning_domain_id,
            user_id: data.user_id,
            connection_user_key: data.connection_user_key,
            order_key: data.order_key,
            created_at: data.created_at,
            updated_at: data.created_at,
            attributes: data.attributes,
        };
        let record = row.record();
        let user_id = row.user_id.clone();
        _ = state.users.insert(id, row);
        if let Some(tombstone) = data.tombstone_id {
            state.tombstones.retain(|_, row| row.id != tombstone);
        }
        state.changed();
        let projection = state.project_users(
            &record.provisioning_domain_id,
            std::iter::once(user_id.as_str()),
            roles,
        )?;
        Ok((record, projection))
    }

    pub(in crate::store::stateless) fn replace_scim_user_row(
        &self,
        id: &str,
        data: ReplaceScimUser,
        roles: bool,
    ) -> AuthResult<(ScimUserRecord, Vec<ScimProjectionPreparedUser>)> {
        let mut state = self.lock()?;
        let state = &mut state.scim;
        let user_id = state
            .owned_user(id, &data.connection_id, &data.provisioning_domain_id)?
            .user_id
            .clone();
        state.check_user_keys(Some(id), &data.connection_id, &data.attributes, None)?;
        let row = state
            .users
            .get_mut(id)
            .ok_or_else(|| AuthError::internal("SCIM User disappeared in transaction"))?;
        row.attributes = data.attributes;
        row.updated_at = data.updated_at;
        let record = row.record();
        state.changed();
        let projection = state.project_users(
            &data.provisioning_domain_id,
            std::iter::once(user_id.as_str()),
            roles,
        )?;
        Ok((record, projection))
    }

    pub(in crate::store::stateless) fn delete_scim_user_row(
        &self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<(String, Vec<ScimProjectionPreparedUser>)> {
        let (source, tombstone) = {
            let state = self.lock()?;
            let state = &state.scim;
            let source = state.owned_user(id, connection, domain)?.clone();
            let subject = state
                .subjects
                .get(&source.user_id)
                .ok_or_else(missing_subject)?;
            let tombstone = source
                .attributes
                .external_id
                .as_ref()
                .filter(|id| !id.is_empty())
                .and(
                    source
                        .attributes
                        .external_id_key
                        .as_ref()
                        .filter(|key| !key.is_empty()),
                )
                .map(|key| {
                    let key = (connection.into(), key.clone());
                    let existing = state.tombstones.get(&key).map(|row| row.id.clone());
                    let profile = if subject.profile_source_id.as_deref() == Some(id) {
                        "manage"
                    } else {
                        "preserve"
                    };
                    (key, existing, profile)
                });
            (source, tombstone)
        };
        let tombstone = tombstone
            .map(|(key, existing, profile)| {
                let id = match existing {
                    Some(id) => id,
                    None => self.generate_model_id("scimIdentityTombstone")?,
                };
                Ok::<_, AuthError>((
                    key,
                    ScimIdentityTombstone {
                        id,
                        provisioning_domain_id: domain.into(),
                        user_id: source.user_id.clone(),
                        profile: profile.into(),
                    },
                ))
            })
            .transpose()?;
        let mut state = self.lock()?;
        let state = &mut state.scim;
        if let Some((key, row)) = tombstone {
            if state
                .tombstones
                .iter()
                .any(|(existing, stored)| stored.id == row.id && existing != &key)
            {
                return Err(duplicate("scimIdentityTombstone"));
            }
            _ = state.tombstones.insert(key, row);
        }
        let now = scim_now();
        for group in state
            .groups
            .values_mut()
            .filter(|row| row.record.connection_id == connection)
        {
            if group.members.shift_remove(id).is_some() {
                group.record.updated_at = now;
            }
        }
        state.grants.retain(|_, row| row.scim_user_id != id);
        _ = state.users.shift_remove(id);
        let subject = state.ensure_subject(&source.user_id, None)?;
        if subject.profile_source_id.as_deref() == Some(id) {
            subject.profile_source_id = None;
        }
        state.changed();
        let projection =
            state.project_users(domain, std::iter::once(source.user_id.as_str()), roles)?;
        Ok((source.user_id, projection))
    }
}

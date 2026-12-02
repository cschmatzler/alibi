use super::{
    MssqlStore, filter,
    projection::{CHUNK_SIZE, lock_projection_users, matching_rows, prepare_projection},
    resources::{GROUP, MEMBER, USER, group},
    values::{Bindings, iso},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlOrder, ToSql};
use alibi_core::{
    AuthError, AuthResult,
    store::{
        CreateScimGroup, ReplaceScimGroup, ScimGroupKeyClaims, ScimGroupPatch, ScimGroupRecord,
        ScimProjectionPreparedUser, apply_scim_group_patch, check_scim_group_cardinality,
        scim_group_membership_key,
    },
};
use chrono::{DateTime, Utc};
use std::collections::HashSet;

pub(in crate::mssql::store) type GroupWrite = (ScimGroupRecord, Vec<ScimProjectionPreparedUser>);

fn not_found() -> AuthError {
    AuthError::Api {
        status: 404,
        code: None,
        message: "SCIM Group not found".into(),
    }
}

pub(super) fn changed_domain() -> AuthError {
    AuthError::Api {
        status: 409,
        code: None,
        message: "The connection provisioningDomainId changed after resources were created".into(),
    }
}

fn group_scope<'a>(id: &'a &str, connection: &'a &str) -> [(&'static str, Compare<'a>); 2] {
    [
        ("id", Compare::Equal(id)),
        ("connectionId", Compare::Equal(connection)),
    ]
}

fn membership_scope<'a>(id: &'a &str, connection: &'a &str) -> [(&'static str, Compare<'a>); 2] {
    [
        ("groupId", Compare::Equal(id)),
        ("connectionId", Compare::Equal(connection)),
    ]
}

async fn check_keys(
    tx: &mut MssqlConnection,
    connection: &str,
    exclude: Option<&str>,
    name: &str,
    external: Option<&str>,
) -> AuthResult<()> {
    let mut scope = vec![("connectionId", Compare::Equal(&connection))];
    if let Some(exclude) = &exclude {
        scope.push(("id", Compare::NotEqual(exclude)));
    }
    for (field, key, label) in [
        ("displayNameKey", Some(name), "displayName"),
        ("externalIdKey", external, "externalId"),
    ] {
        if let Some(key) = key {
            let mut query = scope.clone();
            query.push((field, Compare::Equal(&key)));
            if GROUP.first_for_update(tx, filter(&query)).await?.is_some() {
                return Err(AuthError::Api {
                    status: 409,
                    code: None,
                    message: format!("SCIM Group {label} already exists"),
                });
            }
        }
    }
    Ok(())
}

async fn validate_members(
    tx: &mut MssqlConnection,
    connection: &str,
    ids: &[String],
) -> AuthResult<()> {
    let scope = [("connectionId", Compare::Equal(&connection))];
    let actual = matching_rows(tx, USER, "id", ids, &scope, &["id"]).await?;
    if actual.len() == ids.len() && ids.iter().collect::<HashSet<_>>().len() == ids.len() {
        Ok(())
    } else {
        Err(AuthError::Api {
            status: 400,
            code: None,
            message: "One or more Group members are invalid".into(),
        })
    }
}

pub(super) async fn lock_group(
    tx: &mut MssqlConnection,
    id: &str,
    connection: &str,
    domain: &str,
) -> AuthResult<ScimGroupRecord> {
    let scope = group_scope(&id, &connection);
    let row = GROUP
        .first_for_update(tx, filter(&scope))
        .await?
        .ok_or_else(not_found)?;
    let current = group(row)?;
    if current.provisioning_domain_id != domain {
        return Err(changed_domain());
    }
    _ = GROUP
        .increment_one(tx, filter(&scope), &[], &[("revision", &1_i32)])
        .await?
        .ok_or_else(|| {
            AuthError::internal("The SCIM Group changed concurrently; retry the request.")
        })?;
    Ok(current)
}

async fn member_ids(tx: &mut MssqlConnection, group: &ScimGroupRecord) -> AuthResult<Vec<String>> {
    let id = group.id.as_str();
    let connection = group.connection_id.as_str();
    let scope = membership_scope(&id, &connection);
    MEMBER
        .find_many(
            tx,
            &["scimUserId"],
            filter(&scope),
            Some(MssqlOrder {
                column: "createdAt",
                descending: false,
            }),
            None,
            None,
        )
        .await?
        .iter()
        .map(|row| super::values::id(row, "scimUserId"))
        .collect()
}

fn metadata_patch(
    name: String,
    key: String,
    external: Option<String>,
    external_key: Option<String>,
) -> Bindings {
    let mut row = Bindings::default();
    row.text("displayName", Some(name));
    row.text("displayNameKey", Some(key));
    row.text("externalId", external);
    row.text("externalIdKey", external_key);
    row
}

struct MemberDelta {
    added: Vec<String>,
    removed: Vec<String>,
}

impl MemberDelta {
    fn full(current: Vec<String>, desired: &[String]) -> Self {
        let had: HashSet<_> = current.iter().map(String::as_str).collect();
        let wanted: HashSet<_> = desired.iter().map(String::as_str).collect();
        let added = desired
            .iter()
            .filter(|id| !had.contains(id.as_str()))
            .cloned()
            .collect();
        let removed = current
            .into_iter()
            .filter(|id| !wanted.contains(id.as_str()))
            .collect();
        Self { added, removed }
    }

    fn incremental(desired: Vec<(String, bool)>, current: &HashSet<String>) -> Self {
        let mut delta = Self {
            added: Vec::new(),
            removed: Vec::new(),
        };
        for (id, want) in desired {
            match (want, current.contains(&id)) {
                (true, false) => delta.added.push(id),
                (false, true) => delta.removed.push(id),
                _ => {}
            }
        }
        delta
    }

    fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }

    fn affected(&self, seed: Vec<String>) -> Vec<String> {
        let mut seen = HashSet::new();
        seed.into_iter()
            .chain(self.added.iter().chain(&self.removed).cloned())
            .filter(|id| seen.insert(id.clone()))
            .collect()
    }
}

impl MssqlStore {
    async fn apply_scim_members(
        &self,
        tx: &mut MssqlConnection,
        group: &ScimGroupRecord,
        delta: &MemberDelta,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        let id = group.id.as_str();
        let connection = group.connection_id.as_str();
        for chunk in delta.removed.chunks(CHUNK_SIZE) {
            let bindings: Vec<&dyn ToSql> = chunk.iter().map(|id| id as &dyn ToSql).collect();
            let [group, owner] = membership_scope(&id, &connection);
            let scope = [group, owner, ("scimUserId", Compare::In(&bindings))];
            _ = MEMBER.delete_many(tx, filter(&scope)).await?;
        }
        for member in &delta.added {
            let mut row = Bindings::default();
            self.bind_id(&mut row, MEMBER.table, None)?;
            row.text("connectionId", Some(connection.into()));
            row.text("groupId", Some(id.into()));
            row.text("scimUserId", Some(member.clone()));
            row.text(
                "membershipKey",
                Some(scim_group_membership_key(connection, id, member)?),
            );
            row.date("createdAt", at);
            _ = MEMBER.insert(tx, &row.parameters()).await?;
        }
        Ok(())
    }

    pub(in crate::mssql::store) async fn create_scim_group_on(
        &self,
        tx: &mut MssqlConnection,
        data: CreateScimGroup,
        roles: bool,
    ) -> AuthResult<GroupWrite> {
        check_scim_group_cardinality(data.member_ids.len())?;
        check_keys(
            tx,
            &data.connection_id,
            None,
            &data.display_name_key,
            data.external_id_key.as_deref(),
        )
        .await?;
        lock_projection_users(tx, &data.provisioning_domain_id, &data.member_ids).await?;
        validate_members(tx, &data.connection_id, &data.member_ids).await?;
        let mut row = metadata_patch(
            data.display_name,
            data.display_name_key,
            data.external_id,
            data.external_id_key,
        );
        self.bind_id(&mut row, GROUP.table, None)?;
        row.text("connectionId", Some(data.connection_id));
        row.text("provisioningDomainId", Some(data.provisioning_domain_id));
        row.text("orderKey", Some(data.order_key));
        row.integer("revision", 0);
        row.date("createdAt", data.created_at);
        row.date("updatedAt", data.created_at);
        let created = group(GROUP.insert(tx, &row.parameters()).await?)?;
        let delta = MemberDelta {
            added: data.member_ids,
            removed: Vec::new(),
        };
        self.apply_scim_members(tx, &created, &delta, data.created_at)
            .await?;
        let projected = prepare_projection(
            tx,
            &created.provisioning_domain_id,
            &delta.added,
            roles,
            true,
        )
        .await?;
        Ok((created, projected))
    }

    async fn persist_scim_group(
        &self,
        tx: &mut MssqlConnection,
        current: ScimGroupRecord,
        delta: MemberDelta,
        mut patch: Bindings,
        affected: Vec<String>,
        roles: bool,
    ) -> AuthResult<GroupWrite> {
        let now = Utc::now();
        self.apply_scim_members(tx, &current, &delta, now).await?;
        patch.date("updatedAt", now);
        let id = current.id.as_str();
        let owner = current.connection_id.as_str();
        let scope = group_scope(&id, &owner);
        let updated = GROUP
            .update(tx, filter(&scope), &patch.parameters())
            .await?
            .map(group)
            .transpose()?
            .ok_or_else(not_found)?;
        let projection =
            prepare_projection(tx, &current.provisioning_domain_id, &affected, roles, true).await?;
        Ok((updated, projection))
    }

    async fn replace_locked_group(
        &self,
        tx: &mut MssqlConnection,
        current: ScimGroupRecord,
        previous: Vec<String>,
        data: ReplaceScimGroup,
        roles: bool,
        is_patch: bool,
    ) -> AuthResult<GroupWrite> {
        check_scim_group_cardinality(data.member_ids.len())?;
        check_keys(
            tx,
            &current.connection_id,
            Some(&current.id),
            &data.display_name_key,
            data.external_id_key.as_deref(),
        )
        .await?;
        let all: Vec<_> = data.member_ids.iter().chain(&previous).cloned().collect();
        lock_projection_users(tx, &current.provisioning_domain_id, &all).await?;
        validate_members(tx, &current.connection_id, &data.member_ids).await?;
        let metadata_changed =
            current.display_name != data.display_name || current.external_id != data.external_id;
        let delta = MemberDelta::full(previous, &data.member_ids);
        if is_patch && !metadata_changed && delta.is_empty() {
            return Ok((current, Vec::new()));
        }
        let affected = delta.affected(if !is_patch || metadata_changed {
            data.member_ids
        } else {
            Vec::new()
        });
        let patch = metadata_patch(
            data.display_name,
            data.display_name_key,
            data.external_id,
            data.external_id_key,
        );
        self.persist_scim_group(tx, current, delta, patch, affected, roles)
            .await
    }

    pub(in crate::mssql::store) async fn replace_scim_group_on(
        &self,
        tx: &mut MssqlConnection,
        id: &str,
        data: ReplaceScimGroup,
        roles: bool,
    ) -> AuthResult<GroupWrite> {
        let current = lock_group(tx, id, &data.connection_id, &data.provisioning_domain_id).await?;
        let previous = member_ids(tx, &current).await?;
        self.replace_locked_group(tx, current, previous, data, roles, false)
            .await
    }

    pub(in crate::mssql::store) async fn patch_scim_group_on(
        &self,
        tx: &mut MssqlConnection,
        id: &str,
        connection: &str,
        domain: &str,
        patch: ScimGroupPatch,
        roles: bool,
        claims: &mut Option<ScimGroupKeyClaims>,
    ) -> AuthResult<GroupWrite> {
        let current = lock_group(tx, id, connection, domain).await?;
        match patch {
            ScimGroupPatch::Full(operations) => {
                let previous = member_ids(tx, &current).await?;
                let data = apply_scim_group_patch(&current, &previous, &operations)?;
                *claims = Some((&data).into());
                self.replace_locked_group(tx, current, previous, data, roles, true)
                    .await
            }
            ScimGroupPatch::Incremental { desired, validate } => {
                let ids: Vec<_> = desired.iter().map(|(id, _)| id.clone()).collect();
                lock_projection_users(tx, domain, &ids).await?;
                validate_members(tx, connection, &validate).await?;
                let scope = membership_scope(&id, &connection);
                let found = matching_rows(tx, MEMBER, "scimUserId", &ids, &scope, &["scimUserId"])
                    .await?
                    .iter()
                    .map(|row| super::values::id(row, "scimUserId"))
                    .collect::<AuthResult<_>>()?;
                let delta = MemberDelta::incremental(desired, &found);
                let count = usize::try_from(MEMBER.count(tx, filter(&scope)).await?)
                    .map_err(|error| AuthError::internal(error.to_string()))?;
                check_scim_group_cardinality(
                    count
                        .saturating_add(delta.added.len())
                        .saturating_sub(delta.removed.len()),
                )?;
                if delta.is_empty() {
                    return Ok((current, Vec::new()));
                }
                let affected = delta.affected(Vec::new());
                self.persist_scim_group(tx, current, delta, Bindings::default(), affected, roles)
                    .await
            }
        }
    }
}

pub(in crate::mssql::store) async fn delete_group(
    tx: &mut MssqlConnection,
    id: &str,
    connection: &str,
    domain: &str,
    roles: bool,
) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
    let group = lock_group(tx, id, connection, domain).await?;
    let members = member_ids(tx, &group).await?;
    lock_projection_users(tx, domain, &members).await?;
    _ = GROUP
        .delete_many(tx, filter(&group_scope(&id, &connection)))
        .await?;
    prepare_projection(tx, domain, &members, roles, true).await
}

pub(super) async fn touch_group_after_user_removal(
    tx: &mut MssqlConnection,
    group: &ScimGroupRecord,
    at: DateTime<Utc>,
) -> AuthResult<()> {
    let id = group.id.as_str();
    let owner = group.connection_id.as_str();
    let now = iso(at);
    _ = GROUP
        .update(
            tx,
            filter(&group_scope(&id, &owner)),
            &[("updatedAt", &now)],
        )
        .await?
        .ok_or_else(|| {
            AuthError::internal("The SCIM Group changed concurrently; retry the request.")
        })?;
    Ok(())
}

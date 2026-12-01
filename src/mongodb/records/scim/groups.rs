use super::{
    MANAGED_LIST_LIMIT,
    projection::in_values,
    resources::{GROUP, MEMBER, USER},
};
use crate::mongodb::records::{bson_date, compare, decode_record, text};
use crate::mongodb::{MongoOperations, MongoOperator, MongoPredicate, MongoQuery, MongoSort};
use ::mongodb::bson::{Document, doc};
use alibi_core::store::{
    CreateScimGroup, ReplaceScimGroup, ScimGroupKeyClaims, ScimGroupPatch, ScimGroupRecord,
    ScimProjectionPreparedUser, apply_scim_group_patch, check_scim_group_cardinality,
    scim_group_membership_key,
};
use alibi_core::{AuthError, AuthResult};
use chrono::{DateTime, Utc};
use std::collections::HashSet;

pub(in crate::mongodb::records) type GroupWrite =
    (ScimGroupRecord, Vec<ScimProjectionPreparedUser>);

fn not_found() -> AuthError {
    AuthError::Api {
        status: 404,
        code: None,
        message: "SCIM Group not found".into(),
    }
}

fn group_filter(id: &str, connection: &str) -> [MongoPredicate; 2] {
    [
        MongoPredicate::equal("id", id),
        MongoPredicate::equal("connectionId", connection),
    ]
}

fn membership_filter(id: &str, connection: &str) -> [MongoPredicate; 2] {
    [
        MongoPredicate::equal("groupId", id),
        MongoPredicate::equal("connectionId", connection),
    ]
}

impl MongoOperations<'_> {
    async fn check_scim_group_keys(
        &mut self,
        exclude: Option<&str>,
        connection: &str,
        name: &str,
        external: Option<&str>,
    ) -> AuthResult<()> {
        let mut filter = vec![MongoPredicate::equal("connectionId", connection)];
        if let Some(id) = exclude {
            filter.push(compare("id", MongoOperator::NotEqual, id));
        }
        for (field, key, attribute) in [
            ("displayNameKey", Some(name), "displayName"),
            ("externalIdKey", external, "externalId"),
        ] {
            if let Some(key) = key {
                filter.push(MongoPredicate::equal(field, key));
                if self.scim_find(GROUP, &filter).await?.is_some() {
                    return Err(AuthError::Api {
                        status: 409,
                        code: None,
                        message: format!("SCIM Group {attribute} already exists"),
                    });
                }
                _ = filter.pop();
            }
        }
        Ok(())
    }

    async fn check_scim_group_members(
        &mut self,
        connection: &str,
        ids: &[String],
    ) -> AuthResult<()> {
        let matched = self
            .scim_projection_rows(
                USER,
                "id",
                ids,
                &[MongoPredicate::equal("connectionId", connection)],
                true,
            )
            .await?;
        if matched.len() != ids.len() || ids.iter().collect::<HashSet<_>>().len() != ids.len() {
            return Err(AuthError::Api {
                status: 400,
                code: None,
                message: "One or more Group members are invalid".into(),
            });
        }
        Ok(())
    }

    async fn load_locked_scim_group(
        &mut self,
        id: &str,
        connection: &str,
        domain: &str,
    ) -> AuthResult<ScimGroupRecord> {
        let filter = group_filter(id, connection);
        let row = self
            .scim_find(GROUP, &filter)
            .await?
            .ok_or_else(not_found)?;
        if text(&row, "provisioningDomainId")? != domain {
            return Err(AuthError::Api {
                status: 409,
                code: None,
                message: "The connection provisioningDomainId changed after resources were created"
                    .into(),
            });
        }
        let row = self
            .increment_one(GROUP, &filter, doc! { "revision": 1 }, Document::new())
            .await?
            .ok_or_else(not_found)?;
        decode_record(row)
    }

    async fn scim_group_member_ids(&mut self, group: &ScimGroupRecord) -> AuthResult<Vec<String>> {
        let filter = membership_filter(&group.id, &group.connection_id);
        self.find_many(
            MEMBER,
            MongoQuery {
                filter: &filter,
                select: Some(&["scimUserId"]),
                sort: Some(MongoSort {
                    field: "createdAt",
                    descending: false,
                }),
                limit: Some(MANAGED_LIST_LIMIT),
                ..MongoQuery::default()
            },
        )
        .await?
        .iter()
        .map(|row| Ok(text(row, "scimUserId")?))
        .collect()
    }

    async fn apply_scim_member_delta(
        &mut self,
        group: &ScimGroupRecord,
        added: &[String],
        removed: &[String],
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        for chunk in removed.chunks(500) {
            let [group_key, connection] = membership_filter(&group.id, &group.connection_id);
            _ = self
                .delete_many(
                    MEMBER,
                    &[group_key, connection, in_values("scimUserId", chunk)],
                )
                .await?;
        }
        for id in added {
            let key = scim_group_membership_key(&group.connection_id, &group.id, id)?;
            _ = self
                .create(
                    MEMBER,
                    doc! {
                        "connectionId": &group.connection_id, "groupId": &group.id,
                        "scimUserId": id, "membershipKey": key, "createdAt": bson_date(at),
                    },
                )
                .await?;
        }
        Ok(())
    }

    pub(in crate::mongodb::records) async fn create_scim_group_row(
        &mut self,
        data: CreateScimGroup,
        roles: bool,
    ) -> AuthResult<GroupWrite> {
        check_scim_group_cardinality(data.member_ids.len())?;
        self.check_scim_group_members(&data.connection_id, &data.member_ids)
            .await?;
        self.check_scim_group_keys(
            None,
            &data.connection_id,
            &data.display_name_key,
            data.external_id_key.as_deref(),
        )
        .await?;
        let created: ScimGroupRecord = decode_record(self.create(GROUP, doc! {
            "connectionId": data.connection_id, "provisioningDomainId": data.provisioning_domain_id,
            "displayName": data.display_name, "displayNameKey": data.display_name_key,
            "externalId": data.external_id, "externalIdKey": data.external_id_key,
            "orderKey": data.order_key, "revision": 0,
            "createdAt": bson_date(data.created_at), "updatedAt": bson_date(data.created_at),
        }).await?)?;
        self.apply_scim_member_delta(&created, &data.member_ids, &[], data.created_at)
            .await?;
        let projections = self
            .prepare_scim_projection_rows(&created.provisioning_domain_id, &data.member_ids, roles)
            .await?;
        Ok((created, projections))
    }

    async fn persist_scim_group_changes(
        &mut self,
        group: ScimGroupRecord,
        mut patch: Document,
        added: Vec<String>,
        removed: Vec<String>,
        affected: Vec<String>,
        roles: bool,
    ) -> AuthResult<GroupWrite> {
        let now = Utc::now();
        self.apply_scim_member_delta(&group, &added, &removed, now)
            .await?;
        _ = patch.insert("updatedAt", bson_date(now));
        let row = self
            .update(GROUP, &group_filter(&group.id, &group.connection_id), patch)
            .await?
            .ok_or_else(not_found)?;
        let projections = self
            .prepare_scim_projection_rows(&group.provisioning_domain_id, &affected, roles)
            .await?;
        Ok((decode_record(row)?, projections))
    }

    async fn replace_locked_scim_group(
        &mut self,
        group: ScimGroupRecord,
        current: Vec<String>,
        data: ReplaceScimGroup,
        roles: bool,
        from_patch: bool,
    ) -> AuthResult<GroupWrite> {
        check_scim_group_cardinality(data.member_ids.len())?;
        self.check_scim_group_members(&group.connection_id, &data.member_ids)
            .await?;
        self.check_scim_group_keys(
            Some(&group.id),
            &group.connection_id,
            &data.display_name_key,
            data.external_id_key.as_deref(),
        )
        .await?;
        let metadata_changed =
            group.display_name != data.display_name || group.external_id != data.external_id;
        let added = data
            .member_ids
            .iter()
            .filter(|id| !current.contains(id))
            .cloned()
            .collect::<Vec<_>>();
        let removed = current
            .into_iter()
            .filter(|id| !data.member_ids.contains(id))
            .collect::<Vec<_>>();
        if from_patch && !metadata_changed && added.is_empty() && removed.is_empty() {
            return Ok((group, Vec::new()));
        }
        let mut affected = if !from_patch || metadata_changed {
            data.member_ids
        } else {
            added.clone()
        };
        let mut seen: HashSet<_> = affected.iter().cloned().collect();
        affected.extend(
            removed
                .iter()
                .filter(|id| seen.insert((*id).clone()))
                .cloned(),
        );
        self.persist_scim_group_changes(
            group,
            doc! {
                "displayName": data.display_name, "displayNameKey": data.display_name_key,
                "externalId": data.external_id, "externalIdKey": data.external_id_key,
            },
            added,
            removed,
            affected,
            roles,
        )
        .await
    }

    pub(in crate::mongodb::records) async fn replace_scim_group_row(
        &mut self,
        id: &str,
        data: ReplaceScimGroup,
        roles: bool,
    ) -> AuthResult<GroupWrite> {
        let group = self
            .load_locked_scim_group(id, &data.connection_id, &data.provisioning_domain_id)
            .await?;
        let current = self.scim_group_member_ids(&group).await?;
        self.replace_locked_scim_group(group, current, data, roles, false)
            .await
    }

    pub(in crate::mongodb::records) async fn patch_scim_group_row(
        &mut self,
        id: &str,
        connection: &str,
        domain: &str,
        plan: ScimGroupPatch,
        roles: bool,
        claims: &mut Option<ScimGroupKeyClaims>,
    ) -> AuthResult<GroupWrite> {
        let group = self.load_locked_scim_group(id, connection, domain).await?;
        match plan {
            ScimGroupPatch::Full(operations) => {
                let current = self.scim_group_member_ids(&group).await?;
                let data = apply_scim_group_patch(&group, &current, &operations)?;
                *claims = Some((&data).into());
                self.replace_locked_scim_group(group, current, data, roles, true)
                    .await
            }
            ScimGroupPatch::Incremental { desired, validate } => {
                self.check_scim_group_members(connection, &validate).await?;
                let ids = desired.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>();
                let filter = membership_filter(id, connection);
                let current = self
                    .scim_projection_rows(MEMBER, "scimUserId", &ids, &filter, true)
                    .await?
                    .iter()
                    .map(|row| text(row, "scimUserId"))
                    .collect::<Result<HashSet<_>, _>>()?;
                let mut added = Vec::new();
                let mut removed = Vec::new();
                for (id, want) in desired {
                    match (want, current.contains(&id)) {
                        (true, false) => added.push(id),
                        (false, true) => removed.push(id),
                        _ => {}
                    }
                }
                let count = usize::try_from(self.count(MEMBER, &filter).await?)
                    .map_err(|error| AuthError::internal(error.to_string()))?;
                check_scim_group_cardinality(
                    count
                        .saturating_add(added.len())
                        .saturating_sub(removed.len()),
                )?;
                if added.is_empty() && removed.is_empty() {
                    return Ok((group, Vec::new()));
                }
                let affected = added.iter().chain(&removed).cloned().collect();
                self.persist_scim_group_changes(
                    group,
                    Document::new(),
                    added,
                    removed,
                    affected,
                    roles,
                )
                .await
            }
        }
    }

    pub(in crate::mongodb::records) async fn delete_scim_group_row(
        &mut self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        let group = self.load_locked_scim_group(id, connection, domain).await?;
        let members = self.scim_group_member_ids(&group).await?;
        _ = self
            .delete_many(MEMBER, &membership_filter(id, connection))
            .await?;
        self.delete(GROUP, &group_filter(id, connection)).await?;
        self.prepare_scim_projection_rows(domain, &members, roles)
            .await
    }
}

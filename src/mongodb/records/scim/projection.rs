use super::{
    MANAGED_LIST_LIMIT, bindings,
    resources::{GROUP, MEMBER, SUBJECT, USER},
};
use crate::mongodb::records::{bson_date, compare, decode_record, optional_text, text};
use crate::mongodb::{MongoOperations, MongoOperator, MongoPredicate, MongoQuery};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::config::FindManyLimit;
use alibi_core::store::scim::{
    CreateScimProjectionGrant, ScimAuthorizationSource, ScimGroupRecord, ScimIdentitySource,
    ScimIdentityState, ScimProjectedUserState, ScimProjectionPreparedUser, ScimRoleMappingInput,
    sort_scim_sources,
};
use alibi_core::{AuthError, AuthResult};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};

pub(super) const GRANT: &str = "scimProjectionGrant";
const CHUNK_SIZE: usize = 500;

pub(super) fn in_values(field: &str, values: &[String]) -> MongoPredicate {
    compare(
        field,
        MongoOperator::In,
        Bson::Array(values.iter().cloned().map(Bson::String).collect()),
    )
}

fn source_rows(
    rows: Vec<Document>,
    retired: &HashSet<String>,
) -> AuthResult<Vec<ScimIdentitySource>> {
    let mut sources = Vec::new();
    for row in rows {
        let connection_id = text(&row, "connectionId")?;
        if !retired.contains(&connection_id) {
            sources.push(ScimIdentitySource {
                id: text(&row, "id")?,
                provisioning_domain_id: text(&row, "provisioningDomainId")?,
                active: row
                    .get_bool("active")
                    .map_err(|_| crate::mongodb::MongoError::InvalidField("active".into()))?,
                connection_id,
            });
        }
    }
    sort_scim_sources(&mut sources)?;
    Ok(sources)
}

impl MongoOperations<'_> {
    pub(super) async fn scim_projection_rows(
        &mut self,
        model: &str,
        field: &str,
        values: &[String],
        filter: &[MongoPredicate],
        one_per_value: bool,
    ) -> AuthResult<Vec<Document>> {
        let mut rows = Vec::new();
        for chunk in values.chunks(CHUNK_SIZE) {
            let mut query = filter.to_vec();
            query.push(in_values(field, chunk));
            let limit = if one_per_value {
                FindManyLimit::Integer(chunk.len()).as_number()
            } else {
                MANAGED_LIST_LIMIT
            };
            rows.extend(
                self.find_many(
                    model,
                    MongoQuery {
                        filter: &query,
                        limit: Some(limit),
                        ..MongoQuery::default()
                    },
                )
                .await?,
            );
        }
        Ok(rows)
    }

    async fn scim_retired_connections(
        &mut self,
        users: &[Document],
    ) -> AuthResult<HashSet<String>> {
        let connections = users
            .iter()
            .map(|row| text(row, "connectionId"))
            .collect::<Result<HashSet<_>, _>>()?
            .into_iter()
            .collect::<Vec<_>>();
        let rows = self
            .scim_projection_rows(
                bindings::MODEL,
                "connectionId",
                &connections,
                &[compare(
                    "decommissionStatus",
                    MongoOperator::NotEqual,
                    "active",
                )],
                true,
            )
            .await?;
        rows.iter()
            .map(|row| Ok(text(row, "connectionId")?))
            .collect()
    }

    pub(super) async fn update_scim_subject(
        &mut self,
        user: &str,
        now: DateTime<Utc>,
        set: Document,
    ) -> AuthResult<Option<Document>> {
        let mut set = set;
        _ = set.insert("updatedAt", bson_date(now));
        Ok(self
            .increment_one(
                SUBJECT,
                &[MongoPredicate::equal("userId", user)],
                doc! { "revision": 1 },
                set,
            )
            .await?)
    }

    pub(in crate::mongodb::records) async fn prepare_scim_projection_rows(
        &mut self,
        domain: &str,
        ids: &[String],
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        let rows = self
            .scim_projection_rows(
                USER,
                "id",
                ids,
                &[MongoPredicate::equal("provisioningDomainId", domain)],
                true,
            )
            .await?;
        let by_id = rows
            .iter()
            .map(|row| Ok((text(row, "id")?, text(row, "userId")?)))
            .collect::<AuthResult<HashMap<_, _>>>()?;
        let mut seen = HashSet::new();
        let users = ids
            .iter()
            .filter_map(|id| by_id.get(id))
            .filter(|user| seen.insert((*user).clone()))
            .cloned()
            .collect::<Vec<_>>();
        let mut ordered = users.clone();
        ordered.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
        for id in ordered {
            if self
                .update_scim_subject(&id, Utc::now(), Document::new())
                .await?
                .is_none()
            {
                return Err(AuthError::internal(
                    "A SCIM User selected for projection has no subject aggregate.",
                ));
            }
        }
        self.project_scim_users(domain, &users, roles).await
    }

    pub(super) async fn project_scim_users(
        &mut self,
        domain: &str,
        users: &[String],
        roles: bool,
    ) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
        let filter = [MongoPredicate::equal("provisioningDomainId", domain)];
        let rows = self
            .scim_projection_rows(USER, "userId", users, &filter, false)
            .await?;
        let retired = self.scim_retired_connections(&rows).await?;
        let grant_rows = self
            .scim_projection_rows(GRANT, "userId", users, &filter, false)
            .await?;
        let mut grants: HashMap<String, Vec<_>> = HashMap::new();
        for row in grant_rows {
            grants
                .entry(text(&row, "userId")?)
                .or_default()
                .push((text(&row, "id")?, text(&row, "grantKey")?));
        }
        let mut by_user: HashMap<String, Vec<Document>> = HashMap::new();
        for row in rows {
            by_user.entry(text(&row, "userId")?).or_default().push(row);
        }
        let mut projection = Vec::new();
        for user_id in users {
            let rows = by_user.remove(user_id).unwrap_or_default();
            let sources = source_rows(rows, &retired)?;
            let existing_grants = grants.remove(user_id).unwrap_or_default();
            let role_sources = if roles {
                self.scim_role_sources(domain, user_id, &sources).await?
            } else {
                Vec::new()
            };
            projection.push(ScimProjectionPreparedUser {
                state: ScimProjectedUserState {
                    provisioning_domain_id: domain.into(),
                    user_id: user_id.clone(),
                    active: sources.iter().any(|source| source.active),
                    sources,
                    grants: Vec::new(),
                },
                removed_grant_ids: existing_grants.iter().map(|(id, _)| id.clone()).collect(),
                existing_grants,
                role_sources,
            });
        }
        Ok(projection)
    }

    async fn scim_role_sources(
        &mut self,
        domain: &str,
        user: &str,
        sources: &[ScimIdentitySource],
    ) -> AuthResult<Vec<ScimRoleMappingInput>> {
        let active = sources
            .iter()
            .filter(|source| source.active)
            .collect::<Vec<_>>();
        let ids = active
            .iter()
            .map(|source| source.id.clone())
            .collect::<Vec<_>>();
        let memberships = self
            .scim_projection_rows(MEMBER, "scimUserId", &ids, &[], false)
            .await?;
        let group_ids = memberships
            .iter()
            .map(|row| text(row, "groupId"))
            .collect::<Result<HashSet<_>, _>>()?
            .into_iter()
            .collect::<Vec<_>>();
        let groups = self
            .scim_projection_rows(
                GROUP,
                "id",
                &group_ids,
                &[MongoPredicate::equal("provisioningDomainId", domain)],
                true,
            )
            .await?;
        let groups = groups
            .into_iter()
            .map(|row| {
                let group: ScimGroupRecord = decode_record(row)?;
                Ok((group.id.clone(), group))
            })
            .collect::<AuthResult<HashMap<_, _>>>()?;
        let mut roles = Vec::new();
        for member in memberships {
            let scim_id = text(&member, "scimUserId")?;
            if let Some(source) = active.iter().find(|source| source.id == scim_id)
                && let Some(group) = groups.get(&text(&member, "groupId")?)
                && group.connection_id == source.connection_id
            {
                roles.push(ScimRoleMappingInput {
                    connection_id: source.connection_id.clone(),
                    provisioning_domain_id: domain.into(),
                    scim_user_id: scim_id,
                    user_id: user.into(),
                    source: ScimAuthorizationSource::Group {
                        id: group.id.clone(),
                        external_id: group
                            .external_id
                            .as_ref()
                            .filter(|id| !id.is_empty())
                            .cloned(),
                        display_name: group.display_name.clone(),
                    },
                });
            }
        }
        Ok(roles)
    }

    pub(in crate::mongodb::records) async fn insert_scim_projection_grant(
        &mut self,
        data: CreateScimProjectionGrant,
    ) -> AuthResult<()> {
        let source = self
            .scim_find(
                USER,
                &[
                    MongoPredicate::equal("id", data.scim_user_id.as_str()),
                    MongoPredicate::equal("userId", data.user_id.as_str()),
                    MongoPredicate::equal("connectionId", data.connection_id.as_str()),
                    MongoPredicate::equal(
                        "provisioningDomainId",
                        data.provisioning_domain_id.as_str(),
                    ),
                ],
            )
            .await?;
        if source.is_none() {
            return Err(AuthError::internal(
                "SCIM projection grant has no matching User source",
            ));
        }
        _ = self.create(GRANT, doc! {
            "connectionId": data.connection_id, "provisioningDomainId": data.provisioning_domain_id,
            "scimUserId": data.scim_user_id, "userId": data.user_id, "sourceKind": "group",
            "sourceId": data.source_id, "sourceValue": data.source_value, "role": data.role, "grantKey": data.grant_key,
            "createdAt": bson_date(data.created_at), "updatedAt": bson_date(data.created_at),
        }).await?;
        Ok(())
    }

    pub(in crate::mongodb::records) async fn delete_scim_projection_grants(
        &mut self,
        domain: &str,
        user: &str,
        ids: &[String],
    ) -> AuthResult<()> {
        for chunk in ids.chunks(CHUNK_SIZE) {
            _ = self
                .delete_many(
                    GRANT,
                    &[
                        in_values("id", chunk),
                        MongoPredicate::equal("provisioningDomainId", domain),
                        MongoPredicate::equal("userId", user),
                    ],
                )
                .await?;
        }
        Ok(())
    }

    pub(in crate::mongodb::records) async fn reconcile_scim_identity_rows(
        &mut self,
        user: &str,
    ) -> AuthResult<ScimIdentityState> {
        let filter = [MongoPredicate::equal("userId", user)];
        let rows = self
            .find_many(
                USER,
                MongoQuery {
                    filter: &filter,
                    limit: Some(MANAGED_LIST_LIMIT),
                    ..MongoQuery::default()
                },
            )
            .await?;
        let retired = self.scim_retired_connections(&rows).await?;
        let sources = source_rows(rows, &retired)?;
        let subject = self.scim_find(SUBJECT, &filter).await?;
        let mut profile = subject
            .as_ref()
            .map(|row| optional_text(row, "profileSourceId"))
            .transpose()?
            .flatten();
        if let Some(id) = &profile
            && !sources.iter().any(|source| &source.id == id)
        {
            let changed = self
                .increment_one(
                    SUBJECT,
                    &[
                        MongoPredicate::equal("userId", user),
                        MongoPredicate::equal("profileSourceId", id.as_str()),
                    ],
                    doc! { "revision": 1 },
                    doc! { "profileSourceId": Bson::Null, "updatedAt": bson_date(Utc::now()) },
                )
                .await?;
            if changed.is_none() {
                return Err(AuthError::internal(
                    "The SCIM User identity changed concurrently; retry the request.",
                ));
            }
            profile = None;
        }
        Ok(ScimIdentityState {
            user_id: user.into(),
            active: sources.iter().any(|source| source.active),
            profile_source_id: profile.filter(|id| !id.is_empty()),
            sources,
        })
    }
}

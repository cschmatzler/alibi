use crate::mongodb::records::{compare, decode_record, optional_text, text};
use crate::mongodb::{MongoOperations, MongoOperator, MongoPredicate, MongoQuery, MongoSort};
use ::mongodb::bson::Bson;
use alibi_core::config::FindManyLimit;
use alibi_core::store::{ScimGroupMemberRecord, ScimGroupMemberships, ScimProjectionCandidate};
use alibi_core::{AuthError, AuthResult};
use serde::de::DeserializeOwned;
use std::collections::HashMap;

pub(super) const USER: &str = "scimUser";
pub(super) const GROUP: &str = "scimGroup";
pub(super) const SUBJECT: &str = "scimSubject";
pub(super) const TOMBSTONE: &str = "scimIdentityTombstone";
pub(super) const MEMBER: &str = "scimGroupMember";

impl MongoOperations<'_> {
    pub(super) async fn scim_domain_stable(
        &mut self,
        model: &str,
        connection: &str,
        domain: &str,
    ) -> AuthResult<bool> {
        let filter = [
            MongoPredicate::equal("connectionId", connection),
            compare("provisioningDomainId", MongoOperator::NotEqual, domain),
        ];
        Ok(self
            .find_one(
                model,
                MongoQuery {
                    filter: &filter,
                    select: Some(&["id"]),
                    ..MongoQuery::default()
                },
            )
            .await?
            .is_none())
    }

    pub(super) async fn scim_resource<T: DeserializeOwned>(
        &mut self,
        model: &str,
        id: &str,
        connection: &str,
    ) -> AuthResult<Option<T>> {
        self.scim_find(
            model,
            &[
                MongoPredicate::equal("id", id),
                MongoPredicate::equal("connectionId", connection),
            ],
        )
        .await?
        .map(decode_record)
        .transpose()
    }

    pub(super) async fn scim_resource_page<T: DeserializeOwned>(
        &mut self,
        model: &str,
        connection: &str,
        filters: &[(String, String)],
        offset: i64,
        count: i64,
    ) -> AuthResult<(i64, Vec<T>)> {
        let mut filter = vec![MongoPredicate::equal("connectionId", connection)];
        for (field, value) in filters {
            let operator = match (model, field.as_str()) {
                (_, "id" | "externalIdKey")
                | (USER, "userNameKey" | "connectionUserKey")
                | (GROUP, "displayNameKey") => MongoOperator::Equal,
                (USER, "emailValueIndex" | "workEmailValueIndex") => MongoOperator::Contains,
                _ => return Err(AuthError::internal("Unsupported SCIM resource predicate")),
            };
            filter.push(compare(field, operator, value.as_str()));
        }
        let total = i64::try_from(self.count(model, &filter).await?)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        if count == 0 {
            return Ok((total, Vec::new()));
        }
        let page_number = |number: i64| {
            usize::try_from(number)
                .map(|value| FindManyLimit::Integer(value).as_number())
                .map_err(|error| AuthError::internal(error.to_string()))
        };
        let rows = self
            .find_many(
                model,
                MongoQuery {
                    filter: &filter,
                    sort: Some(MongoSort {
                        field: "orderKey",
                        descending: false,
                    }),
                    offset: Some(page_number(offset)?),
                    limit: Some(page_number(count)?),
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .map(decode_record)
            .collect::<AuthResult<_>>()?;
        Ok((total, rows))
    }

    pub(super) async fn read_scim_profile_source(
        &mut self,
        user: &str,
    ) -> AuthResult<Option<String>> {
        let row = self
            .scim_find(SUBJECT, &[MongoPredicate::equal("userId", user)])
            .await?;
        Ok(row
            .as_ref()
            .map(|row| optional_text(row, "profileSourceId"))
            .transpose()?
            .flatten())
    }

    pub(super) async fn read_scim_group_members(
        &mut self,
        group: &str,
        connection: &str,
    ) -> AuthResult<ScimGroupMemberships> {
        let filter = [
            MongoPredicate::equal("groupId", group),
            MongoPredicate::equal("connectionId", connection),
        ];
        let memberships = self
            .find_many(
                MEMBER,
                MongoQuery {
                    filter: &filter,
                    select: Some(&["scimUserId"]),
                    sort: Some(MongoSort {
                        field: "createdAt",
                        descending: false,
                    }),
                    limit: Some(1001.0),
                    ..MongoQuery::default()
                },
            )
            .await?;
        let persisted_count = memberships.len();
        if persisted_count > 1000 {
            return Ok(ScimGroupMemberships {
                persisted_count,
                members: Vec::new(),
            });
        }
        let ids = memberships
            .iter()
            .map(|row| text(row, "scimUserId"))
            .collect::<Result<Vec<_>, _>>()?;
        let mut users = HashMap::new();
        for chunk in ids.chunks(500) {
            let filter = [
                MongoPredicate::equal("connectionId", connection),
                compare(
                    "id",
                    MongoOperator::In,
                    Bson::Array(chunk.iter().cloned().map(Bson::String).collect()),
                ),
            ];
            let rows = self
                .find_many(
                    USER,
                    MongoQuery {
                        filter: &filter,
                        select: Some(&["id", "displayName"]),
                        limit: Some(FindManyLimit::Integer(chunk.len()).as_number()),
                        ..MongoQuery::default()
                    },
                )
                .await?;
            for row in rows {
                _ = users.insert(text(&row, "id")?, text(&row, "displayName")?);
            }
        }
        let members = ids
            .into_iter()
            .filter_map(|id| {
                users.get(&id).map(|name| ScimGroupMemberRecord {
                    id,
                    display_name: name.clone(),
                })
            })
            .collect();
        Ok(ScimGroupMemberships {
            persisted_count,
            members,
        })
    }

    pub(in crate::mongodb::records) async fn read_scim_projection_candidates(
        &mut self,
        domain: &str,
        cursor: Option<&str>,
    ) -> AuthResult<Vec<ScimProjectionCandidate>> {
        let mut filter = vec![MongoPredicate::equal("provisioningDomainId", domain)];
        if let Some(cursor) = cursor {
            filter.push(compare("userId", MongoOperator::GreaterThan, cursor));
        }
        self.find_many(
            USER,
            MongoQuery {
                filter: &filter,
                select: Some(&["id", "userId"]),
                sort: Some(MongoSort {
                    field: "userId",
                    descending: false,
                }),
                limit: Some(51.0),
                ..MongoQuery::default()
            },
        )
        .await?
        .iter()
        .map(|row| {
            Ok(ScimProjectionCandidate {
                id: text(row, "id")?,
                user_id: text(row, "userId")?,
            })
        })
        .collect()
    }
}

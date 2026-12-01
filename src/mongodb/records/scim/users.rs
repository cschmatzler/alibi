use super::{
    MANAGED_LIST_LIMIT,
    projection::GRANT,
    resources::{GROUP, MEMBER, SUBJECT, TOMBSTONE, USER},
};
use crate::mongodb::records::{bson_date, compare, decode_record, optional_text, text};
use crate::mongodb::{MongoOperations, MongoOperator, MongoPredicate, MongoQuery};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::store::{
    CreateScimUser, ReplaceScimUser, ScimProjectionPreparedUser, ScimUserAttributes,
    ScimUserMutationContext, ScimUserRecord,
};
use alibi_core::{AuthError, AuthResult};
use chrono::{DateTime, Utc};

fn uniqueness(detail: &str) -> AuthError {
    AuthError::Api {
        status: 409,
        code: Some("uniqueness".into()),
        message: detail.into(),
    }
}

fn user_missing() -> AuthError {
    AuthError::Api {
        status: 404,
        code: None,
        message: "SCIM User not found".into(),
    }
}

fn subject_missing() -> AuthError {
    AuthError::Api {
        status: 500,
        code: None,
        message: "The SCIM User subject is missing".into(),
    }
}

fn user_filter(id: &str, connection: &str) -> [MongoPredicate; 2] {
    [
        MongoPredicate::equal("id", id),
        MongoPredicate::equal("connectionId", connection),
    ]
}

fn attributes(data: ScimUserAttributes) -> Document {
    doc! {
        "userName": data.user_name, "userNameKey": data.user_name_key, "primaryEmail": data.primary_email,
        "workEmailValueIndex": data.work_email_value_index, "emailValueIndex": data.email_value_index,
        "displayName": data.display_name, "formattedName": data.formatted_name,
        "givenName": data.given_name, "familyName": data.family_name,
        "serializedEmails": data.serialized_emails, "serializedAttributes": data.serialized_attributes,
        "externalId": data.external_id, "externalIdKey": data.external_id_key, "active": data.active,
    }
}

impl MongoOperations<'_> {
    pub(in crate::mongodb::records) async fn check_scim_user_keys(
        &mut self,
        id: Option<&str>,
        connection: &str,
        data: &ScimUserAttributes,
        user_key: Option<&str>,
    ) -> AuthResult<()> {
        let mut filter = vec![MongoPredicate::equal("connectionId", connection)];
        if let Some(id) = id {
            filter.push(compare("id", MongoOperator::NotEqual, id));
        }
        for (field, value, message) in [
            (
                "userNameKey",
                Some(data.user_name_key.as_str()),
                "SCIM User userName already exists",
            ),
            (
                "externalIdKey",
                data.external_id_key.as_deref(),
                "SCIM User externalId already exists",
            ),
            (
                "connectionUserKey",
                user_key,
                "This connection already provisions the resolved Better Auth User",
            ),
        ] {
            if let Some(value) = value {
                filter.push(MongoPredicate::equal(field, value));
                if self.scim_find(USER, &filter).await?.is_some() {
                    return Err(uniqueness(message));
                }
                _ = filter.pop();
            }
        }
        Ok(())
    }

    async fn scim_owned_user(
        &mut self,
        id: &str,
        connection: &str,
        domain: &str,
    ) -> AuthResult<Document> {
        let row = self
            .scim_find(USER, &user_filter(id, connection))
            .await?
            .ok_or_else(user_missing)?;
        if text(&row, "provisioningDomainId")? != domain {
            return Err(AuthError::Api {
                status: 409,
                code: None,
                message: "The connection provisioningDomainId changed after resources were created"
                    .into(),
            });
        }
        Ok(row)
    }

    async fn fence_scim_subject(
        &mut self,
        user: &str,
        now: DateTime<Utc>,
        create: bool,
    ) -> AuthResult<Document> {
        if let Some(row) = self.update_scim_subject(user, now, Document::new()).await? {
            return Ok(row);
        }
        if !create {
            return Err(subject_missing());
        }
        Ok(self.create(SUBJECT, doc! {
            "userId": user, "revision": 1, "createdAt": bson_date(now), "updatedAt": bson_date(now),
        }).await?)
    }

    pub(in crate::mongodb::records) async fn lock_scim_user_row(
        &mut self,
        id: &str,
        connection: &str,
        domain: &str,
        attributes: Option<&ScimUserAttributes>,
        now: DateTime<Utc>,
    ) -> AuthResult<ScimUserMutationContext> {
        let row = self.scim_owned_user(id, connection, domain).await?;
        let user_id = text(&row, "userId")?;
        let subject = self
            .fence_scim_subject(&user_id, now, attributes.is_some())
            .await?;
        if let Some(attributes) = attributes {
            self.check_scim_user_keys(Some(id), connection, attributes, None)
                .await?;
        }
        Ok(ScimUserMutationContext {
            user_id,
            manage_profile: optional_text(&subject, "profileSourceId")?.as_deref() == Some(id),
            source: decode_record(row)?,
        })
    }

    pub(in crate::mongodb::records) async fn create_scim_user_row(
        &mut self,
        data: CreateScimUser,
        roles: bool,
    ) -> AuthResult<(ScimUserRecord, Vec<ScimProjectionPreparedUser>)> {
        self.check_scim_user_keys(
            None,
            &data.connection_id,
            &data.attributes,
            Some(&data.connection_user_key),
        )
        .await?;
        let subject = self
            .fence_scim_subject(&data.user_id, data.created_at, true)
            .await?;
        if data.manage_profile
            && optional_text(&subject, "profileSourceId")?.is_some_and(|id| !id.is_empty())
        {
            return Err(uniqueness(
                "Another SCIM source already manages this User profile",
            ));
        }
        let mut row = attributes(data.attributes);
        row.extend(doc! {
            "connectionId": data.connection_id, "provisioningDomainId": &data.provisioning_domain_id,
            "userId": &data.user_id, "connectionUserKey": data.connection_user_key, "orderKey": data.order_key,
            "createdAt": bson_date(data.created_at), "updatedAt": bson_date(data.created_at),
        });
        let source: ScimUserRecord = decode_record(self.create(USER, row).await?)?;
        if data.manage_profile {
            _ = self
                .update(
                    SUBJECT,
                    &[MongoPredicate::equal("userId", data.user_id.as_str())],
                    doc! { "profileSourceId": &source.id },
                )
                .await?
                .ok_or_else(subject_missing)?;
        }
        if let Some(tombstone) = data.tombstone_id {
            self.delete(TOMBSTONE, &[MongoPredicate::equal("id", tombstone)])
                .await?;
        }
        let projection = self
            .project_scim_users(&data.provisioning_domain_id, &[data.user_id], roles)
            .await?;
        Ok((source, projection))
    }

    pub(in crate::mongodb::records) async fn replace_scim_user_row(
        &mut self,
        id: &str,
        data: ReplaceScimUser,
        roles: bool,
    ) -> AuthResult<(ScimUserRecord, Vec<ScimProjectionPreparedUser>)> {
        let current = self
            .scim_owned_user(id, &data.connection_id, &data.provisioning_domain_id)
            .await?;
        self.check_scim_user_keys(Some(id), &data.connection_id, &data.attributes, None)
            .await?;
        let mut patch = attributes(data.attributes);
        _ = patch.insert("updatedAt", bson_date(data.updated_at));
        let row = self
            .update(USER, &user_filter(id, &data.connection_id), patch)
            .await?
            .ok_or_else(user_missing)?;
        let user = text(&current, "userId")?;
        let projection = self
            .project_scim_users(&data.provisioning_domain_id, &[user], roles)
            .await?;
        Ok((decode_record(row)?, projection))
    }

    pub(in crate::mongodb::records) async fn delete_scim_user_row(
        &mut self,
        id: &str,
        connection: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<(String, Vec<ScimProjectionPreparedUser>)> {
        let source = self.scim_owned_user(id, connection, domain).await?;
        let user = text(&source, "userId")?;
        let filter = [
            MongoPredicate::equal("connectionId", connection),
            MongoPredicate::equal("scimUserId", id),
        ];
        let memberships = self
            .find_many(
                MEMBER,
                MongoQuery {
                    filter: &filter,
                    limit: Some(MANAGED_LIST_LIMIT),
                    ..MongoQuery::default()
                },
            )
            .await?;
        let mut groups = memberships
            .iter()
            .map(|member| text(member, "groupId"))
            .collect::<Result<Vec<_>, _>>()?;
        groups.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
        groups.dedup();
        let now = Utc::now();
        for group in groups {
            let group_filter = [
                MongoPredicate::equal("id", group),
                MongoPredicate::equal("connectionId", connection),
                MongoPredicate::equal("provisioningDomainId", domain),
            ];
            let changed = self
                .increment_one(
                    GROUP,
                    &group_filter,
                    doc! { "revision": 1 },
                    doc! { "updatedAt": bson_date(now) },
                )
                .await?;
            if changed.is_none() {
                return Err(AuthError::Api {
                    status: 409,
                    code: None,
                    message: "The SCIM Group membership changed concurrently".into(),
                });
            }
        }
        let subject = self.fence_scim_subject(&user, now, false).await?;
        let manage = optional_text(&subject, "profileSourceId")?.as_deref() == Some(id);
        if let (Some(external_id), Some(key)) = (
            optional_text(&source, "externalId")?,
            optional_text(&source, "externalIdKey")?,
        ) && !external_id.is_empty()
            && !key.is_empty()
        {
            let filter = [MongoPredicate::equal("externalIdKey", key.as_str())];
            let patch = doc! { "userId": &user, "profile": if manage { "manage" } else { "preserve" }, "deletedAt": bson_date(now) };
            if self
                .update(TOMBSTONE, &filter, patch.clone())
                .await?
                .is_none()
            {
                let mut row = patch;
                row.extend(doc! { "connectionId": connection, "provisioningDomainId": domain, "externalId": external_id, "externalIdKey": key });
                _ = self.create(TOMBSTONE, row).await?;
            }
        }
        _ = self.delete_many(MEMBER, &filter).await?;
        _ = self
            .delete_many(GRANT, &[MongoPredicate::equal("scimUserId", id)])
            .await?;
        self.delete(USER, &user_filter(id, connection)).await?;
        if manage {
            _ = self
                .update(
                    SUBJECT,
                    &[MongoPredicate::equal("userId", user.as_str())],
                    doc! { "profileSourceId": Bson::Null },
                )
                .await?
                .ok_or_else(subject_missing)?;
        }
        let projection = self
            .project_scim_users(domain, std::slice::from_ref(&user), roles)
            .await?;
        Ok((user, projection))
    }
}

use super::{
    MssqlStore, filter, first,
    groups::{changed_domain, lock_group, touch_group_after_user_removal},
    projection::{missing_subject, project_users, update_subject},
    resources::{GRANT, MEMBER, SUBJECT, TOMBSTONE, USER, text, user},
    values::{Bindings, id, optional_text},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, Row};
use alibi_core::{
    AuthError, AuthResult,
    store::{
        CreateScimUser, ReplaceScimUser, ScimProjectionPreparedUser, ScimUserAttributes,
        ScimUserMutationContext, ScimUserRecord,
    },
};
use chrono::{DateTime, Utc};
use std::collections::BTreeSet;

pub(in crate::mssql::store) type UserWrite = (ScimUserRecord, Vec<ScimProjectionPreparedUser>);

fn not_found() -> AuthError {
    AuthError::Api {
        status: 404,
        code: None,
        message: "SCIM User not found".into(),
    }
}

fn uniqueness(message: &str) -> AuthError {
    AuthError::Api {
        status: 409,
        code: Some("uniqueness".into()),
        message: message.into(),
    }
}

fn membership_changed() -> AuthError {
    AuthError::Api {
        status: 409,
        code: None,
        message: "The SCIM Group membership changed concurrently".into(),
    }
}

fn scope<'a>(id: &'a &str, connection: &'a &str) -> [(&'static str, Compare<'a>); 2] {
    [
        ("id", Compare::Equal(id)),
        ("connectionId", Compare::Equal(connection)),
    ]
}

async fn owned_source(
    tx: &mut MssqlConnection,
    id: &str,
    owner: &str,
    domain: &str,
    locked: bool,
) -> AuthResult<Row> {
    let scope = scope(&id, &owner);
    let source = if locked {
        USER.first_for_update(tx, filter(&scope)).await?
    } else {
        first(USER, tx, &scope).await?
    }
    .ok_or_else(not_found)?;
    if text(&source, "provisioningDomainId")? != domain {
        return Err(changed_domain());
    }
    Ok(source)
}

pub(in crate::mssql::store) async fn check_user_keys(
    tx: &mut MssqlConnection,
    owner: &str,
    exclude: Option<&str>,
    attributes: &ScimUserAttributes,
    user_key: Option<&str>,
) -> AuthResult<()> {
    let mut scope = vec![("connectionId", Compare::Equal(&owner))];
    if let Some(exclude) = &exclude {
        scope.push(("id", Compare::NotEqual(exclude)));
    }
    for (field, key, message) in [
        (
            "userNameKey",
            Some(attributes.user_name_key.as_str()),
            "SCIM User userName already exists",
        ),
        (
            "externalIdKey",
            attributes.external_id_key.as_deref(),
            "SCIM User externalId already exists",
        ),
        (
            "connectionUserKey",
            user_key,
            "This connection already provisions the resolved Better Auth User",
        ),
    ] {
        if let Some(key) = key {
            let mut query = scope.clone();
            query.push((field, Compare::Equal(&key)));
            if first(USER, tx, &query).await?.is_some() {
                return Err(uniqueness(message));
            }
        }
    }
    Ok(())
}

fn bind_attributes(data: ScimUserAttributes) -> Bindings {
    let mut row = Bindings::default();
    for (field, value) in [
        ("userName", Some(data.user_name)),
        ("userNameKey", Some(data.user_name_key)),
        ("primaryEmail", Some(data.primary_email)),
        ("workEmailValueIndex", Some(data.work_email_value_index)),
        ("emailValueIndex", Some(data.email_value_index)),
        ("displayName", Some(data.display_name)),
        ("formattedName", Some(data.formatted_name)),
        ("givenName", data.given_name),
        ("familyName", data.family_name),
        ("serializedEmails", Some(data.serialized_emails)),
        ("serializedAttributes", data.serialized_attributes),
        ("externalId", data.external_id),
        ("externalIdKey", data.external_id_key),
    ] {
        row.text(field, value);
    }
    row.boolean("active", data.active);
    row
}

async fn same_locked_source(
    tx: &mut MssqlConnection,
    source_id: &str,
    owner: &str,
    domain: &str,
    user_id: &str,
) -> AuthResult<Row> {
    let source = owned_source(tx, source_id, owner, domain, true).await?;
    if id(&source, "userId")? != user_id {
        return Err(AuthError::Api {
            status: 409,
            code: None,
            message: "The SCIM User identity changed concurrently".into(),
        });
    }
    Ok(source)
}

async fn memberships(
    tx: &mut MssqlConnection,
    source: &str,
    owner: &str,
) -> AuthResult<BTreeSet<String>> {
    let scope = [
        ("connectionId", Compare::Equal(&owner)),
        ("scimUserId", Compare::Equal(&source)),
    ];
    MEMBER
        .find_many(tx, &["groupId"], filter(&scope), None, None, None)
        .await?
        .iter()
        .map(|row| id(row, "groupId"))
        .collect()
}

impl MssqlStore {
    async fn acquire_scim_subject(
        &self,
        tx: &mut MssqlConnection,
        user: &str,
        at: DateTime<Utc>,
        create: bool,
    ) -> AuthResult<Row> {
        let scope = [("userId", Compare::Equal(&user))];
        if SUBJECT
            .first_for_update(tx, filter(&scope))
            .await?
            .is_some()
        {
            return update_subject(tx, user, at, None)
                .await?
                .ok_or_else(missing_subject);
        }
        if !create {
            return Err(missing_subject());
        }
        let mut row = Bindings::default();
        self.bind_id(&mut row, SUBJECT.table, None)?;
        row.text("userId", Some(user.into()));
        row.integer("revision", 1);
        row.date("createdAt", at);
        row.date("updatedAt", at);
        SUBJECT.insert(tx, &row.parameters()).await
    }

    pub(in crate::mssql::store) async fn lock_scim_user_on(
        &self,
        tx: &mut MssqlConnection,
        source_id: &str,
        owner: &str,
        domain: &str,
        attributes: Option<&ScimUserAttributes>,
        at: DateTime<Utc>,
    ) -> AuthResult<ScimUserMutationContext> {
        let before = owned_source(tx, source_id, owner, domain, false).await?;
        let user_id = id(&before, "userId")?;
        let subject = self
            .acquire_scim_subject(tx, &user_id, at, attributes.is_some())
            .await?;
        let source = same_locked_source(tx, source_id, owner, domain, &user_id).await?;
        if let Some(attributes) = attributes {
            check_user_keys(tx, owner, Some(source_id), attributes, None).await?;
        }
        Ok(ScimUserMutationContext {
            manage_profile: optional_text(&subject, "profileSourceId")?.as_deref()
                == Some(source_id),
            user_id,
            source: user(source)?,
        })
    }

    pub(in crate::mssql::store) async fn create_scim_user_on(
        &self,
        tx: &mut MssqlConnection,
        data: CreateScimUser,
        roles: bool,
    ) -> AuthResult<UserWrite> {
        check_user_keys(
            tx,
            &data.connection_id,
            None,
            &data.attributes,
            Some(&data.connection_user_key),
        )
        .await?;
        let subject = self
            .acquire_scim_subject(tx, &data.user_id, data.created_at, true)
            .await?;
        if data.manage_profile
            && optional_text(&subject, "profileSourceId")?.is_some_and(|id| !id.is_empty())
        {
            return Err(uniqueness(
                "Another SCIM source already manages this User profile",
            ));
        }
        let mut row = bind_attributes(data.attributes);
        self.bind_id(&mut row, USER.table, None)?;
        row.text("connectionId", Some(data.connection_id));
        row.text(
            "provisioningDomainId",
            Some(data.provisioning_domain_id.clone()),
        );
        row.text("userId", Some(data.user_id.clone()));
        row.text("connectionUserKey", Some(data.connection_user_key));
        row.text("orderKey", Some(data.order_key));
        row.date("createdAt", data.created_at);
        row.date("updatedAt", data.created_at);
        let source = user(USER.insert(tx, &row.parameters()).await?)?;
        if data.manage_profile {
            _ = update_subject(tx, &data.user_id, data.created_at, Some(Some(&source.id)))
                .await?
                .ok_or_else(missing_subject)?;
        }
        if let Some(tombstone) = data.tombstone_id {
            let scope = [("id", Compare::Equal(&tombstone))];
            _ = TOMBSTONE.delete_many(tx, filter(&scope)).await?;
        }
        let projections =
            project_users(tx, &data.provisioning_domain_id, &[data.user_id], roles).await?;
        Ok((source, projections))
    }

    async fn record_scim_tombstone(
        &self,
        tx: &mut MssqlConnection,
        source: &Row,
        manage: bool,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        let (Some(external), Some(key)) = (
            optional_text(source, "externalId")?,
            optional_text(source, "externalIdKey")?,
        ) else {
            return Ok(());
        };
        if external.is_empty() || key.is_empty() {
            return Ok(());
        }
        let scope = [("externalIdKey", Compare::Equal(&key))];
        let existing = TOMBSTONE.first_for_update(tx, filter(&scope)).await?;
        let mut row = Bindings::default();
        row.text("userId", Some(id(source, "userId")?));
        row.text(
            "profile",
            Some(if manage { "manage" } else { "preserve" }.into()),
        );
        row.date("deletedAt", at);
        if existing.is_some() {
            _ = TOMBSTONE
                .update(tx, filter(&scope), &row.parameters())
                .await?;
        } else {
            self.bind_id(&mut row, TOMBSTONE.table, None)?;
            row.text("connectionId", Some(text(source, "connectionId")?));
            row.text(
                "provisioningDomainId",
                Some(text(source, "provisioningDomainId")?),
            );
            row.text("externalId", Some(external));
            row.text("externalIdKey", Some(key));
            _ = TOMBSTONE.insert(tx, &row.parameters()).await?;
        }
        Ok(())
    }

    pub(in crate::mssql::store) async fn delete_scim_user_on(
        &self,
        tx: &mut MssqlConnection,
        source_id: &str,
        owner: &str,
        domain: &str,
        roles: bool,
    ) -> AuthResult<(String, Vec<ScimProjectionPreparedUser>)> {
        let before = owned_source(tx, source_id, owner, domain, false).await?;
        let user_id = id(&before, "userId")?;
        let membership_snapshot = memberships(tx, source_id, owner).await?;
        let mut group_ids: Vec<_> = membership_snapshot.iter().collect();
        group_ids.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
        let mut groups = Vec::new();
        for group_id in group_ids {
            groups.push(lock_group(tx, group_id, owner, domain).await.map_err(
                |error| match error {
                    AuthError::Api { status: 404, .. } => membership_changed(),
                    other => other,
                },
            )?);
        }
        let now = Utc::now();
        let subject = self.acquire_scim_subject(tx, &user_id, now, false).await?;
        let source = same_locked_source(tx, source_id, owner, domain, &user_id).await?;
        if memberships(tx, source_id, owner).await? != membership_snapshot {
            return Err(membership_changed());
        }
        let manage = optional_text(&subject, "profileSourceId")?.as_deref() == Some(source_id);
        self.record_scim_tombstone(tx, &source, manage, now).await?;
        let links = [
            ("connectionId", Compare::Equal(&owner)),
            ("scimUserId", Compare::Equal(&source_id)),
        ];
        _ = MEMBER.delete_many(tx, filter(&links)).await?;
        for group in groups {
            touch_group_after_user_removal(tx, &group, now).await?;
        }
        let grants = [("scimUserId", Compare::Equal(&source_id))];
        _ = GRANT.delete_many(tx, filter(&grants)).await?;
        _ = USER
            .delete_many(tx, filter(&scope(&source_id, &owner)))
            .await?;
        if manage {
            _ = update_subject(tx, &user_id, now, Some(None))
                .await?
                .ok_or_else(missing_subject)?;
        }
        let projection = project_users(tx, domain, std::slice::from_ref(&user_id), roles).await?;
        Ok((user_id, projection))
    }
}

pub(in crate::mssql::store) async fn replace_user(
    tx: &mut MssqlConnection,
    source_id: &str,
    data: ReplaceScimUser,
    roles: bool,
) -> AuthResult<UserWrite> {
    let current = owned_source(
        tx,
        source_id,
        &data.connection_id,
        &data.provisioning_domain_id,
        false,
    )
    .await?;
    let user_id = id(&current, "userId")?;
    let subject = [("userId", Compare::Equal(&user_id))];
    _ = SUBJECT
        .first_for_update(tx, filter(&subject))
        .await?
        .ok_or_else(missing_subject)?;
    _ = same_locked_source(
        tx,
        source_id,
        &data.connection_id,
        &data.provisioning_domain_id,
        &user_id,
    )
    .await?;
    check_user_keys(
        tx,
        &data.connection_id,
        Some(source_id),
        &data.attributes,
        None,
    )
    .await?;
    let mut patch = bind_attributes(data.attributes);
    patch.date("updatedAt", data.updated_at);
    let owner = data.connection_id.as_str();
    let after = USER
        .update(tx, filter(&scope(&source_id, &owner)), &patch.parameters())
        .await?
        .map(user)
        .transpose()?
        .ok_or_else(not_found)?;
    let projection = project_users(tx, &data.provisioning_domain_id, &[user_id], roles).await?;
    Ok((after, projection))
}

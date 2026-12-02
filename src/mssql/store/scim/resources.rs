use super::{
    filter, first, relation,
    values::{id, optional_boolean, optional_text, required, timestamp},
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlOrder, MssqlRelation, Row, ToSql,
};
use alibi_core::{
    AuthError, AuthResult, DatabaseError,
    store::scim::{
        ScimGroupMemberRecord, ScimGroupMemberships, ScimGroupRecord, ScimIdentityTombstone,
        ScimProjectionCandidate, ScimUserRecord,
    },
};
use std::collections::BTreeMap;

pub(in crate::mssql::store) const USER: MssqlRelation<'_> = relation("scimUser");
pub(in crate::mssql::store) const GROUP: MssqlRelation<'_> = relation("scimGroup");
pub(super) const MEMBER: MssqlRelation<'_> = relation("scimGroupMember");
pub(super) const SUBJECT: MssqlRelation<'_> = relation("scimSubject");
pub(super) const TOMBSTONE: MssqlRelation<'_> = relation("scimIdentityTombstone");
pub(super) const GRANT: MssqlRelation<'_> = relation("scimProjectionGrant");

pub(super) fn text(row: &Row, column: &str) -> AuthResult<String> {
    Ok(required::<&str>(row, column)?.to_owned())
}

pub(in crate::mssql::store) fn user(row: Row) -> AuthResult<ScimUserRecord> {
    Ok(ScimUserRecord {
        id: id(&row, "id")?,
        connection_id: text(&row, "connectionId")?,
        provisioning_domain_id: text(&row, "provisioningDomainId")?,
        user_name: text(&row, "userName")?,
        primary_email: text(&row, "primaryEmail")?,
        display_name: text(&row, "displayName")?,
        active: optional_boolean(&row, "active")?
            .ok_or_else(|| DatabaseError::Query("SCIM user omitted active".into()))?,
        external_id: optional_text(&row, "externalId")?,
        formatted_name: text(&row, "formattedName")?,
        given_name: optional_text(&row, "givenName")?,
        family_name: optional_text(&row, "familyName")?,
        serialized_emails: text(&row, "serializedEmails")?,
        serialized_attributes: optional_text(&row, "serializedAttributes")?,
        created_at: timestamp(&row, "createdAt")?,
        updated_at: timestamp(&row, "updatedAt")?,
    })
}

pub(in crate::mssql::store) fn group(row: Row) -> AuthResult<ScimGroupRecord> {
    Ok(ScimGroupRecord {
        id: id(&row, "id")?,
        connection_id: text(&row, "connectionId")?,
        provisioning_domain_id: text(&row, "provisioningDomainId")?,
        display_name: text(&row, "displayName")?,
        external_id: optional_text(&row, "externalId")?,
        created_at: timestamp(&row, "createdAt")?,
        updated_at: timestamp(&row, "updatedAt")?,
    })
}

pub(super) async fn domain_stable(
    connection: &mut MssqlConnection,
    model: MssqlRelation<'_>,
    owner: &str,
    domain: &str,
) -> AuthResult<bool> {
    let scope = [
        ("connectionId", Compare::Equal(&owner)),
        ("provisioningDomainId", Compare::NotEqual(&domain)),
    ];
    Ok(first(model, connection, &scope).await?.is_none())
}

pub(super) async fn get<T>(
    connection: &mut MssqlConnection,
    model: MssqlRelation<'_>,
    id: &str,
    owner: &str,
    decode: fn(Row) -> AuthResult<T>,
) -> AuthResult<Option<T>> {
    let scope = [
        ("id", Compare::Equal(&id)),
        ("connectionId", Compare::Equal(&owner)),
    ];
    first(model, connection, &scope)
        .await?
        .map(decode)
        .transpose()
}

pub(super) async fn page<T>(
    connection: &mut MssqlConnection,
    model: MssqlRelation<'_>,
    owner: &str,
    filters: &[(String, String)],
    (offset, count): (i64, i64),
    decode: fn(Row) -> AuthResult<T>,
) -> AuthResult<(i64, Vec<T>)> {
    if offset < 0 || count < 0 {
        return Err(AuthError::internal("SCIM pagination must be non-negative"));
    }
    let predicates = filters
        .iter()
        .map(|(field, value)| match (model.table, field.as_str()) {
            (_, "id" | "externalIdKey")
            | ("scimUser", "userNameKey" | "connectionUserKey")
            | ("scimGroup", "displayNameKey") => Ok((field.as_str(), value.clone(), false)),
            ("scimUser", "emailValueIndex" | "workEmailValueIndex") => {
                Ok((field.as_str(), format!("%{value}%"), true))
            }
            _ => Err(AuthError::internal("Unsupported SCIM resource predicate")),
        })
        .collect::<AuthResult<Vec<_>>>()?;
    let scope: Vec<_> = std::iter::once(("connectionId", Compare::Equal(&owner)))
        .chain(predicates.iter().map(|(field, value, like)| {
            (
                *field,
                if *like {
                    Compare::Like(value)
                } else {
                    Compare::Equal(value)
                },
            )
        }))
        .collect();
    let total = i64::try_from(model.count(connection, filter(&scope)).await?)
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let records = if count == 0 {
        Vec::new()
    } else {
        model
            .find_many(
                connection,
                &[],
                filter(&scope),
                Some(MssqlOrder {
                    column: "orderKey",
                    descending: false,
                }),
                Some(count),
                Some(offset),
            )
            .await?
            .into_iter()
            .map(decode)
            .collect::<AuthResult<_>>()?
    };
    Ok((total, records))
}

pub(super) async fn group_members(
    connection: &mut MssqlConnection,
    group: &str,
    owner: &str,
) -> AuthResult<ScimGroupMemberships> {
    let scope = [
        ("groupId", Compare::Equal(&group)),
        ("connectionId", Compare::Equal(&owner)),
    ];
    let rows = MEMBER
        .find_many(
            connection,
            &["scimUserId"],
            filter(&scope),
            Some(MssqlOrder {
                column: "createdAt",
                descending: false,
            }),
            Some(1001),
            None,
        )
        .await?;
    let persisted_count = rows.len();
    if persisted_count > 1000 {
        return Ok(ScimGroupMemberships {
            persisted_count,
            members: Vec::new(),
        });
    }
    let ids = rows
        .iter()
        .map(|row| id(row, "scimUserId"))
        .collect::<AuthResult<Vec<_>>>()?;
    let bindings: Vec<&dyn ToSql> = ids.iter().map(|id| id as &dyn ToSql).collect();
    let scope = [
        ("id", Compare::In(&bindings)),
        ("connectionId", Compare::Equal(&owner)),
    ];
    let users = USER
        .find_many(
            connection,
            &["id", "displayName"],
            filter(&scope),
            None,
            None,
            None,
        )
        .await?
        .into_iter()
        .map(|row| Ok((id(&row, "id")?, text(&row, "displayName")?)))
        .collect::<AuthResult<BTreeMap<_, _>>>()?;
    let members = ids
        .into_iter()
        .filter_map(|id| {
            let display_name = users.get(&id)?.clone();
            Some(ScimGroupMemberRecord { id, display_name })
        })
        .collect();
    Ok(ScimGroupMemberships {
        persisted_count,
        members,
    })
}

pub(super) async fn tombstone(
    connection: &mut MssqlConnection,
    owner: &str,
    key: &str,
) -> AuthResult<Option<ScimIdentityTombstone>> {
    let scope = [
        ("connectionId", Compare::Equal(&owner)),
        ("externalIdKey", Compare::Equal(&key)),
    ];
    first(TOMBSTONE, connection, &scope)
        .await?
        .map(|row| {
            Ok(ScimIdentityTombstone {
                id: id(&row, "id")?,
                user_id: id(&row, "userId")?,
                provisioning_domain_id: text(&row, "provisioningDomainId")?,
                profile: text(&row, "profile")?,
            })
        })
        .transpose()
}

pub(super) async fn profile_source(
    connection: &mut MssqlConnection,
    user: &str,
) -> AuthResult<Option<String>> {
    if !SUBJECT.table_exists(connection).await? {
        return Ok(None);
    }
    let scope = [("userId", Compare::Equal(&user))];
    first(SUBJECT, connection, &scope)
        .await?
        .as_ref()
        .map(|row| optional_text(row, "profileSourceId"))
        .transpose()
        .map(Option::flatten)
}

pub(in crate::mssql::store) async fn candidates(
    connection: &mut MssqlConnection,
    domain: &str,
    cursor: Option<&str>,
) -> AuthResult<Vec<ScimProjectionCandidate>> {
    let mut scope = vec![("provisioningDomainId", Compare::Equal(&domain))];
    if let Some(cursor) = &cursor {
        scope.push(("userId", Compare::Greater(cursor)));
    }
    USER.find_many(
        connection,
        &["id", "userId"],
        filter(&scope),
        Some(MssqlOrder {
            column: "userId",
            descending: false,
        }),
        Some(51),
        None,
    )
    .await?
    .iter()
    .map(|row| {
        Ok(ScimProjectionCandidate {
            id: id(row, "id")?,
            user_id: id(row, "userId")?,
        })
    })
    .collect()
}

pub(in crate::mssql::store) async fn detach_user_grants(
    connection: &mut MssqlConnection,
    user: &str,
) -> AuthResult<()> {
    if GRANT.table_exists(connection).await? {
        let scope = [("userId", Compare::Equal(&user))];
        _ = GRANT.delete_many(connection, filter(&scope)).await?;
    }
    Ok(())
}

use super::{
    MssqlStore, bindings, filter, first,
    resources::{GRANT, GROUP, MEMBER, SUBJECT, USER, group, text},
    values::{Bindings, id, iso, optional_boolean, optional_text},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlRelation, Row, ToSql};
use alibi_core::{
    AuthError, AuthResult, DatabaseError,
    store::scim::{
        CreateScimProjectionGrant, ScimAuthorizationSource, ScimIdentitySource, ScimIdentityState,
        ScimProjectedUserState, ScimProjectionPreparedUser, ScimRoleMappingInput,
        sort_scim_sources,
    },
};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};

pub(super) const CHUNK_SIZE: usize = 500;

pub(super) async fn matching_rows(
    connection: &mut MssqlConnection,
    model: MssqlRelation<'_>,
    field: &str,
    ids: &[String],
    scope: &[(&str, Compare<'_>)],
    fields: &[&str],
) -> AuthResult<Vec<Row>> {
    let mut rows = Vec::new();
    for chunk in ids.chunks(CHUNK_SIZE) {
        let bindings: Vec<&dyn ToSql> = chunk.iter().map(|id| id as &dyn ToSql).collect();
        let mut query = scope.to_vec();
        query.push((field, Compare::In(&bindings)));
        rows.extend(
            model
                .find_many(connection, fields, filter(&query), None, None, None)
                .await?,
        );
    }
    Ok(rows)
}

pub(super) fn missing_subject() -> AuthError {
    AuthError::Api {
        status: 500,
        code: None,
        message: "The SCIM User subject is missing".into(),
    }
}

pub(super) async fn update_subject(
    connection: &mut MssqlConnection,
    user: &str,
    now: DateTime<Utc>,
    profile: Option<Option<&str>>,
) -> AuthResult<Option<Row>> {
    let scope = [("userId", Compare::Equal(&user))];
    let mut patch = Bindings::default();
    patch.date("updatedAt", now);
    if let Some(profile) = profile {
        patch.text("profileSourceId", profile.map(str::to_owned));
    }
    SUBJECT
        .increment_one(
            connection,
            filter(&scope),
            &patch.parameters(),
            &[("revision", &1_i32)],
        )
        .await
}

pub(super) async fn lock_projection_users(
    connection: &mut MssqlConnection,
    domain: &str,
    sources: &[String],
) -> AuthResult<()> {
    let mut users = projection_user_ids(connection, domain, sources).await?;
    users.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
    let now = Utc::now();
    for user in users {
        if update_subject(connection, &user, now, None)
            .await?
            .is_none()
        {
            return Err(AuthError::internal(
                "A SCIM User selected for projection has no subject aggregate.",
            ));
        }
    }
    Ok(())
}

async fn projection_user_ids(
    connection: &mut MssqlConnection,
    domain: &str,
    sources: &[String],
) -> AuthResult<Vec<String>> {
    let scope = [("provisioningDomainId", Compare::Equal(&domain))];
    let rows = matching_rows(connection, USER, "id", sources, &scope, &["id", "userId"]).await?;
    let users = rows
        .iter()
        .map(|row| Ok((id(row, "id")?, id(row, "userId")?)))
        .collect::<AuthResult<HashMap<_, _>>>()?;
    let mut seen = HashSet::new();
    Ok(sources
        .iter()
        .filter_map(|source| users.get(source))
        .filter(|user| seen.insert((*user).clone()))
        .cloned()
        .collect())
}

pub(in crate::mssql::store) async fn prepare_projection(
    connection: &mut MssqlConnection,
    domain: &str,
    sources: &[String],
    roles: bool,
    already_locked: bool,
) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
    if !already_locked {
        lock_projection_users(connection, domain, sources).await?;
    }
    let users = projection_user_ids(connection, domain, sources).await?;
    project_users(connection, domain, &users, roles).await
}

const SOURCE_FIELDS: &[&str] = &[
    "id",
    "userId",
    "connectionId",
    "provisioningDomainId",
    "active",
];

async fn retired_connections(
    connection: &mut MssqlConnection,
    source_rows: &[Row],
) -> AuthResult<HashSet<String>> {
    let names = source_rows
        .iter()
        .map(|row| text(row, "connectionId"))
        .collect::<AuthResult<HashSet<_>>>()?;
    let names: Vec<_> = names.into_iter().collect();
    let scope = [("decommissionStatus", Compare::NotEqual(&"active"))];
    matching_rows(
        connection,
        bindings::MODEL,
        "connectionId",
        &names,
        &scope,
        &["connectionId"],
    )
    .await?
    .iter()
    .map(|row| text(row, "connectionId"))
    .collect()
}

fn read_source(row: &Row) -> AuthResult<ScimIdentitySource> {
    Ok(ScimIdentitySource {
        id: id(row, "id")?,
        connection_id: text(row, "connectionId")?,
        provisioning_domain_id: text(row, "provisioningDomainId")?,
        active: optional_boolean(row, "active")?
            .ok_or_else(|| DatabaseError::Query("SCIM user omitted active".into()))?,
    })
}

pub(super) async fn project_users(
    connection: &mut MssqlConnection,
    domain: &str,
    users: &[String],
    roles: bool,
) -> AuthResult<Vec<ScimProjectionPreparedUser>> {
    let scope = [("provisioningDomainId", Compare::Equal(&domain))];
    let rows = matching_rows(connection, USER, "userId", users, &scope, SOURCE_FIELDS).await?;
    let retired = retired_connections(connection, &rows).await?;
    let mut sources_by_user: HashMap<String, Vec<ScimIdentitySource>> = HashMap::new();
    for row in &rows {
        let source = read_source(row)?;
        if !retired.contains(&source.connection_id) {
            sources_by_user
                .entry(id(row, "userId")?)
                .or_default()
                .push(source);
        }
    }
    let mut grants: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for row in matching_rows(
        connection,
        GRANT,
        "userId",
        users,
        &scope,
        &["id", "userId", "grantKey"],
    )
    .await?
    {
        grants
            .entry(id(&row, "userId")?)
            .or_default()
            .push((id(&row, "id")?, text(&row, "grantKey")?));
    }
    let mut mapped_roles = if roles {
        role_sources(connection, domain, users, &sources_by_user).await?
    } else {
        HashMap::new()
    };
    users
        .iter()
        .map(|user| {
            let mut sources = sources_by_user.remove(user).unwrap_or_default();
            sort_scim_sources(&mut sources)?;
            let existing_grants = grants.remove(user).unwrap_or_default();
            Ok(ScimProjectionPreparedUser {
                state: ScimProjectedUserState {
                    provisioning_domain_id: domain.into(),
                    user_id: user.clone(),
                    active: sources.iter().any(|source| source.active),
                    sources,
                    grants: Vec::new(),
                },
                removed_grant_ids: existing_grants.iter().map(|(id, _)| id.clone()).collect(),
                existing_grants,
                role_sources: mapped_roles.remove(user).unwrap_or_default(),
            })
        })
        .collect()
}

async fn role_sources(
    connection: &mut MssqlConnection,
    domain: &str,
    users: &[String],
    sources: &HashMap<String, Vec<ScimIdentitySource>>,
) -> AuthResult<HashMap<String, Vec<ScimRoleMappingInput>>> {
    let active: Vec<_> = users
        .iter()
        .filter_map(|user| Some((user, sources.get(user)?)))
        .flat_map(|(user, sources)| {
            sources
                .iter()
                .filter(|source| source.active)
                .map(move |source| (source.id.as_str(), (user, source)))
        })
        .collect();
    let ids = active
        .iter()
        .map(|(id, _)| (*id).to_owned())
        .collect::<Vec<_>>();
    let active: HashMap<_, _> = active.into_iter().collect();
    let memberships = matching_rows(
        connection,
        MEMBER,
        "scimUserId",
        &ids,
        &[],
        &["scimUserId", "groupId", "connectionId"],
    )
    .await?;
    let group_ids = memberships
        .iter()
        .map(|row| id(row, "groupId"))
        .collect::<AuthResult<HashSet<_>>>()?;
    let group_ids: Vec<_> = group_ids.into_iter().collect();
    let scope = [("provisioningDomainId", Compare::Equal(&domain))];
    let groups = matching_rows(connection, GROUP, "id", &group_ids, &scope, &[])
        .await?
        .into_iter()
        .map(|row| group(row).map(|row| (row.id.clone(), row)))
        .collect::<AuthResult<HashMap<_, _>>>()?;
    let mut by_user: HashMap<String, Vec<_>> = HashMap::new();
    for row in memberships {
        let scim_id = id(&row, "scimUserId")?;
        let group_id = id(&row, "groupId")?;
        if let (Some((user, source)), Some(group)) =
            (active.get(scim_id.as_str()), groups.get(&group_id))
            && group.connection_id == source.connection_id
            && text(&row, "connectionId")? == source.connection_id
        {
            by_user
                .entry((*user).clone())
                .or_default()
                .push(ScimRoleMappingInput {
                    connection_id: source.connection_id.clone(),
                    provisioning_domain_id: domain.into(),
                    scim_user_id: scim_id,
                    user_id: (*user).clone(),
                    source: ScimAuthorizationSource::Group {
                        id: group_id,
                        external_id: group.external_id.clone().filter(|value| !value.is_empty()),
                        display_name: group.display_name.clone(),
                    },
                });
        }
    }
    Ok(by_user)
}

pub(in crate::mssql::store) async fn reconcile_identity(
    connection: &mut MssqlConnection,
    user: &str,
) -> AuthResult<ScimIdentityState> {
    let scope = [("userId", Compare::Equal(&user))];
    let subject = SUBJECT.first_for_update(connection, filter(&scope)).await?;
    let rows = USER
        .find_many(connection, SOURCE_FIELDS, filter(&scope), None, None, None)
        .await?;
    let retired = retired_connections(connection, &rows).await?;
    let mut sources = rows
        .iter()
        .map(read_source)
        .collect::<AuthResult<Vec<_>>>()?;
    sources.retain(|source| !retired.contains(&source.connection_id));
    sort_scim_sources(&mut sources)?;
    let mut profile = subject
        .as_ref()
        .map(|row| optional_text(row, "profileSourceId"))
        .transpose()?
        .flatten();
    if let Some(id) = &profile
        && !sources.iter().any(|source| &source.id == id)
    {
        let scope = [
            ("userId", Compare::Equal(&user)),
            ("profileSourceId", Compare::Equal(id)),
        ];
        let now = iso(Utc::now());
        let null = Option::<String>::None;
        if SUBJECT
            .increment_one(
                connection,
                filter(&scope),
                &[("profileSourceId", &null), ("updatedAt", &now)],
                &[("revision", &1_i32)],
            )
            .await?
            .is_none()
        {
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

impl MssqlStore {
    pub(in crate::mssql::store) async fn insert_scim_grant(
        &self,
        connection: &mut MssqlConnection,
        data: CreateScimProjectionGrant,
    ) -> AuthResult<()> {
        let scope = [
            ("id", Compare::Equal(&data.scim_user_id)),
            ("userId", Compare::Equal(&data.user_id)),
            ("connectionId", Compare::Equal(&data.connection_id)),
            (
                "provisioningDomainId",
                Compare::Equal(&data.provisioning_domain_id),
            ),
        ];
        if first(USER, connection, &scope).await?.is_none() {
            return Err(AuthError::internal(
                "SCIM projection grant has no matching User source",
            ));
        }
        let mut row = Bindings::default();
        self.bind_id(&mut row, GRANT.table, None)?;
        for (field, value) in [
            ("connectionId", data.connection_id),
            ("provisioningDomainId", data.provisioning_domain_id),
            ("scimUserId", data.scim_user_id),
            ("userId", data.user_id),
            ("sourceKind", "group".into()),
            ("sourceId", data.source_id),
            ("sourceValue", data.source_value),
            ("role", data.role),
            ("grantKey", data.grant_key),
        ] {
            row.text(field, Some(value));
        }
        row.date("createdAt", data.created_at);
        row.date("updatedAt", data.created_at);
        _ = GRANT.insert(connection, &row.parameters()).await?;
        Ok(())
    }
}

pub(in crate::mssql::store) async fn remove_grants(
    connection: &mut MssqlConnection,
    domain: &str,
    user: &str,
    ids: &[String],
) -> AuthResult<()> {
    for chunk in ids.chunks(CHUNK_SIZE) {
        let bindings: Vec<&dyn ToSql> = chunk.iter().map(|id| id as &dyn ToSql).collect();
        let scope = [
            ("id", Compare::In(&bindings)),
            ("provisioningDomainId", Compare::Equal(&domain)),
            ("userId", Compare::Equal(&user)),
        ];
        _ = GRANT.delete_many(connection, filter(&scope)).await?;
    }
    Ok(())
}

use super::storage::{ScimData, ScimGroupRow, ScimUserRow, compare_keys};
use crate::store::scim::{
    ScimGroupMemberRecord, ScimGroupMemberships, ScimGroupPage, ScimUserPage,
};
use crate::{AuthError, AuthResult};

fn page<'a, T>(
    rows: impl Iterator<Item = &'a T>,
    sort_key: impl Fn(&T) -> &str,
    offset: i64,
    count: i64,
) -> AuthResult<(i64, Vec<&'a T>)>
where
    T: 'a,
{
    let mut matched: Vec<_> = rows.collect();
    let total =
        i64::try_from(matched.len()).map_err(|error| AuthError::internal(error.to_string()))?;
    if count == 0 {
        return Ok((total, Vec::new()));
    }
    let (offset, limit) = super::page_size(offset, count)?;
    matched.sort_by(|left, right| compare_keys(sort_key(left), sort_key(right)));
    Ok((
        total,
        matched.into_iter().skip(offset).take(limit).collect(),
    ))
}

impl ScimData {
    pub(super) fn list_users(
        &self,
        connection: &str,
        filters: &[(String, String)],
        offset: i64,
        count: i64,
    ) -> AuthResult<ScimUserPage> {
        let filters = filters
            .iter()
            .map(|(field, value)| {
                let predicate: fn(&ScimUserRow) -> Option<&str> = match field.as_str() {
                    "id" => |row| Some(&row.id),
                    "userNameKey" => |row| Some(&row.attributes.user_name_key),
                    "externalIdKey" => |row| row.attributes.external_id_key.as_deref(),
                    "connectionUserKey" => |row| Some(&row.connection_user_key),
                    "emailValueIndex" => |row| Some(&row.attributes.email_value_index),
                    "workEmailValueIndex" => |row| Some(&row.attributes.work_email_value_index),
                    _ => return Err(AuthError::internal("Unsupported SCIM user predicate")),
                };
                let contains = matches!(field.as_str(), "emailValueIndex" | "workEmailValueIndex");
                Ok((predicate, value.as_str(), contains))
            })
            .collect::<AuthResult<Vec<_>>>()?;
        let (total_results, rows) = page(
            self.users.values().filter(|row| {
                row.connection_id == connection
                    && filters.iter().all(|(field, value, contains)| {
                        field(row).is_some_and(|field| {
                            if *contains {
                                field.contains(*value)
                            } else {
                                field == *value
                            }
                        })
                    })
            }),
            |row| row.order_key.as_str(),
            offset,
            count,
        )?;
        Ok(ScimUserPage {
            total_results,
            users: rows.into_iter().map(ScimUserRow::record).collect(),
        })
    }

    pub(super) fn list_groups(
        &self,
        connection: &str,
        filters: &[(String, String)],
        offset: i64,
        count: i64,
    ) -> AuthResult<ScimGroupPage> {
        let filters = filters
            .iter()
            .map(|(field, value)| {
                let predicate: fn(&ScimGroupRow) -> Option<&str> = match field.as_str() {
                    "id" => |row| Some(&row.record.id),
                    "displayNameKey" => |row| Some(&row.display_name_key),
                    "externalIdKey" => |row| row.external_id_key.as_deref(),
                    _ => return Err(AuthError::internal("Unsupported SCIM group predicate")),
                };
                Ok((predicate, value.as_str()))
            })
            .collect::<AuthResult<Vec<_>>>()?;
        let (total_results, rows) = page(
            self.groups.values().filter(|row| {
                row.record.connection_id == connection
                    && filters
                        .iter()
                        .all(|(field, value)| field(row) == Some(*value))
            }),
            |row| row.order_key.as_str(),
            offset,
            count,
        )?;
        Ok(ScimGroupPage {
            total_results,
            groups: rows.into_iter().map(|row| row.record.clone()).collect(),
        })
    }

    pub(super) fn group_members(&self, id: &str, connection: &str) -> ScimGroupMemberships {
        let Some(group) = self
            .groups
            .get(id)
            .filter(|row| row.record.connection_id == connection)
        else {
            return ScimGroupMemberships {
                persisted_count: 0,
                members: Vec::new(),
            };
        };
        let persisted_count = group.members.len().min(1001);
        let members = if persisted_count <= 1000 {
            group
                .members
                .keys()
                .filter_map(|id| {
                    let row = self
                        .users
                        .get(id)
                        .filter(|row| row.connection_id == connection)?;
                    Some(ScimGroupMemberRecord {
                        id: id.clone(),
                        display_name: row.attributes.display_name.clone(),
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        ScimGroupMemberships {
            persisted_count,
            members,
        }
    }
}

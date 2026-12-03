use super::{
    MssqlStore, default_page, filter, first, model_page, relation,
    values::{Bindings, id, iso, required, timestamp},
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlOrder, MssqlRelation, Row, ToSql,
};
use alibi_core::{
    AuthError, AuthResult, CreateMember, Member, UserFilterValue,
    config::FindManyLimit,
    store::{
        ListOrganizationMembersParams, MemberPageQuery, MemberStore,
        adapter::member_filter::{Operand, like_pattern},
    },
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

pub(super) const MODEL: MssqlRelation<'_> = relation("member");

fn decode(row: Row) -> AuthResult<Member> {
    Ok(Member {
        id: id(&row, "id")?,
        organization_id: id(&row, "organizationId")?,
        user_id: id(&row, "userId")?,
        role: required::<&str>(&row, "role")?.to_owned(),
        created_at: timestamp(&row, "createdAt")?,
    })
}

pub(super) fn column(field: &str) -> Option<&'static str> {
    match field {
        "id" => Some("id"),
        "organizationId" => Some("organizationId"),
        "userId" => Some("userId"),
        "role" => Some("role"),
        "createdAt" => Some("createdAt"),
        _ => None,
    }
}

fn member_count(count: u64) -> AuthResult<i64> {
    i64::try_from(count).map_err(|_| AuthError::internal("Organization member count overflow"))
}

impl MssqlStore {
    pub(super) async fn insert_member(
        &self,
        connection: &mut MssqlConnection,
        data: CreateMember,
        supplied: Option<String>,
    ) -> AuthResult<Member> {
        let mut insert = Bindings::default();
        self.bind_id(&mut insert, "member", supplied)?;
        insert.text("organizationId", Some(data.organization_id));
        insert.text("userId", Some(data.user_id));
        insert.text("role", Some(data.role));
        insert.date("createdAt", Utc::now());
        decode(MODEL.insert(connection, &insert.parameters()).await?)
    }
}

#[async_trait]
impl MemberStore for MssqlStore {
    async fn create_member(&self, data: CreateMember) -> AuthResult<Member> {
        self.insert_member(&mut self.database.connect().await?, data, None)
            .await
    }

    async fn create_member_with_id(&self, data: CreateMember, id: String) -> AuthResult<Member> {
        self.insert_member(&mut self.database.connect().await?, data, Some(id))
            .await
    }

    async fn get_member(&self, org: &str, user: &str) -> AuthResult<Option<Member>> {
        let scoped = [
            ("organizationId", Compare::Equal(&org)),
            ("userId", Compare::Equal(&user)),
        ];
        first(MODEL, &mut self.database.connect().await?, &scoped)
            .await?
            .map(decode)
            .transpose()
    }

    async fn get_member_by_id(&self, id: &str) -> AuthResult<Option<Member>> {
        let scoped = [("id", Compare::Equal(&id))];
        first(MODEL, &mut self.database.connect().await?, &scoped)
            .await?
            .map(decode)
            .transpose()
    }

    async fn update_member_role(&self, id: &str, role: &str) -> AuthResult<Member> {
        self.update_member_role_if_present(id, role)
            .await?
            .ok_or_else(|| AuthError::not_found("Member not found"))
    }

    async fn update_member_role_if_present(
        &self,
        id: &str,
        role: &str,
    ) -> AuthResult<Option<Member>> {
        let scoped = [("id", Compare::Equal(&id))];
        MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scoped),
                &[("role", &role)],
            )
            .await?
            .map(decode)
            .transpose()
    }

    async fn delete_member(&self, id: &str) -> AuthResult<()> {
        self.database
            .transaction(async |connection| {
                let scoped = [("id", Compare::Equal(&id))];
                if let Some(member) = MODEL
                    .consume_one(connection, filter(&scoped))
                    .await?
                    .map(decode)
                    .transpose()?
                {
                    if super::teams::table_exists(connection).await? {
                        self.detach_member_from_teams(
                            connection,
                            &member.organization_id,
                            &member.user_id,
                        )
                        .await?;
                    }
                }
                Ok(())
            })
            .await
    }

    async fn delete_member_with_context(
        &self,
        id: &str,
        org: &str,
        user: &str,
        remove_team_members: bool,
    ) -> AuthResult<()> {
        self.database
            .transaction(async |connection| {
                let scoped = [("id", Compare::Equal(&id))];
                _ = MODEL.delete_many(connection, filter(&scoped)).await?;
                if remove_team_members {
                    self.detach_member_from_teams(connection, org, user).await?;
                }
                Ok(())
            })
            .await
    }

    async fn list_organization_members_page(
        &self,
        org: &str,
        limit: usize,
    ) -> AuthResult<Vec<Member>> {
        self.find_organization_members(org, FindManyLimit::Integer(limit))
            .await
    }

    async fn find_organization_members(
        &self,
        org: &str,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<Member>> {
        let scoped = [("organizationId", Compare::Equal(&org))];
        model_page(
            MODEL,
            &mut self.database.connect().await?,
            &[],
            &scoped,
            limit,
        )
        .await?
        .into_iter()
        .map(decode)
        .collect()
    }

    async fn list_organization_members(&self, org: &str) -> AuthResult<Vec<Member>> {
        self.find_organization_members(org, self.config.advanced.database.find_many_limit())
            .await
    }

    async fn query_organization_members(
        &self,
        data: &ListOrganizationMembersParams,
    ) -> AuthResult<(Vec<Member>, usize)> {
        self.query_organization_members_page(&MemberPageQuery {
            organization_id: data.organization_id.clone(),
            limit: data.limit.map(usize_number),
            offset: data.offset.map(usize_number),
            sort_by: data
                .sort_by
                .clone()
                .filter(|field| column(field).is_some())
                .or_else(|| Some("createdAt".to_owned())),
            sort_direction: data
                .sort_direction
                .clone()
                .filter(|_| data.sort_by.as_deref().and_then(column).is_some()),
            filter_field: data.filter_field.clone(),
            filter_value: data.filter_value.clone(),
            filter_operator: data.filter_operator.clone(),
        })
        .await
    }

    async fn query_organization_members_page(
        &self,
        data: &MemberPageQuery,
    ) -> AuthResult<(Vec<Member>, usize)> {
        self.query_organization_members_page_with_filter(data, None)
            .await
    }

    async fn query_organization_members_page_with_filter(
        &self,
        data: &MemberPageQuery,
        filter_value: Option<&UserFilterValue>,
    ) -> AuthResult<(Vec<Member>, usize)> {
        let operand = data.filter_operand(filter_value);
        let mut scoped = vec![("organizationId", Compare::Equal(&data.organization_id))];
        let value;
        let values;
        let bindings: Vec<&dyn ToSql>;
        if let Some((column, raw)) = data
            .filter_field
            .as_deref()
            .and_then(column)
            .zip(operand.as_ref())
        {
            let op = data.filter_operator.as_deref().unwrap_or("eq");
            let column_value = |raw: String| {
                if column == "createdAt" {
                    DateTime::parse_from_rfc3339(&raw)
                        .ok()
                        .map(|date| iso(date.with_timezone(&Utc)))
                } else {
                    Some(raw)
                }
            };
            match Operand::new(raw, op)? {
                Operand::Set {
                    values: raw,
                    negated,
                } => {
                    values = raw.into_iter().filter_map(column_value).collect::<Vec<_>>();
                    bindings = values.iter().map(|value| value as &dyn ToSql).collect();
                    scoped.push((
                        column,
                        if negated {
                            Compare::NotIn(&bindings)
                        } else {
                            Compare::In(&bindings)
                        },
                    ));
                }
                Operand::Scalar(raw) => {
                    let pattern = (column != "createdAt")
                        .then(|| like_pattern(op, &raw))
                        .flatten();
                    value = pattern.or_else(|| column_value(raw));
                    let comparison = value.as_ref().and_then(|value| match op {
                        "eq" => Some(Compare::Equal(value)),
                        "ne" => Some(Compare::NotEqual(value)),
                        "gt" => Some(Compare::Greater(value)),
                        "gte" => Some(Compare::GreaterOrEqual(value)),
                        "lt" => Some(Compare::Less(value)),
                        "lte" => Some(Compare::LessOrEqual(value)),
                        "contains" | "starts_with" | "ends_with" if column != "createdAt" => {
                            Some(Compare::Like(value))
                        }
                        _ => None,
                    });
                    if value.is_none() {
                        scoped.push(("id", Compare::In(&[])));
                    } else if let Some(comparison) = comparison {
                        scoped.push((column, comparison));
                    }
                }
            }
        }
        let order = data
            .sort_by
            .as_deref()
            .and_then(column)
            .map(|name| MssqlOrder {
                column: name,
                descending: data.sort_direction.as_deref() == Some("desc"),
            });
        let mut connection = self.database.connect().await?;
        let total = MODEL.count(&mut connection, filter(&scoped)).await?;
        let total = usize::try_from(total)
            .map_err(|_| AuthError::internal("Organization member count overflow"))?;
        let rows = MODEL
            .find_many_source(
                &mut connection,
                &[],
                filter(&scoped),
                order,
                data.limit,
                data.offset,
            )
            .await?
            .into_iter()
            .map(decode)
            .collect::<AuthResult<_>>()?;
        Ok((rows, total))
    }

    async fn count_organization_members(&self, org: &str) -> AuthResult<i64> {
        let scoped = [("organizationId", Compare::Equal(&org))];
        member_count(
            MODEL
                .count(&mut self.database.connect().await?, filter(&scoped))
                .await?,
        )
    }

    async fn count_organization_owners(&self, org: &str) -> AuthResult<i64> {
        let scoped = [
            ("organizationId", Compare::Equal(&org)),
            ("role", Compare::Equal(&"owner")),
        ];
        member_count(
            MODEL
                .count(&mut self.database.connect().await?, filter(&scoped))
                .await?,
        )
    }
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "The legacy page is converted to a JavaScript number for SQL Server"
)]
fn usize_number(value: usize) -> f64 {
    value as f64
}

impl MssqlStore {
    async fn detach_member_from_teams(
        &self,
        connection: &mut MssqlConnection,
        org: &str,
        user: &str,
    ) -> AuthResult<()> {
        let scoped = [("organizationId", Compare::Equal(&org))];
        let rooms = default_page(self, super::teams::MODEL, connection, &["id"], &scoped).await?;
        let mut ids = rooms
            .iter()
            .map(|row| id(row, "id"))
            .collect::<AuthResult<Vec<_>>>()?;
        ids.sort_unstable();
        for team in ids {
            _ = self.remove_team_member_on(connection, &team, user).await?;
        }
        Ok(())
    }
}

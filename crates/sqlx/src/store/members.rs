use super::entities::member::Model;
use super::entities::team;
use super::{SqlxStore, lock_exclusive};
use crate::model::{self, ActiveRow, SqlxModel};
use crate::organization_models::{Binding, Row};
use crate::pool::Exec;
use crate::schema::AuthSchema;
use crate::sql::Sql;
use crate::value::SqlValue;
use alibi_core::error::{AuthError, AuthResult};
use alibi_core::store::adapter::member_filter::{Operand, like_pattern};
use alibi_core::store::{ListOrganizationMembersParams, MemberPageQuery, MemberStore};
use alibi_core::{CreateMember, Member, UserFilterValue};
use async_trait::async_trait;
use chrono::Utc;

impl<S: AuthSchema> SqlxStore<S> {
    pub(super) async fn create_member_with_connection(
        &self,
        exec: Exec<'_>,
        member: CreateMember,
    ) -> AuthResult<Member> {
        let id = self
            .generated_id(
                exec,
                "member",
                self.organization_models.member.table(),
                self.organization_models
                    .member
                    .physical("id")
                    .ok_or_else(|| {
                        alibi_core::AuthError::config("Organization model has no ID column")
                    })?,
            )
            .await?
            .unwrap_or_else(|| self.organization_models.member.new_id());
        self.insert_member(exec, member, id).await
    }

    async fn insert_member(
        &self,
        exec: Exec<'_>,
        member: CreateMember,
        id: String,
    ) -> AuthResult<Member> {
        let mut active = ActiveRow::new();
        active.set("id", id);
        active.set("organization_id", member.organization_id);
        active.set("user_id", member.user_id);
        active.set("role", member.role);
        active.set("created_at", Utc::now());
        self.organization_models
            .member
            .insert(exec, &active)
            .await
            .map(|model| Member::from(&model))
    }

    async fn find_member_by_id(&self, id: &str) -> AuthResult<Option<Row<Model>>> {
        let mut sql = self.organization_models.member.by_id(self.exec(), id)?;
        model::limit_one(&mut sql);
        self.organization_models
            .member
            .fetch_optional(self.exec(), sql)
            .await
    }
}

enum Filter {
    Comparison {
        column: &'static str,
        operator: &'static str,
        value: SqlValue,
    },
    Membership {
        column: &'static str,
        negated: bool,
        values: Vec<SqlValue>,
    },
    Never,
}

fn member_column(field: &str) -> Option<&'static str> {
    match field {
        "id" => Some("id"),
        "organizationId" => Some("organization_id"),
        "userId" => Some("user_id"),
        "role" => Some("role"),
        "createdAt" => Some("created_at"),
        _ => None,
    }
}

fn member_filter(
    field: Option<&str>,
    operator: Option<&str>,
    operand: Option<&UserFilterValue>,
) -> AuthResult<Option<Filter>> {
    let Some((column, operand)) = field.and_then(member_column).zip(operand) else {
        return Ok(None);
    };
    let operator = operator.unwrap_or("eq");
    let column_value = |value: String| {
        if column == "created_at" {
            chrono::DateTime::parse_from_rfc3339(&value)
                .ok()
                .map(|date| date.with_timezone(&Utc).into())
        } else {
            Some(value.into())
        }
    };
    let value = match Operand::new(operand, operator)? {
        Operand::Set { values, negated } => {
            return Ok(Some(Filter::Membership {
                column,
                negated,
                values: values.into_iter().filter_map(column_value).collect(),
            }));
        }
        Operand::Scalar(value) => value,
    };
    if column != "created_at"
        && let Some(pattern) = like_pattern(operator, &value)
    {
        return Ok(Some(Filter::Comparison {
            column,
            operator: " LIKE ",
            value: pattern.into(),
        }));
    }
    let Some(value) = column_value(value) else {
        return Ok(Some(Filter::Never));
    };
    let operator = match operator {
        "eq" => " = ",
        "ne" => " <> ",
        "gt" => " > ",
        "gte" => " >= ",
        "lt" => " < ",
        "lte" => " <= ",
        _ => return Ok(None),
    };
    Ok(Some(Filter::Comparison {
        column,
        operator,
        value,
    }))
}

fn member_where(
    binding: &Binding<Model>,
    sql: &mut Sql,
    organization_id: &str,
    filter: Option<&Filter>,
) -> AuthResult<()> {
    sql.push(" WHERE ");
    binding.compare(sql, "organization_id", " = ", organization_id)?;
    if let Some(filter) = filter {
        sql.push(" AND ");
        match filter {
            Filter::Comparison {
                column,
                operator,
                value,
            } => binding.compare(sql, column, operator, value.clone())?,
            Filter::Membership {
                negated, values, ..
            } if values.is_empty() => {
                sql.push(if *negated { "1 = 1" } else { "1 = 0" });
            }
            Filter::Membership {
                column,
                negated,
                values,
            } => {
                binding.column(sql, column)?;
                sql.push(if *negated { " NOT IN " } else { " IN " });
                binding.bind_list(sql, column, values.iter().cloned())?;
            }
            Filter::Never => sql.push("1 = 0"),
        }
    }
    Ok(())
}

fn member_sort(
    binding: &Binding<Model>,
    sql: &mut Sql,
    params: &ListOrganizationMembersParams,
) -> AuthResult<()> {
    let column = params
        .sort_by
        .as_deref()
        .and_then(member_column)
        .unwrap_or("created_at");
    let descending = params.sort_by.as_deref().and_then(member_column).is_some()
        && matches!(params.sort_direction.as_deref(), Some("desc"));
    sql.push(" ORDER BY ");
    binding.column(sql, column)?;
    sql.push(if descending { " DESC" } else { " ASC" });
    Ok(())
}

impl<S: AuthSchema> SqlxStore<S> {
    async fn count_members(
        &self,
        organization_id: &str,
        filter: Option<&Filter>,
    ) -> AuthResult<i64> {
        let mut sql = Sql::with(self.exec().engine(), "SELECT COUNT(*) FROM ");
        sql.ident(self.organization_models.member.table());
        member_where(
            &self.organization_models.member,
            &mut sql,
            organization_id,
            filter,
        )?;
        Ok(self
            .exec()
            .fetch_scalar::<i64>(sql)
            .await?
            .unwrap_or_default())
    }
}

#[async_trait]
impl<S> MemberStore for SqlxStore<S>
where
    S: AuthSchema + Send + Sync,
{
    async fn create_member(&self, member: CreateMember) -> AuthResult<Member> {
        self.create_member_with_connection(self.exec(), member)
            .await
    }

    async fn create_member_with_id(&self, member: CreateMember, id: String) -> AuthResult<Member> {
        self.insert_member(self.exec(), member, id).await
    }

    async fn get_member(&self, organization_id: &str, user_id: &str) -> AuthResult<Option<Member>> {
        let mut sql = self.organization_models.member.select(self.exec());
        sql.push(" WHERE ");
        self.organization_models.member.compare(
            &mut sql,
            "organization_id",
            " = ",
            organization_id,
        )?;
        sql.push(" AND ");
        self.organization_models
            .member
            .compare(&mut sql, "user_id", " = ", user_id)?;
        model::limit_one(&mut sql);
        Ok(self
            .organization_models
            .member
            .fetch_optional(self.exec(), sql)
            .await?
            .map(|model| Member::from(&model)))
    }

    async fn get_member_by_id(&self, id: &str) -> AuthResult<Option<Member>> {
        Ok(self
            .find_member_by_id(id)
            .await?
            .map(|model| Member::from(&model)))
    }

    async fn update_member_role(&self, member_id: &str, role: &str) -> AuthResult<Member> {
        let Some(model) = self.find_member_by_id(member_id).await? else {
            return Err(AuthError::not_found("Member not found"));
        };
        let mut active = model.into_active();
        active.set("role", role);
        self.organization_models
            .member
            .update(self.exec(), &active)
            .await?
            .map(|model| Member::from(&model))
            .ok_or_else(crate::error::record_not_updated)
    }

    async fn update_member_role_if_present(
        &self,
        member_id: &str,
        role: &str,
    ) -> AuthResult<Option<Member>> {
        let Some(model) = self.find_member_by_id(member_id).await? else {
            return Ok(None);
        };
        let mut active = model.into_active();
        active.set("role", role);
        Ok(self
            .organization_models
            .member
            .update(self.exec(), &active)
            .await?
            .map(|model| Member::from(&model)))
    }

    async fn delete_member(&self, member_id: &str) -> AuthResult<()> {
        let member_id = member_id.to_owned();
        self.in_transaction(self.pool().supports_native_transactions(), async move |tx| {
            let exec = Exec::tx(tx);
            let mut select = self
                .organization_models
                .member
                .by_id(exec, member_id.as_str())?;
            model::limit_one(&mut select);
            lock_exclusive(&mut select);
            if let Some(member) = self
                .organization_models
                .member
                .fetch_optional(exec, select)
                .await?
            {
                super::teams::remove_owned_team_members(
                    tx,
                    &member.user_id,
                    Some(&member.organization_id),
                )
                .await?;
                _ = exec
                    .execute(
                        self.organization_models
                            .member
                            .delete_by_id(exec, member_id)?,
                    )
                    .await?;
            }
            Ok(())
        })
        .await
    }

    async fn list_organization_members(&self, org_id: &str) -> AuthResult<Vec<Member>> {
        let mut sql = self.organization_models.member.select(self.exec());
        member_where(&self.organization_models.member, &mut sql, org_id, None)?;
        sql.push(" ORDER BY ");
        self.organization_models
            .member
            .column(&mut sql, "created_at")?;
        sql.push(" ASC");
        Ok(self
            .organization_models
            .member
            .fetch_all(self.exec(), sql)
            .await?
            .iter()
            .map(Member::from)
            .collect())
    }

    async fn delete_member_with_context(
        &self,
        member_id: &str,
        organization_id: &str,
        user_id: &str,
        remove_team_members: bool,
    ) -> AuthResult<()> {
        let limit = self.find_many_limit();
        if let alibi_core::config::FindManyLimit::Integer(value) = limit {
            _ = i64::try_from(value)
                .map_err(|_error| AuthError::internal("Member page parameter exceeds u64"))?;
        }
        let (member_id, organization_id, user_id) = (
            member_id.to_owned(),
            organization_id.to_owned(),
            user_id.to_owned(),
        );
        self.in_transaction(self.pool().supports_native_transactions(), async move |tx| {
            let exec = Exec::tx(tx);
            _ = exec
                .execute(
                    self.organization_models
                        .member
                        .delete_by_id(exec, member_id)?,
                )
                .await?;
            if remove_team_members {
                let mut rooms = model::select_model::<team::Model>(exec);
                rooms.push(" WHERE ");
                rooms.compare(team::Model::TABLE, "organizationId", " = ", organization_id);
                super::bind_limit(&mut rooms, limit);
                lock_exclusive(&mut rooms);
                let rooms = exec.fetch_all::<team::Model>(rooms).await?;
                super::teams::release_owned_team_members(tx, &user_id, rooms).await?;
            }
            Ok(())
        })
        .await
    }

    async fn list_organization_members_page(
        &self,
        organization_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<Member>> {
        _ = i64::try_from(limit)
            .map_err(|_error| AuthError::internal("Member page parameter exceeds u64"))?;
        self.find_organization_members(
            organization_id,
            alibi_core::config::FindManyLimit::Integer(limit),
        )
        .await
    }

    async fn find_organization_members(
        &self,
        organization_id: &str,
        limit: alibi_core::config::FindManyLimit,
    ) -> AuthResult<Vec<Member>> {
        let mut sql = self.organization_models.member.select(self.exec());
        member_where(
            &self.organization_models.member,
            &mut sql,
            organization_id,
            None,
        )?;
        super::bind_limit(&mut sql, limit);
        Ok(self
            .organization_models
            .member
            .fetch_all(self.exec(), sql)
            .await?
            .iter()
            .map(Member::from)
            .collect())
    }

    async fn query_organization_members(
        &self,
        params: &ListOrganizationMembersParams,
    ) -> AuthResult<(Vec<Member>, usize)> {
        let value = params.filter_value.as_deref().map(UserFilterValue::from);
        let filter = member_filter(
            params.filter_field.as_deref(),
            params.filter_operator.as_deref(),
            value.as_ref(),
        )?;
        let total = usize::try_from(
            self.count_members(&params.organization_id, filter.as_ref())
                .await?,
        )
        .map_err(|_error| AuthError::internal("Member count exceeds usize"))?;

        let mut sql = self.organization_models.member.select(self.exec());
        member_where(
            &self.organization_models.member,
            &mut sql,
            &params.organization_id,
            filter.as_ref(),
        )?;
        member_sort(&self.organization_models.member, &mut sql, params)?;
        if let Some(limit) = params.limit {
            sql.push(" LIMIT ");
            sql.bind(
                i64::try_from(limit)
                    .map_err(|_error| AuthError::internal("Member page parameter exceeds u64"))?,
            );
        }
        if let Some(offset) = params.offset {
            sql.push(" OFFSET ");
            sql.bind(
                i64::try_from(offset)
                    .map_err(|_error| AuthError::internal("Member page parameter exceeds u64"))?,
            );
        }
        Ok((
            self.organization_models
                .member
                .fetch_all(self.exec(), sql)
                .await?
                .iter()
                .map(Member::from)
                .collect(),
            total,
        ))
    }

    async fn query_organization_members_page(
        &self,
        params: &MemberPageQuery,
    ) -> AuthResult<(Vec<Member>, usize)> {
        self.query_organization_members_page_with_filter(params, None)
            .await
    }

    async fn query_organization_members_page_with_filter(
        &self,
        params: &MemberPageQuery,
        filter: Option<&UserFilterValue>,
    ) -> AuthResult<(Vec<Member>, usize)> {
        let filter_params = ListOrganizationMembersParams {
            organization_id: params.organization_id.clone(),
            sort_by: params.sort_by.clone(),
            sort_direction: params.sort_direction.clone(),
            ..Default::default()
        };
        let value = params.filter_operand(filter);
        let filter = member_filter(
            params.filter_field.as_deref(),
            params.filter_operator.as_deref(),
            value.as_ref(),
        )?;
        let total = usize::try_from(
            self.count_members(&params.organization_id, filter.as_ref())
                .await?,
        )
        .map_err(|error| AuthError::Internal(error.to_string()))?;
        let mut sql = self.organization_models.member.select(self.exec());
        member_where(
            &self.organization_models.member,
            &mut sql,
            &params.organization_id,
            filter.as_ref(),
        )?;
        if params.sort_by.as_deref().and_then(member_column).is_some() {
            member_sort(&self.organization_models.member, &mut sql, &filter_params)?;
        }
        super::bind_page(&mut sql, params.limit, params.offset);
        Ok((
            self.organization_models
                .member
                .fetch_all(self.exec(), sql)
                .await?
                .iter()
                .map(Member::from)
                .collect(),
            total,
        ))
    }

    async fn count_organization_members(&self, org_id: &str) -> AuthResult<i64> {
        self.count_members(org_id, None).await
    }

    async fn count_organization_owners(&self, org_id: &str) -> AuthResult<i64> {
        let filter = Filter::Comparison {
            column: "role",
            operator: " = ",
            value: "owner".into(),
        };
        self.count_members(org_id, Some(&filter)).await
    }
}

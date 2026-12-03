use super::entities::member::{ActiveModel, Column, Entity};
use super::{SeaOrmStore, map_db_err};
use crate::schema::AuthSchema;
use alibi_core::error::{AuthError, AuthResult};
use alibi_core::store::adapter::member_filter::{Operand, like_pattern};
use alibi_core::store::{ListOrganizationMembersParams, MemberPageQuery, MemberStore};
use alibi_core::{CreateMember, Member, UserFilterValue};
use async_trait::async_trait;
use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DbErr, EntityTrait, IntoActiveModel, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, QueryTrait, Select, Set,
};

impl<S: AuthSchema> SeaOrmStore<S> {
    pub(super) async fn create_member_with_connection<C: sea_orm::ConnectionTrait>(
        &self,
        connection: &C,
        member: CreateMember,
    ) -> AuthResult<Member> {
        let id = self
            .generated_id(connection, "member", "member", "id")
            .await?
            .unwrap_or_else(|| alibi_core::utils::id::generate_id(32));
        self.insert_member(connection, member, id).await
    }

    async fn insert_member<C: sea_orm::ConnectionTrait>(
        &self,
        connection: &C,
        member: CreateMember,
        id: String,
    ) -> AuthResult<Member> {
        ActiveModel {
            id: Set(id),
            organization_id: Set(member.organization_id),
            user_id: Set(member.user_id),
            role: Set(member.role),
            created_at: Set(Utc::now()),
        }
        .insert(connection)
        .await
        .map(|model| Member::from(&model))
        .map_err(map_db_err)
    }
}

#[async_trait]
impl<S> MemberStore for SeaOrmStore<S>
where
    S: AuthSchema + Send + Sync,
{
    async fn create_member(&self, member: CreateMember) -> AuthResult<Member> {
        self.create_member_with_connection(self.scoped_connection(), member)
            .await
    }

    async fn create_member_with_id(&self, member: CreateMember, id: String) -> AuthResult<Member> {
        self.insert_member(self.scoped_connection(), member, id)
            .await
    }

    async fn get_member(&self, organization_id: &str, user_id: &str) -> AuthResult<Option<Member>> {
        Entity::find()
            .filter(Column::OrganizationId.eq(organization_id))
            .filter(Column::UserId.eq(user_id))
            .one(self.scoped_connection())
            .await
            .map(|model| model.map(|model| Member::from(&model)))
            .map_err(map_db_err)
    }

    async fn get_member_by_id(&self, id: &str) -> AuthResult<Option<Member>> {
        Entity::find_by_id(id.to_owned())
            .one(self.scoped_connection())
            .await
            .map(|model| model.map(|model| Member::from(&model)))
            .map_err(map_db_err)
    }

    async fn update_member_role(&self, member_id: &str, role: &str) -> AuthResult<Member> {
        let Some(model) = Entity::find_by_id(member_id.to_owned())
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?
        else {
            return Err(AuthError::not_found("Member not found"));
        };

        let mut active = model.into_active_model();
        active.role = Set(role.to_owned());
        active
            .update(self.scoped_connection())
            .await
            .map(|model| Member::from(&model))
            .map_err(map_db_err)
    }

    async fn update_member_role_if_present(
        &self,
        member_id: &str,
        role: &str,
    ) -> AuthResult<Option<Member>> {
        let Some(model) = Entity::find_by_id(member_id.to_owned())
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?
        else {
            return Ok(None);
        };
        let mut active = model.into_active_model();
        active.role = Set(role.to_owned());
        match active.update(self.scoped_connection()).await {
            Ok(model) => Ok(Some(Member::from(&model))),
            Err(DbErr::RecordNotUpdated) => Ok(None),
            Err(error) => Err(map_db_err(error)),
        }
    }

    async fn delete_member(&self, member_id: &str) -> AuthResult<()> {
        let transaction = self.scoped_connection().begin_immediate().await?;
        if let Some(member) = Entity::find_by_id(member_id.to_owned())
            .lock_exclusive()
            .one(&transaction)
            .await
            .map_err(map_db_err)?
        {
            super::teams::remove_owned_team_members(
                &transaction,
                &member.user_id,
                Some(&member.organization_id),
            )
            .await?;
            _ = Entity::delete_by_id(member_id.to_owned())
                .exec(&transaction)
                .await
                .map_err(map_db_err)?;
        }
        transaction.commit().await.map_err(map_db_err)
    }

    async fn list_organization_members(&self, org_id: &str) -> AuthResult<Vec<Member>> {
        Entity::find()
            .filter(Column::OrganizationId.eq(org_id))
            .order_by_asc(Column::CreatedAt)
            .all(self.scoped_connection())
            .await
            .map(|models| models.iter().map(Member::from).collect())
            .map_err(map_db_err)
    }

    async fn delete_member_with_context(
        &self,
        member_id: &str,
        organization_id: &str,
        user_id: &str,
        remove_team_members: bool,
    ) -> AuthResult<()> {
        let transaction = self.scoped_connection().begin_immediate().await?;
        _ = Entity::delete_by_id(member_id.to_owned())
            .exec(&transaction)
            .await
            .map_err(map_db_err)?;
        if remove_team_members {
            use super::entities::team;
            let rooms = super::select_limited(
                team::Entity::find()
                    .filter(team::Column::OrganizationId.eq(organization_id))
                    .lock_exclusive(),
                &transaction,
                self.find_many_limit(),
            )
            .await?;
            super::teams::release_owned_team_members(&transaction, user_id, rooms).await?;
        }
        transaction.commit().await.map_err(map_db_err)
    }

    async fn list_organization_members_page(
        &self,
        organization_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<Member>> {
        _ = u64::try_from(limit)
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
        super::select_limited(
            Entity::find().filter(Column::OrganizationId.eq(organization_id)),
            self.scoped_connection(),
            limit,
        )
        .await
        .map(|models| models.iter().map(Member::from).collect())
    }

    async fn query_organization_members(
        &self,
        params: &ListOrganizationMembersParams,
    ) -> AuthResult<(Vec<Member>, usize)> {
        let base_query = Entity::find().filter(Column::OrganizationId.eq(&params.organization_id));
        let value = params.filter_value.as_deref().map(UserFilterValue::from);
        let filtered_query = apply_member_filter(
            base_query,
            params.filter_field.as_deref(),
            params.filter_operator.as_deref(),
            value.as_ref(),
        )?;
        let total = usize::try_from(
            filtered_query
                .clone()
                .count(self.scoped_connection())
                .await
                .map_err(map_db_err)?,
        )
        .map_err(|_error| AuthError::internal("Member count exceeds usize"))?;

        let mut query = apply_member_sort(filtered_query, params);
        if let Some(offset) = params.offset {
            query = query.offset(
                u64::try_from(offset)
                    .map_err(|_error| AuthError::internal("Member page parameter exceeds u64"))?,
            );
        }
        if let Some(limit) = params.limit {
            query = query.limit(
                u64::try_from(limit)
                    .map_err(|_error| AuthError::internal("Member page parameter exceeds u64"))?,
            );
        }

        query
            .all(self.scoped_connection())
            .await
            .map(|models| (models.iter().map(Member::from).collect(), total))
            .map_err(map_db_err)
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
        let base = Entity::find().filter(Column::OrganizationId.eq(&params.organization_id));
        let value = params.filter_operand(filter);
        let mut query = apply_member_filter(
            base,
            params.filter_field.as_deref(),
            params.filter_operator.as_deref(),
            value.as_ref(),
        )?;
        let total = usize::try_from(
            query
                .clone()
                .count(self.scoped_connection())
                .await
                .map_err(map_db_err)?,
        )
        .map_err(|error| AuthError::Internal(error.to_string()))?;
        if params.sort_by.as_deref().and_then(member_column).is_some() {
            query = apply_member_sort(
                query,
                &ListOrganizationMembersParams {
                    sort_by: params.sort_by.clone(),
                    sort_direction: params.sort_direction.clone(),
                    ..Default::default()
                },
            );
        }
        let backend = self.scoped_connection().get_database_backend();
        let statement = super::bind_page(query.build(backend), params.limit, params.offset)?;
        Entity::find()
            .from_raw_sql(statement)
            .all(self.scoped_connection())
            .await
            .map(|models| (models.iter().map(Member::from).collect(), total))
            .map_err(map_db_err)
    }

    async fn count_organization_members(&self, org_id: &str) -> AuthResult<i64> {
        Entity::find()
            .filter(Column::OrganizationId.eq(org_id))
            .count(self.scoped_connection())
            .await
            .map_err(map_db_err)
            .and_then(|count| {
                i64::try_from(count)
                    .map_err(|_error| AuthError::internal("Member count exceeds i64"))
            })
    }

    async fn count_organization_owners(&self, org_id: &str) -> AuthResult<i64> {
        Entity::find()
            .filter(Column::OrganizationId.eq(org_id))
            .filter(Column::Role.eq("owner"))
            .count(self.scoped_connection())
            .await
            .map_err(map_db_err)
            .and_then(|count| {
                i64::try_from(count)
                    .map_err(|_error| AuthError::internal("Member count exceeds i64"))
            })
    }
}

fn member_column(field: &str) -> Option<Column> {
    match field {
        "id" => Some(Column::Id),
        "organizationId" => Some(Column::OrganizationId),
        "userId" => Some(Column::UserId),
        "role" => Some(Column::Role),
        "createdAt" => Some(Column::CreatedAt),
        _ => None,
    }
}

fn apply_member_filter(
    query: Select<Entity>,
    field: Option<&str>,
    operator: Option<&str>,
    operand: Option<&UserFilterValue>,
) -> AuthResult<Select<Entity>> {
    let Some((column, operand)) = field.and_then(member_column).zip(operand) else {
        return Ok(query);
    };
    let operator = operator.unwrap_or("eq");
    let date = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .ok()
            .map(|value| value.with_timezone(&Utc))
    };
    Ok(match (column, Operand::new(operand, operator)?) {
        (Column::CreatedAt, Operand::Set { values, negated }) => {
            let values = values.iter().filter_map(|value| date(value));
            query.filter(if negated {
                column.is_not_in(values)
            } else {
                column.is_in(values)
            })
        }
        (_, Operand::Set { values, negated }) => query.filter(if negated {
            column.is_not_in(values)
        } else {
            column.is_in(values)
        }),
        (Column::CreatedAt, Operand::Scalar(value)) => {
            let Some(value) = date(&value) else {
                return Ok(query.filter(Column::Id.eq("__better_auth_never_matches__")));
            };
            match operator {
                "eq" => query.filter(column.eq(value)),
                "ne" => query.filter(column.ne(value)),
                "gt" => query.filter(column.gt(value)),
                "gte" => query.filter(column.gte(value)),
                "lt" => query.filter(column.lt(value)),
                "lte" => query.filter(column.lte(value)),
                _ => query,
            }
        }
        (_, Operand::Scalar(value)) => match operator {
            "eq" => query.filter(column.eq(value)),
            "ne" => query.filter(column.ne(value)),
            "gt" => query.filter(column.gt(value)),
            "gte" => query.filter(column.gte(value)),
            "lt" => query.filter(column.lt(value)),
            "lte" => query.filter(column.lte(value)),
            _ => match like_pattern(operator, &value) {
                Some(pattern) => query.filter(column.like(pattern)),
                None => query,
            },
        },
    })
}

fn apply_member_sort(
    query: Select<Entity>,
    params: &ListOrganizationMembersParams,
) -> Select<Entity> {
    let Some(sort_by) = params.sort_by.as_deref() else {
        return query.order_by_asc(Column::CreatedAt);
    };
    let descending = matches!(params.sort_direction.as_deref(), Some("desc"));

    match member_column(sort_by) {
        Some(column) if descending => query.order_by_desc(column),
        Some(column) => query.order_by_asc(column),
        None => query.order_by_asc(Column::CreatedAt),
    }
}

use super::{bson_date, compare, decode_record, text, to_bson};
use crate::mongodb::{
    MongoAdapter, MongoError, MongoOperations, MongoOperator, MongoPredicate, MongoQuery,
    MongoResult, MongoSort,
};
use ::mongodb::bson::doc;
use alibi_core::config::FindManyLimit;
use alibi_core::store::{ListOrganizationMembersParams, MemberPageQuery, MemberStore};
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthError, AuthResult, CreateMember, Member, UserFilterValue};
use async_trait::async_trait;
use chrono::Utc;

const MODEL: &str = "member";

fn organization(id: &str) -> MongoPredicate {
    MongoPredicate::equal("organizationId", id)
}

fn id_filter(id: &str) -> MongoPredicate {
    MongoPredicate::equal("id", id)
}

fn member_predicate(
    field: &str,
    value: &UserFilterValue,
    operator: &str,
) -> AuthResult<MongoPredicate> {
    let value = value.native();
    let operator = match operator {
        "eq" => MongoOperator::Equal,
        "ne" => MongoOperator::NotEqual,
        "gt" => MongoOperator::GreaterThan,
        "gte" => MongoOperator::GreaterThanOrEqual,
        "lt" => MongoOperator::LessThan,
        "lte" => MongoOperator::LessThanOrEqual,
        "contains" => MongoOperator::Contains,
        "starts_with" => MongoOperator::StartsWith,
        "ends_with" => MongoOperator::EndsWith,
        "not_in" => MongoOperator::NotIn,
        "in" if matches!(value, JsValue::Array(_)) => MongoOperator::In,
        "in" => return Err(AuthError::bad_request("Value must be an array")),
        _ => return Err(AuthError::bad_request("Unsupported member filter operator")),
    };
    Ok(compare(field, operator, to_bson(&value)))
}

impl MongoOperations<'_> {
    pub(super) async fn insert_member(
        &mut self,
        data: CreateMember,
        id: Option<String>,
    ) -> AuthResult<Member> {
        let mut row = doc! {
            "organizationId": data.organization_id, "userId": data.user_id,
            "role": data.role, "createdAt": bson_date(Utc::now()),
        };
        if let Some(id) = id.filter(|id| !id.is_empty()) {
            _ = row.insert("id", id);
        }
        decode_record(self.create(MODEL, row).await?)
    }

    async fn read_member(&mut self, filter: &[MongoPredicate]) -> AuthResult<Option<Member>> {
        self.find_one(
            MODEL,
            MongoQuery {
                filter,
                ..MongoQuery::default()
            },
        )
        .await?
        .map(decode_record)
        .transpose()
    }

    async fn member_page(&mut self, query: MongoQuery<'_>) -> AuthResult<Vec<Member>> {
        self.find_many(MODEL, query)
            .await?
            .into_iter()
            .map(decode_record)
            .collect()
    }

    pub(super) async fn remove_user_from_team(
        &mut self,
        team: &str,
        user: &str,
    ) -> MongoResult<u64> {
        let deleted = self
            .delete_many(
                "teamMember",
                &[
                    MongoPredicate::equal("teamId", team),
                    MongoPredicate::equal("userId", user),
                ],
            )
            .await?;
        if deleted != 0 {
            let count = i64::try_from(deleted)
                .map_err(|_| MongoError::InvalidField("memberCount".into()))?;
            self.release_team_seats(team, count).await?;
        }
        Ok(deleted)
    }

    async fn remove_member_with_teams(
        &mut self,
        id: &str,
        organization_id: &str,
        user: &str,
    ) -> MongoResult<()> {
        let adapter = self.adapter;
        let _guard = if self.session.is_none() {
            Some(adapter.team_memberships.lock().await)
        } else {
            None
        };
        self.delete(MODEL, &[id_filter(id)]).await?;
        let teams = self
            .find_many(
                "team",
                MongoQuery {
                    filter: &[organization(organization_id)],
                    select: Some(&["id"]),
                    ..MongoQuery::default()
                },
            )
            .await?;
        for row in teams {
            _ = self.remove_user_from_team(&text(&row, "id")?, user).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl MemberStore for MongoAdapter {
    async fn create_member(&self, data: CreateMember) -> AuthResult<Member> {
        self.operations().insert_member(data, None).await
    }

    async fn create_member_with_id(&self, data: CreateMember, id: String) -> AuthResult<Member> {
        self.operations().insert_member(data, Some(id)).await
    }

    async fn get_member(&self, org: &str, user: &str) -> AuthResult<Option<Member>> {
        self.operations()
            .read_member(&[organization(org), MongoPredicate::equal("userId", user)])
            .await
    }

    async fn get_member_by_id(&self, id: &str) -> AuthResult<Option<Member>> {
        self.operations().read_member(&[id_filter(id)]).await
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
        self.operations()
            .update(MODEL, &[id_filter(id)], doc! { "role": role })
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn delete_member(&self, id: &str) -> AuthResult<()> {
        Ok(self.operations().delete(MODEL, &[id_filter(id)]).await?)
    }

    async fn delete_member_with_context(
        &self,
        id: &str,
        org: &str,
        user: &str,
        remove_team_members: bool,
    ) -> AuthResult<()> {
        if !remove_team_members {
            return self.delete_member(id).await;
        }
        let context = (id.to_owned(), org.to_owned(), user.to_owned());
        Ok(self
            .transaction(move |mut operations| {
                let (id, org, user) = context.clone();
                Box::pin(async move { operations.remove_member_with_teams(&id, &org, &user).await })
            })
            .await?)
    }

    async fn list_organization_members_page(
        &self,
        id: &str,
        limit: usize,
    ) -> AuthResult<Vec<Member>> {
        self.find_organization_members(id, FindManyLimit::Integer(limit))
            .await
    }

    async fn find_organization_members(
        &self,
        id: &str,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<Member>> {
        self.operations()
            .member_page(MongoQuery {
                filter: &[organization(id)],
                limit: Some(limit.as_number()),
                ..MongoQuery::default()
            })
            .await
    }

    async fn list_organization_members(&self, id: &str) -> AuthResult<Vec<Member>> {
        self.operations()
            .member_page(MongoQuery {
                filter: &[organization(id)],
                limit: Some(0.0),
                sort: Some(MongoSort {
                    field: "createdAt",
                    descending: false,
                }),
                ..MongoQuery::default()
            })
            .await
    }

    async fn query_organization_members(
        &self,
        params: &ListOrganizationMembersParams,
    ) -> AuthResult<(Vec<Member>, usize)> {
        let number = |value| FindManyLimit::Integer(value).as_number();
        self.query_organization_members_page(&MemberPageQuery {
            organization_id: params.organization_id.clone(),
            limit: params.limit.map(number),
            offset: params.offset.map(number),
            sort_by: Some(params.sort_by.clone().unwrap_or_else(|| "createdAt".into())),
            sort_direction: params.sort_direction.clone(),
            filter_field: params.filter_field.clone(),
            filter_value: params.filter_value.clone(),
            filter_operator: params.filter_operator.clone(),
        })
        .await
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
        let value = params.filter_operand(filter);
        let mut filter = vec![organization(&params.organization_id)];
        if let (Some(field), Some(value)) = (&params.filter_field, &value)
            && !field.is_empty()
        {
            filter.push(member_predicate(
                field,
                value,
                params.filter_operator.as_deref().unwrap_or("eq"),
            )?);
        }
        let sort = params
            .sort_by
            .as_deref()
            .filter(|field| !field.is_empty())
            .map(|field| MongoSort {
                field,
                descending: params.sort_direction.as_deref() == Some("desc"),
            });
        let (rows, total) = tokio::try_join!(
            async {
                self.operations()
                    .member_page(MongoQuery {
                        filter: &filter,
                        sort,
                        limit: params.limit,
                        offset: params.offset,
                        ..MongoQuery::default()
                    })
                    .await
            },
            async { Ok::<_, AuthError>(self.operations().count(MODEL, &filter).await?) },
        )?;
        let total =
            usize::try_from(total).map_err(|_| AuthError::internal("Member count overflow"))?;
        Ok((rows, total))
    }

    async fn count_organization_members(&self, id: &str) -> AuthResult<i64> {
        let count = self.operations().count(MODEL, &[organization(id)]).await?;
        i64::try_from(count).map_err(|_| AuthError::internal("Member count overflow"))
    }

    async fn count_organization_owners(&self, id: &str) -> AuthResult<i64> {
        let count = self
            .operations()
            .count(
                MODEL,
                &[organization(id), MongoPredicate::equal("role", "owner")],
            )
            .await?;
        i64::try_from(count).map_err(|_| AuthError::internal("Owner count overflow"))
    }
}

use super::{
    bson_date, compare, date, decode_record, from_bson, optional_text, server_failure, text,
};
use crate::mongodb::{
    MongoAdapter, MongoConnector, MongoError, MongoJoin, MongoOperations, MongoOperator,
    MongoPredicate, MongoQuery, MongoResult,
};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::store::{TeamStore, team_membership_key};
use alibi_core::types::{AddTeamMemberResult, CreateTeam, Team, TeamMember, UpdateTeam};
use alibi_core::{AuthError, AuthResult};
use async_trait::async_trait;
use chrono::Utc;

const TEAM: &str = "team";
const MEMBER: &str = "teamMember";

fn decode_team(mut row: Document) -> AuthResult<Team> {
    let count = row
        .remove("memberCount")
        .and_then(|value| from_bson(value).as_i64())
        .unwrap_or_default();
    let mut team: Team = decode_record(row)?;
    team.member_count = count;
    Ok(team)
}

fn decode_member(row: Document) -> MongoResult<TeamMember> {
    Ok(TeamMember {
        id: text(&row, "id")?,
        team_id: text(&row, "teamId")?,
        user_id: text(&row, "userId")?,
        membership_key: optional_text(&row, "membershipKey")?,
        created_at: super::optional_date(&row, "createdAt")?,
    })
}

fn id_filter(id: &str) -> MongoPredicate {
    MongoPredicate::equal("id", id)
}

fn organization(id: &str) -> MongoPredicate {
    MongoPredicate::equal("organizationId", id)
}

fn for_team(id: &str) -> MongoPredicate {
    MongoPredicate::equal("teamId", id)
}

fn missing_team() -> AuthError {
    AuthError::bad_request("Team not found")
}

impl MongoOperations<'_> {
    pub(super) async fn read_team(
        &mut self,
        org: Option<&str>,
        id: &str,
    ) -> AuthResult<Option<Team>> {
        let mut filter = vec![id_filter(id)];
        if let Some(org) = org {
            filter.push(organization(org));
        }
        self.find_one(
            TEAM,
            MongoQuery {
                filter: &filter,
                ..MongoQuery::default()
            },
        )
        .await?
        .map(decode_team)
        .transpose()
    }

    async fn read_team_member(
        &mut self,
        team: &str,
        user: &str,
    ) -> MongoResult<Option<TeamMember>> {
        self.find_one(
            MEMBER,
            MongoQuery {
                filter: &[for_team(team), MongoPredicate::equal("userId", user)],
                ..MongoQuery::default()
            },
        )
        .await?
        .map(decode_member)
        .transpose()
    }

    async fn find_team_membership(
        &mut self,
        team: &str,
        user: &str,
        key: &str,
    ) -> MongoResult<Option<TeamMember>> {
        if let Some(row) = self
            .find_one(
                MEMBER,
                MongoQuery {
                    filter: &[MongoPredicate::equal("membershipKey", key)],
                    ..MongoQuery::default()
                },
            )
            .await?
        {
            return decode_member(row).map(Some);
        }
        self.read_team_member(team, user).await
    }

    pub(super) async fn release_team_seats(&mut self, team: &str, count: i64) -> MongoResult<()> {
        _ = self
            .increment_one(
                TEAM,
                &[
                    id_filter(team),
                    compare("memberCount", MongoOperator::GreaterThanOrEqual, count),
                ],
                doc! { "memberCount": -count },
                Document::new(),
            )
            .await?;
        Ok(())
    }

    pub(super) async fn admit_team_member(
        &mut self,
        team: &str,
        user: &str,
        key: &str,
        maximum: Option<f64>,
    ) -> MongoResult<Option<AddTeamMemberResult>> {
        let adapter = self.adapter;
        let standalone = self.session.is_none();
        let _guard = if standalone {
            Some(adapter.team_memberships.lock().await)
        } else {
            None
        };
        if let Some(member) = self.find_team_membership(team, user, key).await? {
            return Ok(Some(AddTeamMemberResult::Existing(member)));
        }
        let actual = i64::try_from(self.count(MEMBER, &[for_team(team)]).await?)
            .map_err(|_| MongoError::InvalidField("memberCount".into()))?;
        _ = self
            .update(
                TEAM,
                &[
                    id_filter(team),
                    MongoPredicate {
                        connector: MongoConnector::Or,
                        ..compare("memberCount", MongoOperator::LessThan, actual)
                    },
                    MongoPredicate {
                        connector: MongoConnector::Or,
                        ..MongoPredicate::equal("memberCount", Bson::Null)
                    },
                ],
                doc! { "memberCount": actual },
            )
            .await?;

        let mut capacity = vec![id_filter(team)];
        if let Some(maximum) = maximum {
            capacity.push(compare("memberCount", MongoOperator::LessThan, maximum));
        }
        if self
            .increment_one(TEAM, &capacity, doc! { "memberCount": 1 }, Document::new())
            .await?
            .is_none()
        {
            return Ok(maximum.map(|_| AddTeamMemberResult::LimitReached));
        }

        match self.create(MEMBER, doc! {
            "teamId": team, "userId": user, "membershipKey": key, "createdAt": bson_date(Utc::now()),
        }).await {
            Ok(member) => decode_member(member).map(|row| Some(AddTeamMemberResult::Added(row))),
            Err(error) if standalone => {
                self.release_team_seats(team, 1).await?;
                if matches!(&error, MongoError::Driver(driver) if matches!(server_failure(driver), Some((11000 | 11001, _))))
                    && let Some(member) = self.find_team_membership(team, user, key).await?
                {
                    return Ok(Some(AddTeamMemberResult::Existing(member)));
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    async fn delete_scoped_team(&mut self, org: &str, id: &str) -> MongoResult<bool> {
        let adapter = self.adapter;
        let _guard = if self.session.is_none() {
            Some(adapter.team_memberships.lock().await)
        } else {
            None
        };
        if self
            .consume_one(TEAM, &[id_filter(id), organization(org)])
            .await?
            .is_none()
        {
            return Ok(false);
        }
        _ = self.delete_many(MEMBER, &[for_team(id)]).await?;
        let rows = self
            .find_many(
                "invitation",
                MongoQuery {
                    filter: &[
                        organization(org),
                        MongoPredicate::equal("status", "pending"),
                    ],
                    ..MongoQuery::default()
                },
            )
            .await?;
        for row in rows {
            if date(&row, "expiresAt")? <= Utc::now() {
                continue;
            }
            let Some(ids) = optional_text(&row, "teamId")? else {
                continue;
            };
            if !ids.split(',').any(|team| team == id) {
                continue;
            }
            let remaining = ids
                .split(',')
                .filter(|team| *team != id)
                .collect::<Vec<_>>()
                .join(",");
            let remaining = if remaining.is_empty() {
                Bson::Null
            } else {
                Bson::String(remaining)
            };
            _ = self
                .update(
                    "invitation",
                    &[
                        id_filter(&text(&row, "id")?),
                        MongoPredicate::equal("status", "pending"),
                        MongoPredicate::equal("teamId", ids),
                    ],
                    doc! { "teamId": remaining },
                )
                .await?;
        }
        Ok(true)
    }
}

#[async_trait]
impl TeamStore for MongoAdapter {
    async fn create_team(&self, data: CreateTeam) -> AuthResult<Team> {
        let mut row = doc! {
            "name": data.name, "organizationId": data.organization_id,
            "createdAt": bson_date(data.updated_at.unwrap_or_else(Utc::now)), "memberCount": 0,
        };
        if let Some(updated) = data.updated_at {
            _ = row.insert("updatedAt", bson_date(updated));
        }
        decode_team(self.operations().create(TEAM, row).await?)
    }

    async fn get_team(&self, org: Option<&str>, team: &str) -> AuthResult<Option<Team>> {
        self.operations().read_team(org, team).await
    }

    async fn list_teams(&self, org: &str) -> AuthResult<Vec<Team>> {
        self.operations()
            .find_many(
                TEAM,
                MongoQuery {
                    filter: &[organization(org)],
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .map(decode_team)
            .collect()
    }

    async fn update_team(&self, org: &str, team: &str, data: UpdateTeam) -> AuthResult<Team> {
        let mut row = doc! { "updatedAt": bson_date(Utc::now()) };
        if let Some(name) = data.name {
            _ = row.insert("name", name);
        }
        let row = self
            .operations()
            .update(TEAM, &[id_filter(team), organization(org)], row)
            .await?
            .ok_or_else(missing_team)?;
        decode_team(row)
    }

    async fn delete_team(&self, org: &str, team: &str) -> AuthResult<bool> {
        let (org, team) = (org.to_owned(), team.to_owned());
        Ok(self
            .transaction(move |mut operations| {
                let (org, team) = (org.clone(), team.clone());
                Box::pin(async move { operations.delete_scoped_team(&org, &team).await })
            })
            .await?)
    }

    async fn get_team_member(&self, team: &str, user: &str) -> AuthResult<Option<TeamMember>> {
        Ok(self.operations().read_team_member(team, user).await?)
    }

    async fn add_team_member(
        &self,
        team: &str,
        user: &str,
        maximum: Option<f64>,
    ) -> AuthResult<AddTeamMemberResult> {
        let key = team_membership_key(team, user)?;
        let (team, user) = (team.to_owned(), user.to_owned());
        self.transaction(move |mut operations| {
            let (team, user, key) = (team.clone(), user.clone(), key.clone());
            Box::pin(async move {
                operations
                    .admit_team_member(&team, &user, &key, maximum)
                    .await
            })
        })
        .await?
        .ok_or_else(missing_team)
    }

    async fn remove_team_member(&self, team: &str, user: &str) -> AuthResult<usize> {
        let (team, user) = (team.to_owned(), user.to_owned());
        let count = self
            .transaction(move |mut operations| {
                let (team, user) = (team.clone(), user.clone());
                Box::pin(async move {
                    let adapter = operations.adapter;
                    let _guard = if operations.session.is_none() {
                        Some(adapter.team_memberships.lock().await)
                    } else {
                        None
                    };
                    operations.remove_user_from_team(&team, &user).await
                })
            })
            .await?;
        usize::try_from(count).map_err(|_| AuthError::internal("Team membership count overflow"))
    }

    async fn list_team_members(&self, team: &str) -> AuthResult<Vec<TeamMember>> {
        self.operations()
            .find_many(
                MEMBER,
                MongoQuery {
                    filter: &[for_team(team)],
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .map(|row| decode_member(row).map_err(Into::into))
            .collect()
    }

    async fn list_user_teams(&self, user: &str) -> AuthResult<Vec<Team>> {
        self.operations()
            .find_many(
                MEMBER,
                MongoQuery {
                    filter: &[MongoPredicate::equal("userId", user)],
                    joins: &[MongoJoin {
                        model: TEAM,
                        from: "teamId",
                        to: "id",
                        one: true,
                        limit: None,
                    }],
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .filter_map(|mut row| match row.remove(TEAM) {
                Some(Bson::Document(team)) => Some(decode_team(team)),
                _ => None,
            })
            .collect()
    }
}

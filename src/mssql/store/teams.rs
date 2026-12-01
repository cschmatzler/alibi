use super::{
    MssqlStore, default_page, filter, first,
    organizations::related_by_ids,
    relation,
    values::{
        Bindings, Value, id, iso, optional_integer, optional_text, optional_timestamp, required,
        timestamp,
    },
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlRelation, Row, lock_transaction_resource,
    query_error,
};
use alibi_core::{
    AuthError, AuthResult,
    store::{TeamStore, team_membership_key},
    types::{AddTeamMemberResult, CreateTeam, Team, TeamMember, UpdateTeam},
};
use async_trait::async_trait;
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MODEL: MssqlRelation<'_> = relation("team");
const MEMBER: MssqlRelation<'_> = relation("teamMember");

fn decode_team(row: Row) -> AuthResult<Team> {
    Ok(Team {
        id: id(&row, "id")?,
        organization_id: id(&row, "organizationId")?,
        name: required::<&str>(&row, "name")?.to_owned(),
        created_at: timestamp(&row, "createdAt")?,
        updated_at: optional_timestamp(&row, "updatedAt")?,
        member_count: optional_integer(&row, "memberCount")?.unwrap_or_default(),
    })
}

fn decode_member(row: Row) -> AuthResult<TeamMember> {
    Ok(TeamMember {
        id: id(&row, "id")?,
        team_id: id(&row, "teamId")?,
        user_id: id(&row, "userId")?,
        created_at: optional_timestamp(&row, "createdAt")?,
        membership_key: optional_text(&row, "membershipKey")?,
    })
}

fn missing_team() -> AuthError {
    AuthError::bad_request("Team not found")
}

pub(super) async fn table_exists(connection: &mut MssqlConnection) -> AuthResult<bool> {
    let row = connection.query(
        "SELECT CASE WHEN OBJECT_ID(N'[teamMember]', N'U') IS NULL THEN CAST(0 AS bit) ELSE CAST(1 AS bit) END AS present",
        &[],
    ).await.map_err(query_error)?.into_row().await.map_err(query_error)?;
    row.as_ref()
        .map(|row| required::<bool>(row, "present"))
        .transpose()
        .map(|value| value.unwrap_or_default())
}

pub(super) async fn lock_organization_team_changes(
    connection: &mut MssqlConnection,
    organization: &str,
) -> AuthResult<()> {
    lock_transaction_resource(
        connection,
        &format!("Alibi organization teams {organization}"),
    )
    .await
}

async fn team_member_on(
    connection: &mut MssqlConnection,
    team: &str,
    user: &str,
) -> AuthResult<Option<TeamMember>> {
    let scoped = [
        ("teamId", Compare::Equal(&team)),
        ("userId", Compare::Equal(&user)),
    ];
    first(MEMBER, connection, &scoped)
        .await?
        .map(decode_member)
        .transpose()
}

impl MssqlStore {
    pub(super) async fn team_on(
        &self,
        connection: &mut MssqlConnection,
        org: Option<&str>,
        team: &str,
    ) -> AuthResult<Option<Team>> {
        let mut scoped = vec![("id", Compare::Equal(&team))];
        if let Some(org) = org.as_ref() {
            scoped.push(("organizationId", Compare::Equal(org)));
        }
        first(MODEL, connection, &scoped)
            .await?
            .map(decode_team)
            .transpose()
    }

    pub(super) async fn admit_team_member_on(
        &self,
        connection: &mut MssqlConnection,
        team: &str,
        user: &str,
        maximum: Option<f64>,
    ) -> AuthResult<AddTeamMemberResult> {
        _ = self
            .lock_user_on(connection, user)
            .await?
            .ok_or(AuthError::UserNotFound)?;
        let scoped = [("id", Compare::Equal(&team))];
        let room = MODEL
            .first_for_update(connection, filter(&scoped))
            .await?
            .map(decode_team)
            .transpose()?
            .ok_or_else(missing_team)?;
        if let Some(member) = team_member_on(connection, team, user).await? {
            return Ok(AddTeamMemberResult::Existing(member));
        }
        let count = MEMBER
            .count(connection, filter(&[("teamId", Compare::Equal(&team))]))
            .await?;
        let count = i64::try_from(count)
            .map_err(|_| AuthError::internal("Team membership count overflow"))?;
        let count = room.member_count.max(count);
        if count > room.member_count {
            let updated = iso(Utc::now());
            _ = MODEL
                .update(
                    connection,
                    filter(&scoped),
                    &[("memberCount", &count), ("updatedAt", &updated)],
                )
                .await?;
        }
        let mut insert = Bindings::default();
        if let Some(id) = self.new_id("teamMember")? {
            insert.text("id", Some(id));
        }
        insert.text("teamId", Some(team.to_owned()));
        insert.text("userId", Some(user.to_owned()));
        insert.text("membershipKey", Some(team_membership_key(team, user)?));
        insert.date("createdAt", Utc::now());
        let maximum = maximum.map(Value::number).transpose()?;
        let mut available = scoped.to_vec();
        if let Some(maximum) = &maximum {
            available.push(("memberCount", Compare::Less(maximum)));
        }
        let seat = MODEL
            .increment_one(
                connection,
                filter(&available),
                &[],
                &[("memberCount", &1_i32)],
            )
            .await?;
        if seat.is_none() {
            return Ok(AddTeamMemberResult::LimitReached);
        }
        let member = MEMBER
            .insert(connection, &insert.parameters())
            .await
            .and_then(decode_member);
        if member.is_err() {
            if let Err(error) = MODEL
                .increment_one(
                    connection,
                    filter(&scoped),
                    &[],
                    &[("memberCount", &-1_i32)],
                )
                .await
            {
                tracing::debug!(%error, "SQL Server could not release a failed team admission");
            }
        }
        member.map(AddTeamMemberResult::Added)
    }

    pub(super) async fn remove_team_member_on(
        &self,
        connection: &mut MssqlConnection,
        team: &str,
        user: &str,
    ) -> AuthResult<usize> {
        let team_key = [("id", Compare::Equal(&team))];
        let room = MODEL
            .first_for_update(connection, filter(&team_key))
            .await?;
        let member_key = [
            ("teamId", Compare::Equal(&team)),
            ("userId", Compare::Equal(&user)),
        ];
        let count = MEMBER.delete_many(connection, filter(&member_key)).await?;
        if count > 0 && room.is_some() {
            let count = i64::try_from(count)
                .map_err(|_| AuthError::internal("Team membership count overflow"))?;
            let protected = [
                ("id", Compare::Equal(&team)),
                ("memberCount", Compare::GreaterOrEqual(&count)),
            ];
            _ = MODEL
                .increment_one(
                    connection,
                    filter(&protected),
                    &[],
                    &[("memberCount", &-count)],
                )
                .await?;
        }
        usize::try_from(count).map_err(|_| AuthError::internal("Team membership count overflow"))
    }

    pub(super) async fn remove_user_team_memberships(
        &self,
        connection: &mut MssqlConnection,
        user: &str,
    ) -> AuthResult<()> {
        if !table_exists(connection).await? {
            return Ok(());
        }
        let scoped = [("userId", Compare::Equal(&user))];
        let rows = MEMBER
            .find_many(connection, &["teamId"], filter(&scoped), None, None, None)
            .await?;
        let team_ids = rows
            .iter()
            .map(|row| id(row, "teamId"))
            .collect::<AuthResult<BTreeSet<_>>>()?;
        for team in team_ids {
            _ = self.remove_team_member_on(connection, &team, user).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl TeamStore for MssqlStore {
    async fn create_team(&self, data: CreateTeam) -> AuthResult<Team> {
        let mut insert = Bindings::default();
        if let Some(id) = self.new_id("team")? {
            insert.text("id", Some(id));
        }
        insert.text("name", Some(data.name));
        insert.text("organizationId", Some(data.organization_id));
        insert.integer("memberCount", 0);
        insert.date("createdAt", data.updated_at.unwrap_or_else(Utc::now));
        if let Some(updated) = data.updated_at {
            insert.date("updatedAt", updated);
        }
        decode_team(
            MODEL
                .insert(&mut self.database.connect().await?, &insert.parameters())
                .await?,
        )
    }

    async fn get_team(&self, org: Option<&str>, team: &str) -> AuthResult<Option<Team>> {
        self.team_on(&mut self.database.connect().await?, org, team)
            .await
    }

    async fn list_teams(&self, org: &str) -> AuthResult<Vec<Team>> {
        let scoped = [("organizationId", Compare::Equal(&org))];
        default_page(
            self,
            MODEL,
            &mut self.database.connect().await?,
            &[],
            &scoped,
        )
        .await?
        .into_iter()
        .map(decode_team)
        .collect()
    }

    async fn update_team(&self, org: &str, team: &str, data: UpdateTeam) -> AuthResult<Team> {
        let mut patch = Bindings::default();
        if let Some(name) = data.name {
            patch.text("name", Some(name));
        }
        patch.date("updatedAt", Utc::now());
        let scoped = [
            ("id", Compare::Equal(&team)),
            ("organizationId", Compare::Equal(&org)),
        ];
        MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scoped),
                &patch.parameters(),
            )
            .await?
            .map(decode_team)
            .transpose()?
            .ok_or_else(missing_team)
    }

    async fn delete_team(&self, org: &str, team: &str) -> AuthResult<bool> {
        self.database
            .transaction(async |connection| {
                lock_organization_team_changes(connection, org).await?;
                let scoped = [
                    ("id", Compare::Equal(&team)),
                    ("organizationId", Compare::Equal(&org)),
                ];
                if MODEL
                    .first_for_update(connection, filter(&scoped))
                    .await?
                    .is_none()
                {
                    return Ok(false);
                }
                _ = MEMBER
                    .delete_many(connection, filter(&[("teamId", Compare::Equal(&team))]))
                    .await?;
                _ = MODEL.delete_many(connection, filter(&scoped)).await?;
                let scoped = [
                    ("organizationId", Compare::Equal(&org)),
                    ("status", Compare::Equal(&"pending")),
                ];
                let model = super::invitations::MODEL;
                let pending = model
                    .page_for_update(
                        connection,
                        filter(&scoped),
                        self.config.advanced.database.find_many_limit(),
                    )
                    .await?;
                let now = Utc::now();
                for row in pending {
                    let invite = super::invitations::decode(row)?;
                    if invite.expires_at <= now {
                        continue;
                    }
                    let Some(ids) = invite.team_id.as_deref() else {
                        continue;
                    };
                    if !ids.split(',').any(|id| id == team) {
                        continue;
                    }
                    let remaining: Vec<_> = ids.split(',').filter(|id| *id != team).collect();
                    let remaining = (!remaining.is_empty()).then(|| remaining.join(","));
                    let key = [("id", Compare::Equal(&invite.id))];
                    _ = model
                        .update(connection, filter(&key), &[("teamId", &remaining)])
                        .await?;
                }
                Ok(true)
            })
            .await
    }

    async fn get_team_member(&self, team: &str, user: &str) -> AuthResult<Option<TeamMember>> {
        team_member_on(&mut self.database.connect().await?, team, user).await
    }

    async fn add_team_member(
        &self,
        team: &str,
        user: &str,
        maximum: Option<f64>,
    ) -> AuthResult<AddTeamMemberResult> {
        self.database
            .transaction(async |connection| {
                self.admit_team_member_on(connection, team, user, maximum)
                    .await
            })
            .await
    }

    async fn remove_team_member(&self, team: &str, user: &str) -> AuthResult<usize> {
        self.database
            .transaction(async |connection| {
                self.remove_team_member_on(connection, team, user).await
            })
            .await
    }

    async fn list_team_members(&self, team: &str) -> AuthResult<Vec<TeamMember>> {
        let scoped = [("teamId", Compare::Equal(&team))];
        default_page(
            self,
            MEMBER,
            &mut self.database.connect().await?,
            &[],
            &scoped,
        )
        .await?
        .into_iter()
        .map(decode_member)
        .collect()
    }

    async fn list_user_teams(&self, user: &str) -> AuthResult<Vec<Team>> {
        let mut connection = self.database.connect().await?;
        let scoped = [("userId", Compare::Equal(&user))];
        let keys = default_page(self, MEMBER, &mut connection, &["teamId"], &scoped)
            .await?
            .into_iter()
            .map(|row| id(&row, "teamId"))
            .collect::<AuthResult<Vec<_>>>()?;
        let teams = related_by_ids(MODEL, &mut connection, &keys)
            .await?
            .into_iter()
            .map(decode_team)
            .map(|row| row.map(|row| (row.id.clone(), row)))
            .collect::<AuthResult<BTreeMap<_, _>>>()?;
        Ok(keys
            .iter()
            .filter_map(|id| teams.get(id).cloned())
            .collect())
    }
}

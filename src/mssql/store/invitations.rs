use super::{
    MssqlStore, default_page, filter, first, relation,
    values::{Bindings, id, iso, optional_text, required, timestamp},
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlRelation, Row, ToSql,
    records::{JoinedColumns, ToOneJoin},
};
use alibi_core::{
    AuthError, AuthResult, CreateInvitation, CreateMember, Invitation, InvitationStatus, Member,
    store::{InvitationCreateOptions, InvitationStore},
    types::AddTeamMemberResult,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

pub(super) const MODEL: MssqlRelation<'_> = relation("invitation");

pub(super) fn decode(row: Row) -> AuthResult<Invitation> {
    let team_id = if row.columns().iter().any(|column| column.name() == "teamId") {
        optional_text(&row, "teamId")?
    } else {
        None
    };
    Ok(Invitation {
        id: id(&row, "id")?,
        organization_id: id(&row, "organizationId")?,
        email: required::<&str>(&row, "email")?.to_owned(),
        role: optional_text(&row, "role")?,
        team_id,
        status: InvitationStatus::from(required::<&str>(&row, "status")?.to_owned()),
        inviter_id: id(&row, "inviterId")?,
        expires_at: timestamp(&row, "expiresAt")?,
        created_at: timestamp(&row, "createdAt")?,
    })
}

fn not_found() -> AuthError {
    AuthError::not_found("Invitation not found")
}

async fn patch(
    connection: &mut MssqlConnection,
    conditions: &[(&str, Compare<'_>)],
    assignments: &[(&str, &dyn ToSql)],
) -> AuthResult<Option<Invitation>> {
    MODEL
        .update(connection, filter(conditions), assignments)
        .await?
        .map(decode)
        .transpose()
}

#[async_trait]
impl InvitationStore for MssqlStore {
    async fn create_invitation(&self, data: CreateInvitation) -> AuthResult<Invitation> {
        self.create_invitation_with_options(data, InvitationCreateOptions::default())
            .await
    }

    async fn create_invitation_with_options(
        &self,
        data: CreateInvitation,
        options: InvitationCreateOptions,
    ) -> AuthResult<Invitation> {
        let mut insert = Bindings::default();
        self.bind_id(&mut insert, "invitation", options.id)?;
        insert.text("organizationId", Some(data.organization_id));
        insert.text("email", Some(data.email));
        insert.text("role", Some(data.role));
        insert.text("inviterId", Some(data.inviter_id));
        insert.text(
            "status",
            Some(options.status.unwrap_or_default().to_string()),
        );
        insert.date("expiresAt", data.expires_at);
        insert.date("createdAt", options.created_at.unwrap_or_else(Utc::now));
        if let Some(teams) = data.team_id {
            insert.text("teamId", Some(teams));
        }
        decode(
            MODEL
                .insert(&mut self.database.connect().await?, &insert.parameters())
                .await?,
        )
    }

    async fn get_invitation_by_id(&self, id: &str) -> AuthResult<Option<Invitation>> {
        first(
            MODEL,
            &mut self.database.connect().await?,
            &[("id", Compare::Equal(&id))],
        )
        .await?
        .map(decode)
        .transpose()
    }

    async fn get_pending_invitation(
        &self,
        org: &str,
        email: &str,
    ) -> AuthResult<Option<Invitation>> {
        let page = self.pending_invitation_page(org, Some(email)).await?;
        let now = Utc::now();
        Ok(page.into_iter().find(|row| row.expires_at > now))
    }

    async fn pending_invitation_page(
        &self,
        org: &str,
        email: Option<&str>,
    ) -> AuthResult<Vec<Invitation>> {
        let email = email.map(str::to_lowercase);
        let mut scoped = vec![
            ("organizationId", Compare::Equal(&org)),
            ("status", Compare::Equal(&"pending")),
        ];
        if let Some(email) = &email {
            scoped.push(("email", Compare::Equal(email)));
        }
        default_page(
            self,
            MODEL,
            &mut self.database.connect().await?,
            &[],
            &scoped,
        )
        .await?
        .into_iter()
        .map(decode)
        .collect()
    }

    async fn update_invitation_expiry(
        &self,
        id: &str,
        expires: DateTime<Utc>,
    ) -> AuthResult<Invitation> {
        let expires = iso(expires);
        patch(
            &mut self.database.connect().await?,
            &[("id", Compare::Equal(&id))],
            &[("expiresAt", &expires)],
        )
        .await?
        .ok_or_else(not_found)
    }

    async fn update_invitation_status(
        &self,
        id: &str,
        status: InvitationStatus,
    ) -> AuthResult<Invitation> {
        let status = status.to_string();
        patch(
            &mut self.database.connect().await?,
            &[("id", Compare::Equal(&id))],
            &[("status", &status)],
        )
        .await?
        .ok_or_else(not_found)
    }

    async fn update_invitation_status_if_status(
        &self,
        id: &str,
        expected: InvitationStatus,
        status: InvitationStatus,
    ) -> AuthResult<Option<Invitation>> {
        let expected = expected.to_string();
        let status = status.to_string();
        let scoped = [
            ("id", Compare::Equal(&id)),
            ("status", Compare::Equal(&expected)),
        ];
        patch(
            &mut self.database.connect().await?,
            &scoped,
            &[("status", &status)],
        )
        .await
    }

    async fn list_organization_invitations(&self, org: &str) -> AuthResult<Vec<Invitation>> {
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
        .map(decode)
        .collect()
    }

    async fn count_pending_organization_invitations(&self, org: &str) -> AuthResult<i64> {
        let expires = iso(Utc::now());
        let scoped = [
            ("organizationId", Compare::Equal(&org)),
            ("status", Compare::Equal(&"pending")),
            ("expiresAt", Compare::Greater(&expires)),
        ];
        let count = MODEL
            .count(&mut self.database.connect().await?, filter(&scoped))
            .await?;
        i64::try_from(count).map_err(|_| AuthError::internal("Invitation count overflow"))
    }

    async fn list_user_invitations(&self, email: &str) -> AuthResult<Vec<Invitation>> {
        let email = email.to_lowercase();
        let scoped = [("email", Compare::Equal(&email))];
        default_page(
            self,
            MODEL,
            &mut self.database.connect().await?,
            &[],
            &scoped,
        )
        .await?
        .into_iter()
        .map(decode)
        .collect()
    }

    async fn list_pending_user_invitations_with_organization_names(
        &self,
        email: &str,
    ) -> AuthResult<Option<Vec<(Invitation, Option<String>)>>> {
        const ORGANIZATION_NAME: &str = "__alibi_organization_name";
        let email = email.to_lowercase();
        let scoped = [("email", Compare::Equal(&email))];
        let rows = MODEL
            .join_page(
                &mut self.database.connect().await?,
                filter(&scoped),
                self.config.advanced.database.find_many_limit(),
                ToOneJoin {
                    related: super::organizations::MODEL,
                    foreign_key: "organizationId",
                    columns: JoinedColumns::BaseWith {
                        field: "name",
                        alias: ORGANIZATION_NAME,
                    },
                },
            )
            .await?;
        let mut pending = Vec::new();
        for row in rows {
            let name = optional_text(&row, ORGANIZATION_NAME)?;
            let invitation = decode(row)?;
            if invitation.status == InvitationStatus::Pending {
                pending.push((invitation, name));
            }
        }
        Ok(Some(pending))
    }

    async fn update_invitation_team_ids(
        &self,
        id: &str,
        teams: Option<String>,
    ) -> AuthResult<Invitation> {
        patch(
            &mut self.database.connect().await?,
            &[("id", Compare::Equal(&id))],
            &[("teamId", &teams)],
        )
        .await?
        .ok_or_else(not_found)
    }

    async fn accept_invitation_with_teams(
        &self,
        invitation_id: &str,
        user_id: &str,
        token: &str,
        team_limits: &[(String, Option<f64>)],
        membership_limit: Option<usize>,
    ) -> AuthResult<Option<(Invitation, Member)>> {
        self.database
            .transaction(async |connection| {
                let key = [("id", Compare::Equal(&invitation_id))];
                let Some(initial) = first(MODEL, connection, &key)
                    .await?
                    .map(decode)
                    .transpose()?
                else {
                    return Ok(None);
                };
                if initial.status != InvitationStatus::Pending || initial.expires_at < Utc::now() {
                    return Ok(None);
                }
                let user = self
                    .lock_user_on(connection, user_id)
                    .await?
                    .ok_or(AuthError::UserNotFound)?;
                let organization_id = initial.organization_id;
                super::teams::lock_organization_team_changes(connection, &organization_id).await?;
                let scope = [("id", Compare::Equal(&organization_id))];
                let Some(_) = super::organizations::MODEL
                    .first_for_update(connection, filter(&scope))
                    .await?
                else {
                    return Err(AuthError::bad_request("Organization not found"));
                };
                let Some(invitation) = MODEL
                    .first_for_update(connection, filter(&key))
                    .await?
                    .map(decode)
                    .transpose()?
                else {
                    return Ok(None);
                };
                if invitation.status != InvitationStatus::Pending
                    || invitation.expires_at < Utc::now()
                {
                    return Ok(None);
                }
                if user
                    .email
                    .as_deref()
                    .is_none_or(|email| email.to_lowercase() != invitation.email.to_lowercase())
                {
                    return Err(AuthError::forbidden("This invitation is not for you"));
                }
                let now = iso(Utc::now());
                let session_scope = [
                    ("token", Compare::Equal(&token)),
                    ("userId", Compare::Equal(&user_id)),
                    ("expiresAt", Compare::GreaterOrEqual(&now)),
                ];
                if super::sessions::MODEL
                    .first_for_update(connection, filter(&session_scope))
                    .await?
                    .is_none()
                {
                    return Err(AuthError::SessionNotFound);
                }
                if let Some(maximum) = membership_limit {
                    let scoped = [("organizationId", Compare::Equal(&organization_id))];
                    let count = super::members::MODEL
                        .count(connection, filter(&scoped))
                        .await?;
                    if count >= u64::try_from(maximum).unwrap_or(u64::MAX) {
                        return Err(AuthError::bad_request(
                            "Organization membership limit reached",
                        ));
                    }
                }
                let teams = invitation
                    .team_id
                    .as_deref()
                    .filter(|ids| !ids.is_empty())
                    .unwrap_or_default();
                let requested: Vec<_> = teams.split(',').filter(|_| !teams.is_empty()).collect();
                for id in &requested {
                    if self
                        .team_on(connection, Some(&organization_id), id)
                        .await?
                        .is_none()
                    {
                        return Err(AuthError::bad_request("Team not found"));
                    }
                    let maximum = team_limits
                        .iter()
                        .find(|(team, _)| team == *id)
                        .and_then(|(_, maximum)| *maximum);
                    if matches!(
                        self.admit_team_member_on(connection, id, user_id, maximum)
                            .await?,
                        AddTeamMemberResult::LimitReached
                    ) {
                        return Err(AuthError::Upstream {
                            status: 403,
                            code: "TEAM_MEMBER_LIMIT_REACHED",
                            message: "Team member limit reached",
                        });
                    }
                }
                let member = self
                    .insert_member(
                        connection,
                        CreateMember::new(
                            &organization_id,
                            user_id,
                            invitation.role.as_deref().unwrap_or_default(),
                        ),
                        None,
                    )
                    .await?;
                _ = self
                    .update_session_context_on(
                        connection,
                        token,
                        "activeOrganizationId",
                        Some(&organization_id),
                    )
                    .await?;
                if let [only_team] = requested.as_slice() {
                    _ = self
                        .update_session_context_on(
                            connection,
                            token,
                            "activeTeamId",
                            Some(only_team),
                        )
                        .await?;
                }
                let scoped = [
                    ("id", Compare::Equal(&invitation_id)),
                    ("status", Compare::Equal(&"pending")),
                ];
                let accepted = patch(connection, &scoped, &[("status", &"accepted")])
                    .await?
                    .ok_or_else(not_found)?;
                Ok(Some((accepted, member)))
            })
            .await
    }
}

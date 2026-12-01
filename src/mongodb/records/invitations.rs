use super::{bson_date, compare, decode_record};
use crate::mongodb::{MongoAdapter, MongoOperations, MongoOperator, MongoPredicate, MongoQuery};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::store::{InvitationCreateOptions, InvitationStore};
use alibi_core::{AuthError, AuthResult, CreateInvitation, Invitation, InvitationStatus};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

const MODEL: &str = "invitation";

fn id_filter(id: &str) -> MongoPredicate {
    MongoPredicate::equal("id", id)
}

fn organization(id: &str) -> MongoPredicate {
    MongoPredicate::equal("organizationId", id)
}

fn email(value: &str) -> MongoPredicate {
    MongoPredicate::equal("email", value.to_lowercase())
}

fn pending() -> MongoPredicate {
    MongoPredicate::equal("status", "pending")
}

fn unexpired() -> MongoPredicate {
    compare(
        "expiresAt",
        MongoOperator::GreaterThan,
        bson_date(Utc::now()),
    )
}

fn not_found() -> AuthError {
    AuthError::not_found("Invitation not found")
}

impl MongoOperations<'_> {
    async fn read_invitation(
        &mut self,
        filter: &[MongoPredicate],
    ) -> AuthResult<Option<Invitation>> {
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

    async fn invitation_page(&mut self, filter: &[MongoPredicate]) -> AuthResult<Vec<Invitation>> {
        self.find_many(
            MODEL,
            MongoQuery {
                filter,
                ..MongoQuery::default()
            },
        )
        .await?
        .into_iter()
        .map(decode_record)
        .collect()
    }

    async fn patch_invitation(
        &mut self,
        filter: &[MongoPredicate],
        data: Document,
    ) -> AuthResult<Option<Invitation>> {
        self.update(MODEL, filter, data)
            .await?
            .map(decode_record)
            .transpose()
    }
}

#[async_trait]
impl InvitationStore for MongoAdapter {
    async fn create_invitation(&self, data: CreateInvitation) -> AuthResult<Invitation> {
        self.create_invitation_with_options(data, InvitationCreateOptions::default())
            .await
    }

    async fn create_invitation_with_options(
        &self,
        data: CreateInvitation,
        options: InvitationCreateOptions,
    ) -> AuthResult<Invitation> {
        let mut row = doc! {
            "organizationId": data.organization_id, "email": data.email, "role": data.role,
            "inviterId": data.inviter_id, "expiresAt": bson_date(data.expires_at),
            "status": options.status.unwrap_or_default().to_string(),
            "createdAt": bson_date(options.created_at.unwrap_or_else(Utc::now)),
        };
        if let Some(team_id) = data.team_id {
            _ = row.insert("teamId", team_id);
        }
        if let Some(id) = options.id.filter(|id| !id.is_empty()) {
            _ = row.insert("id", id);
        }
        decode_record(self.operations().create(MODEL, row).await?)
    }

    async fn get_invitation_by_id(&self, id: &str) -> AuthResult<Option<Invitation>> {
        self.operations().read_invitation(&[id_filter(id)]).await
    }

    async fn get_pending_invitation(
        &self,
        org: &str,
        address: &str,
    ) -> AuthResult<Option<Invitation>> {
        self.operations()
            .read_invitation(&[organization(org), email(address), pending(), unexpired()])
            .await
    }

    async fn pending_invitation_page(
        &self,
        org: &str,
        address: Option<&str>,
    ) -> AuthResult<Vec<Invitation>> {
        let mut filter = vec![organization(org), pending()];
        if let Some(address) = address {
            filter.push(email(address));
        }
        self.operations().invitation_page(&filter).await
    }

    async fn update_invitation_expiry(
        &self,
        id: &str,
        expiry: DateTime<Utc>,
    ) -> AuthResult<Invitation> {
        self.operations()
            .patch_invitation(&[id_filter(id)], doc! { "expiresAt": bson_date(expiry) })
            .await?
            .ok_or_else(not_found)
    }

    async fn update_invitation_team_ids(
        &self,
        id: &str,
        teams: Option<String>,
    ) -> AuthResult<Invitation> {
        self.operations()
            .patch_invitation(
                &[id_filter(id)],
                doc! { "teamId": teams.map_or(Bson::Null, Bson::String) },
            )
            .await?
            .ok_or_else(not_found)
    }

    async fn update_invitation_status(
        &self,
        id: &str,
        status: InvitationStatus,
    ) -> AuthResult<Invitation> {
        self.operations()
            .patch_invitation(&[id_filter(id)], doc! { "status": status.to_string() })
            .await?
            .ok_or_else(not_found)
    }

    async fn update_invitation_status_if_status(
        &self,
        id: &str,
        expected: InvitationStatus,
        status: InvitationStatus,
    ) -> AuthResult<Option<Invitation>> {
        self.operations()
            .patch_invitation(
                &[
                    id_filter(id),
                    MongoPredicate::equal("status", expected.to_string()),
                ],
                doc! { "status": status.to_string() },
            )
            .await
    }

    async fn list_organization_invitations(&self, org: &str) -> AuthResult<Vec<Invitation>> {
        self.operations()
            .invitation_page(&[organization(org)])
            .await
    }

    async fn count_pending_organization_invitations(&self, org: &str) -> AuthResult<i64> {
        let count = self
            .operations()
            .count(MODEL, &[organization(org), pending(), unexpired()])
            .await?;
        i64::try_from(count).map_err(|_| AuthError::internal("Invitation count overflow"))
    }

    async fn list_user_invitations(&self, address: &str) -> AuthResult<Vec<Invitation>> {
        self.operations().invitation_page(&[email(address)]).await
    }
}

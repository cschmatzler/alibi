use super::{bson_date, columns, date, document_metadata, equals, optional, optional_text, text};
use crate::mongodb::{MongoOperations, MongoOperator, MongoPredicate};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::AuthResult;
use alibi_core::store::{CreateOAuthToken, OAuthToken, OAuthTokenKind};
use chrono::{DateTime, Utc};

pub(super) const ACCESS: &str = "oauthAccessToken";
pub(super) const REFRESH: &str = "oauthRefreshToken";
const FIELDS: &[&str] = &[
    "referenceId",
    "resources",
    "requestedUserInfoClaims",
    "refreshId",
    "revoked",
    "rotatedAt",
    "rotationReplayResponse",
    "rotationReplayExpiresAt",
    "authTime",
    "confirmation",
    "scopes",
];
const REFRESH_ONLY: &[&str] = &[
    "rotatedAt",
    "rotationReplayResponse",
    "rotationReplayExpiresAt",
    "authTime",
];
const DATES: &[&str] = &[
    "revoked",
    "rotatedAt",
    "rotationReplayExpiresAt",
    "authTime",
];

pub(super) const fn model(kind: OAuthTokenKind) -> &'static str {
    match kind {
        OAuthTokenKind::Access => ACCESS,
        OAuthTokenKind::Refresh => REFRESH,
    }
}

pub(super) fn read_token(row: Document) -> AuthResult<OAuthToken> {
    Ok(OAuthToken {
        id: text(&row, "id")?,
        token: text(&row, "token")?,
        client_id: text(&row, "clientId")?,
        user_id: optional_text(&row, "userId")?,
        session_id: optional_text(&row, "sessionId")?,
        authorization_code_id: optional_text(&row, "authorizationCodeId")?,
        created_at: date(&row, "createdAt")?,
        expires_at: date(&row, "expiresAt")?,
        metadata: document_metadata(row, Some(FIELDS), &["confirmation"])?,
    })
}

impl MongoOperations<'_> {
    pub(super) async fn insert_oauth_token(
        &mut self,
        kind: OAuthTokenKind,
        data: CreateOAuthToken,
    ) -> AuthResult<OAuthToken> {
        let allowed: Vec<_> = FIELDS
            .iter()
            .copied()
            .filter(|field| match kind {
                OAuthTokenKind::Access => !REFRESH_ONLY.contains(field),
                OAuthTokenKind::Refresh => *field != "refreshId",
            })
            .collect();
        let mut row = columns(data.metadata, Some(&allowed), &["confirmation"], DATES)?;
        row.extend(doc! {
            "token": data.token, "clientId": data.client_id, "userId": optional(data.user_id),
            "sessionId": optional(data.session_id), "authorizationCodeId": optional(data.authorization_code_id),
            "createdAt": bson_date(data.created_at), "expiresAt": bson_date(data.expires_at),
        });
        read_token(self.create(model(kind), row).await?)
    }

    pub(in crate::mongodb::records) async fn oauth_session_tokens(
        &mut self,
        kind: OAuthTokenKind,
        session: &str,
    ) -> AuthResult<Vec<OAuthToken>> {
        self.oauth_page(model(kind), &[equals("sessionId", session)], read_token)
            .await
    }

    pub(super) async fn claim_oauth_refresh(
        &mut self,
        filter: MongoPredicate,
        row: Document,
    ) -> AuthResult<bool> {
        Ok(self
            .update(
                REFRESH,
                &[filter, MongoPredicate::equal("revoked", Bson::Null)],
                row,
            )
            .await?
            .is_some())
    }

    pub(super) async fn rotate_oauth_refresh(
        &mut self,
        filter: MongoPredicate,
        at: DateTime<Utc>,
        replay_expires: Option<DateTime<Utc>>,
    ) -> AuthResult<bool> {
        let mut row = doc! { "revoked": bson_date(at), "rotatedAt": bson_date(at) };
        if let Some(expires) = replay_expires {
            _ = row.insert("rotationReplayExpiresAt", bson_date(expires));
        }
        self.claim_oauth_refresh(filter, row).await
    }

    pub(super) async fn delete_oauth_token_pair(
        &mut self,
        filter: &[MongoPredicate],
        only_linked_access: bool,
    ) -> AuthResult<()> {
        let mut access_filter = filter.to_vec();
        if only_linked_access {
            access_filter.push(MongoPredicate {
                operator: MongoOperator::NotEqual,
                ..MongoPredicate::equal("refreshId", Bson::Null)
            });
        }
        _ = self.delete_many(ACCESS, &access_filter).await?;
        _ = self.delete_many(REFRESH, filter).await?;
        // A token issued between the first two deletes is still in this pair.
        _ = self.delete_many(ACCESS, &access_filter).await?;
        Ok(())
    }
}

use super::{bson_date, date, optional_date, optional_text, text};
use crate::mongodb::{MongoAdapter, MongoOperations, MongoPredicate, MongoQuery, MongoResult};
use ::mongodb::bson::{Document, doc};
use alibi_core::store::JwkStore;
use alibi_core::{AuthResult, CreateJwk, Jwk};
use async_trait::async_trait;

const MODEL: &str = "jwks";

fn decode(row: Document) -> MongoResult<Jwk> {
    Ok(Jwk {
        id: text(&row, "id")?,
        public_key: text(&row, "publicKey")?,
        private_key: text(&row, "privateKey")?,
        created_at: date(&row, "createdAt")?,
        expires_at: optional_date(&row, "expiresAt")?,
        alg: optional_text(&row, "alg")?,
        crv: optional_text(&row, "crv")?,
    })
}

impl MongoOperations<'_> {
    pub(super) async fn insert_jwk(&mut self, data: CreateJwk) -> MongoResult<Jwk> {
        let mut row = doc! {
            "publicKey": data.public_key,
            "privateKey": data.private_key,
            "createdAt": bson_date(data.created_at),
        };
        for (field, value) in [("id", data.id), ("alg", data.alg), ("crv", data.crv)] {
            if let Some(value) = value {
                _ = row.insert(field, value);
            }
        }
        if let Some(expiry) = data.expires_at {
            _ = row.insert("expiresAt", bson_date(expiry));
        }
        decode(self.create(MODEL, row).await?)
    }

    pub(super) async fn read_jwk(&mut self, id: &str) -> MongoResult<Option<Jwk>> {
        self.find_one(
            MODEL,
            MongoQuery {
                filter: &[MongoPredicate::equal("id", id)],
                ..MongoQuery::default()
            },
        )
        .await?
        .map(decode)
        .transpose()
    }

    pub(super) async fn read_jwks(&mut self) -> MongoResult<Vec<Jwk>> {
        self.find_many(MODEL, MongoQuery::default())
            .await?
            .into_iter()
            .map(decode)
            .collect()
    }
}

#[async_trait]
impl JwkStore for MongoAdapter {
    async fn list_jwks(&self) -> AuthResult<Vec<Jwk>> {
        Ok(self.operations().read_jwks().await?)
    }

    async fn get_jwk_by_id(&self, id: &str) -> AuthResult<Option<Jwk>> {
        Ok(self.operations().read_jwk(id).await?)
    }

    async fn create_jwk(&self, data: CreateJwk) -> AuthResult<Jwk> {
        Ok(self.operations().insert_jwk(data).await?)
    }
}

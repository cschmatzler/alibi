use super::{decode_record, to_bson};
use crate::mongodb::{MongoAdapter, MongoOperations, MongoPredicate, MongoQuery};
use ::mongodb::bson::{Bson, doc};
use alibi_core::store::PasskeyStore;
use alibi_core::types::UpdatePasskeyAuthentication;
use alibi_core::utils::json::{JsString, JsValue};
use alibi_core::{AuthError, AuthResult, CreatePasskey, Passkey};
use async_trait::async_trait;

const MODEL: &str = "passkey";

fn counter(value: u64) -> Bson {
    i64::try_from(value).map_or_else(
        |_| to_bson(&JsValue::from(serde_json::Value::from(value))),
        Bson::Int64,
    )
}

impl MongoOperations<'_> {
    pub(super) async fn insert_passkey(&mut self, mut data: CreatePasskey) -> AuthResult<Passkey> {
        data.normalize_created_at()?;
        let mut row = doc! {
            "userId": data.user_id,
            "credentialID": data.credential_id,
            "publicKey": data.public_key,
            "counter": counter(data.counter),
            "deviceType": data.device_type,
            "backedUp": data.backed_up,
        };
        for (field, value) in [
            ("name", data.name),
            ("transports", data.transports),
            ("createdAt", data.created_at),
            ("aaguid", data.aaguid),
        ] {
            if !value.is_undefined() {
                _ = row.insert(field, to_bson(&value));
            }
        }
        decode_record(self.create(MODEL, row).await?)
    }

    async fn read_passkey(&mut self, field: &str, value: &str) -> AuthResult<Option<Passkey>> {
        self.find_one(
            MODEL,
            MongoQuery {
                filter: &[MongoPredicate::equal(field, value)],
                ..MongoQuery::default()
            },
        )
        .await?
        .map(decode_record)
        .transpose()
    }
}

#[async_trait]
impl PasskeyStore for MongoAdapter {
    async fn create_passkey(&self, data: CreatePasskey) -> AuthResult<Passkey> {
        self.operations().insert_passkey(data).await
    }

    async fn get_passkey_by_id(&self, id: &str) -> AuthResult<Option<Passkey>> {
        self.operations().read_passkey("id", id).await
    }

    async fn get_passkey_by_credential_id(
        &self,
        credential_id: &str,
    ) -> AuthResult<Option<Passkey>> {
        self.operations()
            .read_passkey("credentialID", credential_id)
            .await
    }

    async fn list_passkeys_by_user(&self, user_id: &str) -> AuthResult<Vec<Passkey>> {
        self.operations()
            .find_many(
                MODEL,
                MongoQuery {
                    filter: &[MongoPredicate::equal("userId", user_id)],
                    ..MongoQuery::default()
                },
            )
            .await?
            .into_iter()
            .map(decode_record)
            .collect()
    }

    async fn update_passkey_authentication(
        &self,
        id: &str,
        update: UpdatePasskeyAuthentication,
    ) -> AuthResult<Option<Passkey>> {
        self.operations().update(MODEL, &[MongoPredicate::equal("id", id)], doc! {
            "counter": counter(update.counter), "backedUp": update.backed_up, "deviceType": update.device_type,
        }).await?.map(decode_record).transpose()
    }

    async fn update_passkey_name(&self, id: &str, name: &JsString) -> AuthResult<Passkey> {
        let row = self
            .operations()
            .update(
                MODEL,
                &[MongoPredicate::equal("id", id)],
                doc! {
                    "name": name.to_utf8_binding(),
                },
            )
            .await?
            .ok_or_else(|| AuthError::not_found("Passkey not found"))?;
        decode_record(row)
    }

    async fn delete_passkey(&self, id: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(MODEL, &[MongoPredicate::equal("id", id)])
            .await?)
    }
}

use super::{bson_date, date, from_bson, text};
use crate::mongodb::{
    MongoAdapter, MongoError, MongoOperations, MongoPredicate, MongoQuery, MongoResult,
};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::store::WalletAddressStore;
use alibi_core::{AuthError, AuthResult, CreateWalletAddress, WalletAddress};
use async_trait::async_trait;
use chrono::Utc;

pub(super) const MODEL: &str = "walletAddress";
const USER: &str = "user";
const OWNER_FENCE: &str = "_alibiWalletOwnerWriteFence";

fn decode(row: Document) -> MongoResult<WalletAddress> {
    Ok(WalletAddress {
        id: text(&row, "id")?,
        user_id: text(&row, "userId")?,
        address: text(&row, "address")?,
        chain_id: row
            .get("chainId")
            .cloned()
            .and_then(|value| from_bson(value).as_f64())
            .ok_or_else(|| MongoError::InvalidField("chainId".to_owned()))?,
        is_primary: row.get_bool("isPrimary").unwrap_or(false),
        created_at: date(&row, "createdAt")?,
    })
}

pub(super) fn validate_chain(chain_id: f64) -> AuthResult<()> {
    if chain_id.is_finite() {
        Ok(())
    } else {
        Err(AuthError::bad_request("Wallet chain ID must be finite"))
    }
}

impl MongoOperations<'_> {
    /// An actual write keeps a concurrent user deletion from committing
    /// against a snapshot that predates this wallet. Restore the original
    /// document within the same transaction so the fence is never persisted.
    async fn lock_wallet_owner(&mut self, id: &str) -> MongoResult<Option<String>> {
        self.fence_record(USER, &[MongoPredicate::equal("id", id)], OWNER_FENCE)
            .await?
            .map(|owner| text(&owner, "id"))
            .transpose()
    }

    pub(super) async fn insert_wallet(
        &mut self,
        data: CreateWalletAddress,
    ) -> MongoResult<Option<WalletAddress>> {
        let adapter = self.adapter;
        let _guard = if self.session.is_none() {
            Some(adapter.wallet_ownership.lock().await)
        } else {
            None
        };
        let Some(user_id) = self.lock_wallet_owner(&data.user_id).await? else {
            return Ok(None);
        };
        let row = self
            .create(
                MODEL,
                doc! {
                    "userId": user_id, "address": data.address, "chainId": data.chain_id,
                    "isPrimary": data.is_primary, "createdAt": bson_date(Utc::now()),
                },
            )
            .await?;
        decode(row).map(Some)
    }

    pub(super) async fn delete_user_and_wallets(&mut self, id: &str) -> MongoResult<()> {
        let adapter = self.adapter;
        let has_wallets = adapter.models.contains_key(MODEL);
        let _guard = if has_wallets && self.session.is_none() {
            Some(adapter.wallet_ownership.lock().await)
        } else {
            None
        };
        self.delete(USER, &[MongoPredicate::equal("id", id)])
            .await?;
        if has_wallets {
            _ = self
                .delete_many(MODEL, &[MongoPredicate::equal("userId", id)])
                .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl WalletAddressStore for MongoAdapter {
    async fn get_wallet_address(
        &self,
        address: &str,
        chain_id: Option<f64>,
    ) -> AuthResult<Option<WalletAddress>> {
        let mut filter = vec![MongoPredicate::equal("address", address)];
        if let Some(chain_id) = chain_id {
            filter.push(MongoPredicate::equal("chainId", Bson::Double(chain_id)));
        }
        Ok(self
            .operations()
            .find_one(
                MODEL,
                MongoQuery {
                    filter: &filter,
                    ..MongoQuery::default()
                },
            )
            .await?
            .map(decode)
            .transpose()?)
    }

    async fn create_wallet_address(&self, data: CreateWalletAddress) -> AuthResult<WalletAddress> {
        validate_chain(data.chain_id)?;
        self.transaction(move |mut operations| {
            let data = data.clone();
            Box::pin(async move { operations.insert_wallet(data).await })
        })
        .await?
        .ok_or(AuthError::UserNotFound)
    }
}

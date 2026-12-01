use super::StatelessStore;
use crate::store::WalletAddressStore;
use crate::{AuthError, AuthResult, CreateWalletAddress, DatabaseError, WalletAddress};
use async_trait::async_trait;

#[async_trait]
impl WalletAddressStore for StatelessStore {
    async fn get_wallet_address(
        &self,
        address: &str,
        chain_id: Option<f64>,
    ) -> AuthResult<Option<WalletAddress>> {
        Ok(self
            .lock()?
            .wallets
            .values()
            .find(|wallet| {
                wallet.address == address
                    && chain_id.is_none_or(|chain_id| {
                        // Better Auth's memory predicate uses Number equality.
                        #[expect(
                            clippy::float_cmp,
                            reason = "This is an identifier equality check"
                        )]
                        let matches = wallet.chain_id == chain_id;
                        matches
                    })
            })
            .cloned())
    }

    async fn create_wallet_address(&self, data: CreateWalletAddress) -> AuthResult<WalletAddress> {
        if !data.chain_id.is_finite() {
            return Err(AuthError::bad_request("Wallet chain ID must be finite"));
        }
        let id = self.generate_model_id("walletAddress")?;
        let mut state = self.lock()?;
        let owner = self.user_key(&data.user_id);
        let (_, owner) = state
            .users
            .iter()
            .find(|(key, _)| *key == owner)
            .ok_or(AuthError::UserNotFound)?;
        let wallet = WalletAddress {
            id: id.clone(),
            user_id: owner.id.clone(),
            address: data.address,
            chain_id: data.chain_id,
            is_primary: data.is_primary,
            created_at: chrono::Utc::now(),
        };
        let indexmap::map::Entry::Vacant(slot) = state.wallets.entry(id) else {
            return Err(
                DatabaseError::Constraint("duplicate key for wallet primary ID".into()).into(),
            );
        };
        _ = slot.insert(wallet.clone());
        Ok(wallet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CreateUser;
    use crate::store::stateless::StatelessSchema;
    use crate::store::{UserStore, transaction};
    use std::sync::Arc;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn staged_wallet_cannot_commit_after_its_owner_is_deleted() {
        let store = Arc::new(StatelessStore::with_in_memory_sessions(100));
        let owner = store
            .create_user(CreateUser::new().with_email("wallet-owner@example.test"))
            .await
            .unwrap();
        let user_id = owner.id.clone();
        let snapshot_store = store.clone();
        let (staged, entered) = oneshot::channel();
        let (release, blocked) = oneshot::channel();
        let insert = tokio::spawn(async move {
            transaction::<StatelessSchema, _, _>(snapshot_store.as_ref(), move |tx| {
                Box::pin(async move {
                    tx.create_wallet_address(CreateWalletAddress::new(user_id, "wallet", 7.0))
                        .await?;
                    staged.send(()).unwrap();
                    blocked.await.unwrap();
                    Ok(())
                })
            })
            .await
        });
        entered.await.unwrap();
        store.delete_user(&owner.id).await.unwrap();
        release.send(()).unwrap();
        assert!(matches!(
            insert.await.unwrap(),
            Err(AuthError::UserNotFound)
        ));
        assert!(
            store
                .get_wallet_address("wallet", None)
                .await
                .unwrap()
                .is_none()
        );
    }
}

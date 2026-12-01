//! Managed key rows live for this store instance, including expired signing keys.
use crate::store::JwkStore;
use crate::store::stateless::StatelessStore;
use crate::{AuthResult, CreateJwk, DatabaseError, Jwk};
use async_trait::async_trait;

#[async_trait]
impl JwkStore for StatelessStore {
    async fn list_jwks(&self) -> AuthResult<Vec<Jwk>> {
        Ok(self
            .find_many_limit
            .collect(self.lock()?.jwks.values().cloned()))
    }

    async fn get_jwk_by_id(&self, id: &str) -> AuthResult<Option<Jwk>> {
        Ok(self.lock()?.jwks.get(id).cloned())
    }

    async fn create_jwk(&self, data: CreateJwk) -> AuthResult<Jwk> {
        let key = Jwk {
            id: match data.id {
                Some(id) => id,
                None => self.generate_model_id("jwks")?,
            },
            public_key: data.public_key,
            private_key: data.private_key,
            created_at: data.created_at,
            expires_at: data.expires_at,
            alg: data.alg,
            crv: data.crv,
        };
        insert_key(&mut self.lock()?.jwks, key.clone())?;
        Ok(key)
    }
}

pub(super) fn insert_key(keys: &mut indexmap::IndexMap<String, Jwk>, key: Jwk) -> AuthResult<()> {
    let indexmap::map::Entry::Vacant(slot) = keys.entry(key.id.clone()) else {
        return Err(DatabaseError::Constraint("duplicate JWK primary ID".into()).into());
    };
    _ = slot.insert(key);
    Ok(())
}

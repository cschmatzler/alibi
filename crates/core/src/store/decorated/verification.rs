use crate::store::{PluginStore, VerificationStore};
use crate::verification::{
    VerificationCreatedObservers, VerificationCreation, VerificationPublication,
    VerificationSnapshot,
};
use crate::{AuthResult, AuthSchema, AuthVerification, CreateVerification};
use async_trait::async_trait;

impl<S: AuthSchema> PluginStore<S> {
    fn observe_verification_creation(&self, identifier: &str, value: &str) {
        if let Some(observers) = self
            .projection_context
            .extensions
            .get::<VerificationCreatedObservers>()
        {
            for observer in &observers.0 {
                observer(identifier, value);
            }
        }
    }
}

#[async_trait]
impl<S: AuthSchema> VerificationStore<S> for PluginStore<S> {
    fn verification_field_storage(&self) -> Option<crate::field_policy::AdapterFieldStorage> {
        self.inner.verification_field_storage()
    }

    async fn get_latest_verification_record(
        &self,
        identifier: &str,
        config: &crate::config::VerificationConfig,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.inner
            .get_latest_verification_record(identifier, config)
            .await
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let created = self
            .inner
            .create_verification_record(data, publication)
            .await?;
        if let Some(snapshot) = &created {
            let snapshot = snapshot.data();
            if let (Some(identifier), Some(value)) = (
                snapshot
                    .get("identifier")
                    .and_then(crate::utils::json::JsValue::as_str),
                snapshot
                    .get("value")
                    .and_then(crate::utils::json::JsValue::as_str),
            ) {
                self.observe_verification_creation(identifier, value);
            }
        }
        Ok(created)
    }
    async fn consume_verification_snapshot(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        self.inner.consume_verification_snapshot(identifier).await
    }
    async fn consume_verification_record(
        &self,
        identifier: &str,
        config: &crate::config::VerificationConfig,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.inner
            .consume_verification_record(identifier, config)
            .await
    }
    async fn update_verification_by_identifier(
        &self,
        identifier: &str,
        data: crate::UpdateVerification,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.inner
            .update_verification_by_identifier(identifier, data)
            .await
    }
    async fn update_verification_record(
        &self,
        identifier: &str,
        data: crate::UpdateVerification,
        publication: Option<&VerificationPublication>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.inner
            .update_verification_record(identifier, data, publication)
            .await
    }
    async fn reserve_verification_record(
        &self,
        logical_identifier: &str,
        data: CreateVerification,
    ) -> AuthResult<Option<S::Verification>> {
        self.reserve_verification_with_fields(
            logical_identifier,
            data,
            crate::field_policy::FieldValues::new(),
        )
        .await
    }
    async fn reserve_verification_with_fields(
        &self,
        logical_identifier: &str,
        data: CreateVerification,
        fields: crate::field_policy::FieldValues,
    ) -> AuthResult<Option<S::Verification>> {
        let created = self
            .inner
            .reserve_verification_with_fields(logical_identifier, data, fields)
            .await?;
        if let Some(record) = &created {
            self.observe_verification_creation(record.identifier(), record.value());
        }
        Ok(created)
    }
    async fn create_verification(
        &self,
        verification: CreateVerification,
    ) -> AuthResult<S::Verification> {
        let record = self.inner.create_verification(verification).await?;
        self.observe_verification_creation(record.identifier(), record.value());
        Ok(record)
    }
    async fn get_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<S::Verification>> {
        self.inner.get_verification(identifier, value).await
    }
    async fn get_verification_by_value(&self, value: &str) -> AuthResult<Option<S::Verification>> {
        self.inner.get_verification_by_value(value).await
    }
    async fn get_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        self.inner.get_verification_by_identifier(identifier).await
    }
    async fn consume_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<S::Verification>> {
        self.inner.consume_verification(identifier, value).await
    }
    async fn get_latest_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        self.inner
            .get_latest_verification_by_identifier(identifier)
            .await
    }
    async fn list_verifications_by_identifier(
        &self,
        identifier: &str,
        limit: u32,
        offset: u32,
    ) -> AuthResult<Vec<S::Verification>> {
        self.inner
            .list_verifications_by_identifier(identifier, limit, offset)
            .await
    }
    async fn consume_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        self.inner
            .consume_verification_by_identifier(identifier)
            .await
    }
    async fn delete_verifications_by_identifier(&self, identifier: &str) -> AuthResult<()> {
        self.inner
            .delete_verifications_by_identifier(identifier)
            .await
    }
    async fn compare_and_swap_verification(
        &self,
        id: &str,
        expected_value: &str,
        value: &str,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> AuthResult<bool> {
        self.inner
            .compare_and_swap_verification(id, expected_value, value, expires_at)
            .await
    }
    async fn reserve_verification(&self, verification: CreateVerification) -> AuthResult<bool> {
        self.inner.reserve_verification(verification).await
    }
    async fn delete_verification(&self, id: &str) -> AuthResult<()> {
        self.inner.delete_verification(id).await
    }
    async fn delete_expired_verifications(&self) -> AuthResult<usize> {
        self.inner.delete_expired_verifications().await
    }
    async fn delete_expired_verifications_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<usize> {
        self.inner
            .delete_expired_verifications_by_identifier(identifier)
            .await
    }
}

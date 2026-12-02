use crate::config::VerificationConfig;
use crate::field_policy::{AdapterFieldStorage, FieldValues};
use crate::store::VerificationStore;
use crate::store::stateless::{StatelessSchema, StatelessStore};
use crate::utils::json::JsObject;
use crate::verification::{VerificationCreation, VerificationPublication, VerificationSnapshot};
use crate::{AuthResult, CreateVerification, VerificationView};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

const STORAGE: AdapterFieldStorage = AdapterFieldStorage::with_native_json(false);

#[derive(Clone, serde::Serialize)]
pub(super) struct MemoryVerification {
    model: VerificationView,
    fields: JsObject,
}

impl MemoryVerification {
    async fn project(&self, config: &VerificationConfig) -> AuthResult<VerificationSnapshot> {
        let mut snapshot = VerificationSnapshot::from_model(&self.model);
        if !config.additional_fields.is_empty() {
            snapshot
                .project_fields(self.fields.clone(), &config.adapter_fields(), STORAGE)
                .await?;
        }
        Ok(snapshot)
    }
}

impl StatelessStore {
    async fn prepare_verification_fields(
        &self,
        fields: FieldValues,
        create: bool,
    ) -> AuthResult<JsObject> {
        let fields = self
            .verification
            .prepare_additional_fields(fields, create, STORAGE)
            .await?;
        Ok(fields
            .iter()
            .map(|(name, value)| (fields.binding_name(name).into(), value.clone()))
            .collect())
    }

    async fn verification_row(&self, data: VerificationCreation) -> AuthResult<MemoryVerification> {
        let fields = self
            .prepare_verification_fields(data.additional_fields, true)
            .await?;
        Ok(MemoryVerification {
            model: VerificationView {
                id: match data.id {
                    Some(id) => id,
                    None => self.generate_model_id("verification")?,
                },
                identifier: data.identifier,
                value: data.value,
                expires_at: data.expires_at,
                created_at: data.created_at,
                updated_at: data.updated_at,
            },
            fields,
        })
    }

    fn newest_verification(&self, identifier: &str) -> AuthResult<Option<MemoryVerification>> {
        Ok(self
            .lock()?
            .verifications
            .values()
            .filter(|row| row.model.identifier == identifier)
            .max_by_key(|row| row.model.created_at)
            .cloned())
    }
}
#[async_trait]
impl VerificationStore<StatelessSchema> for StatelessStore {
    fn verification_field_storage(&self) -> Option<AdapterFieldStorage> {
        Some(STORAGE)
    }

    async fn get_latest_verification_record(
        &self,
        identifier: &str,
        config: &VerificationConfig,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        match self.newest_verification(identifier)? {
            Some(row) => row.project(config).await.map(Some),
            None => Ok(None),
        }
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let snapshot = if publication.store_in_database {
            let config = self
                .verification
                .adapter_config_for(&data.additional_fields);
            let row = self.verification_row(data).await?;
            {
                let mut state = self.lock()?;
                if state.verifications.contains_key(&row.model.id) {
                    return Err(crate::DatabaseError::Constraint(
                        "duplicate key for verification primary ID".into(),
                    )
                    .into());
                }
                _ = state
                    .verifications
                    .insert(row.model.id.clone(), row.clone());
            }
            row.project(&config).await?
        } else {
            data.snapshot()
        };
        publication.publish(&snapshot).await?;
        Ok(Some(snapshot))
    }

    async fn consume_verification_record(
        &self,
        identifier: &str,
        config: &VerificationConfig,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        if config.additional_fields.is_empty() {
            return Ok(self
                .consume_verification_snapshot(identifier)
                .await?
                .as_ref()
                .map(VerificationSnapshot::from_model));
        }
        let Some(row) = self.newest_verification(identifier)? else {
            return Ok(None);
        };
        // Finish the pre-read and winning-row projections before committing
        // removal. The ID gate still gives concurrent claims only one winner.
        _ = row.project(config).await?;
        let snapshot = row.project(config).await?;
        let mut state = self.lock()?;
        if state.verifications.shift_remove(&row.model.id).is_none() {
            return Ok(None);
        }
        state.verifications.retain(|_, sibling| {
            sibling.model.identifier != identifier
                || sibling.model.created_at > row.model.created_at
        });
        Ok(Some(snapshot))
    }

    async fn consume_verification_snapshot(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let mut state = self.lock()?;
        let found = state
            .verifications
            .values()
            .filter(|row| row.model.identifier == identifier)
            .max_by_key(|row| row.model.created_at)
            .map(|row| row.model.clone());
        state
            .verifications
            .retain(|_, sibling| sibling.model.identifier != identifier);
        Ok(found)
    }

    async fn update_verification_by_identifier(
        &self,
        identifier: &str,
        data: crate::UpdateVerification,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let config = self
            .verification
            .adapter_config_for(&data.additional_fields);
        let fields = self
            .prepare_verification_fields(data.additional_fields, false)
            .await?;
        let found = {
            let mut state = self.lock()?;
            let mut found = None;
            let now = Utc::now();
            for row in state
                .verifications
                .values_mut()
                .filter(|row| row.model.identifier == identifier)
            {
                row.model.updated_at = now;
                if let Some(value) = &data.value {
                    row.model.value.clone_from(value);
                }
                if let Some(expiry) = data.expires_at {
                    row.model.expires_at = expiry;
                }
                row.fields.extend(fields.clone());
                if found.is_none() {
                    found = Some(row.clone());
                }
            }
            found
        };
        match found {
            Some(row) => row.project(&config).await.map(Some),
            None => Ok(None),
        }
    }

    async fn reserve_verification_record(
        &self,
        logical_identifier: &str,
        data: CreateVerification,
    ) -> AuthResult<Option<VerificationView>> {
        self.reserve_verification_with_fields(logical_identifier, data, FieldValues::new())
            .await
    }

    async fn reserve_verification_with_fields(
        &self,
        logical_identifier: &str,
        data: CreateVerification,
        fields: FieldValues,
    ) -> AuthResult<Option<VerificationView>> {
        let (id, _) = crate::store::verification_reservation_key(logical_identifier);
        let config = self.verification.adapter_config_for(&fields);
        let mut data = VerificationCreation::from(data);
        data.id = Some(id.clone());
        data.additional_fields = fields;
        let row = self.verification_row(data).await?;
        {
            let mut state = self.lock()?;
            let indexmap::map::Entry::Vacant(entry) = state.verifications.entry(id) else {
                return Ok(None);
            };
            _ = entry.insert(row.clone());
        }
        _ = row.project(&config).await?;
        Ok(Some(row.model))
    }

    async fn create_verification(
        &self,
        verification: CreateVerification,
    ) -> AuthResult<VerificationView> {
        let row = self.verification_row(verification.into()).await?;
        let model = row.model.clone();
        _ = self.lock()?.verifications.insert(model.id.clone(), row);
        Ok(model)
    }

    async fn get_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .lock()?
            .verifications
            .values()
            .filter(|verification| {
                verification.model.identifier == identifier
                    && verification.model.value == value
                    && verification.model.expires_at >= Utc::now()
            })
            .max_by_key(|verification| verification.model.created_at)
            .map(|row| row.model.clone()))
    }

    async fn get_verification_by_value(&self, value: &str) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .lock()?
            .verifications
            .values()
            .filter(|verification| {
                verification.model.value == value && verification.model.expires_at >= Utc::now()
            })
            .max_by_key(|verification| verification.model.created_at)
            .map(|row| row.model.clone()))
    }

    async fn get_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .lock()?
            .verifications
            .values()
            .filter(|verification| {
                verification.model.identifier == identifier
                    && verification.model.expires_at >= Utc::now()
            })
            .max_by_key(|verification| verification.model.created_at)
            .map(|row| row.model.clone()))
    }

    async fn consume_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let mut state = self.lock()?;
        let found = state
            .verifications
            .values()
            .filter(|verification| verification.model.identifier == identifier)
            .max_by_key(|verification| verification.model.created_at)
            .map(|row| row.model.clone());
        if let Some(verification) = &found {
            if verification.value != value {
                return Ok(None);
            }
            state
                .verifications
                .retain(|_, sibling| sibling.model.identifier != identifier);
        }
        Ok(found.filter(|verification| verification.expires_at >= Utc::now()))
    }

    async fn get_latest_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .lock()?
            .verifications
            .values()
            .filter(|verification| verification.model.identifier == identifier)
            .max_by_key(|verification| verification.model.created_at)
            .map(|row| row.model.clone()))
    }

    async fn list_verifications_by_identifier(
        &self,
        identifier: &str,
        limit: u32,
        offset: u32,
    ) -> AuthResult<Vec<VerificationView>> {
        let mut rows: Vec<_> = self
            .lock()?
            .verifications
            .values()
            .filter(|row| row.model.identifier == identifier)
            .map(|row| row.model.clone())
            .collect();
        rows.sort_by(|left, right| (right.created_at, &right.id).cmp(&(left.created_at, &left.id)));
        Ok(rows
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .collect())
    }

    async fn consume_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let mut state = self.lock()?;
        let found = state
            .verifications
            .values()
            .filter(|verification| verification.model.identifier == identifier)
            .max_by_key(|verification| verification.model.created_at)
            .map(|row| row.model.clone());
        state
            .verifications
            .retain(|_, sibling| sibling.model.identifier != identifier);
        Ok(found.filter(|verification| verification.expires_at >= Utc::now()))
    }

    async fn delete_verifications_by_identifier(&self, identifier: &str) -> AuthResult<()> {
        self.lock()?
            .verifications
            .retain(|_, verification| verification.model.identifier != identifier);
        Ok(())
    }

    async fn compare_and_swap_verification(
        &self,
        id: &str,
        expected_value: &str,
        value: &str,
        expires_at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let fields = self
            .prepare_verification_fields(FieldValues::new(), false)
            .await?;
        let mut state = self.lock()?;
        let Some(verification) = state.verifications.get_mut(id) else {
            return Ok(false);
        };
        if verification.model.value != expected_value {
            return Ok(false);
        }
        value.clone_into(&mut verification.model.value);
        verification.model.expires_at = expires_at;
        verification.model.updated_at = Utc::now();
        verification.fields.extend(fields);
        Ok(true)
    }

    async fn reserve_verification(&self, verification: CreateVerification) -> AuthResult<bool> {
        let logical = verification.identifier.clone();
        Ok(self
            .reserve_verification_record(&logical, verification)
            .await?
            .is_some())
    }

    async fn delete_verification(&self, id: &str) -> AuthResult<()> {
        _ = self.lock()?.verifications.shift_remove(id);
        Ok(())
    }

    async fn delete_expired_verifications(&self) -> AuthResult<usize> {
        let now = Utc::now();
        let mut state = self.lock()?;
        let before = state.verifications.len();
        state.verifications.retain(|_, verification| {
            verification.model.expires_at.timestamp_millis() >= now.timestamp_millis()
        });
        Ok(before - state.verifications.len())
    }

    async fn delete_expired_verifications_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<usize> {
        let now = Utc::now();
        let mut state = self.lock()?;
        let before = state.verifications.len();
        state.verifications.retain(|_, verification| {
            verification.model.identifier != identifier
                || verification.model.expires_at.timestamp_millis() >= now.timestamp_millis()
        });
        Ok(before - state.verifications.len())
    }
}

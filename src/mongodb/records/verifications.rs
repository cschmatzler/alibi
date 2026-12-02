use super::{
    MongoSchema, apply_fields, bson_date, compare, date, js_object, text,
    transaction::{into_driver_error, replay_error},
};
use crate::mongodb::{
    MongoAdapter, MongoError, MongoIdType, MongoOperations, MongoOperator, MongoPredicate,
    MongoQuery, MongoResult, MongoSort,
};
use ::mongodb::bson::{Document, doc};
use alibi_core::config::{AdvancedDatabaseConfig, DatabaseIdStrategy, VerificationConfig};
use alibi_core::field_policy::{AdapterFieldStorage, FieldValues};
use alibi_core::store::{VerificationStore, verification_reservation_id};
use alibi_core::verification::{
    VerificationCreation, VerificationPublication, VerificationSnapshot,
};
use alibi_core::{AuthError, AuthResult, CreateVerification, UpdateVerification, VerificationView};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use tokio::sync::Mutex as AsyncMutex;

const MODEL: &str = "verification";
const STORAGE: AdapterFieldStorage = AdapterFieldStorage::with_native_json(false);
const NEWEST: MongoSort<'_> = MongoSort {
    field: "createdAt",
    descending: true,
};

type VerificationLocks = HashMap<String, Weak<AsyncMutex<()>>>;
static CONSUMPTION_LOCKS: LazyLock<Mutex<VerificationLocks>> = LazyLock::new(Mutex::default);

fn consumption_lock(identifier: &str) -> AuthResult<Arc<AsyncMutex<()>>> {
    let mut locks = CONSUMPTION_LOCKS
        .lock()
        .map_err(|_| AuthError::internal("MongoDB verification lock poisoned"))?;
    if let Some(lock) = locks.get(identifier).and_then(Weak::upgrade) {
        return Ok(lock);
    }
    locks.retain(|_, lock| lock.strong_count() > 0);
    let lock = Arc::new(AsyncMutex::new(()));
    _ = locks.insert(identifier.to_owned(), Arc::downgrade(&lock));
    Ok(lock)
}

fn decode(row: &Document) -> MongoResult<VerificationView> {
    Ok(VerificationView {
        id: text(row, "id")?,
        identifier: text(row, "identifier")?,
        value: text(row, "value")?,
        expires_at: date(row, "expiresAt")?,
        created_at: date(row, "createdAt")?,
        updated_at: date(row, "updatedAt")?,
    })
}

pub(super) async fn project(
    row: Document,
    config: &VerificationConfig,
) -> AuthResult<VerificationSnapshot> {
    let model = decode(&row)?;
    let mut snapshot = VerificationSnapshot::from_model(&model);
    if !config.additional_fields.is_empty() {
        snapshot
            .project_physical_fields(js_object(row), config, STORAGE)
            .await?;
    }
    Ok(snapshot)
}

async fn patch(config: &VerificationConfig, data: UpdateVerification) -> AuthResult<Document> {
    let mut fields = doc! { "updatedAt": bson_date(Utc::now()) };
    if let Some(value) = data.value {
        _ = fields.insert("value", value);
    }
    if let Some(expiry) = data.expires_at {
        _ = fields.insert("expiresAt", bson_date(expiry));
    }
    bind_fields(config, &mut fields, data.additional_fields, false).await?;
    Ok(fields)
}

async fn bind_fields(
    config: &VerificationConfig,
    row: &mut Document,
    fields: FieldValues,
    create: bool,
) -> AuthResult<()> {
    let fields = config
        .prepare_additional_fields(fields, create, STORAGE)
        .await?;
    apply_fields(row, &fields);
    Ok(())
}

impl MongoOperations<'_> {
    pub(super) async fn insert_verification(
        &mut self,
        data: VerificationCreation,
    ) -> AuthResult<VerificationView> {
        let row = self.insert_verification_document(data).await?;
        Ok(decode(&row)?)
    }

    async fn insert_verification_document(
        &mut self,
        data: VerificationCreation,
    ) -> AuthResult<Document> {
        let mut row = doc! {
            "identifier": data.identifier,
            "value": data.value,
            "expiresAt": bson_date(data.expires_at),
            "createdAt": bson_date(data.created_at),
            "updatedAt": bson_date(data.updated_at),
        };
        if let Some(id) = data.id {
            _ = row.insert("id", id);
        }
        bind_fields(
            &self.adapter.verification,
            &mut row,
            data.additional_fields,
            true,
        )
        .await?;
        Ok(self.create(MODEL, row).await?)
    }

    pub(super) async fn insert_verification_snapshot(
        &mut self,
        data: VerificationCreation,
    ) -> AuthResult<VerificationSnapshot> {
        let adapter = self.adapter;
        let config = adapter
            .verification
            .adapter_config_for(&data.additional_fields);
        let row = self.insert_verification_document(data).await?;
        project(row, &config).await
    }

    async fn newest_verification(
        &mut self,
        filter: &[MongoPredicate],
    ) -> MongoResult<Option<VerificationView>> {
        self.newest_verification_document(filter)
            .await?
            .as_ref()
            .map(decode)
            .transpose()
    }

    async fn newest_verification_document(
        &mut self,
        filter: &[MongoPredicate],
    ) -> MongoResult<Option<Document>> {
        Ok(self
            .find_many(
                MODEL,
                MongoQuery {
                    filter,
                    sort: Some(NEWEST),
                    limit: Some(1.0),
                    ..Default::default()
                },
            )
            .await?
            .into_iter()
            .next())
    }

    pub(super) async fn consume_verification_generation(
        &mut self,
        identifier: &str,
        expected: Option<&str>,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .claim_verification(identifier, expected, None)
            .await?
            .map(|(model, _)| model))
    }

    pub(super) async fn claim_verification(
        &mut self,
        identifier: &str,
        expected: Option<&str>,
        config: Option<&VerificationConfig>,
    ) -> AuthResult<Option<(VerificationView, Option<VerificationSnapshot>)>> {
        let key = MongoPredicate::equal("identifier", identifier);
        let Some(row) = self
            .newest_verification_document(std::slice::from_ref(&key))
            .await?
        else {
            return Ok(None);
        };
        let latest = decode(&row)?;
        if expected.is_some_and(|expected| expected != latest.value) {
            return Ok(None);
        }
        if let Some(config) = config.filter(|config| !config.additional_fields.is_empty()) {
            _ = project(row, config).await?;
        }
        // Remove stale siblings first so a racing standalone adapter cannot
        // claim an older row. Keep rows created after the observed generation.
        _ = self
            .delete_many(
                MODEL,
                &[
                    key,
                    compare("id", MongoOperator::NotEqual, latest.id.as_str()),
                    compare(
                        "createdAt",
                        MongoOperator::LessThanOrEqual,
                        bson_date(latest.created_at),
                    ),
                ],
            )
            .await?;
        let mut claim = vec![MongoPredicate::equal("id", latest.id)];
        if let Some(expected) = expected {
            claim.push(MongoPredicate::equal("value", expected));
        }
        let Some(row) = self.consume_one(MODEL, &claim).await? else {
            return Ok(None);
        };
        let model = decode(&row)?;
        let snapshot = match config {
            Some(config) => Some(project(row, config).await?),
            None => None,
        };
        Ok(Some((model, snapshot)))
    }
}

impl MongoAdapter {
    async fn consume_verification_transaction(
        &self,
        identifier: &str,
        expected: Option<&str>,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .claim_verification_transaction(identifier, expected, None)
            .await?
            .map(|(model, _)| model))
    }

    async fn claim_verification_transaction(
        &self,
        identifier: &str,
        expected: Option<&str>,
        config: Option<&VerificationConfig>,
    ) -> AuthResult<Option<(VerificationView, Option<VerificationSnapshot>)>> {
        let lock = consumption_lock(identifier)?;
        let _held = lock.lock().await;
        let identifier = identifier.to_owned();
        let expected = expected.map(str::to_owned);
        let config = config.cloned();
        self.transaction(move |mut operations| {
            let identifier = identifier.clone();
            let expected = expected.clone();
            let config = config.clone();
            Box::pin(async move {
                operations
                    .claim_verification(&identifier, expected.as_deref(), config.as_ref())
                    .await
                    .map_err(|error| MongoError::Driver(into_driver_error(error)))
            })
        })
        .await
        .map_err(replay_error)
    }
}

#[async_trait]
impl VerificationStore<MongoSchema> for MongoAdapter {
    fn install_verification_field_indexes(&self, fields: &alibi_core::field_policy::FieldConfigs) {
        self.register_verification_indexes(fields);
    }

    fn verification_field_storage(&self) -> Option<AdapterFieldStorage> {
        Some(STORAGE)
    }

    async fn get_latest_verification_record(
        &self,
        identifier: &str,
        config: &VerificationConfig,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let row = self
            .operations()
            .newest_verification_document(&[MongoPredicate::equal("identifier", identifier)])
            .await?;
        match row {
            Some(row) => project(row, config).await.map(Some),
            None => Ok(None),
        }
    }

    async fn consume_verification_record(
        &self,
        identifier: &str,
        config: &VerificationConfig,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        Ok(self
            .claim_verification_transaction(identifier, None, Some(config))
            .await?
            .and_then(|(_, snapshot)| snapshot))
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let snapshot = if publication.store_in_database {
            self.operations().insert_verification_snapshot(data).await?
        } else {
            data.snapshot()
        };
        publication.publish(&snapshot).await?;
        Ok(Some(snapshot))
    }

    async fn create_verification(&self, data: CreateVerification) -> AuthResult<VerificationView> {
        self.operations().insert_verification(data.into()).await
    }

    async fn get_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .operations()
            .newest_verification(&[
                MongoPredicate::equal("identifier", identifier),
                MongoPredicate::equal("value", value),
                compare(
                    "expiresAt",
                    MongoOperator::GreaterThanOrEqual,
                    bson_date(Utc::now()),
                ),
            ])
            .await?)
    }

    async fn get_verification_by_value(&self, value: &str) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .operations()
            .newest_verification(&[
                MongoPredicate::equal("value", value),
                compare(
                    "expiresAt",
                    MongoOperator::GreaterThanOrEqual,
                    bson_date(Utc::now()),
                ),
            ])
            .await?)
    }

    async fn get_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .operations()
            .newest_verification(&[
                MongoPredicate::equal("identifier", identifier),
                compare(
                    "expiresAt",
                    MongoOperator::GreaterThanOrEqual,
                    bson_date(Utc::now()),
                ),
            ])
            .await?)
    }

    async fn get_latest_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .operations()
            .newest_verification(&[MongoPredicate::equal("identifier", identifier)])
            .await?)
    }

    async fn list_verifications_by_identifier(
        &self,
        identifier: &str,
        limit: u32,
        offset: u32,
    ) -> AuthResult<Vec<VerificationView>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.operations()
            .find_many(
                MODEL,
                MongoQuery {
                    filter: &[MongoPredicate::equal("identifier", identifier)],
                    sort: Some(NEWEST),
                    limit: Some(f64::from(limit)),
                    offset: Some(f64::from(offset)),
                    ..Default::default()
                },
            )
            .await?
            .into_iter()
            .map(|row| decode(&row).map_err(AuthError::from))
            .collect()
    }

    async fn consume_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let row = self
            .consume_verification_transaction(identifier, Some(value))
            .await?;
        Ok(row.filter(|row| row.expires_at.timestamp_millis() >= Utc::now().timestamp_millis()))
    }

    async fn consume_verification_snapshot(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        self.consume_verification_transaction(identifier, None)
            .await
    }

    async fn consume_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let row = self.consume_verification_snapshot(identifier).await?;
        Ok(row.filter(|row| row.expires_at.timestamp_millis() >= Utc::now().timestamp_millis()))
    }

    async fn reserve_verification_record(
        &self,
        identifier: &str,
        data: CreateVerification,
    ) -> AuthResult<Option<VerificationView>> {
        self.reserve_verification_with_fields(identifier, data, FieldValues::new())
            .await
    }

    async fn reserve_verification_with_fields(
        &self,
        identifier: &str,
        data: CreateVerification,
        fields: FieldValues,
    ) -> AuthResult<Option<VerificationView>> {
        let config = self.verification.adapter_config_for(&fields);
        let database = AdvancedDatabaseConfig {
            generate_id: (self.options.id_type == MongoIdType::Uuid)
                .then_some(DatabaseIdStrategy::Uuid),
            ..Default::default()
        };
        let (id, _) = verification_reservation_id(identifier, &database);
        let mut data = VerificationCreation::from(data);
        data.id = Some(id.clone());
        data.additional_fields = fields;
        let mut operations = self.operations();
        match operations.insert_verification_document(data).await {
            Ok(row) => {
                let model = decode(&row)?;
                _ = project(row, &config).await?;
                Ok(Some(model))
            }
            Err(error) => {
                let existing = operations
                    .find_one(
                        MODEL,
                        MongoQuery {
                            filter: &[MongoPredicate::equal("id", id)],
                            ..Default::default()
                        },
                    )
                    .await?;
                if existing.is_some() {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
        }
    }

    async fn reserve_verification(&self, data: CreateVerification) -> AuthResult<bool> {
        let identifier = data.identifier.clone();
        Ok(self
            .reserve_verification_record(&identifier, data)
            .await?
            .is_some())
    }

    async fn compare_and_swap_verification(
        &self,
        id: &str,
        expected_value: &str,
        value: &str,
        expires_at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let result = self
            .operations()
            .update(
                MODEL,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal("value", expected_value),
                ],
                patch(
                    &self.verification,
                    UpdateVerification {
                        additional_fields: Default::default(),
                        value: Some(value.to_owned()),
                        expires_at: Some(expires_at),
                    },
                )
                .await?,
            )
            .await?;
        Ok(result.is_some())
    }

    async fn update_verification_by_identifier(
        &self,
        identifier: &str,
        data: UpdateVerification,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let config = self
            .verification
            .adapter_config_for(&data.additional_fields);
        let patch = patch(&self.verification, data).await?;
        let row = self
            .operations()
            .update(
                MODEL,
                &[MongoPredicate::equal("identifier", identifier)],
                patch,
            )
            .await?;
        match row {
            Some(row) => project(row, &config).await.map(Some),
            None => Ok(None),
        }
    }

    async fn delete_verification(&self, id: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(MODEL, &[MongoPredicate::equal("id", id)])
            .await?)
    }

    async fn delete_verifications_by_identifier(&self, identifier: &str) -> AuthResult<()> {
        _ = self
            .operations()
            .delete_many(MODEL, &[MongoPredicate::equal("identifier", identifier)])
            .await?;
        Ok(())
    }

    async fn delete_expired_verifications(&self) -> AuthResult<usize> {
        let count = self
            .operations()
            .delete_many(
                MODEL,
                &[compare(
                    "expiresAt",
                    MongoOperator::LessThan,
                    bson_date(Utc::now()),
                )],
            )
            .await?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    async fn delete_expired_verifications_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<usize> {
        let count = self
            .operations()
            .delete_many(
                MODEL,
                &[
                    MongoPredicate::equal("identifier", identifier),
                    compare("expiresAt", MongoOperator::LessThan, bson_date(Utc::now())),
                ],
            )
            .await?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }
}

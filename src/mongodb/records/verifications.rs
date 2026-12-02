use super::{MongoSchema, bson_date, compare, date, text};
use crate::mongodb::{
    MongoAdapter, MongoIdType, MongoOperations, MongoOperator, MongoPredicate, MongoQuery,
    MongoResult, MongoSort,
};
use ::mongodb::bson::{Document, doc};
use alibi_core::config::{AdvancedDatabaseConfig, DatabaseIdStrategy};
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

fn decode(row: Document) -> MongoResult<VerificationView> {
    Ok(VerificationView {
        id: text(&row, "id")?,
        identifier: text(&row, "identifier")?,
        value: text(&row, "value")?,
        expires_at: date(&row, "expiresAt")?,
        created_at: date(&row, "createdAt")?,
        updated_at: date(&row, "updatedAt")?,
    })
}

fn patch(data: UpdateVerification) -> Document {
    let mut fields = doc! { "updatedAt": bson_date(Utc::now()) };
    if let Some(value) = data.value {
        _ = fields.insert("value", value);
    }
    if let Some(expiry) = data.expires_at {
        _ = fields.insert("expiresAt", bson_date(expiry));
    }
    fields
}

impl MongoOperations<'_> {
    pub(super) async fn insert_verification(
        &mut self,
        data: VerificationCreation,
    ) -> MongoResult<VerificationView> {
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
        decode(self.create(MODEL, row).await?)
    }

    async fn newest_verification(
        &mut self,
        filter: &[MongoPredicate],
    ) -> MongoResult<Option<VerificationView>> {
        self.find_many(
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
        .next()
        .map(decode)
        .transpose()
    }

    pub(super) async fn consume_verification_generation(
        &mut self,
        identifier: &str,
        expected: Option<&str>,
    ) -> MongoResult<Option<VerificationView>> {
        let key = MongoPredicate::equal("identifier", identifier);
        let Some(latest) = self.newest_verification(std::slice::from_ref(&key)).await? else {
            return Ok(None);
        };
        if expected.is_some_and(|expected| expected != latest.value) {
            return Ok(None);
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
        self.consume_one(MODEL, &claim)
            .await?
            .map(decode)
            .transpose()
    }
}

impl MongoAdapter {
    async fn consume_verification_transaction(
        &self,
        identifier: &str,
        expected: Option<&str>,
    ) -> AuthResult<Option<VerificationView>> {
        let lock = consumption_lock(identifier)?;
        let _held = lock.lock().await;
        let identifier = identifier.to_owned();
        let expected = expected.map(str::to_owned);
        Ok(self
            .transaction(move |mut operations| {
                let identifier = identifier.clone();
                let expected = expected.clone();
                Box::pin(async move {
                    operations
                        .consume_verification_generation(&identifier, expected.as_deref())
                        .await
                })
            })
            .await?)
    }
}

#[async_trait]
impl VerificationStore<MongoSchema> for MongoAdapter {
    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let snapshot = if publication.store_in_database {
            VerificationSnapshot::from_model(&self.operations().insert_verification(data).await?)
        } else {
            data.snapshot()
        };
        publication.publish(&snapshot).await?;
        Ok(Some(snapshot))
    }

    async fn create_verification(&self, data: CreateVerification) -> AuthResult<VerificationView> {
        Ok(self.operations().insert_verification(data.into()).await?)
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
            .map(|row| decode(row).map_err(AuthError::from))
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
        let database = AdvancedDatabaseConfig {
            generate_id: (self.options.id_type == MongoIdType::Uuid)
                .then_some(DatabaseIdStrategy::Uuid),
            ..Default::default()
        };
        let (id, _) = verification_reservation_id(identifier, &database);
        let mut data = VerificationCreation::from(data);
        data.id = Some(id.clone());
        let mut operations = self.operations();
        match operations.insert_verification(data).await {
            Ok(row) => Ok(Some(row)),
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
                    Err(error.into())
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
                patch(UpdateVerification {
                    additional_fields: Default::default(),
                    value: Some(value.to_owned()),
                    expires_at: Some(expires_at),
                }),
            )
            .await?;
        Ok(result.is_some())
    }

    async fn update_verification_by_identifier(
        &self,
        identifier: &str,
        data: UpdateVerification,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let mut operations = self.operations();
        let filter = [MongoPredicate::equal("identifier", identifier)];
        _ = operations.update_many(MODEL, &filter, patch(data)).await?;
        let row = operations
            .find_one(
                MODEL,
                MongoQuery {
                    filter: &filter,
                    ..Default::default()
                },
            )
            .await?
            .map(decode)
            .transpose()?;
        Ok(row.as_ref().map(VerificationSnapshot::from_model))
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

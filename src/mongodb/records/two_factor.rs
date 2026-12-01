use super::{bson_date, compare, decode_record};
use crate::mongodb::{MongoAdapter, MongoOperator, MongoPredicate, MongoQuery};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::store::TwoFactorStore;
use alibi_core::{AuthError, AuthResult, CreateTwoFactor, TwoFactor, UpdateTwoFactor};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

const MODEL: &str = "twoFactor";

fn reset_fields() -> Document {
    doc! { "failedVerificationCount": 0, "lockedUntil": Bson::Null }
}

#[async_trait]
impl TwoFactorStore for MongoAdapter {
    async fn create_two_factor(&self, data: CreateTwoFactor) -> AuthResult<TwoFactor> {
        let mut row = doc! {
            "userId": data.user_id, "secret": data.secret, "backupCodes": data.backup_codes,
            "verified": data.verified.unwrap_or(true),
            "failedVerificationCount": data.failed_verification_count.unwrap_or(0.0),
        };
        if let Some(until) = data.locked_until {
            _ = row.insert("lockedUntil", bson_date(until));
        }
        decode_record(self.operations().create(MODEL, row).await?)
    }

    async fn get_two_factor_by_user_id(&self, id: &str) -> AuthResult<Option<TwoFactor>> {
        self.operations()
            .find_one(
                MODEL,
                MongoQuery {
                    filter: &[MongoPredicate::equal("userId", id)],
                    ..MongoQuery::default()
                },
            )
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn update_two_factor_backup_codes(
        &self,
        user_id: &str,
        backup_codes: &str,
    ) -> AuthResult<TwoFactor> {
        let row = self
            .operations()
            .update(
                MODEL,
                &[MongoPredicate::equal("userId", user_id)],
                doc! {
                    "backupCodes": backup_codes,
                },
            )
            .await?
            .ok_or_else(|| AuthError::not_found("Two-factor settings not found"))?;
        decode_record(row)
    }

    async fn delete_two_factor(&self, user_id: &str) -> AuthResult<()> {
        _ = self
            .operations()
            .delete_many(MODEL, &[MongoPredicate::equal("userId", user_id)])
            .await?;
        Ok(())
    }

    async fn update_two_factor(
        &self,
        id: &str,
        update: UpdateTwoFactor,
    ) -> AuthResult<Option<TwoFactor>> {
        let mut data = Document::new();
        for (field, value) in [
            ("secret", update.secret),
            ("backupCodes", update.backup_codes),
        ] {
            if let Some(value) = value {
                _ = data.insert(field, value);
            }
        }
        if let Some(value) = update.verified {
            _ = data.insert("verified", value);
        }
        self.operations()
            .increment_one(
                MODEL,
                &[MongoPredicate::equal("id", id)],
                Document::new(),
                data,
            )
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn increment_two_factor_failure(&self, id: &str) -> AuthResult<Option<TwoFactor>> {
        self.operations()
            .increment_one(
                MODEL,
                &[MongoPredicate::equal("id", id)],
                doc! { "failedVerificationCount": 1 },
                Document::new(),
            )
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn set_two_factor_lock_if_count_at_least(
        &self,
        id: &str,
        threshold: f64,
        until: DateTime<Utc>,
    ) -> AuthResult<Option<TwoFactor>> {
        self.operations()
            .update(
                MODEL,
                &[
                    MongoPredicate::equal("id", id),
                    compare(
                        "failedVerificationCount",
                        MongoOperator::GreaterThanOrEqual,
                        threshold,
                    ),
                ],
                doc! { "lockedUntil": bson_date(until) },
            )
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn clear_expired_two_factor_lock(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<TwoFactor>> {
        self.operations()
            .update(
                MODEL,
                &[
                    MongoPredicate::equal("id", id),
                    compare(
                        "lockedUntil",
                        MongoOperator::LessThanOrEqual,
                        bson_date(now),
                    ),
                ],
                reset_fields(),
            )
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn reset_two_factor_failures(&self, id: &str) -> AuthResult<()> {
        _ = self
            .operations()
            .update(MODEL, &[MongoPredicate::equal("id", id)], reset_fields())
            .await?;
        Ok(())
    }

    async fn compare_and_swap_two_factor_backup_codes(
        &self,
        id: &str,
        expected: &str,
        replacement: &str,
    ) -> AuthResult<bool> {
        Ok(self
            .operations()
            .update(
                MODEL,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal("backupCodes", expected),
                ],
                doc! { "backupCodes": replacement },
            )
            .await?
            .is_some())
    }
}

use super::{
    MssqlSchema, MssqlStore, filter,
    values::{id, iso, required, timestamp},
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlFilter, MssqlOrder, MssqlRelation, Row,
    ToSql, lock_transaction_resource,
};
use alibi_core::{
    AuthError, AuthResult, CreateVerification, UpdateVerification, VerificationView,
    store::{VerificationStore, verification_reservation_id, verification_reservation_key},
    verification::{VerificationCreation, VerificationPublication, VerificationSnapshot},
};
use async_trait::async_trait;
use chrono::Utc;

const MODEL: MssqlRelation<'_> = MssqlRelation {
    table: "verification",
    schema: None,
    id: "id",
};
const NEWEST: MssqlOrder<'_> = MssqlOrder {
    column: "createdAt",
    descending: true,
};

fn decode(row: Row) -> AuthResult<VerificationView> {
    Ok(VerificationView {
        id: id(&row, "id")?,
        identifier: required::<&str>(&row, "identifier")?.to_owned(),
        value: required::<&str>(&row, "value")?.to_owned(),
        expires_at: timestamp(&row, "expiresAt")?,
        created_at: timestamp(&row, "createdAt")?,
        updated_at: timestamp(&row, "updatedAt")?,
    })
}

async fn newest(
    connection: &mut MssqlConnection,
    filter: MssqlFilter<'_>,
) -> AuthResult<Option<VerificationView>> {
    MODEL
        .find_many(connection, &[], filter, Some(NEWEST), Some(1), None)
        .await?
        .into_iter()
        .next()
        .map(decode)
        .transpose()
}

impl MssqlStore {
    pub(super) async fn insert_verification(
        &self,
        connection: &mut MssqlConnection,
        data: VerificationCreation,
    ) -> AuthResult<VerificationView> {
        let expiry = iso(data.expires_at);
        let created = iso(data.created_at);
        let updated = iso(data.updated_at);
        let mut columns: Vec<(&str, &dyn ToSql)> = vec![
            ("identifier", &data.identifier),
            ("value", &data.value),
            ("expiresAt", &expiry),
            ("createdAt", &created),
            ("updatedAt", &updated),
        ];
        let id = match data.id {
            Some(id) => Some(id),
            None => self.new_id(MODEL.table)?,
        };
        if let Some(id) = &id {
            columns.push((MODEL.id, id));
        }
        decode(MODEL.insert(connection, &columns).await?)
    }

    async fn consume_generation(
        &self,
        identifier: &str,
        expected: Option<&str>,
    ) -> AuthResult<Option<VerificationView>> {
        self.database
            .transaction(async |connection| {
                self.consume_generation_on(connection, identifier, expected)
                    .await
            })
            .await
    }

    pub(super) async fn consume_generation_on(
        &self,
        connection: &mut MssqlConnection,
        identifier: &str,
        expected: Option<&str>,
    ) -> AuthResult<Option<VerificationView>> {
        let (key, _) = verification_reservation_key(identifier);
        lock_transaction_resource(connection, &format!("Alibi verification consumption {key}"))
            .await?;
        let scope = [("identifier", Compare::Equal(&identifier))];
        let Some(row) = newest(connection, filter(&scope)).await? else {
            return Ok(None);
        };
        if expected.is_some_and(|expected| expected != row.value) {
            return Ok(None);
        }
        let claim = [
            (MODEL.id, Compare::Equal(&row.id)),
            ("value", Compare::Equal(&row.value)),
        ];
        let Some(claimed) = MODEL.consume_one(connection, filter(&claim)).await? else {
            return Ok(None);
        };
        let cutoff = iso(row.created_at);
        let siblings = [
            ("identifier", Compare::Equal(&identifier)),
            ("createdAt", Compare::LessOrEqual(&cutoff)),
        ];
        _ = MODEL.delete_many(connection, filter(&siblings)).await?;
        Ok(Some(decode(claimed)?))
    }
}

#[async_trait]
impl VerificationStore<MssqlSchema> for MssqlStore {
    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let snapshot = if publication.store_in_database {
            let row = self
                .insert_verification(&mut self.database.connect().await?, data)
                .await?;
            VerificationSnapshot::from_model(&row)
        } else {
            data.snapshot()
        };
        publication.publish(&snapshot).await?;
        Ok(Some(snapshot))
    }

    async fn create_verification(&self, data: CreateVerification) -> AuthResult<VerificationView> {
        self.insert_verification(&mut self.database.connect().await?, data.into())
            .await
    }

    async fn get_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let now = iso(Utc::now());
        let scope = [
            ("identifier", Compare::Equal(&identifier)),
            ("value", Compare::Equal(&value)),
            ("expiresAt", Compare::GreaterOrEqual(&now)),
        ];
        newest(&mut self.database.connect().await?, filter(&scope)).await
    }

    async fn get_verification_by_value(&self, value: &str) -> AuthResult<Option<VerificationView>> {
        let now = iso(Utc::now());
        let scope = [
            ("value", Compare::Equal(&value)),
            ("expiresAt", Compare::GreaterOrEqual(&now)),
        ];
        newest(&mut self.database.connect().await?, filter(&scope)).await
    }

    async fn get_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let now = iso(Utc::now());
        let scope = [
            ("identifier", Compare::Equal(&identifier)),
            ("expiresAt", Compare::GreaterOrEqual(&now)),
        ];
        newest(&mut self.database.connect().await?, filter(&scope)).await
    }

    async fn get_latest_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let scope = [("identifier", Compare::Equal(&identifier))];
        newest(&mut self.database.connect().await?, filter(&scope)).await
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
        let scope = [("identifier", Compare::Equal(&identifier))];
        MODEL
            .find_many(
                &mut self.database.connect().await?,
                &[],
                filter(&scope),
                Some(NEWEST),
                Some(i64::from(limit)),
                Some(i64::from(offset)),
            )
            .await?
            .into_iter()
            .map(decode)
            .collect()
    }

    async fn consume_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .consume_generation(identifier, Some(value))
            .await?
            .filter(unexpired))
    }

    async fn consume_verification_snapshot(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        self.consume_generation(identifier, None).await
    }

    async fn consume_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        Ok(self
            .consume_generation(identifier, None)
            .await?
            .filter(unexpired))
    }

    async fn update_verification_by_identifier(
        &self,
        identifier: &str,
        data: UpdateVerification,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let updated = iso(Utc::now());
        let expiry = data.expires_at.map(iso);
        let mut columns: Vec<(&str, &dyn ToSql)> = vec![("updatedAt", &updated)];
        if let Some(value) = &data.value {
            columns.push(("value", value));
        }
        if let Some(expiry) = &expiry {
            columns.push(("expiresAt", expiry));
        }
        let scope = [("identifier", Compare::Equal(&identifier))];
        let row = MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &columns,
            )
            .await?
            .map(decode)
            .transpose()?;
        Ok(row.as_ref().map(VerificationSnapshot::from_model))
    }

    async fn compare_and_swap_verification(
        &self,
        id: &str,
        expected_value: &str,
        value: &str,
        expires_at: chrono::DateTime<Utc>,
    ) -> AuthResult<bool> {
        let expiry = iso(expires_at);
        let updated = iso(Utc::now());
        let scope = [
            (MODEL.id, Compare::Equal(&id)),
            ("value", Compare::Equal(&expected_value)),
        ];
        let patch: [(&str, &dyn ToSql); 3] = [
            ("value", &value),
            ("expiresAt", &expiry),
            ("updatedAt", &updated),
        ];
        Ok(MODEL
            .update(&mut self.database.connect().await?, filter(&scope), &patch)
            .await?
            .is_some())
    }

    async fn reserve_verification_record(
        &self,
        logical_identifier: &str,
        data: CreateVerification,
    ) -> AuthResult<Option<VerificationView>> {
        let (id, _) =
            verification_reservation_id(logical_identifier, &self.config.advanced.database);
        let input = VerificationCreation {
            id: Some(id.clone()),
            ..data.into()
        };
        let mut connection = self.database.connect().await?;
        match self.insert_verification(&mut connection, input).await {
            Ok(row) => Ok(Some(row)),
            Err(error) => {
                let scope = [(MODEL.id, Compare::Equal(&id))];
                if MODEL
                    .count(&mut self.database.connect().await?, filter(&scope))
                    .await?
                    > 0
                {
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

    async fn delete_verification(&self, id: &str) -> AuthResult<()> {
        let scope = [(MODEL.id, Compare::Equal(&id))];
        _ = MODEL
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn delete_verifications_by_identifier(&self, identifier: &str) -> AuthResult<()> {
        let scope = [("identifier", Compare::Equal(&identifier))];
        _ = MODEL
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn delete_expired_verifications(&self) -> AuthResult<usize> {
        let now = iso(Utc::now());
        let scope = [("expiresAt", Compare::Less(&now))];
        delete_expired(self, filter(&scope)).await
    }

    async fn delete_expired_verifications_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<usize> {
        let now = iso(Utc::now());
        let scope = [
            ("identifier", Compare::Equal(&identifier)),
            ("expiresAt", Compare::Less(&now)),
        ];
        delete_expired(self, filter(&scope)).await
    }
}

async fn delete_expired(store: &MssqlStore, filter: MssqlFilter<'_>) -> AuthResult<usize> {
    let affected = MODEL
        .delete_many(&mut store.database.connect().await?, filter)
        .await?;
    usize::try_from(affected).map_err(|_| AuthError::internal("Affected row count exceeds usize"))
}

fn unexpired(row: &VerificationView) -> bool {
    row.expires_at.timestamp_millis() >= Utc::now().timestamp_millis()
}

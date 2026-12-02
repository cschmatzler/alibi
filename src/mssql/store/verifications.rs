use super::{
    MssqlSchema, MssqlStore, filter,
    values::{id, iso, required, timestamp},
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlFilter, MssqlOrder, Row, ToSql,
    lock_transaction_resource,
    verification_layout::{TABLE, VerificationLayout},
};
use alibi_core::{
    AuthError, AuthResult, CreateVerification, UpdateVerification, VerificationView,
    store::{VerificationStore, verification_reservation_id, verification_reservation_key},
    verification::{VerificationCreation, VerificationPublication, VerificationSnapshot},
};
use async_trait::async_trait;
use chrono::Utc;

impl<'a> VerificationLayout<'a> {
    fn newest_order(self) -> MssqlOrder<'a> {
        MssqlOrder {
            column: self.column("createdAt"),
            descending: true,
        }
    }

    fn decode(self, row: Row) -> AuthResult<VerificationView> {
        Ok(VerificationView {
            id: id(&row, self.column("id"))?,
            identifier: required::<&str>(&row, self.column("identifier"))?.to_owned(),
            value: required::<&str>(&row, self.column("value"))?.to_owned(),
            expires_at: timestamp(&row, self.column("expiresAt"))?,
            created_at: timestamp(&row, self.column("createdAt"))?,
            updated_at: timestamp(&row, self.column("updatedAt"))?,
        })
    }

    async fn newest(
        self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
    ) -> AuthResult<Option<VerificationView>> {
        self.relation()
            .find_many(
                connection,
                &[],
                filter,
                Some(self.newest_order()),
                Some(1),
                None,
            )
            .await?
            .into_iter()
            .next()
            .map(|row| self.decode(row))
            .transpose()
    }
}

impl MssqlStore {
    pub(super) async fn insert_verification(
        &self,
        connection: &mut MssqlConnection,
        data: VerificationCreation,
    ) -> AuthResult<VerificationView> {
        let layout = self.verification_layout();
        let model = layout.relation();
        let expiry = iso(data.expires_at);
        let created = iso(data.created_at);
        let updated = iso(data.updated_at);
        let mut columns: Vec<(&str, &dyn ToSql)> = vec![
            (layout.column("identifier"), &data.identifier),
            (layout.column("value"), &data.value),
            (layout.column("expiresAt"), &expiry),
            (layout.column("createdAt"), &created),
            (layout.column("updatedAt"), &updated),
        ];
        let id = match data.id {
            Some(id) => Some(id),
            None => self.new_id(TABLE)?,
        };
        if let Some(id) = &id {
            columns.push((model.id, id));
        }
        layout.decode(model.insert(connection, &columns).await?)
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
        let layout = self.verification_layout();
        let model = layout.relation();
        let (key, _) = verification_reservation_key(identifier);
        lock_transaction_resource(connection, &format!("Alibi verification consumption {key}"))
            .await?;
        let scope = [(layout.column("identifier"), Compare::Equal(&identifier))];
        let Some(row) = layout.newest(connection, filter(&scope)).await? else {
            return Ok(None);
        };
        if expected.is_some_and(|expected| expected != row.value) {
            return Ok(None);
        }
        let claim = [
            (model.id, Compare::Equal(&row.id)),
            (layout.column("value"), Compare::Equal(&row.value)),
        ];
        let Some(claimed) = model.consume_one(connection, filter(&claim)).await? else {
            return Ok(None);
        };
        let cutoff = iso(row.created_at);
        let siblings = [
            (layout.column("identifier"), Compare::Equal(&identifier)),
            (layout.column("createdAt"), Compare::LessOrEqual(&cutoff)),
        ];
        _ = model.delete_many(connection, filter(&siblings)).await?;
        Ok(Some(layout.decode(claimed)?))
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
        let layout = self.verification_layout();
        let now = iso(Utc::now());
        let scope = [
            (layout.column("identifier"), Compare::Equal(&identifier)),
            (layout.column("value"), Compare::Equal(&value)),
            (layout.column("expiresAt"), Compare::GreaterOrEqual(&now)),
        ];
        layout
            .newest(&mut self.database.connect().await?, filter(&scope))
            .await
    }

    async fn get_verification_by_value(&self, value: &str) -> AuthResult<Option<VerificationView>> {
        let layout = self.verification_layout();
        let now = iso(Utc::now());
        let scope = [
            (layout.column("value"), Compare::Equal(&value)),
            (layout.column("expiresAt"), Compare::GreaterOrEqual(&now)),
        ];
        layout
            .newest(&mut self.database.connect().await?, filter(&scope))
            .await
    }

    async fn get_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let layout = self.verification_layout();
        let now = iso(Utc::now());
        let scope = [
            (layout.column("identifier"), Compare::Equal(&identifier)),
            (layout.column("expiresAt"), Compare::GreaterOrEqual(&now)),
        ];
        layout
            .newest(&mut self.database.connect().await?, filter(&scope))
            .await
    }

    async fn get_latest_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<VerificationView>> {
        let layout = self.verification_layout();
        let scope = [(layout.column("identifier"), Compare::Equal(&identifier))];
        layout
            .newest(&mut self.database.connect().await?, filter(&scope))
            .await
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
        let layout = self.verification_layout();
        let scope = [(layout.column("identifier"), Compare::Equal(&identifier))];
        layout
            .relation()
            .find_many(
                &mut self.database.connect().await?,
                &[],
                filter(&scope),
                Some(layout.newest_order()),
                Some(i64::from(limit)),
                Some(i64::from(offset)),
            )
            .await?
            .into_iter()
            .map(|row| layout.decode(row))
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
        let layout = self.verification_layout();
        let updated = iso(Utc::now());
        let expiry = data.expires_at.map(iso);
        let mut columns: Vec<(&str, &dyn ToSql)> = vec![(layout.column("updatedAt"), &updated)];
        if let Some(value) = &data.value {
            columns.push((layout.column("value"), value));
        }
        if let Some(expiry) = &expiry {
            columns.push((layout.column("expiresAt"), expiry));
        }
        let scope = [(layout.column("identifier"), Compare::Equal(&identifier))];
        let row = layout
            .relation()
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &columns,
            )
            .await?
            .map(|row| layout.decode(row))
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
        let layout = self.verification_layout();
        let model = layout.relation();
        let expiry = iso(expires_at);
        let updated = iso(Utc::now());
        let scope = [
            (model.id, Compare::Equal(&id)),
            (layout.column("value"), Compare::Equal(&expected_value)),
        ];
        let patch: [(&str, &dyn ToSql); 3] = [
            (layout.column("value"), &value),
            (layout.column("expiresAt"), &expiry),
            (layout.column("updatedAt"), &updated),
        ];
        Ok(model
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
            additional_fields: Default::default(),
            id: Some(id.clone()),
            ..data.into()
        };
        let mut connection = self.database.connect().await?;
        match self.insert_verification(&mut connection, input).await {
            Ok(row) => Ok(Some(row)),
            Err(error) => {
                let model = self.verification_layout().relation();
                let scope = [(model.id, Compare::Equal(&id))];
                if model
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
        let model = self.verification_layout().relation();
        let scope = [(model.id, Compare::Equal(&id))];
        _ = model
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn delete_verifications_by_identifier(&self, identifier: &str) -> AuthResult<()> {
        let layout = self.verification_layout();
        let scope = [(layout.column("identifier"), Compare::Equal(&identifier))];
        _ = layout
            .relation()
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn delete_expired_verifications(&self) -> AuthResult<usize> {
        let layout = self.verification_layout();
        let now = iso(Utc::now());
        let scope = [(layout.column("expiresAt"), Compare::Less(&now))];
        delete_expired(self, filter(&scope)).await
    }

    async fn delete_expired_verifications_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<usize> {
        let layout = self.verification_layout();
        let now = iso(Utc::now());
        let scope = [
            (layout.column("identifier"), Compare::Equal(&identifier)),
            (layout.column("expiresAt"), Compare::Less(&now)),
        ];
        delete_expired(self, filter(&scope)).await
    }
}

async fn delete_expired(store: &MssqlStore, filter: MssqlFilter<'_>) -> AuthResult<usize> {
    let affected = store
        .verification_layout()
        .relation()
        .delete_many(&mut store.database.connect().await?, filter)
        .await?;
    usize::try_from(affected).map_err(|_| AuthError::internal("Affected row count exceeds usize"))
}

fn unexpired(row: &VerificationView) -> bool {
    row.expires_at.timestamp_millis() >= Utc::now().timestamp_millis()
}

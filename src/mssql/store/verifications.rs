use super::{
    MssqlSchema, MssqlStore, filter,
    values::{Bindings, FIELD_STORAGE, additional_fields, id, iso, required, timestamp},
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlFilter, MssqlOrder, Row,
    lock_transaction_resource,
    verification_layout::{TABLE, VerificationLayout},
};
use alibi_core::{
    AuthError, AuthResult, CreateVerification, UpdateVerification, VerificationView,
    config::VerificationConfig,
    field_policy::{AdapterFieldStorage, FieldValues},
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

    fn decode(self, row: &Row) -> AuthResult<VerificationView> {
        Ok(VerificationView {
            id: id(row, self.column("id"))?,
            identifier: required::<&str>(row, self.column("identifier"))?.to_owned(),
            value: required::<&str>(row, self.column("value"))?.to_owned(),
            expires_at: timestamp(row, self.column("expiresAt"))?,
            created_at: timestamp(row, self.column("createdAt"))?,
            updated_at: timestamp(row, self.column("updatedAt"))?,
        })
    }

    pub(super) async fn project(
        self,
        row: &Row,
        config: &VerificationConfig,
    ) -> AuthResult<VerificationSnapshot> {
        let model = self.decode(row)?;
        let mut snapshot = VerificationSnapshot::from_model(&model);
        if !config.additional_fields.is_empty() {
            let canonical =
                crate::mssql::verification_layout::COLUMNS.map(|field| self.column(field));
            snapshot
                .project_physical_fields(additional_fields(row, &canonical)?, config, FIELD_STORAGE)
                .await?;
        }
        Ok(snapshot)
    }

    async fn newest(
        self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
    ) -> AuthResult<Option<VerificationView>> {
        self.newest_row(connection, filter)
            .await?
            .as_ref()
            .map(|row| self.decode(row))
            .transpose()
    }

    async fn newest_row(
        self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
    ) -> AuthResult<Option<Row>> {
        Ok(self
            .relation()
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
            .next())
    }
}

impl MssqlStore {
    pub(super) async fn insert_verification(
        &self,
        connection: &mut MssqlConnection,
        data: VerificationCreation,
    ) -> AuthResult<VerificationView> {
        let row = self.insert_verification_row(connection, data).await?;
        self.verification_layout().decode(&row)
    }

    pub(super) async fn insert_verification_row(
        &self,
        connection: &mut MssqlConnection,
        data: VerificationCreation,
    ) -> AuthResult<Row> {
        let layout = self.verification_layout();
        let model = layout.relation();
        let mut bindings = Bindings::default();
        bindings.text(layout.column("identifier"), Some(data.identifier));
        bindings.text(layout.column("value"), Some(data.value));
        bindings.date(layout.column("expiresAt"), data.expires_at);
        bindings.date(layout.column("createdAt"), data.created_at);
        bindings.date(layout.column("updatedAt"), data.updated_at);
        let id = match data.id {
            Some(id) => Some(id),
            None => self.new_id(TABLE)?,
        };
        if let Some(id) = id {
            bindings.text(model.id, Some(id));
        }
        self.bind_verification_fields(&mut bindings, data.additional_fields, true)
            .await?;
        model.insert(connection, &bindings.parameters()).await
    }

    async fn bind_verification_fields(
        &self,
        bindings: &mut Bindings,
        fields: FieldValues,
        create: bool,
    ) -> AuthResult<()> {
        let fields = self
            .config
            .verification
            .prepare_additional_fields(fields, create, FIELD_STORAGE)
            .await?;
        for (name, value) in &fields {
            bindings.native(fields.binding_name(name), value)?;
        }
        Ok(())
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
        Ok(self
            .claim_verification_on(connection, identifier, expected, None)
            .await?
            .map(|(model, _)| model))
    }

    pub(super) async fn claim_verification_on(
        &self,
        connection: &mut MssqlConnection,
        identifier: &str,
        expected: Option<&str>,
        projection: Option<&VerificationConfig>,
    ) -> AuthResult<Option<(VerificationView, Option<VerificationSnapshot>)>> {
        let layout = self.verification_layout();
        let model = layout.relation();
        let (key, _) = verification_reservation_key(identifier);
        lock_transaction_resource(connection, &format!("Alibi verification consumption {key}"))
            .await?;
        let scope = [(layout.column("identifier"), Compare::Equal(&identifier))];
        let Some(row) = layout.newest_row(connection, filter(&scope)).await? else {
            return Ok(None);
        };
        let latest = layout.decode(&row)?;
        if expected.is_some_and(|expected| expected != latest.value) {
            return Ok(None);
        }
        if let Some(config) = projection.filter(|config| !config.additional_fields.is_empty()) {
            _ = layout.project(&row, config).await?;
        }
        let claim = [
            (model.id, Compare::Equal(&latest.id)),
            (layout.column("value"), Compare::Equal(&latest.value)),
        ];
        let Some(claimed) = model.consume_one(connection, filter(&claim)).await? else {
            return Ok(None);
        };
        let cutoff = iso(latest.created_at);
        let siblings = [
            (layout.column("identifier"), Compare::Equal(&identifier)),
            (layout.column("createdAt"), Compare::LessOrEqual(&cutoff)),
        ];
        _ = model.delete_many(connection, filter(&siblings)).await?;
        let snapshot = match projection {
            Some(config) => Some(layout.project(&claimed, config).await?),
            None => None,
        };
        Ok(Some((layout.decode(&claimed)?, snapshot)))
    }
}

#[async_trait]
impl VerificationStore<MssqlSchema> for MssqlStore {
    fn verification_field_storage(&self) -> Option<AdapterFieldStorage> {
        Some(FIELD_STORAGE)
    }

    async fn get_latest_verification_record(
        &self,
        identifier: &str,
        config: &VerificationConfig,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let layout = self.verification_layout();
        let scope = [(layout.column("identifier"), Compare::Equal(&identifier))];
        let row = layout
            .newest_row(&mut self.database.connect().await?, filter(&scope))
            .await?;
        match row {
            Some(row) => layout.project(&row, config).await.map(Some),
            None => Ok(None),
        }
    }

    async fn consume_verification_record(
        &self,
        identifier: &str,
        config: &VerificationConfig,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.database
            .transaction(async |connection| {
                Ok(self
                    .claim_verification_on(connection, identifier, None, Some(config))
                    .await?
                    .and_then(|(_, snapshot)| snapshot))
            })
            .await
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let snapshot = if publication.store_in_database {
            let config = self
                .config
                .verification
                .adapter_config_for(&data.additional_fields);
            let row = self
                .insert_verification_row(&mut self.database.connect().await?, data)
                .await?;
            self.verification_layout().project(&row, &config).await?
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
            .map(|row| layout.decode(&row))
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
        let config = self
            .config
            .verification
            .adapter_config_for(&data.additional_fields);
        let layout = self.verification_layout();
        let mut bindings = Bindings::default();
        bindings.date(layout.column("updatedAt"), Utc::now());
        if let Some(value) = data.value {
            bindings.text(layout.column("value"), Some(value));
        }
        if let Some(expiry) = data.expires_at {
            bindings.date(layout.column("expiresAt"), expiry);
        }
        self.bind_verification_fields(&mut bindings, data.additional_fields, false)
            .await?;
        let scope = [(layout.column("identifier"), Compare::Equal(&identifier))];
        let row = layout
            .relation()
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &bindings.parameters(),
            )
            .await?;
        match row {
            Some(row) => layout.project(&row, &config).await.map(Some),
            None => Ok(None),
        }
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
        let scope = [
            (model.id, Compare::Equal(&id)),
            (layout.column("value"), Compare::Equal(&expected_value)),
        ];
        let mut bindings = Bindings::default();
        bindings.text(layout.column("value"), Some(value.to_owned()));
        bindings.date(layout.column("expiresAt"), expires_at);
        bindings.date(layout.column("updatedAt"), Utc::now());
        self.bind_verification_fields(&mut bindings, FieldValues::new(), false)
            .await?;
        Ok(model
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &bindings.parameters(),
            )
            .await?
            .is_some())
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
        let config = self.config.verification.adapter_config_for(&fields);
        let (id, _) =
            verification_reservation_id(logical_identifier, &self.config.advanced.database);
        let input = VerificationCreation {
            additional_fields: fields,
            id: Some(id.clone()),
            ..data.into()
        };
        let mut connection = self.database.connect().await?;
        match self.insert_verification_row(&mut connection, input).await {
            Ok(row) => {
                let layout = self.verification_layout();
                _ = layout.project(&row, &config).await?;
                Ok(Some(layout.decode(&row)?))
            }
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

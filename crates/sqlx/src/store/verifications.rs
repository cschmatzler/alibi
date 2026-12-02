use super::{SqlxStore, lock_exclusive};
use crate::model::{self, ActiveRow, SqlxModel};
use crate::pool::{Engine, Exec, SqlxTransaction};
use crate::schema::{AuthSchema, SqlxVerificationModel};
use crate::sql::Sql;
use crate::value::SqlValue;
use alibi_core::config::VerificationConfig;
use alibi_core::entity::AuthVerification;
use alibi_core::error::{AuthError, AuthResult};
use alibi_core::field_policy::{AdapterFieldStorage, FieldValues};
use alibi_core::store::adapter::cancelled_by_hook;
use alibi_core::store::{VerificationStore, verification_reservation_id};
use alibi_core::types::{CreateVerification, UpdateVerification};
use alibi_core::verification::{
    VerificationCreation, VerificationPublication, VerificationSnapshot,
};
use async_trait::async_trait;
use chrono::{DateTime, SubsecRound, Utc};

fn field_storage(engine: Engine) -> AdapterFieldStorage {
    AdapterFieldStorage {
        native_json: engine == Engine::Postgres,
        native_arrays: false,
        native_dates: engine != Engine::Sqlite,
        native_booleans: engine == Engine::Postgres,
    }
}

impl<S> SqlxStore<S>
where
    S: AuthSchema,
    S::Verification: SqlxVerificationModel,
{
    fn verification_table() -> &'static str {
        <S::Verification as SqlxModel>::TABLE
    }

    async fn stage_verification_fields(
        &self,
        exec: Exec<'_>,
        active: &mut ActiveRow,
        fields: FieldValues,
        create: bool,
    ) -> AuthResult<()> {
        let engine = exec.engine();
        let fields = self
            .config
            .verification
            .prepare_additional_fields(fields, create, field_storage(engine))
            .await?;
        for (column, value) in S::Verification::additional_field_bindings(&fields, engine)? {
            let value = crate::additional_fields::prepare_value(
                exec,
                S::Verification::column_kind(column),
                value,
            )
            .await?;
            S::Verification::set_additional_field(active, column, value, engine)?;
        }
        Ok(())
    }

    async fn verification_snapshot(
        &self,
        model: &S::Verification,
        config: &VerificationConfig,
    ) -> AuthResult<VerificationSnapshot> {
        VerificationSnapshot::from_adapter_model(
            model,
            config,
            Some(field_storage(self.exec().engine())),
        )
        .await
    }

    /// `newest_generation` filter keeping only unexpired rows.
    fn unexpired() -> (&'static str, &'static str, SqlValue) {
        (
            S::Verification::expires_at_column(),
            " > ",
            S::Verification::timestamp_value(S::Verification::expires_at_column(), Utc::now()),
        )
    }

    pub(crate) async fn create_verification_record_with_connection(
        &self,
        exec: Exec<'_>,
        tx: Option<&SqlxTransaction>,
        mut data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let hook_context = self.hook_context(tx);
        let config = self
            .config
            .verification
            .adapter_config_for(&data.additional_fields);
        for hook in self.hooks() {
            if hook
                .before_create_verification_record(&mut data, &hook_context)
                .await?
                .is_cancelled()
            {
                return Ok(None);
            }
        }
        let snapshot = if publication.store_in_database {
            if matches!(config, std::borrow::Cow::Owned(_)) {
                config.attach_adapter_policy(&mut data.additional_fields, true);
            }
            if data.id.is_none() {
                data.id = self
                    .generated_id(
                        exec,
                        "verification",
                        Self::verification_table(),
                        S::Verification::id_column(),
                    )
                    .await?;
            }
            let id = data
                .id
                .as_deref()
                .map(S::Verification::parse_id)
                .transpose()?;
            let mut active = S::Verification::new_active(id, data.data(), data.created_at);
            if let Some(updated) = S::Verification::updated_at_column() {
                let column = <S::Verification as SqlxModel>::COLUMNS
                    .iter()
                    .find(|column| column.name == updated)
                    .ok_or_else(|| {
                        AuthError::internal(
                            "the verification update timestamp binding has no column",
                        )
                    })?;
                active.set(
                    column.name,
                    S::Verification::timestamp_value(column.name, data.updated_at),
                );
            } else if data.updated_at != data.created_at {
                return Err(AuthError::internal(
                    "the verification schema cannot preserve a distinct update timestamp",
                ));
            }
            self.stage_verification_fields(exec, &mut active, data.additional_fields, true)
                .await?;
            let model = model::insert::<S::Verification>(exec, &active).await?;
            self.verification_snapshot(&model, &config).await?
        } else {
            data.snapshot()
        };
        publication.publish(&snapshot).await?;
        if tx.is_none() {
            for hook in self.hooks() {
                hook.after_create_verification_record(&snapshot, &hook_context)
                    .await?;
            }
        }
        Ok(Some(snapshot))
    }

    async fn create_verification_with_connection(
        &self,
        exec: Exec<'_>,
        tx: Option<&SqlxTransaction>,
        mut verification: CreateVerification,
    ) -> AuthResult<S::Verification> {
        let hook_context = self.hook_context(tx);
        for hook in self.hooks() {
            if hook
                .before_create_verification(&mut verification, &hook_context)
                .await?
                .is_cancelled()
            {
                return Err(cancelled_by_hook("verification creation"));
            }
        }
        let generated_id = self
            .generated_id(
                exec,
                "verification",
                Self::verification_table(),
                S::Verification::id_column(),
            )
            .await?;
        let id = generated_id
            .as_deref()
            .map(S::Verification::parse_id)
            .transpose()?;
        let mut active = S::Verification::new_active(id, verification, Utc::now());
        self.stage_verification_fields(exec, &mut active, FieldValues::new(), true)
            .await?;
        let verification = model::insert::<S::Verification>(exec, &active).await?;
        if tx.is_none() {
            for hook in self.hooks() {
                hook.after_create_verification(&verification, &hook_context)
                    .await?;
            }
        }
        Ok(verification)
    }

    pub(crate) async fn create_verification_in_tx(
        &self,
        tx: &SqlxTransaction,
        verification: CreateVerification,
    ) -> AuthResult<S::Verification> {
        self.create_verification_with_connection(Exec::tx(tx), Some(tx), verification)
            .await
    }

    /// `SELECT ... WHERE identifier = ? [AND ...] ORDER BY created_at DESC LIMIT 1`.
    fn newest_generation(
        exec: Exec<'_>,
        filters: &[(&'static str, &'static str, SqlValue)],
    ) -> Sql {
        let table = Self::verification_table();
        let mut sql = model::select_model::<S::Verification>(exec);
        for (index, (column, operator, value)) in filters.iter().enumerate() {
            sql.push(if index == 0 { " WHERE " } else { " AND " });
            sql.column(table, column);
            sql.push(operator);
            sql.bind(S::Verification::column_value(column, value.clone()));
        }
        sql.push(" ORDER BY ");
        sql.column(table, S::Verification::created_at_column());
        sql.push(" DESC LIMIT 1");
        sql
    }

    async fn consume_verification_generation(
        &self,
        identifier: &str,
        expected_value: Option<&str>,
    ) -> AuthResult<Option<S::Verification>> {
        Ok(self
            .consume_generation(identifier, expected_value, None)
            .await?
            .map(|(model, _)| model))
    }

    async fn consume_generation(
        &self,
        identifier: &str,
        expected_value: Option<&str>,
        projection: Option<&VerificationConfig>,
    ) -> AuthResult<Option<(S::Verification, Option<VerificationSnapshot>)>> {
        // SQLite acquires its writer reservation before reading so racers
        // cannot all hold read locks and fail when upgrading to a write.
        // PostgreSQL locks the selected row; the affected-row gate still
        // protects against another consumer using a separate store/process.
        let transaction = self
            .begin(self.pool().supports_native_transactions())
            .await?;
        let outcome = self
            .consume_generation_in(&transaction, identifier, expected_value, projection)
            .await;
        let consumed = match outcome {
            Ok(consumed) => {
                transaction.commit().await?;
                consumed
            }
            Err(error) => {
                transaction.rollback().await?;
                return Err(error);
            }
        };
        if let Some((model, _)) = &consumed {
            let hook_context = self.hook_context(None);
            for hook in self.hooks() {
                hook.after_delete_verification(model, &hook_context).await?;
            }
        }
        // Even an expired generation is removed. Older generations cannot
        // become valid again when the newest token expires.
        Ok(consumed)
    }

    /// Lock, gate and delete the newest generation on `transaction`. The
    /// caller commits and runs delete after-hooks.
    pub(crate) async fn consume_generation_in(
        &self,
        transaction: &SqlxTransaction,
        identifier: &str,
        expected_value: Option<&str>,
        projection: Option<&VerificationConfig>,
    ) -> AuthResult<Option<(S::Verification, Option<VerificationSnapshot>)>> {
        let exec = Exec::tx(transaction);
        let mut select = Self::newest_generation(
            exec,
            &[(
                S::Verification::identifier_column(),
                " = ",
                identifier.into(),
            )],
        );
        lock_exclusive(&mut select);
        let Some(model) = exec.fetch_optional::<S::Verification>(select).await? else {
            return Ok(None);
        };
        if expected_value.is_some_and(|expected| model.value() != expected) {
            return Ok(None);
        }
        let storage = Some(field_storage(exec.engine()));
        if let Some(config) = projection.filter(|config| !config.additional_fields.is_empty()) {
            _ = VerificationSnapshot::from_adapter_model(&model, config, storage).await?;
        }
        let hook_context = self.hook_context(Some(transaction));
        for hook in self.hooks() {
            if hook
                .before_delete_verification(&model, &hook_context)
                .await?
                .is_cancelled()
            {
                // The upstream consume hook returns null when cancelled.
                return Ok(None);
            }
        }
        let table = Self::verification_table();
        let id = S::Verification::parse_id(model.id().as_ref())?;
        let mut siblings = Sql::with(exec.engine(), "DELETE FROM ");
        siblings.ident(table);
        siblings.push(" WHERE ");
        siblings.compare_model::<S::Verification>(
            table,
            S::Verification::identifier_column(),
            " = ",
            identifier,
        );
        // Remove stale generations before spending the selected row. An
        // insert after the selected generation remains available.
        siblings.push(" AND ");
        siblings.compare_model::<S::Verification>(
            table,
            S::Verification::id_column(),
            " <> ",
            id.clone(),
        );
        siblings.push(" AND ");
        siblings.column(table, S::Verification::created_at_column());
        siblings.push(" <= ");
        let mut delete = Sql::with(exec.engine(), "DELETE FROM ");
        delete.ident(table);
        delete.push(" WHERE ");
        delete.compare_model::<S::Verification>(
            table,
            S::Verification::id_column(),
            " = ",
            id.clone(),
        );
        delete.push(" AND ");
        delete.compare_model::<S::Verification>(
            table,
            S::Verification::value_column(),
            " = ",
            model.value(),
        );
        #[cfg(feature = "d1")]
        if let crate::pool::SqlxPool::D1(pool) = self.pool() {
            // Read the cutoff from the stored generation. If the hook removed
            // or replaced its value, the missing cutoff suppresses cleanup.
            siblings.push("(SELECT ");
            siblings.column(table, S::Verification::created_at_column());
            siblings.push(" FROM ");
            siblings.ident(table);
            siblings.push(" WHERE ");
            siblings.compare_model::<S::Verification>(
                table,
                S::Verification::id_column(),
                " = ",
                id,
            );
            siblings.push(" AND ");
            siblings.compare_model::<S::Verification>(
                table,
                S::Verification::value_column(),
                " = ",
                model.value(),
            );
            siblings.push(")");
            let mut outcomes = exec.execute_d1_batch(pool, vec![siblings, delete]).await?;
            let changed = outcomes
                .pop()
                .and_then(|result| result.meta.changes)
                .unwrap_or(0);
            return if changed == 1 {
                Self::project_consumed(model, projection, storage)
                    .await
                    .map(Some)
            } else {
                Ok(None)
            };
        }
        let column = S::Verification::created_at_column();
        siblings.bind(S::Verification::column_value(
            column,
            S::Verification::timestamp_value(column, model.created_at()),
        ));
        _ = exec.execute(siblings).await?;
        if exec.execute(delete).await? != 1 {
            return Ok(None);
        }
        Self::project_consumed(model, projection, storage)
            .await
            .map(Some)
    }

    async fn project_consumed(
        model: S::Verification,
        projection: Option<&VerificationConfig>,
        storage: Option<AdapterFieldStorage>,
    ) -> AuthResult<(S::Verification, Option<VerificationSnapshot>)> {
        let snapshot = match projection {
            Some(config) => {
                Some(VerificationSnapshot::from_adapter_model(&model, config, storage).await?)
            }
            None => None,
        };
        Ok((model, snapshot))
    }

    /// `UPDATE ... RETURNING` every verification column; the winning snapshot
    /// is captured by the update itself, not a later read.
    async fn update_verifications_returning(
        &self,
        filters: &[(&'static str, SqlValue)],
        update: UpdateVerification,
        updated_at_column: &'static str,
    ) -> AuthResult<Option<S::Verification>> {
        let exec = self.exec();
        let mut active = ActiveRow::new();
        active.set(
            updated_at_column,
            S::Verification::timestamp_value(updated_at_column, Utc::now()),
        );
        if let Some(value) = update.value {
            let column = S::Verification::value_column();
            active.set(column, S::Verification::column_value(column, value.into()));
        }
        if let Some(expires_at) = update.expires_at {
            let column = S::Verification::expires_at_column();
            active.set(column, S::Verification::timestamp_value(column, expires_at));
        }
        self.stage_verification_fields(exec, &mut active, update.additional_fields, false)
            .await?;
        let table = Self::verification_table();
        let mut sql = Sql::with(exec.engine(), "UPDATE ");
        sql.ident(table);
        sql.push(" SET ");
        for (index, (column, value)) in active.changed().enumerate() {
            if index != 0 {
                sql.push(", ");
            }
            sql.assign(column, value.clone());
        }
        for (index, (column, value)) in filters.iter().enumerate() {
            sql.push(if index == 0 { " WHERE " } else { " AND " });
            sql.compare_model::<S::Verification>(table, column, " = ", value.clone());
        }
        model::returning::<S::Verification>(&mut sql);
        exec.fetch_optional::<S::Verification>(sql).await
    }

    /// Delete expired rows, of one identifier when given, through
    /// `deleteManyWithHooks`.
    async fn delete_expired_verifications_matching(
        &self,
        identifier: Option<&str>,
    ) -> AuthResult<usize> {
        // Source's strict `expiresAt < new Date()` cleanup keeps proofs whose
        // deadline equals the current millisecond, including zero-TTL OTPs.
        let deadline = Utc::now().trunc_subsecs(3);
        let table = Self::verification_table();
        let mut select = model::select_model::<S::Verification>(self.exec());
        select.push(" WHERE ");
        select.compare_model::<S::Verification>(
            table,
            S::Verification::expires_at_column(),
            " < ",
            S::Verification::timestamp_value(S::Verification::expires_at_column(), deadline),
        );
        if let Some(identifier) = identifier {
            select.push(" AND ");
            select.compare_model::<S::Verification>(
                table,
                S::Verification::identifier_column(),
                " = ",
                identifier,
            );
        }
        super::bind_limit(&mut select, self.find_many_limit());
        let snapshots: Vec<S::Verification> = self.exec().fetch_all(select).await?;
        let hook_context = self.hook_context(None);
        // deleteManyWithHooks snapshots a findMany page before mutation.
        // Any before-hook veto cancels the entire batch, including rows whose
        // callbacks already ran; after hooks receive those original snapshots.
        for model in &snapshots {
            for hook in self.hooks() {
                if hook
                    .before_delete_verification(model, &hook_context)
                    .await?
                    .is_cancelled()
                {
                    return Ok(0);
                }
            }
        }
        let mut delete = Sql::with(self.exec().engine(), "DELETE FROM ");
        delete.ident(table);
        delete.push(" WHERE ");
        delete.compare_model::<S::Verification>(
            table,
            S::Verification::expires_at_column(),
            " < ",
            S::Verification::timestamp_value(S::Verification::expires_at_column(), deadline),
        );
        if let Some(identifier) = identifier {
            delete.push(" AND ");
            delete.compare_model::<S::Verification>(
                table,
                S::Verification::identifier_column(),
                " = ",
                identifier,
            );
        }
        let deleted = self.exec().execute(delete).await?;
        for model in &snapshots {
            for hook in self.hooks() {
                hook.after_delete_verification(model, &hook_context).await?;
            }
        }
        usize::try_from(deleted)
            .map_err(|_error| AuthError::internal("Verification cleanup count overflow"))
    }
}

#[async_trait]
impl<S> VerificationStore<S> for SqlxStore<S>
where
    S: AuthSchema + Send + Sync,
    S::Verification: SqlxVerificationModel,
{
    fn verification_field_storage(&self) -> Option<AdapterFieldStorage> {
        Some(field_storage(self.exec().engine()))
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.create_verification_record_with_connection(self.exec(), None, data, publication)
            .await
    }

    async fn create_verification(
        &self,
        verification: CreateVerification,
    ) -> AuthResult<S::Verification> {
        self.create_verification_with_connection(self.exec(), None, verification)
            .await
    }

    async fn get_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<S::Verification>> {
        let sql = Self::newest_generation(
            self.exec(),
            &[
                (
                    S::Verification::identifier_column(),
                    " = ",
                    identifier.into(),
                ),
                (S::Verification::value_column(), " = ", value.into()),
                Self::unexpired(),
            ],
        );
        self.exec().fetch_optional(sql).await
    }

    async fn get_verification_by_value(&self, value: &str) -> AuthResult<Option<S::Verification>> {
        let sql = Self::newest_generation(
            self.exec(),
            &[
                (S::Verification::value_column(), " = ", value.into()),
                Self::unexpired(),
            ],
        );
        self.exec().fetch_optional(sql).await
    }

    async fn get_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        let sql = Self::newest_generation(
            self.exec(),
            &[
                (
                    S::Verification::identifier_column(),
                    " = ",
                    identifier.into(),
                ),
                Self::unexpired(),
            ],
        );
        self.exec().fetch_optional(sql).await
    }

    async fn consume_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<S::Verification>> {
        Ok(self
            .consume_verification_generation(identifier, Some(value))
            .await?
            .filter(|model| model.expires_at() >= Utc::now()))
    }

    async fn get_latest_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        let sql = Self::newest_generation(
            self.exec(),
            &[(
                S::Verification::identifier_column(),
                " = ",
                identifier.into(),
            )],
        );
        self.exec().fetch_optional(sql).await
    }

    async fn list_verifications_by_identifier(
        &self,
        identifier: &str,
        limit: u32,
        offset: u32,
    ) -> AuthResult<Vec<S::Verification>> {
        let exec = self.exec();
        let table = Self::verification_table();
        let mut sql = model::select_model::<S::Verification>(exec);
        sql.push(" WHERE ");
        sql.compare_model::<S::Verification>(
            table,
            S::Verification::identifier_column(),
            " = ",
            identifier,
        );
        sql.push(" ORDER BY ");
        sql.column(table, S::Verification::created_at_column());
        sql.push(" DESC, ");
        sql.column(table, S::Verification::id_column());
        sql.push(" DESC LIMIT ");
        sql.bind(i64::from(limit));
        sql.push(" OFFSET ");
        sql.bind(i64::from(offset));
        exec.fetch_all(sql).await
    }

    async fn consume_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        Ok(self
            .consume_verification_generation(identifier, None)
            .await?
            .filter(|model| model.expires_at() >= Utc::now()))
    }

    async fn consume_verification_snapshot(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        self.consume_verification_generation(identifier, None).await
    }

    async fn consume_verification_record(
        &self,
        identifier: &str,
        config: &VerificationConfig,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        Ok(self
            .consume_generation(identifier, None, Some(config))
            .await?
            .and_then(|(_, snapshot)| snapshot))
    }

    async fn delete_verifications_by_identifier(&self, identifier: &str) -> AuthResult<()> {
        let table = Self::verification_table();
        let mut select = model::select_model::<S::Verification>(self.exec());
        select.push(" WHERE ");
        select.compare_model::<S::Verification>(
            table,
            S::Verification::identifier_column(),
            " = ",
            identifier,
        );
        select.push(" LIMIT 1");
        let Some(model) = self
            .exec()
            .fetch_optional::<S::Verification>(select)
            .await?
        else {
            return Ok(());
        };
        // Upstream deleteVerificationByIdentifier uses deleteWithHooks, not
        // deleteManyWithHooks: one snapshot drives the lifecycle callbacks,
        // while the identifier predicate invalidates every matching row.
        let hook_context = self.hook_context(None);
        for hook in self.hooks() {
            if hook
                .before_delete_verification(&model, &hook_context)
                .await?
                .is_cancelled()
            {
                return Ok(());
            }
        }
        let mut delete = Sql::with(self.exec().engine(), "DELETE FROM ");
        delete.ident(table);
        delete.push(" WHERE ");
        delete.compare_model::<S::Verification>(
            table,
            S::Verification::identifier_column(),
            " = ",
            identifier,
        );
        _ = self.exec().execute(delete).await?;
        for hook in self.hooks() {
            hook.after_delete_verification(&model, &hook_context)
                .await?;
        }
        Ok(())
    }

    async fn compare_and_swap_verification(
        &self,
        id: &str,
        expected_value: &str,
        value: &str,
        expires_at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let updated_at_column = S::Verification::updated_at_column().ok_or_else(|| {
            AuthError::internal("the verification schema has no update timestamp binding")
        })?;
        let parsed_id = S::Verification::parse_id(id)?;
        let mut update = UpdateVerification {
            additional_fields: Default::default(),
            value: Some(value.to_owned()),
            expires_at: Some(expires_at),
        };
        let hook_context = self.hook_context(None);
        for hook in self.hooks() {
            if hook
                .before_update_verification(id, &mut update, &hook_context)
                .await?
                .is_cancelled()
            {
                return Ok(false);
            }
        }
        // RETURNING captures the winning snapshot; a second SELECT could lose
        // the row to consumption or observe a later mutation.
        let Some(model) = self
            .update_verifications_returning(
                &[
                    (S::Verification::id_column(), parsed_id),
                    (S::Verification::value_column(), expected_value.into()),
                ],
                update,
                updated_at_column,
            )
            .await?
        else {
            return Ok(false);
        };
        for hook in self.hooks() {
            hook.after_update_verification(&model, &hook_context)
                .await?;
        }
        Ok(true)
    }

    async fn reserve_verification(&self, verification: CreateVerification) -> AuthResult<bool> {
        let logical = verification.identifier.clone();
        Ok(self
            .reserve_verification_record(&logical, verification)
            .await?
            .is_some())
    }

    async fn reserve_verification_record(
        &self,
        logical_identifier: &str,
        verification: CreateVerification,
    ) -> AuthResult<Option<S::Verification>> {
        self.reserve_verification_with_fields(logical_identifier, verification, FieldValues::new())
            .await
    }

    async fn reserve_verification_with_fields(
        &self,
        logical_identifier: &str,
        verification: CreateVerification,
        fields: FieldValues,
    ) -> AuthResult<Option<S::Verification>> {
        let config = self.config.verification.adapter_config_for(&fields);
        let (encoded, digest) =
            verification_reservation_id(logical_identifier, &self.config.advanced.database);
        let id = S::Verification::parse_reservation_id(&encoded, digest)?;
        let mut active = S::Verification::new_active(Some(id.clone()), verification, Utc::now());
        self.stage_verification_fields(self.exec(), &mut active, fields, true)
            .await?;
        match model::insert::<S::Verification>(self.exec(), &active).await {
            Ok(model) => {
                _ = self.verification_snapshot(&model, &config).await?;
                Ok(Some(model))
            }
            Err(error) => {
                let table = Self::verification_table();
                let mut existing = model::select_model::<S::Verification>(self.exec());
                existing.push(" WHERE ");
                existing.compare_model::<S::Verification>(
                    table,
                    S::Verification::id_column(),
                    " = ",
                    id,
                );
                existing.push(" LIMIT 1");
                if self
                    .exec()
                    .fetch_optional::<S::Verification>(existing)
                    .await?
                    .is_some()
                {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
        }
    }

    async fn update_verification_by_identifier(
        &self,
        identifier: &str,
        data: UpdateVerification,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.update_verification_record(identifier, data, None)
            .await
    }

    async fn update_verification_record(
        &self,
        identifier: &str,
        data: UpdateVerification,
        publication: Option<&VerificationPublication>,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let hook_context = self.hook_context(None);
        let mut admitted = data.clone();
        for hook in self.hooks() {
            // Source gives every before-update hook the original patch, then
            // merges each returned mutation into the admitted patch.
            let mut candidate = data.clone();
            if hook
                .before_update_verification(identifier, &mut candidate, &hook_context)
                .await?
                .is_cancelled()
            {
                return Ok(None);
            }
            admitted.merge_hook_patch(&data, candidate);
        }
        let config = self
            .config
            .verification
            .adapter_config_for(&admitted.additional_fields);
        if let Some(publication) = publication
            && !publication.store_in_database
        {
            let Some(snapshot) = publication.update_cached(&admitted).await? else {
                return Ok(None);
            };
            for hook in self.hooks() {
                hook.after_update_verification_record(Some(&snapshot), &hook_context)
                    .await?;
            }
            return Ok(Some(snapshot));
        }
        let updated_at = S::Verification::updated_at_column().ok_or_else(|| {
            AuthError::NotImplemented(
                "Verification update snapshots require an updatedAt column".into(),
            )
        })?;
        let model = self
            .update_verifications_returning(
                &[(S::Verification::identifier_column(), identifier.into())],
                admitted,
                updated_at,
            )
            .await?;
        let Some(model) = model else {
            return Ok(None);
        };
        let snapshot = self.verification_snapshot(&model, &config).await?;
        let mirror = match publication {
            Some(publication) => publication.refresh_cached(&snapshot).await,
            None => Ok(()),
        };
        for hook in self.hooks() {
            hook.after_update_verification_record(Some(&snapshot), &hook_context)
                .await?;
        }
        mirror?;
        Ok(Some(snapshot))
    }

    async fn delete_verification(&self, id: &str) -> AuthResult<()> {
        let verification_id = <S::Verification as SqlxVerificationModel>::parse_id(id)?;
        let table = Self::verification_table();
        let mut select = model::select_model::<S::Verification>(self.exec());
        select.push(" WHERE ");
        select.compare_model::<S::Verification>(
            table,
            S::Verification::id_column(),
            " = ",
            verification_id.clone(),
        );
        select.push(" LIMIT 1");
        let verification = self
            .exec()
            .fetch_optional::<S::Verification>(select)
            .await?;
        let hook_context = self.hook_context(None);
        if let Some(verification) = &verification {
            for hook in self.hooks() {
                if hook
                    .before_delete_verification(verification, &hook_context)
                    .await?
                    .is_cancelled()
                {
                    return Err(cancelled_by_hook("verification deletion"));
                }
            }
        }
        let mut delete = Sql::with(self.exec().engine(), "DELETE FROM ");
        delete.ident(table);
        delete.push(" WHERE ");
        delete.compare_model::<S::Verification>(
            table,
            S::Verification::id_column(),
            " = ",
            verification_id,
        );
        _ = self.exec().execute(delete).await?;
        if let Some(verification) = &verification {
            for hook in self.hooks() {
                hook.after_delete_verification(verification, &hook_context)
                    .await?;
            }
        }
        Ok(())
    }

    async fn delete_expired_verifications(&self) -> AuthResult<usize> {
        self.delete_expired_verifications_matching(None).await
    }

    async fn delete_expired_verifications_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<usize> {
        self.delete_expired_verifications_matching(Some(identifier))
            .await
    }
}
